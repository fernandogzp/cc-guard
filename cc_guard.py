#!/usr/bin/env python3
"""cc-guard: walls for Claude Code sessions. A PreToolUse hook that checks every tool call against rules.

Standing rules written as prose ("never build in the live tree", "pkill -f matches its own shell") are sentences a
model can forget. Every rule a program can check lives in rules.py instead, with examples that must block and
examples that must pass (`cc_guard.py test` runs them all). The hook:

  * reads the PreToolUse JSON on stdin (Bash / Read / Grep / Edit / Write / MultiEdit / NotebookEdit, plus any
    shell-running tool named in the config key "exec_tools");
  * parses a Bash command into simple commands (quotes, heredocs, $(..), `..`, bash -c, sudo/env/timeout/xargs/...
    wrappers, `cd` tracking) and runs every rule over them;
  * answers deny / ask / warn (warn = context for the model, the call proceeds); "ask" becomes "deny" in an
    unattended session (`claude -p`, automation): nobody is there to answer;
  * never answers "allow" (it must not widen what the session's own permissions allow);
  * FAILS OPEN on its own bugs (exit 0, no output) and logs the traceback to ~/.local/state/cc-guard/errors.log:
    a broken guard must not break every session, and must not be silent either (`cc_guard.py status`).

Kill switch: ~/.config/cc-guard/off (exists = guard off). Per-rule off: ~/.config/cc-guard/disabled-rules (one rule
id per line). Facts about your machine (protected paths, secret paths, critical services): ~/.config/cc-guard/config.json.
The switch files are themselves guarded (rule guard-switch: ask, deny when unattended).

It is a wall against mistakes, not a sandbox. See README.md.
"""
from __future__ import annotations

import copy
import fnmatch
import json
import os
import re
import shlex
import stat
import sys
import time

__version__ = "1.1.8"

HOME = os.path.expanduser("~")
STATE_DIR = os.environ.get("CC_GUARD_STATE", os.path.join(HOME, ".local", "state", "cc-guard"))
CONF_DIR = os.environ.get("CC_GUARD_CONF", os.path.join(HOME, ".config", "cc-guard"))
SEVERITY = {"warn": 1, "ask": 2, "deny": 3}
DECISION_VALUES = ("deny", "ask", "warn", "off")
MAX_LOG = 5 * 1024 * 1024

# `python3 cc_guard.py ...` runs this file as __main__, and rules.py does `from cc_guard import ...`. Make that the
# SAME module, so the state below is shared instead of living in two copies.
if __name__ == "__main__":
    sys.modules.setdefault("cc_guard", sys.modules[__name__])

GATE_WRAPPERS: set = set()               # config "job_gate": the wrapper heavy jobs must run through
SANDBOX_WRAPPERS: set = {"firejail"}     # plus config "sandbox_wrappers"
_FX = None                               # test fixtures for the filesystem probes below; None = the real machine
CONFIG_KEYS = {"protected_paths": list, "live_trees": list, "live_configs": list, "secret_paths": list,
               "critical_units": dict, "no_sudo_programs": dict, "pinned_containers": list, "job_gate": str,
               "sandbox_wrappers": list, "exec_tools": list, "lesson_files": list, "protect_transcripts": bool,
               "protect_defaults": bool, "secret_names": list, "default_branches": list, "live_databases": list,
               "backup_globs": list, "decisions": dict}


def isdir(p: str) -> bool:
    return os.path.normpath(p) in _FX.get("dirs", ()) if _FX is not None else os.path.isdir(p)


def isfile(p: str) -> bool:
    return os.path.normpath(p) in _FX.get("files", {}) if _FX is not None else os.path.isfile(p)


def exists(p: str) -> bool:
    return (isdir(p) or isfile(p)) if _FX is not None else os.path.exists(p)


def read_config():
    """config.json -> (config dict, [problems]). A missing file is an empty config. An unknown key or a key of the
    wrong type is dropped and reported: the other rules keep working."""
    try:
        with open(os.path.join(CONF_DIR, "config.json")) as f:
            raw = json.load(f)
    except FileNotFoundError:
        return {}, []
    except Exception as e:
        return {}, [f"unreadable, ignored: {e!r}"]
    if not isinstance(raw, dict):
        return {}, ["not a JSON object, ignored"]
    conf, problems = {}, []
    for k, v in raw.items():
        want = CONFIG_KEYS.get(k)
        if want is None:
            problems.append(f"unknown key {k!r}, ignored")
        elif not isinstance(v, want):
            problems.append(f"{k!r} must be a {want.__name__}, ignored")
        else:
            conf[k] = v
    decisions = conf.get("decisions")
    if decisions is not None:
        good = {}
        for rid, d in decisions.items():
            if d in DECISION_VALUES:
                good[str(rid)] = d
            else:
                problems.append(f"decisions[{rid!r}] must be one of {'|'.join(DECISION_VALUES)}, ignored")
        conf["decisions"] = good
    return conf, problems


def load_config() -> dict:
    """The config for a hook call. Problems go to errors.log, so `status` shows them: loud, never fatal."""
    conf, problems = read_config()
    for p in problems:
        _append("errors.log", time.strftime("%Y-%m-%dT%H:%M:%SZ ", time.gmtime()) + "config.json: " + p)
    return conf


def apply_config(conf: dict):
    """Parser settings that come from the config (wrapper names). Called before a command is parsed."""
    global GATE_WRAPPERS, SANDBOX_WRAPPERS
    gate = conf.get("job_gate")
    GATE_WRAPPERS = {os.path.basename(gate)} if isinstance(gate, str) and gate else set()
    SANDBOX_WRAPPERS = {"firejail"} | {os.path.basename(x) for x in conf.get("sandbox_wrappers") or []
                                       if isinstance(x, str) and x}


# ----------------------------------------------------------------------------------------------------------- parsing

# a shell word right before the heredoc marker, whatever wraps it (timeout 5 bash <<, /bin/bash <<, env bash -s <<)
HEREDOC_WORD = r"[A-Za-z_][A-Za-z0-9_.-]*"
SHELL_FED = re.compile(r"(?:^|[\s;&|(/])(?:bash|sh|zsh|dash)(?:\s+-[A-Za-z]+)*\s*<<-?\s*['\"]?" + HEREDOC_WORD + r"['\"]?$")
HEREDOC_START = re.compile(r"<<(-?)\s*(['\"]?)(" + HEREDOC_WORD + r")\2")


HEREDOC_MARK = "\ue002"            # tags each `<<DELIM` with the number of its heredoc (see strip_heredocs)
_MARK_TAIL = re.compile(HEREDOC_MARK + r"\d*")
_MARK_END = re.compile(HEREDOC_MARK + r"(\d+)$")


_MASK = {"skipped": 0, "off": False}    # heredoc starts the quote mask skipped in this parse; "off": read them all as heredocs
_MASK_DEPTH = 200


_BEFORE_COMMAND = re.compile(r"(?:^|[();&|\n{`]|(?<![\w./-])(?:do|then|else|elif|if|while|until|time|coproc|!))$")


def _command_start(s: str, j: int) -> bool:
    """Can a command start at s[j]? Only there is `case` a keyword: in `grep -c case in f` it is a word."""
    k = j
    while k > 0 and (s[k - 1] in " \t" or (s[k - 1] == "\n" and k > 1 and s[k - 2] == "\\")):
        k -= 2 if s[k - 1] == "\n" else 1
    return k == 0 or bool(_BEFORE_COMMAND.search(s[max(0, k - 9):k]) and (k <= 9 or not re.fullmatch(r"\w+", s[k - 9:k])))


def _unquoted_mask(line: str, state):
    """Which characters of `line` are shell syntax and not inside a quoted word. `state` = [quote, stack] carried over from the
    previous line and changed IN PLACE (a quote or a `$(` may span lines; copying the stack per line was quadratic). `quote` is
    None, "'", "$'" or '"'. `stack` holds one entry per open `$(` or backtick: [quote outside it, paren depth or "`", open
    `case` count, a case pattern is expected]. Inside `$(` quoting starts afresh (a heredoc there is real); a `)` that closes a
    case pattern (`case x in a)`) does not close the substitution. -> mask. Past _MASK_DEPTH open substitutions: ValueError
    (the caller answers "ask": nobody writes that by hand)."""
    quote, stack = state
    mask = bytearray(len(line))
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if stack and stack[-1][1] == "`":               # inside backticks bash looks only for the closing backtick: a quote
            if c == "\\":                               # opened in there does not hide it (`x=\`echo '\`` ends at the 2nd one)
                i += 1
            elif c == "`":
                quote = stack.pop()[0]
            i += 1
            continue
        if quote == "'":
            if c == "'":
                quote = None
        elif quote == "$'":                             # $'...': a backslash escapes, \' included
            if c == "\\":
                i += 1
            elif c == "'":
                quote = None
        elif quote == '"':
            if c == "\\":
                i += 1
            elif c == '"':
                quote = None
            elif c == "$" and line.startswith("$(", i) and not line.startswith("$((", i):
                stack.append([quote, 1, 0, False])
                quote = None
                i += 1
            elif c == "`":
                stack.append([quote, "`", 0, False])
                quote = None
        elif c == "\\":
            mask[i] = 1
            i += 1
        elif c == "$" and line.startswith("$'", i):
            quote = "$'"
            i += 1
        elif c == "'" or c == '"':
            quote = c
        elif c == "`":                                  # a backtick substitution opens (its end is handled at the top)
            stack.append([quote, "`", 0, False])
            quote = None
        elif c == "#" and (i == 0 or line[i - 1] in " \t;&|"):
            break                                       # a comment: its quotes are text (`x)#y` is a word, not a comment)
        else:
            mask[i] = 1
            if stack and stack[-1][1] != "`":
                top = stack[-1]
                if c == "$" and line.startswith("$(", i) and not line.startswith("$((", i):
                    stack.append([None, 1, 0, False])
                    i += 1
                elif c == "(":
                    top[1] += 1
                elif c == ")":
                    if top[2] and top[3]:
                        top[3] = False                  # the `)` of a case pattern
                    else:
                        top[1] -= 1
                        if top[1] == 0:
                            quote = stack.pop()[0]
                elif c == ";" and line.startswith(";;", i) and top[2]:
                    top[3] = True
                    i += 1
                elif c in "cei" and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] in "_-./")):
                    m = _CASE_WORD.match(line, i)
                    if m:
                        w = m.group(0)
                        if w == "case" and _command_start(line, i):
                            top[2] += 1
                        elif w == "in" and top[2]:
                            top[3] = True
                        elif w == "esac" and top[2]:
                            top[2] -= 1
                            top[3] = False
                        i = m.end() - 1
            elif c == "$" and line.startswith("$(", i) and not line.startswith("$((", i):
                stack.append([None, 1, 0, False])       # $( at top level: its `)` must not be read as anything else
                i += 1
        i += 1
    if len(stack) > _MASK_DEPTH:
        raise ValueError("substitutions nested deeper than the guard reads")
    state[0] = quote
    return mask


def strip_heredocs(s: str, bodies=None) -> str:
    """Drop heredoc bodies (data, not commands) — except a body fed to a shell (`bash <<EOF`), which is code.
    `bodies`, when given, collects {n: (delimiter, body)} and every `<<DELIM` in the returned text is tagged with the
    number n of its heredoc (counted in the order the `<<` appear), so that the command that wrote `<<DELIM` takes
    exactly that body: two heredocs with one delimiter, one of them inside `$(...)`, cannot swap."""
    out, pending, count = [], [], 0
    qstate = [None, []]                                 # quote state, carried from line to line and changed in place
    for line in s.split("\n"):
        if pending:
            delim, dash, keep, buf, n = pending[0]
            if (line.lstrip("\t") if dash else line).rstrip() == delim:
                pending.pop(0)
                if bodies is not None:
                    bodies[n] = (delim, "\n".join(buf))
                if keep:
                    out.append("")
            else:
                buf.append(line)
                if keep:
                    out.append(line)
            continue
        ends = []
        mask = _unquoted_mask(line, qstate)
        for m in HEREDOC_START.finditer(line):
            # `<<<` (here-string) never matches: the char after `<<` would be `<`
            if m.start() > 0 and line[m.start() - 1] == "<":
                continue
            if not mask[m.start()]:
                _MASK["skipped"] += 1                   # evaluate() then also judges the reading in which it IS a heredoc
                if not _MASK["off"]:
                    continue                            # `echo "a << b"`, `bash -c 'cat <<EOF ...'`: inside a quoted word, the
                                                        # heredoc (if any) belongs to the parse of that word's text
            before = line[:m.start()]
            if before.count("((") > before.count("))"):
                continue                                # $((1<<n)), ((x<<=2)): a shift, not a heredoc
            pending.append((m.group(3), m.group(1) == "-", bool(SHELL_FED.search(line[:m.end()])), [], count))
            ends.append((m.end(), count))
            count += 1
        if bodies is not None:
            for end, n in reversed(ends):               # a tag left by an enclosing parse (a `bash -c` body) is replaced
                tail = _MARK_TAIL.match(line, end)
                line = line[:end] + HEREDOC_MARK + str(n) + line[tail.end() if tail else end:]
        out.append(line)
    if bodies is not None:
        for delim, _dash, _keep, buf, n in pending:     # unterminated: what there is
            bodies[n] = (delim, "\n".join(buf))
    return "\n".join(out)


def _take_body(bodies, target):
    """The body of the heredoc whose `<<` carried this (tagged) delimiter word."""
    m = _MARK_END.search(target)
    if m:
        got = bodies.pop(int(m.group(1)), None)
        return got[1] if got else None
    for n in sorted(bodies):                              # an untagged word: the first heredoc with this delimiter
        if bodies[n][0] == target:
            return bodies.pop(n)[1]
    return None


#: Two readings. Some constructs (arithmetic, brace sequences, coproc / time / exec, popd,
#: word splitting, CDPATH, env options, realpath | xargs) ask _new() first. With "on" set, they are read the older way. "used"
#: counts how often a new behaviour was taken; when it is not 0, evaluate() judges the old reading too and a refusal from any
#: reading stands, so no new reading can hide what the old one refused.
_LEGACY = {"on": False, "used": 0}


def _new() -> bool:
    """Is the new reading of the construct at hand wanted here? Counts it when it is."""
    if _LEGACY["on"]:
        return False
    _LEGACY["used"] += 1
    return True


_CASE_WORD = re.compile(r"(?:case|esac|in)(?![A-Za-z0-9_./-])")


def _match_paren(s: str, i: int, case=True, seen=None) -> int:
    """s[i] == '(' -> index of its matching ')' (quote-aware), or len(s). Knows `$'...'` (where \\' is an escaped quote),
    backticks, and that the `)` of a case pattern (`case x in a) ...;; esac`) closes nothing. case=False: arithmetic, where `case`
    and `in` are variable names. `seen` collects {open: close} for every paren passed, so nested ones need no second scan."""
    depth, j, n = 0, i, len(s)
    opened = []
    cases, pattern, word = 0, False, False              # word: `case` was read, its `in` was not
    while j < n:
        c = s[j]
        if c == "\\":
            j += 2
            continue
        if c == "$" and s.startswith("$'", j):          # $'...': a backslash escapes, \' included
            j += 2
            while j < n and s[j] != "'":
                j += 2 if s[j] == "\\" else 1
            j += 1
            continue
        if c == "'":
            k = s.find("'", j + 1)
            j = n if k < 0 else k + 1
            continue
        if c == '"':
            j += 1
            while j < n and s[j] != '"':
                j += 2 if s[j] == "\\" else 1
            j += 1
            continue
        if c == "`":                                    # a backtick substitution: skip to its end (\` is escaped inside)
            j = _backtick_end(s, j + 1) + 1
            continue
        if c == "(" and cases and pattern and re.search(r"(?:\bin|;;&?|;&)\s*$", s[max(0, j - 40):j]) and _new():
            j += 1                                      # `case x in (a) ...`: this one belongs to the pattern
            continue
        if c == "(":
            depth += 1
            if seen is not None:
                opened.append(j)
        elif c == ")":
            if seen is not None and opened:
                seen[opened.pop()] = j
            if cases and pattern and _new():            # (counted: the reading without `case` is judged as well)
                pattern = False                         # the `)` that ends a case pattern
            else:
                depth -= 1
                if depth == 0:
                    return j
        elif c == ";" and s.startswith(";;", j) and cases:
            pattern = True
            j += 1
        elif case and c in "cei" and not (s[j - 1].isalnum() or s[j - 1] in "_-./"):
            m = _CASE_WORD.match(s, j)
            if m:
                w = m.group(0)
                if w == "case" and _command_start(s, j):       # `grep -c case in` is not a case statement
                    cases, word = cases + 1, True
                elif w == "in" and cases and word:
                    pattern, word = True, False
                elif w == "esac" and cases:
                    cases -= 1
                    pattern = False
                j = m.end()
                continue
        j += 1
    if seen is not None:
        for k in opened:
            seen[k] = n
    return n


REDIR_OPS = ("&>>", "&>", ">>", ">|", ">&", "<&", "<<<", "<<-", "<<", "<>", ">", "<")
CTRL_OPS = ("&&", "||", "|&", ";;&", ";;", ";&", ";", "|", "&", "(", ")")


_ANSI_C = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v"}
_ANSI_C_NUM = re.compile(r"x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,3}")


def _extend(cur, more):
    """Append to the word being built, in place (`cur = (cur or []) + more` copies it each time: quadratic on `` ` `` * N)."""
    if cur is None:
        cur = []
    cur.extend(more)
    return cur


def _backtick_end(s, j):
    """Index of the backtick that closes a substitution opened before s[j]: the first one not escaped by a backslash."""
    n = len(s)
    while j < n and s[j] != "`":
        j += 2 if s[j] == "\\" else 1
    return min(j, n)


def _backtick_text(t):
    """The command inside backticks as bash reads it: \\` is a nested backtick, \\\\ a backslash, \\$ a dollar."""
    return re.sub(r"\\([`\\$])", r"\1", t)


_ARITH_DEPTH = 8
_ARITH_MAX = 32                        # substitutions out of arithmetic in one command: each is judged, and the rules are quadratic
_ARITH = {"found": 0}                  # ...in them (12,000 `$((a);b)` took minutes of CPU); reset by parse at depth 0


def _arith(s: str, i: int, parens: dict, depth: int = 0):
    """s[i:] starts with `$((`. -> (index of its closing paren, placeholder, substitutions that run). Arithmetic keeps its command
    substitutions (`$(( $(rm x) 0 ))` runs the rm). It is arithmetic only when the second `(` closes right before the first one
    does: `$((cmd); cmd)` is a command substitution that holds a subshell. `parens`: the matches already scanned in `s`."""
    for p in (i + 1, i + 2):
        if p not in parens:
            _match_paren(s, p, case=False, seen=parens)
    k = parens[i + 1]
    if not (k - 1 > i + 2 and s[k - 1] == ")" and parens[i + 2] == k - 1):
        k = _match_paren(s, i + 1)
        return k, "$(...)", [s[i + 2:k]]
    if depth >= _ARITH_DEPTH:
        raise ValueError("arithmetic nested deeper than the guard reads")
    found, j, end = [], i + 3, k - 1
    while j < end:                              # quotes hide nothing here: arithmetic expands like a double-quoted word
        c = s[j]
        if c == "\\":
            j += 2
        elif c == "`":
            m = _backtick_end(s, j + 1)
            found.append(_backtick_text(s[j + 1:m]))
            j = m + 1
        elif s.startswith("$((", j):
            m, _mark, more = _arith(s, j, parens, depth + 1)
            found.extend(more)
            j = m + 1
        elif s.startswith("$(", j):
            m = _match_paren(s, j + 1)
            found.append(s[j + 2:m])
            j = m + 1
        else:
            j += 1
    return k, "$((...))", found


def tokenize(s: str):
    """-> (tokens, subs). tokens: ('w', text) | ('op', op) | ('redir', op). subs: inner command strings of
    $(..), `..`, <(..), >(..) — they run too, so the caller parses them as well."""
    toks, subs, cur = [], [], None
    i, n = 0, len(s)
    parens = {}

    def flush():
        nonlocal cur
        if cur is not None:
            toks.append(("w", "".join(cur)))
            cur = None

    while i < n:
        c = s[i]
        if c == "\\":
            if i + 1 < n and s[i + 1] == "\n":
                i += 2
                continue
            cur = cur or []
            if i + 1 < n:
                cur.append(s[i + 1])
            i += 2
            continue
        if c == "'":
            k = s.find("'", i + 1)
            k = n if k < 0 else k
            cur = _extend(cur, list(s[i + 1:k]))
            i = k + 1
            continue
        if c == '"':
            j, buf = i + 1, []
            while j < n and s[j] != '"':
                if s[j] == "\\" and j + 1 < n:
                    if s[j + 1] != "\n":              # a line continuation: both characters vanish
                        buf.append(s[j + 1])
                    j += 2
                    continue
                if s.startswith("$((", j) and _new():
                    k, mark, found = _arith(s, j, parens)
                    _ARITH["found"] += len(found)
                    subs.extend(found)
                    buf.append(mark)
                    j = k + 1
                    continue
                if s.startswith("$(", j) and not s.startswith("$((", j):
                    k = _match_paren(s, j + 1)
                    subs.append(s[j + 2:k])
                    buf.append("$(...)")
                    j = k + 1
                    continue
                if s[j] == "`":
                    k = _backtick_end(s, j + 1)
                    subs.append(_backtick_text(s[j + 1:k]))
                    buf.append("`...`")
                    j = k + 1
                    continue
                buf.append(s[j])
                j += 1
            cur = _extend(cur, buf)
            i = j + 1
            continue
        if c == "$" and i + 1 < n and s[i + 1] == "'":       # $'...': bash decodes it; `cc-guar$'d'` is `cc-guard`
            j, buf = i + 2, []
            while j < n and s[j] != "'":
                if s[j] == "\\" and j + 1 < n:
                    e = s[j + 1]
                    m = _ANSI_C_NUM.match(s, j + 1)
                    if m:
                        g = m.group(0)
                        try:
                            buf.append(chr(int(g[1:], 16) if g[0] in "xuU" else int(g, 8)))
                        except (ValueError, OverflowError):
                            buf.append("?")
                        j = m.end()
                        continue
                    buf.append(_ANSI_C.get(e, e))
                    j += 2
                    continue
                buf.append(s[j])
                j += 1
            cur = _extend(cur, buf)
            i = j + 1
            continue
        if c == "$" and i + 1 < n and s[i + 1] == '"':       # $"...": a translated string, read as a plain double-quoted one
            i += 1
            continue
        if c == "$" and s.startswith("$((", i):
            if _new():
                k, mark, found = _arith(s, i, parens)
                _ARITH["found"] += len(found)
            else:
                k, mark, found = _match_paren(s, i + 1), "$((...))", []
            subs.extend(found)
            cur = _extend(cur, list(mark))
            i = k + 1
            continue
        if c == "$" and s.startswith("$(", i):
            k = _match_paren(s, i + 1)
            subs.append(s[i + 2:k])
            cur = _extend(cur, list("$(...)"))
            i = k + 1
            continue
        if c == "`":
            k = _backtick_end(s, i + 1)
            subs.append(_backtick_text(s[i + 1:k]))
            cur = _extend(cur, list("`...`"))
            i = k + 1
            continue
        if c in "<>" and i + 1 < n and s[i + 1] == "(" and cur is None:
            k = _match_paren(s, i + 1)
            subs.append(s[i + 2:k])
            toks.append(("w", "<(...)"))
            i = k + 1
            continue
        if c == "#" and cur is None:
            k = s.find("\n", i)
            i = n if k < 0 else k
            continue
        if c in " \t\r":
            flush()
            i += 1
            continue
        if c == "\n":
            flush()
            toks.append(("op", "\n"))
            i += 1
            continue
        hit = False
        for op in REDIR_OPS:
            if s.startswith(op, i):
                fd = None
                if cur is not None and "".join(cur).isdigit():
                    fd, cur = "".join(cur), None    # `2>` : the fd number belongs to the redirection
                else:
                    flush()
                toks.append(("redir", RedirOp(op, fd)))
                i += len(op)
                hit = True
                break
        if not hit:
            for op in CTRL_OPS:
                if s.startswith(op, i):
                    flush()
                    toks.append(("op", op))
                    i += len(op)
                    hit = True
                    break
        if hit:
            continue
        if cur is None:
            cur = []
        if c == "{" and not (cur and cur[-1] == "$"):
            c = BRACE_OPEN                      # an unquoted brace: {a,b} expands (see brace_words)
        elif c == "}":
            c = BRACE_CLOSE
        cur.append(c)
        i += 1
    flush()
    return toks, subs


class RedirOp(str):
    """A redirection operator that remembers the descriptor written before it (`2>`): it still compares as the plain ">"."""
    fd = None

    def __new__(cls, op, fd=None):
        o = super().__new__(cls, op)
        o.fd = fd
        return o


BRACE_OPEN, BRACE_CLOSE = "\ue000", "\ue001"     # stand-ins for UNQUOTED { and } between tokenize() and parse()


def unbrace(word: str) -> str:
    return word.replace(BRACE_OPEN, "{").replace(BRACE_CLOSE, "}")


_SEQ_NUM = re.compile(r"(-?\d{1,18})\.\.(-?\d{1,18})(?:\.\.(-?\d{1,18}))?")
_SEQ_CHR = re.compile(r"([A-Za-z])\.\.([A-Za-z])(?:\.\.(-?\d{1,18}))?")
_SEQ_BUDGET = (2048, 32768)                   # values, and characters of the words they make: past either, the command is opaque
_SEQ = {"left": _SEQ_BUDGET[0], "chars": _SEQ_BUDGET[1], "over": False, "off": False,    # what one command may still expand
        "seen": set()}                                                                   # its unquoted sequences, as written
_MARKED_BODY = re.compile(f"{BRACE_OPEN}([^{BRACE_OPEN}{BRACE_CLOSE},]{{1,64}}){BRACE_CLOSE}")


def _brace_sequence(body: str, limit: int):
    """The values of a bash brace sequence `1..3`, `a..e`, `01..10`, `1..10..2` (the text between the braces), or None when `body`
    is not one or has more than `limit` values. Zero padding as bash does it: an end with a leading zero pads to the wider end."""
    num = _SEQ_NUM.fullmatch(body)
    m = num or _SEQ_CHR.fullmatch(body)
    if not m:
        return None
    x, y = m.group(1), m.group(2)
    a, b = (int(x), int(y)) if num else (ord(x), ord(y))
    step = abs(int(m.group(3) or 1)) or 1
    if abs(b - a) // step + 1 > limit:
        return None
    vals = range(a, b + 1, step) if a <= b else range(a, b - 1, -step)
    if not num:
        return [chr(v) for v in vals]
    width = max(len(x), len(y)) if any(t.lstrip("-").startswith("0") and len(t.lstrip("-")) > 1 for t in (x, y)) else 0
    return [str(v).zfill(width) for v in vals]


def brace_words(word: str, limit: int = 64) -> list:
    """_brace_words, and when a sequence pushes a word past `limit` so that nothing of it expands, the word once more with the
    sequences literal: its comma groups still expand (`~/.cache/{pip,{1..64}}`)."""
    if BRACE_OPEN in word:
        _SEQ["seen"].update("{" + b + "}" for b in _MARKED_BODY.findall(word) if _SEQ_NUM.fullmatch(b) or _SEQ_CHR.fullmatch(b))
    out = _brace_words(word, limit)
    if len(out) == 1 and BRACE_OPEN in word and ".." in word and "{" in out[0] and not _LEGACY["on"]:
        _SEQ["off"] = True
        try:
            out = _brace_words(word, limit)
        finally:
            _SEQ["off"] = False
    return out


def _brace_words(word: str, limit: int = 64, _work=None) -> list:
    """bash's {a,b} expansion of one word (nested groups included), on the unquoted braces tokenize() marked, and of the
    sequences {1..9} {a..c} {01..03} {1..9..2}. A group that is neither ({x}) and anything past `limit` results stay literal."""
    i = word.find(BRACE_OPEN)
    if i < 0 or word.count(BRACE_OPEN) > 6:           # past 6 groups the product explodes: keep the word literal
        return [unbrace(word)]
    _work = [4096] if _work is None else _work        # calls for this word: several 60-value sequences multiply (60 ** 6)
    _work[0] -= 1
    if _work[0] < 0 and _new():
        return [unbrace(word)]
    depth, j, commas = 0, i, []
    while j < len(word):
        ch = word[j]
        if ch == BRACE_OPEN:
            depth += 1
        elif ch == BRACE_CLOSE:
            depth -= 1
            if depth == 0:
                break
        elif ch == "," and depth == 1:
            commas.append(j)
        j += 1
    seq = None if depth or commas or _SEQ["off"] or _LEGACY["on"] else _brace_sequence(word[i + 1:j], limit)
    if seq is not None:
        _LEGACY["used"] += 1
        if len(seq) > _SEQ["left"] or len(seq) * len(word) > _SEQ["chars"]:   # spent: literal, and parse() says it cannot judge
            _SEQ["over"], seq = True, None
    if seq is not None:                              # one word per value, then what follows
        _SEQ["left"] -= len(seq)
        _SEQ["chars"] -= len(seq) * len(word)
        out = []
        for v in seq:
            more = _brace_words(word[:i] + v + word[j + 1:], limit, _work)
            if len(out) + len(more) > limit:
                return [unbrace(word)]
            out += more
        return out
    if depth or not commas:                          # unbalanced, {x} or a sequence too long to expand: literal; expand what follows
        head = unbrace(word[:i + 1])
        return [head + r for r in _brace_words(word[i + 1:], limit, _work)]
    out, last = [], i + 1
    for c in commas + [j]:
        sub = _brace_words(word[:i] + word[last:c] + word[j + 1:], limit, _work)
        if len(out) + len(sub) > limit:
            return [unbrace(word)]
        out += sub
        last = c + 1
    return out


#: Programs that delete, move or change the permissions of what they are given.
_OPERAND_TAKERS = {"rm", "rmdir", "unlink", "shred", "truncate", "mv", "chmod", "chown", "chgrp", "chattr", "setfacl"}


_LEFT_BRACES = re.compile(r"\{[^{}]{1,64}\}")


def _takes_away(c):
    return c.name in _OPERAND_TAKERS or c.name == "find" and any(x in ("-delete", "-exec", "-execdir", "-ok", "-okdir") for x in c.args) \
        or c.name == "rsync" and any(x.startswith("--del") for x in c.args)


def _starred(c):
    """`c` with each sequence that was left unexpanded read as `*`, or `c` itself when it holds none."""
    argv = c.argv[:1]
    for w in c.argv[1:]:
        new = _LEFT_BRACES.sub(lambda m: "*" if m.group(0) in _SEQ["seen"] else m.group(0), w)
        argv.append(w if new == w else re.sub(r"\*{2,}", "*", new))
    if argv == c.argv:
        return c
    out = copy.copy(c)
    out.argv = argv
    return out


def _with_starred_operands(cmds):
    """A sequence too long to expand stays literal, and `~/.ss{a..z}{a..z}` then names no file the rules know. For what deletes,
    moves or changes permissions, such a command is judged a second time, right after itself, with `*` in place of the
    sequence: a path that is a glob. The command as written stays, so a refusal from either stands."""
    out, k = [], -1
    for k, c in enumerate(cmds):
        out.append(c)
        if not _takes_away(c):
            continue
        again = _starred(c)
        fed = c.piped_from if "xargs" in c.wrappers else None          # `echo DIR{1..99} | xargs rm`: the operands are its words
        if fed is not None and _starred(fed) is not fed:
            again = copy.copy(again)
            again.piped_from = _starred(fed)
        if again is not c:                                             # a glob is compared with every protected path: it costs like one in a list
            _LIST["left"] -= 7 * sum(map(is_glob, again.argv[1:]))
            if _LIST["left"] < 0:
                _LIST["over"] = True                                   # the command as written is still judged, and it is asked about
                break
            out.append(again)
    return out + cmds[k + 1:]


class Cmd:
    """One simple command after unwrapping. argv[0] is the program that really runs."""

    def __init__(self, argv, raw, cwd, redirs, wrappers, piped_from=None):
        self.argv = argv
        self.raw = raw
        self.cwd = cwd
        self.redirs = redirs              # [(op, target)]
        self.wrappers = wrappers          # ["sudo", "timeout", ...] in order
        self.piped_from = piped_from      # the Cmd whose stdout feeds this one, if any
        self.piped_to = None              # the Cmd this one's stdout feeds, if any
        self.captured = False             # inside $(...) / `...`: stdout becomes a word, not output
        self.consumers = []               # when captured: the commands whose words hold that $(...) or <(...)
        self.piped_opaque = False         # the next pipe stage is code the parser did not expose: ( ... ), sh -c '...'
        self.heredocs = []                # bodies of the heredocs this command reads (<<EOF ... EOF)
        self.own_writes = []              # redirections a wrapper of such a command makes itself
        self.of_loop = False              # one of the commands a loop variable in program position stands for (`do $J x; done`)
        self.xtrace = False               # runs in a shell started with -x (bash -xc '...'): every line is echoed
        self.pipefail = False             # runs in a shell started with -o pipefail (bash -o pipefail -c '...')
        self.in_exec = False              # written inside the string of `docker exec c sh -c '...'`: it runs in the container
        self.name = os.path.basename(argv[0]) if argv else ""

    def stdin_text(self) -> str:
        """What the command line itself feeds this command on stdin: heredoc bodies, a here-string, or the words of an
        `echo` / `printf` / `cat <<EOF` piped into it. "" when stdin comes from somewhere the guard cannot read."""
        parts = list(self.heredocs) + [t for op, t in self.redirs if op == "<<<" and t]
        p = self.piped_from
        if p is not None and p.name in ("echo", "printf"):
            parts.append(" ".join(p.args).replace("\\n", "\n") if p.name == "printf" else " ".join(p.args))
        elif p is not None and p.name in ("realpath", "readlink") and not _LEGACY["on"]:
            parts.extend(p.printed_paths())
        elif p is not None and p.name == "cat" and p.heredocs:
            parts.extend(p.heredocs)
        return "\n".join(parts)

    def printed_paths(self) -> list:
        """What `realpath X` / `readlink -f X` print: each operand made absolute. A plain `readlink X` prints the link's text, which
        the command line does not hold."""
        a = self.args
        if self.remote or (self.name == "readlink" and not any(
                x.startswith("--canon") or (x.startswith("-") and not x.startswith("--") and set(x) & set("fem")) for x in a)):
            return []
        out, i, plain = [], 0, False
        while i < len(a):
            x = a[i]
            if not plain and x == "--":
                plain = True
            elif not plain and x in ("--relative-to", "--relative-base"):
                i += 1
            elif plain or not x.startswith("-"):
                if "$" not in x and "`" not in x:          # not a path the command line holds
                    out.append(_abspath(expand(x, {"HOME": HOME, "PWD": self.cwd}), self.cwd))
            i += 1
        return out

    @property
    def sudo(self):
        return "sudo" in self.wrappers

    @property
    def gated(self):
        return any(w in GATE_WRAPPERS for w in self.wrappers)

    @property
    def remote(self):
        """Runs inside a container (`docker exec`, `kubectl exec`), not on this machine: its paths are the container's."""
        return self.in_exec or any(w in REMOTE_WRAPPERS for w in self.wrappers)

    def local_view(self):
        """What this command does on THIS machine: itself, or for a remote command only what the local shell does
        around it (its redirections), with no program and no arguments."""
        if not self.remote:
            return self
        v = copy.copy(self)
        v.argv, v.raw, v.name, v.heredocs = [], [], "", []
        return v

    @property
    def sandboxed(self):
        return any(w in SANDBOX_WRAPPERS for w in self.wrappers)

    @property
    def args(self):
        return self.argv[1:]

    def __repr__(self):
        return f"Cmd({self.argv!r}, cwd={self.cwd!r}, wrappers={self.wrappers!r}, redirs={self.redirs!r})"


REMOTE_WRAPPERS = ("docker exec", "kubectl exec")

KEYWORDS = {"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}", "time", "esac"}
ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
#: `${X:?msg}` and `${X?msg}`: the value of X, or the shell stops
GUARDED_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(:?)\?[^{}`]*\}")


USER_NAME = os.path.basename(HOME)


def expand(word: str, vars_: dict) -> str:
    if word == "~" or word.startswith("~/"):
        word = HOME + word[1:]
    elif word == "~+" or word.startswith("~+/"):             # ~+ is $PWD
        word = (vars_.get("PWD") if isinstance(vars_.get("PWD"), str) else HOME) + word[2:]
    elif (word == "~-" or word.startswith("~-/")) and isinstance(vars_.get("OLDPWD"), str):
        word = vars_["OLDPWD"] + word[2:]                    # ~- is $OLDPWD, known when the command itself did the cd
    elif word.startswith("~") and re.match(r"~[A-Za-z0-9_][A-Za-z0-9._-]*(/|$)", word):
        user, _, rest = word[1:].partition("/")       # ~user: that user's home (ours when it is us, /root for root)
        home = HOME if user == USER_NAME else ("/root" if user == "root" else os.path.join(os.path.dirname(HOME), user))
        word = home + ("/" + rest if rest else "")

    def value(m):
        v = vars_.get(m.group(1) or m.group(2), m.group(0))
        return v if isinstance(v, str) else m.group(0)        # a loop variable (a list) is expanded by expand_words

    def guarded(m):
        v = vars_.get(m.group(1))
        return v if isinstance(v, str) and (v or not m.group(2)) else m.group(0)     # unknown, or empty with `:?`
    return VAR_RE.sub(value, GUARDED_RE.sub(guarded, word))


class _SeqValues(list):
    """The values of a `for` loop whose list was written with a brace sequence."""


_MANY_MAX = 64                          # values of a loop variable that stands as the program: one command each; more: opaque
_LIST_BUDGET = 4096                     # words that long `for` lists may add to one command; past it the command is opaque
_LIST = {"left": _LIST_BUDGET, "over": False}
# `for r in a b; do git -C $r reset --hard; done`: a list bound to $r gives `git -C a b reset` and `cd a b`, so only the
# first directory (or none) is judged. evaluate() therefore reads such a command once more per value, with $r bound to it.
#: Readings for the values a variable may still have after assignments that may not run (`a && X=du`, `if …; then X=du; fi`). They only
#: come on top: every variable is first read as its last assignment, and a value reading that fails is dropped. "at": which value this
#: reading takes (None: the last assignment); "again": some variable got a second value; "most", "differs": what a value reading found.
#: "turn": what each loop of the line leaves in its variables for its next turn, by the loop's number ("loop" counts them).
_MAYBE = {"at": None, "most": 1, "again": False, "differs": False, "turn": {}, "loop": 0}
_MAYBE_MAX = 8
_PICK = {"at": None, "most": 1, "all": 1, "loops": 0, "step": 1}
_PICK_MAX = 16
# The extra readings and the git probes share one budget, so that a long line or a slow repository does not run into the
# hook's deadline. The first reading is always judged. Extra readings are always made while (line length x number) stays
# under _FREE, and after that only while less than a third of the deadline has gone.
_FREE = 24_000
_MOVES = re.compile(r"(?<![\w./-])(?:cd|pushd|git)(?![\w-])")


def _some(values):
    """Distinct values, in order, at most _MAYBE_MAX: the first ones and the last."""
    values = list(dict.fromkeys(values))
    return values if len(values) <= _MAYBE_MAX else values[:_MAYBE_MAX - 1] + values[-1:]


class _Vars:
    """The variables of one parse(). Outside a value reading it only sets them. In one (_MAYBE["at"] = k) it follows which values each may
    have: an assignment after `&&` or `||`, in a branch or in a loop leaves the old value possible after it, inside its own branch or list
    the new one is certain, and in a pipeline, in the background or in `( )` it never reaches this shell. The dict then holds the k-th."""

    def __init__(self, vars_):
        self.vars, self.poss, self.frames, self.chains = vars_, {}, [], [self._chain()]
        self.shells, self.fn = [], False                  # open `( )`: (frames, chains, values) outside; a function's body comes next
        self.on = _MAYBE["at"] is not None and not _LEGACY["on"]

    @staticmethod
    def _chain():
        """One `a && b || c` list. held: what a variable had before an assignment that may not have run; after: an operator just came."""
        return {"olds": {}, "held": {}, "op": None, "after": False}

    def _get(self, k):
        v = self.poss.get(k) or self.vars.get(k)
        return [v] if isinstance(v, str) else list(v)[:_MAYBE_MAX] if v else []

    def _put(self, k, values):
        values = _some(values)
        if not values:                                 # it had no value that is known
            self.poss.pop(k, None)
            self.vars.pop(k, None)
            return
        self.poss[k] = values
        if len(values) > 1:
            _MAYBE["differs"], _MAYBE["most"] = True, max(_MAYBE["most"], len(values))
        self.vars[k] = values[min(_MAYBE["at"], len(values) - 1)]

    def _undo(self, olds):
        for k, old in olds.items():
            for f in self.frames:
                f["now"].discard(k)
            if self._get(k) != old:
                _MAYBE["differs"] = True
                self._put(k, old)

    def _maybe(self):
        return self.fn or self.chains[-1]["op"] in ("&&", "||")

    def assign(self, k, v, piped=False):
        if not self.on:
            _MAYBE["again"] = _MAYBE["again"] or self.vars.get(k, v) != v
            self.vars[k] = v
            return
        if piped:                                      # `X=du | cat`: a shell of its own
            _MAYBE["differs"] = True
            return
        old, chain = self._get(k), self.chains[-1]
        if chain["op"] in ("&&", "||"):
            chain["held"][k] = _some(chain["held"].get(k, []) + old)
        for f in self._note(k, old):
            f["cond" if f["stage"] else "now"].add(k)
        self._put(k, [v])

    def _note(self, k, old):
        """The variable is about to change: what it had, for every open list and construct of this shell."""
        frames, chains = self.shells[-1][:2] if self.shells else (0, 0)
        inside = [f for f in self.frames[frames:] if f["stage"] != "if"]      # the first condition runs, whatever comes after
        for x in self.chains[chains:] + inside:
            x["olds"].setdefault(k, old)
        return inside

    def _merge(self, chain):
        for k, before in chain["held"].items():
            self._put(k, before + self._get(k))

    def segment(self, op, empty):
        """A command ended with `op`."""
        chain = self.chains[-1]
        if not self.on or empty and chain["after"] and op not in ("&", None):
            return                                     # `a &&` NEWLINE `b`; `a && (`
        if op in ("&&", "||"):
            if chain["op"] not in (None, op):          # `a && X=b || c`: c runs when X=b did not
                self._merge(chain)
            chain["op"], chain["after"] = op, True
            return
        chain["after"] = False
        if op in ("|", "|&", "("):
            return
        if op == "&":
            self._undo(chain["olds"])
        else:
            self._merge(chain)
        self.chains[-1] = self._chain()

    def open(self, kind, sure=False, piped=False):
        """kind: "if", "do" (any loop), "case", "{". sure: it runs at least once."""
        if self.on:
            self.frames.append({"kind": kind, "sure": sure and not self._maybe(), "maybe": self._maybe(), "stage": "if" if kind in ("if", "do") else "", "piped": piped,
                                "olds": {}, "base": {}, "alts": {}, "now": set(), "cond": set(), "runs": [], "all": False, "fresh": kind == "case",
                                "loop": _MAYBE["loop"] if kind == "do" else None})
            _MAYBE["loop"] += kind == "do"
            self.chains.append(self._chain())
            self.fn = False

    def _top(self, kind):
        f = self.frames[-1] if self.on and len(self.frames) > (self.shells[-1][0] if self.shells else 0) else None
        return f if f and f["kind"] == kind else None

    def body(self, kind):
        """`then`, `do`: what the condition of an `elif` assigned stays for the branches after it."""
        f = self._top(kind)
        if f:
            f["base"].update({k: self._get(k) for k in f["cond"]})
            f["stage"], f["cond"] = "", set()
            for k, values in _MAYBE["turn"].get(f["loop"], {}).items():
                old = self._get(k)
                self._note(k, old)
                self._put(k, old + values)

    def branch(self, kind, last=False, elif_=False, fall=False):
        """`else`, `elif`, `;;`: the next branch starts from what was there before the first one. fall: `;&`, `;;&` may come from this one."""
        f = self._top(kind)
        if f:
            self.chains[-1] = self._chain()
            f["runs"].append(set(f["now"]))
            f["all"], f["fresh"], f["stage"] = f["all"] or last, True, "elif" if elif_ else ""
            for k, old in f["olds"].items():
                here = self._get(k)
                f["alts"][k] = _some(f["alts"].get(k, []) + here)
                start = f["base"].get(k, old) + (here if fall else [])
                if start != here:
                    _MAYBE["differs"] = True
                    self._put(k, start)
            f["now"] = set()

    def arm(self, words):
        """The pattern of a `case` branch ended."""
        f = self._top("case")
        if f:
            f["fresh"], f["all"] = False, f["all"] or words == ["*"]

    def shut(self, kind, op):
        f = self._top(kind)
        if not f:
            return
        if kind == "do" and f["olds"]:
            left = {k: self._get(k) for k in f["olds"] if self._get(k) not in ([], f["olds"][k])}
            if left:
                _MAYBE["turn"][f["loop"]] = left
        self.frames.pop()
        self.chains.pop()
        self.chains[-1]["after"] = False
        if f["piped"] or op in ("&", "|", "|&"):       # a loop or a group in a pipeline or in the background: a shell of its own
            self._undo(f["olds"])
        elif not f["sure"]:
            done = kind == "case" and f["fresh"]       # `;;` before `esac`: no branch is open
            runs = f["runs"] + ([] if done else [f["now"]])
            for k, old in f["olds"].items():
                every = f["all"] and not f["maybe"] and all(k in run for run in runs)      # each branch gives it a value
                self._put(k, ([] if every else old) + f["alts"].get(k, []) + ([] if done else self._get(k)))

    def enter(self):
        if self.on:
            self.shells.append((len(self.frames), len(self.chains), dict(self.poss)))
            self.chains.append(self._chain())

    def leave(self):
        if self.on and self.shells:
            frames, chains, self.poss = self.shells.pop()
            del self.frames[frames:], self.chains[chains:]
            self.chains[-1]["after"] = False


def expand_words(word: str, vars_: dict, limit: int = 32) -> list:
    """One word -> the words it stands for: braces first, then variables; a `for` variable gives one word per value."""
    out = []
    for w in brace_words(word):
        variants = [w]
        for m in VAR_RE.finditer(w):
            name = m.group(1) or m.group(2)
            vals = vars_.get(name)
            if isinstance(vals, _SeqValues) and m.group(0) in variants[0]:
                if len(variants) * len(vals) > _SEQ["left"]:    # spent: `$i` stays, and parse() says it cannot judge
                    _SEQ["over"] = True
                    continue
                _SEQ["left"] -= len(variants) * len(vals) if len(variants) * len(vals) <= limit else 0
            if not isinstance(vals, list) or not vals or m.group(0) not in variants[0]:
                continue
            size = len(variants) * len(vals)
            if size > limit and not isinstance(vals, _SeqValues) and _new():      # a long list written out: its last value counts too
                cost = size + 7 * len(variants) * sum(is_glob(v) for v in vals)       # a glob is compared with every protected path
                if cost > _LIST["left"]:
                    _LIST["over"] = True
                    vals = vals[:32 // len(variants)] + vals[-1:] if len(variants) <= 32 else []      # still judged: its ends
                    if not vals:
                        continue
                else:
                    _LIST["left"] -= cost
            elif size > limit:
                continue
            variants = [v.replace(m.group(0), val) for v in variants for val in vals]
        out += [expand(v, vars_) for v in variants]
    return out


def _take_opts(words, i, with_value=(), no_value_ok=True, long_with_value=()):
    """Skip options starting at words[i]; returns index of the first operand. `--` ends options."""
    while i < len(words):
        w = words[i]
        if w == "--":
            return i + 1
        if not w.startswith("-") or w == "-":
            return i
        if w in with_value or w in long_with_value:
            i += 2
            continue
        if not w.startswith("--") and len(w) > 2:
            for n, ch in enumerate(w[1:], start=1):   # -iu user: the last letter of the bundle takes the next word
                if "-" + ch in with_value:
                    i += 1 if n < len(w) - 1 else 2   # -uubuntu carries its value; -iu takes the next word
                    break
            else:
                i += 1
            continue
        i += 1
    return i


_ENV_LONG = {"--chdir": "C", "--split-string": "S", "--unset": "u"}


def _env_option(words, j):
    """The option of `env` at words[j] that takes a value: -> (letter "C" / "S" / "u" or "", value or None, words used). Short
    options cluster (`-vC dir`, `-iC/dir`); a long one may be cut to any unambiguous beginning (`--ch=dir`, `--chd dir`)."""
    w = words[j]
    follow = words[j + 1] if j + 1 < len(words) else None
    if w.startswith("--"):
        name, eq, value = w.partition("=")
        for full, letter in _ENV_LONG.items():
            if len(name) > 2 and full.startswith(name):
                return (letter, value, 1) if eq else (letter, follow, 2)
        return "", None, 1
    for n, ch in enumerate(w[1:], start=1):
        if ch in "CSu":
            return (ch, w[n + 1:], 1) if n + 1 < len(w) else (ch, follow, 2)
    return "", None, 1


def _env_split(text):
    """The words `env -S text` runs: split at blanks, quotes removed."""
    if len(text) <= 4096 and "\\'" not in text:      # env reads \' inside single quotes as a quote, shlex does not
        try:
            return shlex.split(text)
        except ValueError:
            pass
    return text.split()


def _time_options(words, i):
    """The options of the `time` program from words[i]. -> (index of the command, the redirection -o / --output stands for, or
    None): the file `time` writes its report to is a write like any other."""
    path, append = None, False
    while i < len(words) and words[i].startswith("-") and words[i] != "-":
        w = words[i]
        i += 1
        if w == "--":
            break
        opt, value = "", None
        if w.startswith("--"):
            name, eq, tail = w.partition("=")
            append = append or name == "--append"
            opt = next((o for full, o in (("--output", "o"), ("--format", "f")) if len(name) > 2 and full.startswith(name)), "")
            value = tail if eq else None
        else:
            for n, ch in enumerate(w[1:], start=1):
                if ch in "of":
                    opt, value = ch, w[n + 1:] or None
                    break
                append = append or ch == "a"
        if opt and value is None:
            value = words[i] if i < len(words) else ""
            i += 1
        if opt == "o" and value:
            path = value
    return i, (RedirOp(">>" if append else ">", "report"), path) if path else None      # its own report, not the command's output


def unwrap(words, cwd, vars_, depth, writes=None):
    """Strip wrapper programs. -> (argv, cwd, wrappers, nested) ; nested = parsed commands of a `bash -c` string.
    `writes`, when given, collects redirections a wrapper makes itself (`time -o FILE`)."""
    wrappers, nested = [], []
    i = 0
    while i < len(words):
        while i < len(words) and ASSIGN_RE.match(words[i]):
            i += 1
        ifs = vars_.get("IFS") if isinstance(vars_.get("IFS"), str) else None
        if i < len(words) and (re.search(r"\s", words[i]) or (ifs and any(ch in words[i] for ch in ifs))) and any(
                v == words[i] or (isinstance(v, list) and (v == [words[i]] or _LEGACY["on"] and words[i] in v)) for k, v in vars_.items() if k != "IFS"):
            # `X="rm -rf"; $X dir`: bash word-splits an unquoted expansion in the program position, so the program is the
            # first word of the value, not the whole value. Only a word that IS a variable's value, so a quoted name with a
            # space ("/opt/my tools/run") stays one program; and only the program word, never the arguments.
            # A loop variable with several values is one command per value: see below.
            if ifs:                                   # IFS=,; J="touch,f"; $J
                words = words[:i] + [x for x in re.split("[" + re.escape(ifs) + r"\s]+", words[i]) if x] + words[i + 1:]
                continue
            words = words[:i] + words[i].split() + words[i + 1:]
            continue
        if i >= len(words):
            break
        many = next((v for k, v in vars_.items() if isinstance(v, list) and len(v) > 1 and words[i:i + len(v)] == v), None)
        if many is not None and depth < 6 and _new():
            # `for J in 'echo x' 'rm -rf dir'; do $J arg; done`: the loop runs one command per value. Each is parsed as its
            # own command (the value word-split, then the words that follow), so every rule judges the `rm` too.
            rest = words[i + len(many):]
            if len(many) > _MANY_MAX:
                _LIST["over"] = True
            for val in many[:_MANY_MAX]:
                own = []
                a, c_cwd, w, inner = unwrap(val.split() + rest, cwd, {k: v for k, v in vars_.items() if v is not many}, depth + 1, own)
                nested.extend(inner)
                if a:
                    nested.append(Cmd(a, val.split() + rest, c_cwd, [], wrappers + w))
                    nested[-1].of_loop = True
                    nested[-1].own_writes = own
            return [], cwd, wrappers, nested
        w0 = os.path.basename(words[i])
        if w0 == "sudo":
            wrappers.append("sudo")
            i = _take_opts(words, i + 1, with_value=("-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-T", "-U",
                                                     "--user", "--group", "--host", "--prompt", "--role", "--type",
                                                     "--other-user", "--chdir", "--close-from"))
            continue
        if w0 == "env":
            wrappers.append("env")
            j, splits = i + 1, 0
            while _LEGACY["on"] and j < len(words):          # the older reading of env's options
                w = words[j]
                if w in ("-u", "--unset"):
                    j += 2
                elif w in ("-C", "--chdir"):
                    if j + 1 < len(words):
                        cwd = _abspath(expand(words[j + 1], vars_), cwd)
                    j += 2
                elif w.startswith("--chdir=") or (w.startswith("-C") and not w.startswith("--") and len(w) > 2):
                    cwd = _abspath(expand(w.split("=", 1)[1] if w.startswith("--") else w[2:], vars_), cwd)
                    j += 1
                elif w in ("-S", "--split-string"):
                    words = words[:j] + (words[j + 1].split() if j + 1 < len(words) else []) + words[j + 2:]
                elif w.startswith("-") and w != "-":
                    j += 1
                elif ASSIGN_RE.match(w):
                    j += 1
                else:
                    break
            while not _LEGACY["on"] and j < len(words):
                w = words[j]
                if ASSIGN_RE.match(w):
                    j += 1
                    continue
                if not w.startswith("-"):
                    break
                _LEGACY["used"] += 1
                if w == "-":
                    j += 1
                    continue
                if w == "--":
                    j += 1
                    while j < len(words) and ASSIGN_RE.match(words[j]):
                        j += 1
                    break
                opt, value, used = _env_option(words, j)
                if opt == "C" and value is not None:          # env -C dir / -vC dir / -iC/dir / --chd=dir
                    cwd = _abspath(expand(value, vars_), cwd)
                if opt == "S":                                # env -S 'cmd args': the string is split into words that run
                    splits += 1
                    if splits > 16:                           # each one rebuilds the word list
                        raise ValueError("more env -S than the guard reads")
                    words = words[:j] + _env_split(value or "") + words[j + used:]
                else:
                    j += used
            if j >= len(words):                      # `env` with no command prints the environment: that is the command
                wrappers.pop()
                return ["env"], cwd, wrappers, nested
            i = j
            continue
        if w0 == "timeout":
            wrappers.append("timeout")
            i = _take_opts(words, i + 1, with_value=("-s", "-k", "--signal", "--kill-after"))
            i += 1                                   # the duration
            continue
        if w0 == "nice":
            wrappers.append("nice")
            i = _take_opts(words, i + 1, with_value=("-n", "--adjustment"))
            continue
        if w0 == "ionice":
            wrappers.append("ionice")
            i = _take_opts(words, i + 1, with_value=("-c", "-n", "-p", "-P", "-u"))
            continue
        if w0 == "exec" and words[i + 1:i + 2] and words[i + 1].startswith("-") and _new():
            wrappers.append("exec")                  # exec [-cl] [-a name] cmd: `exec -a x rm -rf d` runs rm
            i = _take_opts(words, i + 1, with_value=("-a",))
            continue
        if w0 in ("nohup", "setsid", "exec", "builtin", "unbuffer", "chronic"):
            wrappers.append(w0)
            i = _take_opts(words, i + 1)
            continue
        if w0 == "time" and _new():                  # the keyword is taken off in close(); this is `sudo time -p cmd`, time -o f cmd
            wrappers.append("time")
            local = not any(w in REMOTE_WRAPPERS for w in wrappers)
            i, path = _time_options(words, i + 1)
            if path and writes is not None and local:
                writes.append(path)
            continue
        if w0 == "command":
            if i + 1 < len(words) and words[i + 1] in ("-v", "-V"):
                return [], cwd, wrappers, nested      # a lookup, nothing runs
            wrappers.append("command")
            i = _take_opts(words, i + 1)
            continue
        if w0 == "stdbuf":
            wrappers.append("stdbuf")
            i = _take_opts(words, i + 1, with_value=("-i", "-o", "-e"))
            continue
        if w0 == "xargs":
            wrappers.append("xargs")
            i = _take_opts(words, i + 1, with_value=("-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a", "-i"))
            continue
        if w0 == "watch":
            wrappers.append("watch")
            i = _take_opts(words, i + 1, with_value=("-n", "--interval", "-d"))
            continue
        if w0 == "flock":
            wrappers.append("flock")
            j = _take_opts(words, i + 1, with_value=("-w", "--timeout", "-E", "--conflict-exit-code"))
            tail = words[j + 1:]                       # after the lock file
            if tail[:1] in (["-c"], ["--command"]) and len(tail) > 1 and depth < 6:
                return [], cwd, wrappers, parse(tail[1], cwd, dict(vars_), depth + 1)
            i = j + 1                                 # the lock file
            continue
        if w0 in SANDBOX_WRAPPERS:
            wrappers.append(w0)
            j = i + 1
            while j < len(words) and words[j].startswith("--") and words[j] != "--":
                j += 1
            if j < len(words) and words[j] == "--":
                j += 1
            i = j
            continue
        if w0 == "systemd-run":
            wrappers.append("systemd-run")
            i = _take_opts(words, i + 1, with_value=("-p", "--property", "-E", "--setenv", "-M", "--machine",
                                                     "-H", "--host", "--uid", "--gid", "--nice", "-u", "--unit",
                                                     "--slice", "--description", "-d", "--working-directory"))
            continue
        if w0 in GATE_WRAPPERS:
            wrappers.append(w0)
            j = i + 1
            while j < len(words):
                w = words[j]
                if w == "--":
                    j += 1
                    break
                if w == "--cwd" and j + 1 < len(words):
                    cwd = _abspath(expand(words[j + 1], vars_), cwd)
                    j += 2
                elif w.startswith("--cwd="):
                    cwd = _abspath(expand(w.split("=", 1)[1], vars_), cwd)
                    j += 1
                elif w in ("-m", "-t", "-n", "--name", "--mem", "--timeout"):
                    j += 2
                elif w.startswith("-"):
                    j += 1
                else:
                    break
            i = j
            continue
        if w0 in ("docker", "podman", "docker-compose") and depth < 6:
            rest = [w for w in words[i + 1:]]
            k = 0
            if w0 == "docker-compose" or rest[:1] == ["compose"]:     # `compose -f x.yml -p y exec`: past its own options
                k = 0 if w0 == "docker-compose" else 1
                k = _take_opts(rest, k, with_value=("-f", "--file", "-p", "--project-name", "--env-file", "--profile",
                                                    "--project-directory", "--ansi", "--parallel", "--progress"))
            if rest[k:k + 1] == ["exec"]:
                j = i + 1 + k + 1
                while j < len(words) and words[j].startswith("-"):
                    j += 2 if words[j] in ("-e", "--env", "-u", "--user", "-w", "--workdir", "--env-file", "--index") else 1
                if j + 1 < len(words):                   # words[j] is the container; the rest is what runs in it
                    wrappers.append("docker exec")
                    i = j + 1
                    continue
        if w0 in ("kubectl", "oc") and "exec" in words[i + 1:i + 6] and "--" in words[i + 1:]:
            wrappers.append("kubectl exec")
            i = words.index("--", i + 1) + 1
            continue
        if w0 == "eval":
            nested = parse(" ".join(words[i + 1:]), cwd, dict(vars_), depth + 1) if depth < 6 else \
                [Cmd(["__opaque__", "eval nested too deep"], [], cwd, [], [])]
            wrappers.append("eval")
            return [], cwd, wrappers, nested
        if w0 in ("bash", "sh", "dash", "zsh") and depth >= 6:
            opts = [w for w in words[i + 1:] if w.startswith("-") and not w.startswith("--")]
            if any("c" in w[1:] for w in opts) or len(words) == i + 1:
                return [], cwd, wrappers, [Cmd(["__opaque__", "a shell nested too deep"], [], cwd, [], [])]
        if w0 in ("bash", "sh", "dash", "zsh") and depth < 6:
            j, script, wants, xtrace, pipefail = i + 1, None, False, False, False
            while j < len(words):
                w = words[j]
                if w in ("-o", "-O", "+o", "+O", "--rcfile", "--init-file"):
                    xtrace = xtrace or (w == "-o" and words[j + 1:j + 2] == ["xtrace"])
                    pipefail = pipefail or (w == "-o" and words[j + 1:j + 2] == ["pipefail"])
                    j += 2                                # these take a value: bash -euo pipefail -c '...'
                    continue
                if w == "--":
                    j += 1
                    break
                if w.startswith("--") or (w[:1] in "-+" and len(w) > 1):
                    if w.startswith("-") and not w.startswith("--"):
                        wants = wants or "c" in w[1:]
                        xtrace = xtrace or "x" in w[1:]
                        if w[-1] in "oO" and len(w) > 2:
                            pipefail = pipefail or (w[-1] == "o" and words[j + 1:j + 2] == ["pipefail"])
                            j += 1                        # -euo pipefail: the bundle's last letter takes the next word
                    j += 1
                    continue
                break
            if wants and j < len(words):
                script = words[j]
            if script is not None:
                texts = next((v for v in vars_.values() if isinstance(v, list) and len(v) > 1 and words[j:j + len(v)] == v), None)
                if texts is None or not _new():
                    nested = parse(script, cwd, dict(vars_), depth + 1)
                else:                                     # `for p in ls rm; do bash -c "$p x"; done`: one text per value
                    if len(texts) > _MANY_MAX:
                        _LIST["over"] = True
                    nested = [c for t in texts[:_MANY_MAX] for c in parse(t, cwd, dict(vars_), depth + 1)]
                wrappers.append(w0 + " -c")
                if xtrace:
                    wrappers.append("xtrace")             # `bash -xc '...'`: the body runs with xtrace on
                if pipefail:
                    wrappers.append("pipefail")           # `bash -o pipefail -c '...'`: the body runs with pipefail on
                return [], cwd, wrappers, nested
            break
        break
    return words[i:], cwd, wrappers, nested


def _nonul(s):
    """bash cannot pass a NUL byte in an argument (it drops it), so a word is judged without them; os.path.realpath and
    os.stat raise ValueError("embedded null byte") on one, which per-rule isolation would turn into a skipped rule."""
    return s.replace("\0", "") if isinstance(s, str) and "\0" in s else s


def _abspath(p: str, cwd: str) -> str:
    p, cwd = _nonul(p), _nonul(cwd)
    if not p:
        return cwd
    if not os.path.isabs(p):
        p = os.path.join(cwd, p)
    return os.path.normpath(p)


def _bare_builtin(words):
    """`words` without leading `command` / `builtin` (and `command`'s -p / --), so the builtin behind them is seen as the
    builtin it is: `command cd d` changes the directory, `builtin export V=x` sets V. A `command -v x` / `-V x` lookup
    runs nothing and stays as it is."""
    i = 0
    while i < len(words) and words[i] in ("command", "builtin"):
        j = i + 1
        while j < len(words) and words[j] in ("-p", "--"):
            j += 1
        if words[i] == "command" and words[j:j + 1] and words[j].startswith("-") and words[j] != "-":
            break                                       # -v / -V (or an unknown option): not a plain run
        i = j
    return words[i:]


#: Commands whose operands are targets: a miss costs a file or a process. For these an argument that IS the value of a scalar
#: variable of this command and holds whitespace (or IFS characters) is word-split as bash splits an unquoted `$X`. The tokenizer
#: keeps no quoting, so no other command's arguments are split.
SPLIT_ARGS = {"rm", "rmdir", "shred", "mv", "cp", "ln", "chmod", "chown", "truncate", "tee", "touch", "pkill", "kill", "killall", "dd"}


def _split_known_args(argv, vars_):
    """`X='-rf /d'; rm $X` is `rm -rf /d`."""
    if len(argv) < 2 or os.path.basename(argv[0]) not in SPLIT_ARGS:
        return argv
    ifs = vars_.get("IFS") if isinstance(vars_.get("IFS"), str) else ""
    spaced = re.compile("[" + re.escape(ifs) + r"\s]")
    if not any(spaced.search(a) for a in argv[1:]):
        return argv
    values = {v for k, v in vars_.items() if isinstance(v, str) and k not in ("IFS", "PWD", "OLDPWD")
              and not (k == "HOME" and v == HOME)}
    seps = re.compile("[" + re.escape(ifs) + r"\s]+")
    out = [argv[0]]
    for a in argv[1:]:                    # the pieces, then the whole word: quoted, it is one path (`touch "$F"` with IFS=-)
        out += [x for x in seps.split(a) if x] + [a] if a in values and spaced.search(a) else [a]
    return out


_CDPATH_BUDGET = 128
_CDPATH = {"left": _CDPATH_BUDGET}       # `cd`s with a CDPATH that one command may look up (each one probes the disk)


def _cd_target(target, cwd, cdpath):
    """Where `cd target` goes: a relative target is looked up in CDPATH first (`CDPATH=$HOME cd .ssh`); the first entry whose
    directory exists, else the target under cwd."""
    if cdpath and isinstance(cdpath, str) and target and not os.path.isabs(target) and target.split("/", 1)[0] not in (".", ".."):
        _CDPATH["left"] -= 1
        if _CDPATH["left"] < 0:
            raise ValueError("more cd with a CDPATH than the guard looks up")
        for entry in cdpath.split(":", 16)[:16]:
            found = _abspath(os.path.join(expand(entry, {}) if entry else cwd, target), cwd)
            if os.path.isdir(found):
                return found
    return _abspath(target, cwd)


def parse(command: str, cwd: str, vars_=None, depth=0, bodies=None):
    """Command string -> flat list of Cmd (including every substitution and every `bash -c` body).
    `bodies` is passed only for a $(...) body: its heredoc text was already cut out of the enclosing command."""
    command, cwd = _nonul(command), _nonul(cwd)
    vars_ = {} if vars_ is None else vars_
    vars_.setdefault("HOME", HOME)
    vars_.setdefault("PWD", cwd)
    if depth > 8:                                   # too deep to judge: an opaque command (rule opaque-command), not a pass
        return [Cmd(["__opaque__", "nesting deeper than 8 levels"], [], cwd, [], [])]
    if depth == 0:
        _SEQ["left"], _SEQ["chars"] = _SEQ_BUDGET
        _SEQ["over"] = False
        _SEQ["seen"].clear()
        _LIST["left"], _LIST["over"] = _LIST_BUDGET, False
        _CDPATH["left"] = _CDPATH_BUDGET
        _ARITH["found"] = 0
    if bodies is None:
        bodies = {}
        toks, subs = tokenize(strip_heredocs(command, bodies))
    else:
        toks, subs = tokenize(strip_heredocs(command))
    out = []
    if _ARITH["found"] > _ARITH_MAX and not _LEGACY["on"]:      # asked about, and what can be read is still judged
        out.append(Cmd(["__opaque__", "more substitutions inside arithmetic than the guard reads"], [], cwd, [], []))
        subs = subs[:_ARITH_MAX]
    seg_words, seg_redirs, seg_heredocs = [], [], []
    prev_cmd, pipe_pending = None, False
    dirstack = []                                  # the directories pushd left behind, for popd
    alts = []                                      # a loop with several programs: the commands beside prev_cmd whose output is piped on
    shells = []                                    # (cwd, variables) to go back to when a `( ... )` ends
    in_case = [0, False]                           # open `case` statements; a pattern is expected (its parentheses are no subshell)
    held = _Vars(vars_)

    def close(op):
        nonlocal seg_words, seg_redirs, seg_heredocs, cwd, prev_cmd, pipe_pending, alts
        if not pipe_pending:
            alts = []
        more = []
        words = seg_words
        empty = not words and not seg_redirs
        redirs, heredocs = seg_redirs, seg_heredocs
        seg_words, seg_redirs, seg_heredocs = [], [], []
        this = None
        skip = 0
        while skip < len(words):
            if words[skip] == "coproc" and _new():      # `coproc cmd`, `coproc NAME { ...`: what follows is a command like any
                skip += 2 if words[skip + 2:skip + 3] and unbrace(words[skip + 2]) == "{" else 1
                continue
            if unbrace(words[skip]) not in KEYWORDS:
                break
            word = unbrace(words[skip])
            if words[skip] == "esac" and in_case[0]:
                in_case[0], in_case[1] = in_case[0] - 1, False
                held.shut("case", op)
            elif word in ("if", "while", "until"):
                held.open("if" if word == "if" else "do", sure=word == "while" and words[skip + 1:] in ([":"], ["true"]), piped=pipe_pending)
            elif word in ("then", "do"):
                held.body("if" if word == "then" else "do")
            elif word in ("else", "elif"):
                held.branch("if", last=word == "else", elif_=word == "elif")
            elif word == "{":
                held.open("{", sure=True, piped=pipe_pending)
            elif word in ("fi", "done", "}"):
                held.shut({"fi": "if", "done": "do"}.get(word, "{"), op)
            if words[skip] == "time":
                while skip + 1 < len(words) and words[skip + 1] in ("-p", "--") and _new():
                    skip += 1                           # `time -p cmd`, `time -- cmd`
            skip += 1                                   # (`{ ` * N: slicing per keyword was quadratic)
        coproc = "coproc" in words[:skip]
        words = words[skip:]
        if words and words[0] == "function":           # `function f { body; }`: only the header goes, the body is code
            words = words[2:]
            while words and unbrace(words[0]) in KEYWORDS | {"()"}:
                if unbrace(words[0]) == "{":
                    held.fn = True                     # its body runs when it is called, if it is
                    held.open("{")
                words = words[1:]
        if words and words[0] in ("for", "select"):
            listed = words[3:] if words[2:3] == ["in"] else []
            held.open("do", sure=bool(listed) and not any(ch in w for w in listed for ch in "$`*?["), piped=pipe_pending)
            if len(words) >= 3 and words[2] == "in" and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", words[1]):
                vals, cut = [x for w in words[3:] for x in expand_words(w, vars_)], False
                if len(vals) > 32 and not _LEGACY["on"]:      # too many to substitute: keep the sequences literal
                    _SEQ["off"] = True
                    try:
                        vals = [x for w in words[3:] for x in expand_words(w, vars_)]
                    finally:
                        _SEQ["off"] = False
                    cut = True                         # what is left is written out: a plain list
                if vals:
                    seq = not cut and not _LEGACY["on"] and any(BRACE_OPEN in w and ".." in w for w in words[3:])
                    vars_[words[1]] = _SeqValues(vals) if seq else vals             # the body's "$d" then stands for every value
                    if len(vals) > 1 and _MOVES.search(command):
                        _PICK["most"] = max(_PICK["most"], len(vals))
                        _PICK["all"] = min(_PICK["all"] * len(vals), 10_000)
                        _PICK["loops"] += 1
                        at = _PICK["at"]
                        if isinstance(at, int):                     # every loop on its k-th value
                            vars_[words[1]] = vals[at % len(vals)]
                        elif at is not None:                        # ("all", k): the k-th combination, for nested loops
                            vars_[words[1]] = vals[at[1] // _PICK["step"] % len(vals)]
                            _PICK["step"] *= len(vals)
            words = []
        if words and words[0] == "case":
            in_case[0], in_case[1] = in_case[0] + 1, True
            held.open("case", piped=pipe_pending)
            words = []
        if words and all(ASSIGN_RE.match(w) for w in words):
            for w in words:
                k, v = w.split("=", 1)
                held.assign(k, expand(unbrace(v), vars_), pipe_pending or op in ("|", "|&"))
            words = []
        lists = [(w, expand_words(w, vars_)) for w in words]
        for w, got in lists:                           # `for p in ls rm; do /bin/$p -rf d; done`: unwrap() finds this list where the program
            if len(got) > 1 and "$" in w and not _LEGACY["on"] and w.strip("${}") not in vars_:     # stands, like the values of a bare `$p`
                vars_["*" + w] = got
        words = [x for _, got in lists for x in got]
        redirs = [(o, expand(unbrace(t), vars_)) for o, t in redirs]
        lead = 0
        while lead < len(words) and ASSIGN_RE.match(words[lead]):
            lead += 1                                  # `X=1 cd d`: the builtin behind the assignment still runs in this shell
        core = _bare_builtin(words)                    # `command cd d` / `builtin export V=x` run the builtin itself
        if lead and words[lead:lead + 1] and words[lead] in ("cd", "pushd", "popd") and _new():
            core = _bare_builtin(words[lead:])
        if core and core[0] in ("export", "local", "declare", "typeset", "readonly"):
            for w in core[1:]:                         # export D=~/x: later words may use $D
                if ASSIGN_RE.match(w):
                    k, v = w.split("=", 1)
                    held.assign(k, expand(v, vars_), pipe_pending or op in ("|", "|&"))
        if core and core[0] == "popd" and _new():      # back to where the last pushd of this command was; none known: cwd stays
            rest = [w for w in core[1:] if w != "--"]
            if dirstack and rest in ([], ["-n"]):
                left = dirstack.pop()
                if not rest:
                    vars_["OLDPWD"] = cwd
                    cwd = vars_["PWD"] = left
            words = []
        if core and core[0] in ("cd", "pushd"):
            operands = [w for w in core[1:] if not (w.startswith("-") and w != "-" and len(w) <= 2)]
            target = operands[0] if operands else HOME
            if target == "-":
                target = None
            cdpath = vars_.get("CDPATH")
            for w in words[:lead]:                     # `CDPATH=$HOME cd .ssh`
                if w.startswith("CDPATH="):
                    cdpath = w[7:]
            cdpath = cdpath if cdpath and _new() else None
            if core[0] == "pushd" and not operands and dirstack and _new():
                target, cdpath = dirstack.pop(), None  # a bare pushd swaps with the top of the stack
            if core[0] == "pushd" and core[1:2] == ["-n"] and _new():
                dirstack.extend(_abspath(w, cwd) for w in core[2:3])     # -n: remembered, not entered
                target = None
            if target is not None:
                if core[0] == "pushd":
                    dirstack.append(cwd)
                vars_["OLDPWD"] = cwd
                cwd = _cd_target(target, cwd, cdpath)
                vars_["PWD"] = cwd
            words = []
        if words or redirs:
            writes = []
            argv, c_cwd, wrappers, nested = unwrap(words, cwd, vars_, depth, writes)
            redirs = redirs + writes
            if coproc:
                wrappers.insert(0, "coproc")
            if not _LEGACY["on"]:
                split = _split_known_args(argv, vars_)
                if split != argv and _new():
                    argv = split
            for c in nested:                         # the body of `docker exec c sh -c '...'` / `bash -xc '...'`
                c.in_exec = c.in_exec or any(w in REMOTE_WRAPPERS for w in wrappers)
                c.xtrace = c.xtrace or "xtrace" in wrappers
                c.pipefail = c.pipefail or "pipefail" in wrappers
            out.extend(nested)
            loop = [c for c in nested if c.of_loop and c.piped_from is None and not c.redirs] if not argv else []
            read_texts = set()
            for c in loop:                           # `for u in 'curl a' 'curl b'; do $u | bash; done`: each has the redirections and the pipe
                c.redirs, c.heredocs = list(redirs) + c.own_writes, heredocs
                c.piped_from = prev_cmd if pipe_pending else None
                if c.name in ("bash", "sh", "zsh", "dash") and depth < 6 and not [a for a in c.args if not a.startswith("-")]:
                    fed = c.stdin_text()
                    if fed and fed not in read_texts:
                        read_texts.add(fed)
                        out.extend(parse(fed, c_cwd, dict(vars_), depth + 1))
            if argv and os.path.basename(argv[0]) in ("bash", "sh", "zsh", "dash") and depth < 6:
                for op, t in redirs:                 # bash <<< "cmd": a here-string fed to a shell is code
                    if op == "<<<" and t:
                        out.extend(parse(t, c_cwd, dict(vars_), depth + 1))
            if argv or redirs:
                this = Cmd(argv, words, c_cwd, redirs, wrappers, prev_cmd if pipe_pending else None)
                this.heredocs = heredocs
                if argv and this.name in ("bash", "sh", "zsh", "dash") and depth < 6 and this.piped_from is not None \
                        and not [a for a in this.args if not a.startswith("-")]:
                    fed = this.stdin_text()            # echo 'cmd' | bash, cat <<EOF | sh: the text is code
                    if fed:
                        out.extend(parse(fed, c_cwd, dict(vars_), depth + 1))
                if pipe_pending and prev_cmd is not None:
                    prev_cmd.piped_to = this
                    if prev_cmd.name in ("realpath", "readlink"):
                        _new()                        # its operands are read as what the next stage is fed
                out.append(this)
                for c in alts:                       # what the other values of a loop print reaches this stage too
                    twin = copy.copy(this)
                    twin.piped_from, c.piped_to = c, twin
                    more.append(twin)
                out.extend(more)
            if loop:
                if pipe_pending and prev_cmd is not None:
                    prev_cmd.piped_to, prev_cmd.piped_opaque = loop[-1], True
                this, more = loop[-1], loop[:-1]
        alts = more
        if this is None and pipe_pending and prev_cmd is not None:
            prev_cmd.piped_opaque = True              # its output goes into code that is not the next parsed stage
        prev_cmd = this
        pipe_pending = op in ("|", "|&")
        held.segment(op, empty)

    k = 0
    while k < len(toks):
        kind, val = toks[k]
        if kind == "w":
            seg_words.append(val)
        elif kind == "redir":
            target = unbrace(toks[k + 1][1]) if k + 1 < len(toks) and toks[k + 1][0] == "w" else ""
            if target:
                k += 1
            if val in ("<<", "<<-"):
                body = _take_body(bodies, target)
                if body is not None:
                    seg_heredocs.append(body)
            else:
                seg_redirs.append((val, target))
        else:
            pattern = list(seg_words)
            close(val)
            if in_case[0] and val[:1] == ";" and val != ";":
                in_case[1] = True                      # `;;` `;&` `;;&`: the next pattern
                held.branch("case", fall=val != ";;")
            elif val in ("(", ")") and in_case[0] and in_case[1]:
                in_case[1] = val == "("
                if val == ")":
                    held.arm(pattern)
            elif val == "(":
                shells.append((cwd, dict(vars_)))
                held.enter()
            elif val == ")" and shells:
                old_cwd, old_vars = shells.pop()
                held.leave()
                held.fn = k > 0 and toks[k - 1] == ("op", "(")      # `f()`: its body runs when it is called, if it is
                if (old_cwd != cwd or old_vars != vars_) and _new():      # `(cd /tmp); rm -rf .ssh`: the rm runs where the line began
                    cwd = old_cwd
                    vars_.clear()
                    vars_.update(old_vars)
        k += 1
    close(None)
    subst = ("$(...)", "<(...)", ">(...)")        # the placeholders the tokenizer leaves for command / process substitution
    users = [c for c in out if any(k in w for w in c.argv for k in subst) or any(k in (t or "") for _, t in c.redirs for k in subst)]
    for sub in subs:
        for c in parse(sub, cwd, dict(vars_), depth + 1, bodies):
            if not c.captured:
                c.captured = True                 # its stdout feeds a word, not the terminal
                c.consumers = users               # ...of these commands (those whose words hold the substitution); [] = unclear
            out.append(c)
    if depth == 0 and _SEQ["seen"] and not _LEGACY["on"]:
        out = _with_starred_operands(out)
    if depth == 0 and _LIST["over"]:
        out.append(Cmd(["__opaque__", "a longer `for` list than the guard expands"], [], cwd, [], []))
    if depth == 0 and _SEQ["over"]:
        out.append(Cmd(["__opaque__", "more brace sequences than the guard expands"], [], cwd, [], []))
    return out


# ------------------------------------------------------------------------------------------------------------ paths

def realpath(path: str) -> str:
    """os.path.realpath that never raises on what a rule hands it (a NUL is dropped, as bash drops it)."""
    path = _nonul(path)
    try:
        return os.path.realpath(path)
    except (OSError, ValueError):
        return path


def forms(path: str):
    """The literal and the resolved spelling of a path (either may be what a rule names)."""
    p = os.path.normpath(_nonul(path))
    r = _REAL.get(p)
    if r is None:                                   # one hook call judges one moment: resolve each path once
        try:
            r = os.path.realpath(p)
        except (OSError, ValueError):
            r = p
        _REAL[p] = r
    return {p, r}


_REAL: dict = {}


def is_glob(s: str) -> bool:
    return any(ch in s for ch in "*?[")


def glob_match(path: str, pattern: str) -> bool:
    """Shell-style, segment by segment: `*` never crosses `/` (fnmatch's does); `**` spans any number of segments."""
    ps = [x for x in path.split("/") if x]
    gs = []
    for x in pattern.split("/"):
        if x and not (x == "**" and gs and gs[-1] == "**"):     # collapse runs of **
            gs.append(x.replace("[^", "[!"))                    # shell [^a] is fnmatch [!a]
    if len(ps) > 256 or len(gs) > 64:
        return True                                             # absurd input: fail closed (treat as matching)
    memo = {}

    def m(i, j):
        key = (i, j)
        if key not in memo:
            if j == len(gs):
                r = i == len(ps)
            elif gs[j] == "**":
                r = m(i, j + 1) or (i < len(ps) and m(i + 1, j))
            else:
                r = i < len(ps) and fnmatch.fnmatchcase(ps[i], gs[j]) and m(i + 1, j + 1)
            memo[key] = r
        return memo[key]
    return path.startswith("/") == pattern.startswith("/") and m(0, 0)


def globs_overlap(a: str, b: str) -> bool:
    """Can two glob patterns name the same path? Judged segment by segment: a literal segment must match the other
    side's pattern; two patterns overlap unless their literal prefixes or suffixes disagree. `**` is not handled."""
    sa, sb = [x for x in a.split("/") if x], [x for x in b.split("/") if x]
    if len(sa) != len(sb) or "**" in sa or "**" in sb:
        return False
    for x, y in zip(sa, sb):
        gx, gy = is_glob(x), is_glob(y)
        if not gx and not gy:
            if x != y:
                return False
        elif not gx or not gy:
            lit, pat = (x, y) if not gx else (y, x)
            if not fnmatch.fnmatchcase(lit, pat.replace("[^", "[!")):
                return False
        else:
            px, py = re.split(r"[*?\[]", x, maxsplit=1)[0], re.split(r"[*?\[]", y, maxsplit=1)[0]
            qx, qy = re.split(r"[*?\]]", x)[-1], re.split(r"[*?\]]", y)[-1]
            if not (px.startswith(py) or py.startswith(px)) or not (qx.endswith(qy) or qy.endswith(qx)):
                return False
    return True


def relation(target: str, protected: str) -> str | None:
    """'inside' if target is protected or under it; 'ancestor' if deleting target also deletes protected.
    target may be a glob; protected may be a glob (e.g. ~/worktrees/keep-*)."""
    tg = is_glob(target)
    for t in ({os.path.normpath(target)} if tg else forms(target)):
        for p in ({os.path.normpath(protected)} if is_glob(protected) else forms(protected)):
            t_ = t.rstrip("/") or "/"
            if is_glob(p):
                parts = t_.split("/")
                for n in range(1, len(parts) + 1):
                    head = "/".join(parts[:n]) or "/"
                    if glob_match(head, p) or (tg and globs_overlap(head, p)):
                        return "inside"
                pdir = os.path.dirname(p)
                if pdir == t_ or pdir.startswith(t_ + "/") or (tg and glob_match(pdir, t_)):
                    return "ancestor"
                continue
            if t_ == p or t_.startswith(p.rstrip("/") + "/"):
                return "inside"
            if p.startswith(t_.rstrip("/") + "/") or t_ == "/":
                return "ancestor"
            if tg:
                if glob_match(p, t_):
                    return "inside"
                ps = p.split("/")
                for n in range(1, len(ps)):
                    if glob_match("/".join(ps[:n]) or "/", t_):
                        return "ancestor"
    return None


def path_of(word: str, cmd: Cmd) -> str:
    return _abspath(word, cmd.cwd)


# ---------------------------------------------------------------------------------------------------------- context

def _process_argvs():
    """argv of every process, as lists of words. Linux reads /proc; elsewhere (macOS, BSD) it asks `ps`."""
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        pids = None
    if pids:
        for pid in pids:
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    yield [a.decode("utf-8", "replace") for a in f.read(8192).split(b"\0") if a]
            except OSError:
                continue
        return
    import subprocess
    try:
        r = subprocess.run(["ps", "axww", "-o", "args="], capture_output=True, text=True, timeout=2)
    except Exception:
        return
    for line in r.stdout.splitlines():
        if line.strip():
            yield line.split()


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:                       # EPERM: it exists, it is someone else's
        return True
    return True


class Ctx:
    """Everything a rule may consult besides the command. Probes are methods so tests can stub them."""

    def __init__(self, tool="Bash", tool_input=None, cwd=None, attended=True, session_id="", fixtures=None,
                 probe=True):
        self.tool = tool
        self.tool_input = tool_input or {}
        self.cwd = cwd or HOME
        self.attended = attended
        self.session_id = session_id
        self.fx = fixtures                      # test fixtures; None = probe the real machine
        self.probe = probe                      # False (replay): a probe answers "unknown" instead of running
        self._running = None
        self._config = None
        self._git = {}                          # one judgement asks git the same question once
        self.until, self.extra = None, False     # when the probes' time is up; is this one of a loop's extra readings?

    def config(self) -> dict:
        """The machine-specific facts the configurable rules read (config.json), or the test fixture's."""
        if self.fx is not None:
            return self.fx.get("config", {})
        if self._config is None:
            self._config = load_config()
        return self._config

    # -- probes -------------------------------------------------------------------------------------------------
    def unit_enabled(self, unit: str, user: bool) -> str:
        if self.fx is not None:
            return self.fx.get("units", {}).get(unit, "enabled")
        if not self.probe:
            return "unknown"
        import subprocess
        argv = ["systemctl"] + (["--user"] if user else []) + ["is-enabled", unit]
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=2)
            return (r.stdout.strip() or "unknown").splitlines()[0]
        except Exception:
            return "unknown"

    def held_packages(self) -> set:
        if self.fx is not None:
            return set(self.fx.get("held", []))
        if not self.probe:
            return set()
        import subprocess
        try:
            r = subprocess.run(["apt-mark", "showhold"], capture_output=True, text=True, timeout=3)
            return set(r.stdout.split())
        except Exception:
            return set()

    def listdir(self, path: str) -> list:
        if self.fx is not None:
            import datetime
            today = datetime.datetime.now().strftime("%Y%m%d")
            return [n.replace("TODAY", today) for n in self.fx.get("listdir", {}).get(os.path.normpath(path), [])]
        try:
            return os.listdir(path)
        except (OSError, ValueError):
            return []

    def has_program(self, name: str) -> bool:
        if self.fx is not None:
            return name in self.fx.get("programs", [])
        import shutil
        return shutil.which(name) is not None

    def running_paths(self) -> set:
        """Realpaths of files that appear in some running process's argv (scripts being executed)."""
        if self.fx is not None:
            return set(self.fx.get("running", []))
        if not self.probe:
            return set()
        if self._running is None:
            found = set()
            for parts in _process_argvs():
                for a in parts[:3]:
                    if a.startswith("/") or a.startswith("~"):
                        try:
                            found.add(os.path.realpath(os.path.expanduser(a)))
                        except Exception:
                            pass
            self._running = found
        return self._running

    def live_sessions(self) -> set:
        if self.fx is not None:
            return set(self.fx.get("live_sessions", []))
        out = set()
        d = os.path.join(HOME, ".claude", "sessions")
        try:
            names = os.listdir(d)
        except OSError:
            return out
        for n in names:
            if not n.endswith(".json") or not n[:-5].isdigit():
                continue
            if not _pid_alive(int(n[:-5])):
                continue
            try:
                with open(os.path.join(d, n)) as f:
                    sid = json.load(f).get("sessionId")
                if sid:
                    out.add(sid)
            except Exception:
                pass
        return out

    def read_text(self, path: str, limit=262144) -> str:
        if self.fx is not None:
            return self.fx.get("files", {}).get(path, "")
        try:
            import stat
            if not stat.S_ISREG(os.stat(path).st_mode):
                return ""                               # a FIFO or a device would block the hook
            with open(path, "r", errors="replace") as f:
                return f.read(limit)
        except (OSError, ValueError):
            return ""

    def env(self, name: str):
        """An environment variable of the session (the hook inherits the environment the Bash tool's shell gets)."""
        if self.fx is not None:
            return self.fx.get("env", {}).get(name)
        return os.environ.get(name)

    def env_names(self) -> list:
        """Names of the environment variables that are set and not empty."""
        if self.fx is not None:
            return sorted(k for k, v in self.fx.get("env", {}).items() if v)
        return sorted(k for k, v in os.environ.items() if v)

    def mode(self, path: str):
        """st_mode of a path, or None if it does not exist."""
        if self.fx is not None:
            return self.fx.get("modes", {}).get(os.path.normpath(path))
        try:
            return os.stat(path).st_mode
        except (OSError, ValueError):
            return None

    def git(self, cwd: str, *args, timeout=2.2):
        """A read-only git query in `cwd`. -> its output lines; None when `cwd` is not a work tree (or git is absent);
        "unknown" when git did not answer in time (a rule then says so instead of guessing)."""
        if self.fx is not None:
            repo = self.fx.get("git", {}).get(os.path.normpath(cwd))
            return None if repo is None else list(repo.get(" ".join(args), []))
        if not self.probe:
            return "unknown"
        if (cwd, args) not in self._git:
            if self.until is not None:
                left = self.until - time.monotonic()
                if left < 0.15:
                    return None if self.extra else "unknown"      # an extra reading is not looked at; the first one asks
                timeout = min(timeout, left)
            self._git[cwd, args] = self._git_now(cwd, args, timeout)
        return self._git[cwd, args]

    def _git_now(self, cwd, args, timeout):
        import subprocess
        # no optional locks (never write index.lock under the session), no fsmonitor hook from the repository's config
        argv = ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-C", cwd]
        env = dict(os.environ, LC_ALL="C", GIT_TERMINAL_PROMPT="0")
        try:
            if args[:1] == ("status",):
                # `status` runs the clean filters the repository's own config names: a clone an agent wrote would run its
                # command inside this hook. Reading the config runs nothing, so those filters are blanked first.
                c = subprocess.run(argv + ["config", "--local", "--includes", "--name-only", "--get-regexp", r"^filter\."],
                                   capture_output=True, text=True, errors="replace", timeout=timeout, env=env)
                for name in sorted({k[len("filter."):].rsplit(".", 1)[0] for k in c.stdout.split("\n") if k}):
                    for key, value in (("clean", ""), ("smudge", ""), ("process", ""), ("required", "false")):
                        argv[1:1] = ["-c", f"filter.{name}.{key}={value}"]
                args = ("status", "--ignore-submodules=all") + args[1:]     # a submodule has a config of its own
            r = subprocess.run(argv + list(args), capture_output=True, text=True, errors="replace", timeout=timeout, env=env)
        except subprocess.TimeoutExpired:
            return "unknown"
        except (OSError, ValueError):
            return None
        if r.returncode != 0:
            return None
        return [ln for ln in r.stdout.split("\n") if ln]

    def task_contract(self) -> dict | None:
        """The cc-task contract bound to this session, if any (its `never` globs become walls)."""
        if self.fx is not None:
            return self.fx.get("contract")
        if not self.session_id:
            return None
        try:
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            import cc_task                              # noqa: E402
            return cc_task.contract_for_session(self.session_id)
        except BaseException:                           # cc_task may sys.exit(); never let it decide the hook
            return None


# ------------------------------------------------------------------------------------------------------- evaluation

class Hit:
    def __init__(self, rule, detail="", cmd=None, decision=None):
        self.rule = rule
        self.detail = detail
        self.cmd = cmd
        self.decision = decision or rule.decision      # the config key "decisions" can change a rule's decision


def disabled_rules() -> set:
    try:
        with open(os.path.join(CONF_DIR, "disabled-rules")) as f:
            return {ln.strip() for ln in f if ln.strip() and not ln.startswith("#")}
    except OSError:
        return set()


def _call(rule, arg, ctx, strict):
    """One rule over one command. A rule that raises is skipped for this call and logged: its bug must not take the
    other rules' verdicts with it. `strict` (tests) lets the exception through instead."""
    try:
        return rule.fn(arg, ctx)
    except BaseException:                             # SystemExit too: a rule that calls sys.exit must not end the hook
        if strict:
            raise
        import traceback
        _append("errors.log", time.strftime("%Y-%m-%dT%H:%M:%SZ ", time.gmtime()) + f"rule {rule.id} raised, skipped: "
                + traceback.format_exc().replace("\n", " | "))
        return None


def evaluate(ctx: Ctx, rules=None, disabled=None, strict=None):
    """-> list of Hit for this tool call."""
    global _FX
    _FX = ctx.fx
    apply_config(ctx.config())
    if rules is None:
        import rules as R                                  # noqa: E402
        rules = R.RULES
    disabled = disabled_rules() if disabled is None else disabled
    strict = (ctx.fx is not None) if strict is None else strict
    overrides = ctx.config().get("decisions") or {}
    overrides = overrides if isinstance(overrides, dict) else {}
    hits = []
    cmds = None
    if ctx.tool == "Bash":
        command = _nonul(ctx.tool_input.get("command") or "")
        if command != (ctx.tool_input.get("command") or ""):
            ctx.tool_input = dict(ctx.tool_input, command=command)      # rules that read the raw text see what bash runs
        def read(mask_off, legacy=False, pick=None):
            _MASK["skipped"], _MASK["off"], _LEGACY["on"] = 0, mask_off, legacy
            _PICK["at"], _PICK["step"] = pick, 1
            try:
                return parse(command, ctx.cwd)
            except Exception as e:                       # RecursionError on absurd nesting: unreadable is "ask", not a pass
                if strict:
                    raise
                _new()                                   # whatever broke: the old reading is judged as well
                return [Cmd(["__opaque__", f"the parser could not read it ({type(e).__name__})"], [], ctx.cwd, [], [])]
            finally:
                _MASK["off"] = _LEGACY["on"] = False
                _PICK["at"] = None

        def value_reading(k):
            """The line with the k-th value of every variable that may have several; None when that is no other reading, or it failed."""
            _MASK["skipped"], _MASK["off"], _LEGACY["on"], _PICK["step"] = 0, False, False, 1      # not in the mode of the reading being judged
            _MAYBE.update(at=k, most=1, differs=False, turn={} if k == 0 else _MAYBE["turn"], loop=0)
            try:
                cmds = parse(command, ctx.cwd)
                return cmds if _MAYBE["differs"] else None
            except Exception:                            # it only adds to the readings above, which are judged already
                if strict:
                    raise
                return None
            finally:
                _MAYBE["at"] = None

        _LEGACY["used"] = 0
        _PICK["most"], _PICK["all"], _PICK["loops"] = 1, 1, 0
        _MAYBE["again"] = False
        readings = [(read(False), False)]
        skipped = _MASK["skipped"]
        if skipped:
            # A `<<WORD` that the quote mask took for text inside a quoted word. Tracking bash's quoting from outside is a guess
            # (backticks, case patterns, comments), so the command is ALSO judged as if that `<<` opened a heredoc, and a
            # refusal from either reading stands (an apostrophe inside backticks hid a real heredoc and the rm after it).
            readings.append((read(True), False))
        if _LEGACY["used"]:                          # a construct was read the new way: the old reading is judged too
            readings.append((read(False, True), True))
            if skipped:
                readings.append((read(True, True), True))
        most, every, loops = _PICK["most"], _PICK["all"], _PICK["loops"]
        ctx.until, ctx.extra = time.monotonic() + HOOK_DEADLINE * 0.75, False
        began = time.monotonic()
        if most > 1:                                 # one reading per loop value: what bash runs on that turn
            picks = list(range(min(most, _PICK_MAX)))
            if loops > 1:                            # nested loops: the combinations the line above does not pair
                picks += [("all", k) for k in range(min(every, _PICK_MAX))]
        else:
            picks = []
        if _MAYBE["again"]:
            picks.append(("value", 0))                # last: they take no time from the readings above
        made, turn, written = 0, 0, len(readings)
        seen = set()
        for cmds, legacy, *as_written in readings:        # the loop also reaches the entries it appends
            _LEGACY["on"] = legacy                   # rules call stdin_text() and tokenize() while they judge
            ctx.extra, turn = turn >= written, turn + 1
            over = []
            fed_cmds = list(cmds)                    # `xargs rm -rf <<< "$HOME/x"`, `xargs rm <<EOF`: the text is the operand
            for k, c in enumerate([] if as_written else cmds):   # list, so every rule sees the words as the arguments they become
                if "xargs" in c.wrappers and c.argv:
                    try:
                        fed = (c.stdin_text() or "").split()
                        if len(fed) + 7 * sum(map(is_glob, fed)) > _LIST_BUDGET:
                            fed = fed[:200] + fed[-200:]           # its ends are judged, and the command is asked about
                            over.append(Cmd(["__opaque__", "more words fed to xargs than the guard reads"], [], c.cwd, [], []))
                        if fed:
                            fed_cmds[k] = copy.copy(c)
                            fed_cmds[k].argv = list(c.argv) + [expand(w, {"HOME": HOME, "PWD": c.cwd}) for w in fed]
                    except Exception:
                        if strict:
                            raise
            if any(a is not b for a, b in zip(cmds, fed_cmds)):
                readings.append((cmds, legacy, True))      # ...and as written: added words can turn a target into a source
                cmds = fed_cmds
            cmds = cmds + over
            for r in rules:
                decision = overrides.get(r.id, r.decision)
                if r.id in disabled or decision not in SEVERITY or "Bash" not in r.tools or r.id in seen:
                    continue                             # one hit per rule, whichever reading gives it
                if r.whole:
                    d = _call(r, [c.local_view() for c in cmds] if r.host else cmds, ctx, strict)
                    if d:
                        hits.append(Hit(r, d if isinstance(d, str) else "", None, decision))
                        seen.add(r.id)
                    continue
                for c in cmds:
                    d = _call(r, c.local_view() if r.host else c, ctx, strict)
                    if d:
                        hits.append(Hit(r, d if isinstance(d, str) else "", c, decision))
                        seen.add(r.id)
                        break
            if picks:                                    # this reading is judged: is there room for one more?
                made += 1
                while picks and (len(command) * made <= _FREE or time.monotonic() - began < HOOK_DEADLINE / 3):
                    pick = picks.pop(0)
                    if not isinstance(pick, tuple) or pick[0] != "value":
                        readings.append((read(False, pick=pick), False))
                        break
                    other = value_reading(pick[1])
                    if pick[1] < 2:                      # the second one knows what a loop leaves for its next turn, and may find more
                        most_ = min(max(_MAYBE["most"], 2 if _MAYBE["turn"] else 1), _MAYBE_MAX)
                        picks = [("value", k) for k in range(pick[1] + 1, most_)]
                    if other:
                        readings.append((other, False))
                        break
        _LEGACY["on"] = False
    else:
        for r in rules:
            decision = overrides.get(r.id, r.decision)
            if r.id in disabled or decision not in SEVERITY or ctx.tool not in r.tools:
                continue                                 # "off" (or anything unknown) in decisions: the rule is off
            d = _call(r, None, ctx, strict)
            if d:
                hits.append(Hit(r, d if isinstance(d, str) else "", None, decision))
    return hits


def verdict(hits, attended: bool):
    """-> (decision or None, message). ask -> deny when unattended."""
    if not hits:
        return None, ""
    top = max(hits, key=lambda h: SEVERITY[h.decision])
    decision = top.decision
    lines = []
    for h in sorted(hits, key=lambda h: -SEVERITY[h.decision]):
        r = h.rule
        extra = f" ({h.detail})" if h.detail else ""
        lines.append(f"cc-guard[{r.id}] {h.decision.upper()}: {r.why}{extra} -> {r.fix}  [source: {r.source}]")
    if decision == "ask" and not attended:
        decision = "deny"
        lines.append("cc-guard: unattended session (no human to answer), so ASK becomes DENY. Leave it for a human "
                     "instead of working around it.")
    elif decision == "deny":
        lines.append("cc-guard: a human can still run it with `! <command>` in the prompt; do not rephrase the "
                     "command to slip past the rule.")
    return decision, "\n".join(lines)


def hook_output(decision, message):
    if decision in ("deny", "ask"):
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                       "permissionDecisionReason": message}}
    if decision == "warn":
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": message}}
    return None


def is_attended(env=None) -> bool:
    """Can a human answer a prompt? Claude Code sets CLAUDE_CODE_SESSION_ATTENDED (1 in the interactive CLI, 0 under
    `claude -p`); a version that does not set it is judged by its entrypoint alone (`cli` is the interactive one)."""
    env = os.environ if env is None else env
    if env.get("CC_GUARD_ATTENDED") in ("0", "1"):
        return env["CC_GUARD_ATTENDED"] == "1"
    if env.get("CLAUDE_CODE_ENTRYPOINT") != "cli":
        return False
    return env.get("CLAUDE_CODE_SESSION_ATTENDED", "1") == "1"


# ---------------------------------------------------------------------------------------------------------- logging

def _append(name: str, line: str):
    try:
        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
        path = os.path.join(STATE_DIR, name)
        try:
            if os.path.getsize(path) > MAX_LOG:
                os.replace(path, path + ".1")
        except OSError:
            pass
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
        for extra in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC"):               # not all of them exist on Windows
            flags |= getattr(os, extra, 0)
        fd = os.open(path, flags, 0o600)
        try:
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode) and (not hasattr(os, "getuid") or st.st_uid == os.getuid()):      # a FIFO here would block the hook
                os.write(fd, (line.rstrip("\n") + "\n").encode("utf-8", "replace"))
        finally:
            os.close(fd)
    except Exception:
        pass


def log_decision(ctx: Ctx, hits, decision):
    import hashlib
    raw = json.dumps(ctx.tool_input, sort_keys=True, default=str)
    _append("decisions.jsonl", json.dumps({
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tool": ctx.tool, "decision": decision,
        "rules": [h.rule.id for h in hits], "session": ctx.session_id[:36], "attended": ctx.attended,
        "input_sha": hashlib.sha256(raw.encode()).hexdigest()[:16],
        "entrypoint": os.environ.get("CLAUDE_CODE_ENTRYPOINT", "")}))


# -------------------------------------------------------------------------------------------------------------- CLI

# Some setups give the model a shell through another tool (an MCP "exec" tool) instead of Bash. Name those tools in
# the config key "exec_tools", and in the hook matcher: their `command` is then judged like a Bash command. A guard
# that only watches Bash gets walked around without anyone meaning to.


HOOK_DEADLINE = 10.0               # seconds; the hook timeout is 20 s and Claude Code lets the call run on a timeout


def _arm_deadline(state):
    """Past HOOK_DEADLINE with no verdict written: answer "ask" (unattended: "deny") and leave, so a slow judgement (a
    huge command, a loaded machine, a blocked file) is a question and never a silent pass. -> a disarm function. Outside
    the main thread, and where there is no SIGALRM: no deadline."""
    try:
        import signal

        def late(*_):
            if not state.get("written"):
                state["written"] = True
                out = hook_output("ask" if is_attended() else "deny",
                                  "cc-guard could not judge this call within %.0f s (a very long command, or the machine "
                                  "is overloaded) -> not judged is not allowed: shorten the command or run it again"
                                  % HOOK_DEADLINE)
                sys.stdout.write(json.dumps(out))
                sys.stdout.flush()
                _append("errors.log", time.strftime("%Y-%m-%dT%H:%M:%SZ ", time.gmtime()) + "hook deadline: answered ask")
                os._exit(0)
        previous = signal.signal(signal.SIGALRM, late)
        signal.setitimer(signal.ITIMER_REAL, HOOK_DEADLINE)

        def disarm():
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)
        return disarm
    except (ValueError, OSError, AttributeError, ImportError):
        return lambda: None


def main_hook(stdin_text: str) -> int:
    if os.path.exists(os.path.join(CONF_DIR, "off")):
        return 0
    state = {"written": False}
    disarm = _arm_deadline(state)
    try:
        data = json.loads(stdin_text or "{}")
        if not isinstance(data, dict):
            return 0
        tool, ti = data.get("tool_name", ""), data.get("tool_input") or {}
        ti = ti if isinstance(ti, dict) else {}
        cwd = data.get("cwd")
        cwd = cwd if isinstance(cwd, str) and cwd and "\0" not in cwd else os.getcwd()
        if tool == "Bash" and not isinstance(ti.get("command"), (str, type(None))):
            ti = {"command": "__opaque__ 'a command the guard cannot read'"}
        conf = load_config()
        if tool in {str(x) for x in conf.get("exec_tools") or []}:
            command, wd = ti.get("command"), ti.get("workdir") or ti.get("cwd")
            if command is None and not ti:
                return 0
            if not isinstance(command, str) or (wd is not None and not isinstance(wd, str)):
                command = "__opaque__ 'exec input the guard cannot read'"    # an argv array, a dict: ask, never pass
            if isinstance(wd, str) and wd:
                cwd = _abspath(os.path.expanduser(wd), cwd)
            tool, ti = "Bash", {"command": command}
        ctx = Ctx(tool=tool, tool_input=ti, cwd=cwd, attended=is_attended(),
                  session_id=str(data.get("session_id") or ""))
        ctx._config = conf
        hits = evaluate(ctx)
        decision, message = verdict(hits, ctx.attended)
        if decision:
            out = hook_output(decision, message)
            state["written"] = True
            if out:                                   # the answer goes out before anything else can block (the log)
                sys.stdout.write(json.dumps(out))
                sys.stdout.flush()
            disarm()
            log_decision(ctx, hits, decision)
        return 0
    except BaseException:                         # incl. SystemExit: exit 2 would BLOCK the tool call
        import traceback
        _append("errors.log", time.strftime("%Y-%m-%dT%H:%M:%SZ ", time.gmtime()) + traceback.format_exc()
                .replace("\n", " | "))
        return 0                                  # fail open, loudly in errors.log
    finally:
        disarm()


def _fixtures():
    import rules as R
    return R.TEST_FIXTURES


def run_tests(verbose=False) -> int:
    """Every rule's examples: `block` must hit that rule, `allow` must not. Plus the parser self-tests."""
    import rules as R
    failures, count = [], 0
    ids = [r.id for r in R.RULES]
    if len(ids) != len(set(ids)):
        failures.append(f"duplicate rule ids: {sorted({i for i in ids if ids.count(i) > 1})}")
    for r in R.RULES:
        if r.fn.__name__.startswith("_"):
            failures.append(f"{r.id}: decorates helper {r.fn.__name__}() — a helper was inserted between @rule and its def")
        if not r.block or not r.allow:
            failures.append(f"{r.id}: every rule needs at least one block AND one allow example")
        for ex, expect in [(e, True) for e in r.block] + [(e, False) for e in r.allow]:
            count += 1
            tool, payload, attended = _example(ex, r)
            ctx = Ctx(tool=tool, tool_input=payload, cwd=R.TEST_FIXTURES.get("cwd", HOME), attended=attended,
                      session_id="test-session", fixtures=None if r.local else R.TEST_FIXTURES)
            try:                                      # a rule of your own is judged on your machine, not on fixtures
                got = [h.rule.id for h in evaluate(ctx, disabled=set(), strict=True)]
            except Exception as e:
                failures.append(f"{r.id}: raised {type(e).__name__}: {e} on {ex!r}")
                continue
            ok = (r.id in got) == expect
            if not ok:
                failures.append(f"{r.id}: expected {'BLOCK' if expect else 'ALLOW'} for {ex!r}, rules hit: {got}")
            elif verbose:
                print(f"ok  {r.id:28} {'block' if expect else 'allow'}  {ex!r}"[:160])
    for name, err, _ids in R.LOCAL_RULES:
        if err:
            failures.append(f"rules.d/{name}: not loaded: {err}")
    for f in failures:
        print("FAIL", f)
    print(f"cc-guard test: {count - len([f for f in failures if 'expected' in f])}/{count} examples ok, "
          f"{len(R.RULES)} rules, {len(failures)} failure(s)")
    return 1 if failures else 0


def _example(ex, rule):
    """An example is a Bash command string, or a dict {tool, input, attended}."""
    if isinstance(ex, dict):
        return ex.get("tool", "Bash"), ex.get("input", {}), ex.get("attended", True)
    tool = "Bash" if "Bash" in rule.tools else rule.tools[0]
    return tool, {"command": ex} if tool == "Bash" else {"file_path": ex}, True


def cmd_check(argv) -> int:
    attended = "--unattended" not in argv
    argv = [a for a in argv if a != "--unattended"]
    tool = "Bash"
    if argv[:1] == ["--tool"]:
        tool, argv = argv[1], argv[2:]
    if argv[:1] == ["--"]:
        argv = argv[1:]
    text = " ".join(argv) if argv else sys.stdin.read()
    payload = {"command": text} if tool == "Bash" else {"file_path": text}
    ctx = Ctx(tool=tool, tool_input=payload, cwd=os.getcwd(), attended=attended)
    hits = evaluate(ctx)
    decision, message = verdict(hits, attended)
    if tool == "Bash" and os.environ.get("CC_GUARD_DEBUG"):
        for c in parse(text, os.getcwd()):
            print("  parsed:", c)
    print(decision or "pass")
    if message:
        print(message)
    return 0 if decision in (None, "warn") else 3


def _effective(conf):
    """-> (disabled ids, {id: decision}) as the hook applies them."""
    over = {k: v for k, v in (conf.get("decisions") or {}).items()}
    return disabled_rules() | {k for k, v in over.items() if v == "off"}, {k: v for k, v in over.items() if v in SEVERITY}


def cmd_rules(argv=()) -> int:
    import rules as R
    if "--md" in argv:
        return _rules_markdown(R)
    off, over = _effective(read_config()[0])
    for r in R.RULES:
        state = "OFF " if r.id in off else ""
        decision = over.get(r.id, r.decision) + ("*" if r.id in over else "")
        print(f"{state}{decision:6} {r.id:26} {','.join(r.tools):22} {r.why}"[:200])
    if over:
        print("* decision changed by \"decisions\" in config.json")
    return 0


def _rules_markdown(R) -> int:
    """docs/RULES.md: generated, so it cannot drift from the rules (a test compares them)."""
    def cell(x):
        return " ".join(str(x).split()).replace("|", "\\|")

    def example(r):
        ex = min((e for e in r.block if isinstance(e, str) and "\n" not in e), key=len, default=None)
        return f"`{ex.replace(HOME, '~').replace('|', chr(92) + '|')}`" if ex else "(a file tool call)"
    groups = [("Work with no config", [r for r in R.RULES if r.id not in R.NEEDS_CONFIG and not r.local]),
              ("Need a config entry", [r for r in R.RULES if r.id in R.NEEDS_CONFIG and not r.local])]
    n = sum(len(g) for _, g in groups)
    examples = sum(len(r.block) + len(r.allow) for _, g in groups for r in g)
    print(f"# Rules\n\nGenerated by `cc-guard rules --md` from `rules.py` (version {__version__}): {n} rules, {examples} "
          "examples. `deny` blocks the call, `ask` asks the human (and blocks when nobody is there), `warn` lets it run "
          "and tells the model why it is risky. Change any of them under `decisions` in the config.\n")
    for title, rules in groups:
        keyed = title.startswith("Need")
        print(f"## {title}\n")
        head = "| Rule | Decision | What it stops | Example it blocks |" + (" Config key |" if keyed else "")
        print(head + "\n|" + "---|" * head.count("|", 1))
        for r in rules:
            row = f"| `{r.id}` | {r.decision} | {cell(r.why)} | {example(r)} |"
            print(row + (f" `{R.NEEDS_CONFIG[r.id]}` |" if keyed else ""))
        print()
    return 0


def cmd_explain(argv) -> int:
    import rules as R
    r = next((x for x in R.RULES if argv and x.id == argv[0]), None)
    if r is None:
        print("usage: cc-guard explain <rule-id>   (ids: cc-guard rules)", file=sys.stderr)
        return 2
    off, over = _effective(read_config()[0])
    state = "OFF" if r.id in off else over.get(r.id, r.decision)
    print(f"{r.id}: {state}" + (f" (built-in: {r.decision})" if state != r.decision else "") + f"   tools: {', '.join(r.tools)}")
    print(f"why:    {r.why}\nfix:    {r.fix}\nsource: {r.source}")
    if r.id in R.NEEDS_CONFIG:
        print(f"needs:  {R.NEEDS_CONFIG[r.id]} (silent until the config names something)")
    if r.local:
        print(f"from:   rules.d/{r.local}")
    show = lambda e: e if isinstance(e, str) else json.dumps(e)       # noqa: E731
    print("blocks, for example:")
    for e in r.block[:5]:
        print("   ", show(e).replace("\n", " ⏎ ")[:150])
    print("lets through, for example:")
    for e in r.allow[:5]:
        print("   ", show(e).replace("\n", " ⏎ ")[:150])
    print(f"turn it off: add {r.id!r} to ~/.config/cc-guard/disabled-rules, or change it: \"decisions\": {{\"{r.id}\": \"warn\"}}")
    return 0


def cmd_status(days=1) -> int:
    import calendar
    since = time.time() - days * 86400
    counts, errors = {}, 0
    try:
        with open(os.path.join(STATE_DIR, "decisions.jsonl")) as f:
            for ln in f:
                try:
                    d = json.loads(ln)
                    t = calendar.timegm(time.strptime(d["ts"], "%Y-%m-%dT%H:%M:%SZ"))
                except Exception:
                    continue
                if t < since:
                    continue
                for rid in d.get("rules", []):
                    key = (rid, d.get("decision"), "attended" if d.get("attended") else "unattended")
                    counts[key] = counts.get(key, 0) + 1
    except OSError:
        pass
    try:
        with open(os.path.join(STATE_DIR, "errors.log")) as f:
            for ln in f:
                try:
                    t = calendar.timegm(time.strptime(ln[:20], "%Y-%m-%dT%H:%M:%SZ"))
                except Exception:
                    continue
                if t >= since and not ln[21:].startswith(("config.json: ", "rules.d/")):
                    errors += 1
    except OSError:
        pass
    import rules as R
    conf, problems = read_config()
    off, over = _effective(conf)
    ids = {r.id for r in R.RULES}
    problems = list(problems) + [f"decisions: no rule named {k!r}" for k in (conf.get("decisions") or {}) if k not in ids] \
        + [f"disabled-rules: no rule named {k!r}" for k in sorted(disabled_rules() - ids)]
    print(f"cc-guard {__version__}, last {days} day(s): {'OFF (kill switch present)' if os.path.exists(os.path.join(CONF_DIR, 'off')) else 'on'}; "
          f"{len(R.RULES)} rules ({len(off & ids)} off, {len(over)} changed); hook errors (failed open): {errors}")
    for (rid, dec, who), n in sorted(counts.items(), key=lambda kv: -kv[1]):
        print(f"  {n:5}  {dec:5} {who:10} {rid}")
    for name, err, rule_ids in R.LOCAL_RULES:
        print(f"  rules.d/{name}: " + (f"NOT LOADED: {err}" if err else f"{len(rule_ids)} rule(s): {', '.join(rule_ids)}"))
    for p in problems:
        print(f"  config.json: {p}")
    return 1 if errors or problems or any(err for _, err, _ in R.LOCAL_RULES) else 0


def cmd_replay(days=3, limit=12) -> int:
    """Run the Bash commands of recent transcripts through the rules (no execution): a false-positive sensor."""
    root = os.path.join(HOME, ".claude", "projects")
    since = time.time() - days * 86400
    per_rule, total = {}, 0
    conf = load_config()
    for dirpath, _dirs, files in os.walk(root):
        if "/memory" in dirpath:
            continue
        for fn in files:
            if not fn.endswith(".jsonl"):
                continue
            p = os.path.join(dirpath, fn)
            try:
                if os.path.getmtime(p) < since:
                    continue
                f = open(p, errors="replace")
            except OSError:
                continue
            with f:
                for ln in f:
                    if '"tool_use"' not in ln or '"Bash"' not in ln:
                        continue
                    try:
                        d = json.loads(ln)
                    except Exception:
                        continue
                    for b in (d.get("message") or {}).get("content") or []:
                        if not isinstance(b, dict) or b.get("type") != "tool_use" or b.get("name") != "Bash":
                            continue
                        command = (b.get("input") or {}).get("command") or ""
                        total += 1
                        ctx = Ctx(tool="Bash", tool_input={"command": command}, cwd=d.get("cwd") or HOME,
                                  attended=True, probe=False)     # no probes: the machine has moved on since
                        ctx._config = conf
                        try:
                            hits = evaluate(ctx, disabled=set())
                        except Exception as e:
                            per_rule.setdefault("PARSER-ERROR", []).append(f"{e!r}: {command[:120]}")
                            continue
                        for h in hits:
                            what = " ".join(h.cmd.argv[:7]) if h.cmd is not None else ""
                            per_rule.setdefault(h.rule.id, []).append(f"[{what}] {h.detail} :: {command}")
    print(f"replayed {total} Bash commands from the last {days} day(s) of transcripts")
    for rid, cmds in sorted(per_rule.items(), key=lambda kv: -len(kv[1])):
        print(f"\n== {rid}: {len(cmds)} hit(s)")
        for c in cmds[:limit]:
            print("   ", c.replace("\n", " ⏎ ")[:220])
    return 0


def main(argv=None) -> int:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] == "hook":
        return main_hook(sys.stdin.read())
    if argv[0] == "test":
        return run_tests(verbose="-v" in argv)
    if argv[0] == "check":
        return cmd_check(argv[1:])
    if argv[0] == "rules":
        return cmd_rules(argv[1:])
    if argv[0] == "explain":
        return cmd_explain(argv[1:])
    if argv[0] in ("version", "--version"):
        print(f"cc-guard {__version__}")
        return 0
    if argv[0] == "status":
        return cmd_status(int(argv[2]) if argv[1:2] == ["--days"] else 1)
    if argv[0] == "replay":
        return cmd_replay(int(argv[2]) if argv[1:2] == ["--days"] else 3)
    if argv[0] == "nudge":
        import nudge
        return nudge.main(sys.stdin.read())
    print("usage: cc-guard hook|test [-v]|check [--unattended] [--tool T] -- <cmd>|rules [--md]|explain <rule>|"
          "status [--days N]|replay [--days N]|version|nudge", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
