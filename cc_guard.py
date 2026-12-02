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

import calendar
import fnmatch
import hashlib
import json
import os
import re
import sys
import time
import traceback

HOME = os.path.expanduser("~")
STATE_DIR = os.environ.get("CC_GUARD_STATE", os.path.join(HOME, ".local", "state", "cc-guard"))
CONF_DIR = os.environ.get("CC_GUARD_CONF", os.path.join(HOME, ".config", "cc-guard"))
SEVERITY = {"warn": 1, "ask": 2, "deny": 3}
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
               "sandbox_wrappers": list, "exec_tools": list, "lesson_files": list, "protect_transcripts": bool}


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
SHELL_FED = re.compile(r"(?:^|[\s;&|(/])(?:bash|sh|zsh|dash)(?:\s+-[A-Za-z]+)*\s*<<-?\s*['\"]?[A-Za-z_][A-Za-z0-9_]*['\"]?$")


def strip_heredocs(s: str) -> str:
    """Drop heredoc bodies (data, not commands) — except a body fed to a shell (`bash <<EOF`), which is code."""
    out, pending = [], []
    for line in s.split("\n"):
        if pending:
            delim, dash, keep = pending[0]
            if (line.lstrip("\t") if dash else line).rstrip() == delim:
                pending.pop(0)
                if keep:
                    out.append("")
            elif keep:
                out.append(line)
            continue
        out.append(line)
        for m in re.finditer(r"<<(-?)\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2", line):
            # `<<<` (here-string) never matches: the char after `<<` would be `<`
            if m.start() > 0 and line[m.start() - 1] == "<":
                continue
            pending.append((m.group(3), m.group(1) == "-", bool(SHELL_FED.search(line[:m.end()]))))
    return "\n".join(out)


def _match_paren(s: str, i: int) -> int:
    """s[i] == '(' -> index of its matching ')' (quote-aware), or len(s)."""
    depth, j, n = 0, i, len(s)
    while j < n:
        c = s[j]
        if c == "\\":
            j += 2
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
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return n


REDIR_OPS = ("&>>", "&>", ">>", ">|", ">&", "<&", "<<<", "<<-", "<<", "<>", ">", "<")
CTRL_OPS = ("&&", "||", "|&", ";;", ";", "|", "&", "(", ")")


def tokenize(s: str):
    """-> (tokens, subs). tokens: ('w', text) | ('op', op) | ('redir', op). subs: inner command strings of
    $(..), `..`, <(..), >(..) — they run too, so the caller parses them as well."""
    toks, subs, cur = [], [], None
    i, n = 0, len(s)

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
            cur = (cur or []) + list(s[i + 1:k])
            i = k + 1
            continue
        if c == '"':
            j, buf = i + 1, []
            while j < n and s[j] != '"':
                if s[j] == "\\" and j + 1 < n:
                    buf.append(s[j + 1])
                    j += 2
                    continue
                if s.startswith("$(", j) and not s.startswith("$((", j):
                    k = _match_paren(s, j + 1)
                    subs.append(s[j + 2:k])
                    buf.append("$(...)")
                    j = k + 1
                    continue
                if s[j] == "`":
                    k = s.find("`", j + 1)
                    k = n if k < 0 else k
                    subs.append(s[j + 1:k])
                    buf.append("`...`")
                    j = k + 1
                    continue
                buf.append(s[j])
                j += 1
            cur = (cur or []) + buf
            i = j + 1
            continue
        if c == "$" and s.startswith("$((", i):
            k = _match_paren(s, i + 1)
            cur = (cur or []) + list("$((...))")
            i = k + 1
            continue
        if c == "$" and s.startswith("$(", i):
            k = _match_paren(s, i + 1)
            subs.append(s[i + 2:k])
            cur = (cur or []) + list("$(...)")
            i = k + 1
            continue
        if c == "`":
            k = s.find("`", i + 1)
            k = n if k < 0 else k
            subs.append(s[i + 1:k])
            cur = (cur or []) + list("`...`")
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
                if cur is not None and "".join(cur).isdigit():
                    cur = None                      # `2>` : the fd number belongs to the redirection
                else:
                    flush()
                toks.append(("redir", op))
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
        cur = (cur or []) + [c]
        i += 1
    flush()
    return toks, subs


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
        self.name = os.path.basename(argv[0]) if argv else ""

    @property
    def sudo(self):
        return "sudo" in self.wrappers

    @property
    def gated(self):
        return any(w in GATE_WRAPPERS for w in self.wrappers)

    @property
    def sandboxed(self):
        return any(w in SANDBOX_WRAPPERS for w in self.wrappers)

    @property
    def args(self):
        return self.argv[1:]

    def __repr__(self):
        return f"Cmd({self.argv!r}, cwd={self.cwd!r}, wrappers={self.wrappers!r}, redirs={self.redirs!r})"


KEYWORDS = {"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}", "time", "esac"}
ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def expand(word: str, vars_: dict) -> str:
    if word == "~" or word.startswith("~/"):
        word = HOME + word[1:]
    return VAR_RE.sub(lambda m: vars_.get(m.group(1) or m.group(2), m.group(0)), word)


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
        i += 1
    return i


def unwrap(words, cwd, vars_, depth):
    """Strip wrapper programs. -> (argv, cwd, wrappers, nested) ; nested = parsed commands of a `bash -c` string."""
    wrappers, nested = [], []
    i = 0
    while i < len(words):
        while i < len(words) and ASSIGN_RE.match(words[i]):
            i += 1
        if i >= len(words):
            break
        w0 = os.path.basename(words[i])
        if w0 == "sudo":
            wrappers.append("sudo")
            i = _take_opts(words, i + 1, with_value=("-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-T", "-U"))
            continue
        if w0 == "env":
            wrappers.append("env")
            j = i + 1
            while j < len(words):
                w = words[j]
                if w in ("-u", "--unset"):
                    j += 2
                elif w in ("-C", "--chdir"):
                    if j + 1 < len(words):
                        cwd = _abspath(expand(words[j + 1], vars_), cwd)
                    j += 2
                elif w in ("-S", "--split-string"):
                    # env -S 'cmd args' : the string is split into words that run
                    words = words[:j] + (words[j + 1].split() if j + 1 < len(words) else []) + words[j + 2:]
                elif w.startswith("-") and w != "-":
                    j += 1
                elif ASSIGN_RE.match(w):
                    j += 1
                else:
                    break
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
        if w0 in ("nohup", "setsid", "exec", "builtin", "unbuffer", "chronic"):
            wrappers.append(w0)
            i = _take_opts(words, i + 1)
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
            if j < len(words) and words[j - 1:j] == ["-c"]:
                break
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
            j = i + 1
            script = None
            while j < len(words) and words[j].startswith("-") and words[j] != "-":
                if "c" in words[j].lstrip("-") and not words[j].startswith("--"):
                    if j + 1 < len(words):
                        script = words[j + 1]
                    break
                j += 1
            if script is not None:
                nested = parse(script, cwd, dict(vars_), depth + 1)
                wrappers.append(w0 + " -c")
                return [], cwd, wrappers, nested
            break
        break
    return words[i:], cwd, wrappers, nested


def _abspath(p: str, cwd: str) -> str:
    if not p:
        return cwd
    if not os.path.isabs(p):
        p = os.path.join(cwd, p)
    return os.path.normpath(p)


def parse(command: str, cwd: str, vars_=None, depth=0):
    """Command string -> flat list of Cmd (including every substitution and every `bash -c` body)."""
    vars_ = {} if vars_ is None else vars_
    vars_.setdefault("HOME", HOME)
    if depth > 8:                                   # too deep to judge: an opaque command (rule opaque-command), not a pass
        return [Cmd(["__opaque__", "nesting deeper than 8 levels"], [], cwd, [], [])]
    toks, subs = tokenize(strip_heredocs(command))
    out = []
    seg_words, seg_redirs = [], []
    prev_cmd, pipe_pending = None, False

    def close(op):
        nonlocal seg_words, seg_redirs, cwd, prev_cmd, pipe_pending
        words = seg_words
        while words and words[0] in KEYWORDS:
            words = words[1:]
        redirs = seg_redirs
        seg_words, seg_redirs = [], []
        this = None
        if words and words[0] in ("for", "select", "case", "function"):
            words = []
        if words and all(ASSIGN_RE.match(w) for w in words):
            for w in words:
                k, v = w.split("=", 1)
                vars_[k] = expand(v, vars_)
            words = []
        words = [expand(w, vars_) for w in words]
        redirs = [(o, expand(t, vars_)) for o, t in redirs]
        if words and words[0] in ("cd", "pushd"):
            target = words[1] if len(words) > 1 else HOME
            if target != "-":
                cwd = _abspath(target, cwd)
            words = []
        if words or redirs:
            argv, c_cwd, wrappers, nested = unwrap(words, cwd, vars_, depth)
            out.extend(nested)
            if argv and os.path.basename(argv[0]) in ("bash", "sh", "zsh", "dash") and depth < 6:
                for op, t in redirs:                 # bash <<< "cmd": a here-string fed to a shell is code
                    if op == "<<<" and t:
                        out.extend(parse(t, c_cwd, dict(vars_), depth + 1))
            if argv or redirs:
                this = Cmd(argv, words, c_cwd, redirs, wrappers, prev_cmd if pipe_pending else None)
                if pipe_pending and prev_cmd is not None:
                    prev_cmd.piped_to = this
                out.append(this)
        prev_cmd = this
        pipe_pending = op in ("|", "|&")

    k = 0
    while k < len(toks):
        kind, val = toks[k]
        if kind == "w":
            seg_words.append(val)
        elif kind == "redir":
            target = toks[k + 1][1] if k + 1 < len(toks) and toks[k + 1][0] == "w" else ""
            if target:
                k += 1
            if val not in ("<<", "<<-"):
                seg_redirs.append((val, target))
        else:
            close(val)
        k += 1
    close(None)
    for sub in subs:
        for c in parse(sub, cwd, dict(vars_), depth + 1):
            c.captured = True                     # its stdout feeds a word, not the terminal
            out.append(c)
    return out


# ------------------------------------------------------------------------------------------------------------ paths

def forms(path: str):
    """The literal and the resolved spelling of a path (either may be what a rule names)."""
    p = os.path.normpath(path)
    try:
        r = os.path.realpath(p)
    except OSError:
        r = p
    return {p, r}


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
                    if glob_match(head, p):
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

class Ctx:
    """Everything a rule may consult besides the command. Probes are methods so tests can stub them."""

    def __init__(self, tool="Bash", tool_input=None, cwd=None, attended=True, session_id="", fixtures=None):
        self.tool = tool
        self.tool_input = tool_input or {}
        self.cwd = cwd or HOME
        self.attended = attended
        self.session_id = session_id
        self.fx = fixtures                      # test fixtures; None = probe the real machine
        self._running = None
        self._config = None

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
        import subprocess
        try:
            r = subprocess.run(["apt-mark", "showhold"], capture_output=True, text=True, timeout=3)
            return set(r.stdout.split())
        except Exception:
            return set()

    def running_paths(self) -> set:
        """Realpaths of files that appear in some running process's argv (scripts being executed)."""
        if self.fx is not None:
            return set(self.fx.get("running", []))
        if self._running is None:
            found = set()
            for pid in os.listdir("/proc"):
                if not pid.isdigit():
                    continue
                try:
                    with open(f"/proc/{pid}/cmdline", "rb") as f:
                        parts = f.read(8192).split(b"\0")
                except OSError:
                    continue
                for a in parts[:3]:
                    if a.startswith(b"/") or a.startswith(b"~"):
                        try:
                            found.add(os.path.realpath(os.path.expanduser(a.decode("utf-8", "replace"))))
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
            if not os.path.isdir(f"/proc/{n[:-5]}"):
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
            with open(path, "r", errors="replace") as f:
                return f.read(limit)
        except OSError:
            return ""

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
    def __init__(self, rule, detail="", cmd=None):
        self.rule = rule
        self.detail = detail
        self.cmd = cmd

    @property
    def decision(self):
        return self.rule.decision


def disabled_rules() -> set:
    try:
        with open(os.path.join(CONF_DIR, "disabled-rules")) as f:
            return {ln.strip() for ln in f if ln.strip() and not ln.startswith("#")}
    except OSError:
        return set()


def evaluate(ctx: Ctx, rules=None, disabled=None):
    """-> list of Hit for this tool call."""
    global _FX
    _FX = ctx.fx
    apply_config(ctx.config())
    if rules is None:
        import rules as R                                  # noqa: E402
        rules = R.RULES
    disabled = disabled_rules() if disabled is None else disabled
    hits = []
    if ctx.tool == "Bash":
        command = ctx.tool_input.get("command") or ""
        cmds = parse(command, ctx.cwd)
        for r in rules:
            if r.id in disabled or "Bash" not in r.tools:
                continue
            if r.whole:
                d = r.fn(cmds, ctx)
                if d:
                    hits.append(Hit(r, d if isinstance(d, str) else ""))
                continue
            for c in cmds:
                d = r.fn(c, ctx)
                if d:
                    hits.append(Hit(r, d if isinstance(d, str) else "", c))
                    break
    else:
        for r in rules:
            if r.id in disabled or ctx.tool not in r.tools:
                continue
            d = r.fn(None, ctx)
            if d:
                hits.append(Hit(r, d if isinstance(d, str) else ""))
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
        lines.append(f"cc-guard[{r.id}] {r.decision.upper()}: {r.why}{extra} -> {r.fix}  [source: {r.source}]")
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
    env = os.environ if env is None else env
    if env.get("CC_GUARD_ATTENDED") in ("0", "1"):
        return env["CC_GUARD_ATTENDED"] == "1"
    return env.get("CLAUDE_CODE_ENTRYPOINT") == "cli" and env.get("CLAUDE_CODE_SESSION_ATTENDED") == "1"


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
        with open(path, "a") as f:
            f.write(line.rstrip("\n") + "\n")
    except Exception:
        pass


def log_decision(ctx: Ctx, hits, decision):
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


def main_hook(stdin_text: str) -> int:
    if os.path.exists(os.path.join(CONF_DIR, "off")):
        return 0
    try:
        data = json.loads(stdin_text or "{}")
        tool, ti = data.get("tool_name", ""), data.get("tool_input") or {}
        cwd = data.get("cwd") or os.getcwd()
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
            log_decision(ctx, hits, decision)
            out = hook_output(decision, message)
            if out:
                sys.stdout.write(json.dumps(out))
        return 0
    except BaseException:                         # incl. SystemExit: exit 2 would BLOCK the tool call
        _append("errors.log", time.strftime("%Y-%m-%dT%H:%M:%SZ ", time.gmtime()) + traceback.format_exc()
                .replace("\n", " | "))
        return 0                                  # fail open, loudly in errors.log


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
                      session_id="test-session", fixtures=R.TEST_FIXTURES)
            got = [h.rule.id for h in evaluate(ctx, disabled=set())]
            ok = (r.id in got) == expect
            if not ok:
                failures.append(f"{r.id}: expected {'BLOCK' if expect else 'ALLOW'} for {ex!r}, rules hit: {got}")
            elif verbose:
                print(f"ok  {r.id:28} {'block' if expect else 'allow'}  {ex!r}"[:160])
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


def cmd_rules() -> int:
    import rules as R
    off = disabled_rules()
    for r in R.RULES:
        state = "OFF " if r.id in off else ""
        print(f"{state}{r.decision:5} {r.id:28} {','.join(r.tools):22} {r.why}"[:200])
    return 0


def cmd_status(days=1) -> int:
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
                if t >= since and not ln[21:].startswith("config.json: "):
                    errors += 1
    except OSError:
        pass
    print(f"cc-guard, last {days} day(s): {'OFF (kill switch present)' if os.path.exists(os.path.join(CONF_DIR, 'off')) else 'on'}; "
          f"hook errors (failed open): {errors}")
    for (rid, dec, who), n in sorted(counts.items(), key=lambda kv: -kv[1]):
        print(f"  {n:5}  {dec:5} {who:10} {rid}")
    problems = read_config()[1]
    for p in problems:
        print(f"  config.json: {p}")
    return 1 if errors or problems else 0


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
                                  attended=True)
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
        return cmd_rules()
    if argv[0] == "status":
        return cmd_status(int(argv[2]) if argv[1:2] == ["--days"] else 1)
    if argv[0] == "replay":
        return cmd_replay(int(argv[2]) if argv[1:2] == ["--days"] else 3)
    if argv[0] == "nudge":
        import nudge
        return nudge.main(sys.stdin.read())
    print("usage: cc-guard hook|test [-v]|check [--unattended] [--tool T] -- <cmd>|rules|status [--days N]|"
          "replay [--days N]|nudge", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
