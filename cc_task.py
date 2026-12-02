#!/usr/bin/env python3
"""cc-task: a contract and a progress file for interactive Claude Code work.

Compaction is a summary; summaries keep the plot and drop the details ("we chose snake_case"). So the task lives in
files, and the session is bound to it:

  ~/.local/share/cc-task/tasks/<slug>/CONTRACT.md   goal, done_when, verify commands (the sensor), scope, never
  ~/.local/share/cc-task/tasks/<slug>/PROGRESS.md   current, done, decisions, dead ends, blocked, last verify
  ~/.local/share/cc-task/tasks/<slug>/verify.log    every verify run, appended (the receipt points here)

  cc-task start <slug> --goal "..." --done-when "..." --verify "<cmd>" [--verify ...] [--root DIR]
                [--scope GLOB ...] [--never GLOB ...]
  cc-task bind <slug> | unbind | show [slug] | list
  cc-task note current|done|decision|dead-end|blocked "<text>"
  cc-task verify [slug]       run every verify command; exit 0 only if ALL are green
  cc-task close [slug] [--abandon "reason"]   a green verify is required
  cc-task inject              SessionStart hook (compact/resume): puts the bound contract + progress back

The session id comes from $CLAUDE_CODE_SESSION_ID (Claude Code sets it for every Bash call). cc-guard reads the
bound contract: `never` globs deny Edit/Write, edits outside `scope` get a warning.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time

HOME = os.path.expanduser("~")
TASKS = os.environ.get("CC_TASK_DIR", os.path.join(HOME, ".local", "share", "cc-task", "tasks"))
STATE = os.environ.get("CC_TASK_STATE", os.path.join(HOME, ".local", "state", "cc-task"))
BINDINGS = os.path.join(STATE, "bindings.json")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}$")
SECTIONS = ["Current", "Done", "Decisions", "Dead ends", "Blocked", "Last verify"]
NOTE_KINDS = {"current": "Current", "done": "Done", "decision": "Decisions", "dead-end": "Dead ends",
              "blocked": "Blocked"}
INJECT_CAP = 9000


def now():
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())


def die(msg, code=2):
    print(f"cc-task: {msg}", file=sys.stderr)
    sys.exit(code)


# ------------------------------------------------------------------------------------------------------- storage

def task_dir(slug):
    if not SLUG_RE.match(slug or ""):
        die(f"bad slug {slug!r}: lowercase letters, digits, . _ -; 2-63 chars")
    return os.path.join(TASKS, slug)


def write_atomic(path, text):
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def load_bindings():
    try:
        with open(BINDINGS) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def save_bindings(d):
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    write_atomic(BINDINGS, json.dumps(d, indent=1, sort_keys=True))


def session_id():
    return os.environ.get("CLAUDE_CODE_SESSION_ID", "")


def parse_contract(text):
    """CONTRACT.md -> dict. `key: value` lines; `verify:` / `scope:` / `never:` take `- item` lines."""
    out = {"verify": [], "scope": [], "never": []}
    cur = None
    for line in text.splitlines():
        if line.startswith("# Contract:"):
            out["slug"] = line.split(":", 1)[1].strip()
            continue
        m = re.match(r"^([a-z_]+):\s*(.*)$", line)
        if m:
            k, v = m.group(1), m.group(2).strip()
            if k in ("verify", "scope", "never"):
                cur = k
                if v:
                    out[k].append(v)
            else:
                cur = None
                out[k] = v
            continue
        m = re.match(r"^\s*-\s+(.*)$", line)
        if m and cur:
            out[cur].append(m.group(1).rstrip())
            continue
    return out


def render_contract(c):
    lines = [f"# Contract: {c['slug']}", "",
             "<!-- Written by cc-task. The verify commands are the sensor: `cc-task verify` must be green before the work "
             "is called done. Change the contract with the human, not around it. -->", "",
             f"goal: {c['goal']}", f"done_when: {c['done_when']}", f"root: {c['root']}"]
    for k in ("verify", "scope", "never"):
        lines.append(f"{k}:")
        lines += [f"- {x}" for x in c.get(k) or []]
    lines += ["", f"created: {c.get('created') or now()} by session {c.get('created_by') or session_id() or '?'}", ""]
    return "\n".join(lines)


def read_contract(slug):
    p = os.path.join(task_dir(slug), "CONTRACT.md")
    try:
        with open(p) as f:
            c = parse_contract(f.read())
    except OSError:
        return None
    c.setdefault("slug", slug)
    return c


def read_progress(slug):
    try:
        with open(os.path.join(task_dir(slug), "PROGRESS.md")) as f:
            return f.read()
    except OSError:
        return ""


def progress_sections(text):
    secs = {s: [] for s in SECTIONS}
    cur = None
    for line in text.splitlines():
        m = re.match(r"^## (.+)$", line)
        if m and m.group(1).strip() in secs:
            cur = m.group(1).strip()
            continue
        if cur and not line.startswith("# Progress"):
            secs[cur].append(line)
    return {k: "\n".join(v).strip() for k, v in secs.items()}


def render_progress(slug, secs):
    out = [f"# Progress: {slug}", "",
           "<!-- If it is not in this file, it did not happen: the next session inherits the work, not a memory of a "
           "chat about it. Update with `cc-task note ...`. -->", ""]
    for s in SECTIONS:
        out += [f"## {s}", secs.get(s, "").strip() or "(none)", ""]
    return "\n".join(out)


def update_progress(slug, section, text, replace=False):
    secs = progress_sections(read_progress(slug))
    body = "" if secs.get(section, "") == "(none)" else secs.get(section, "")
    entry = text if section in ("Current", "Last verify") else f"- {now()} {text}"
    secs[section] = entry if (replace or section in ("Current", "Last verify")) else (body + "\n" + entry).strip()
    write_atomic(os.path.join(task_dir(slug), "PROGRESS.md"), render_progress(slug, secs))


def bound_slug(sid=None):
    sid = sid if sid is not None else session_id()
    return load_bindings().get(sid, {}).get("slug") if sid else None


def contract_for_session(sid):
    """cc-guard's entry point: the contract bound to this session, or None."""
    slug = bound_slug(sid)
    if not slug:
        return None
    c = read_contract(slug)
    if c and not c.get("closed"):
        return c
    return None


# ------------------------------------------------------------------------------------------------------- verify

def guard_refusal(cmd, root):
    """A verify command must pass the same walls a Bash call would (judged as unattended: ask = no)."""
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import cc_guard
        hits = cc_guard.evaluate(cc_guard.Ctx(tool="Bash", tool_input={"command": cmd}, cwd=root, attended=False))
        decision, message = cc_guard.verdict(hits, False)
        return message if decision in ("deny", "ask") else None
    except BaseException as e:                      # the guard itself broke: refuse rather than run unguarded
        return f"cc-guard could not judge this command ({e!r})"


def run_verify(c, timeout_s=900):
    """-> (all_green, results). Each command runs in the contract root with bash -c, after passing cc-guard."""
    results = []
    for cmd in c.get("verify") or []:
        refusal = guard_refusal(cmd, c.get("root") or HOME)
        if refusal:
            results.append({"cmd": cmd, "code": 126, "secs": 0.0, "tail": "REFUSED by cc-guard:\n" + refusal})
            continue
        t0 = time.time()
        try:
            r = subprocess.run(["bash", "-c", cmd], cwd=c.get("root") or HOME, capture_output=True, text=True,
                               timeout=timeout_s)
            code, out = r.returncode, (r.stdout + r.stderr)
        except subprocess.TimeoutExpired as e:
            code, out = 124, f"TIMEOUT after {timeout_s}s\n{(e.stdout or '')}"
        except OSError as e:
            code, out = 127, str(e)
        results.append({"cmd": cmd, "code": code, "secs": round(time.time() - t0, 1),
                        "tail": "\n".join(str(out).splitlines()[-25:])})
    return bool(results) and all(r["code"] == 0 for r in results), results


def record_verify(slug, green, results, label="verify"):
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    with open(os.path.join(task_dir(slug), "verify.log"), "a") as f:
        f.write(f"\n=== {stamp} {label} {'GREEN' if green else 'RED'}\n")
        for r in results:
            f.write(f"--- exit {r['code']} ({r['secs']}s): {r['cmd']}\n{r['tail']}\n")
    passed = sum(1 for r in results if r["code"] == 0)
    reds = [r["cmd"] for r in results if r["code"] != 0]
    line = f"{now()} {label} {'GREEN' if green else 'RED'}: {passed}/{len(results)} green" + \
           (f"; red: {'; '.join(reds)}" if reds else "") + f" (verify.log @ {stamp})"
    update_progress(slug, "Last verify", line)
    return stamp


# --------------------------------------------------------------------------------------------------- commands

def cmd_start(a):
    slug = a.slug
    d = task_dir(slug)
    if os.path.exists(os.path.join(d, "CONTRACT.md")):
        die(f"{slug} exists; bind to it with: cc-task bind {slug}")
    if not a.verify:
        die("a contract needs at least one --verify command: if you cannot write how a program checks 'done', "
            "the agent cannot finish, it can only stop")
    root = os.path.abspath(os.path.expanduser(a.root or os.getcwd()))
    c = {"slug": slug, "goal": a.goal, "done_when": a.done_when, "root": root,
         "verify": a.verify, "scope": a.scope or [], "never": a.never or [], "created": now(),
         "created_by": session_id() or "?"}
    os.makedirs(d, exist_ok=True)
    write_atomic(os.path.join(d, "CONTRACT.md"), render_contract(c))
    write_atomic(os.path.join(d, "PROGRESS.md"), render_progress(slug, {"Current": "starting"}))
    green, results = run_verify(c)
    record_verify(slug, green, results, label="baseline")
    _bind(slug)
    print(f"cc-task: {slug} started in {root}, bound to this session ({session_id()[:8] or 'no session id'})")
    if green:
        print("cc-task: WARNING — every verify command is ALREADY GREEN before any work. Evidence that cannot come back "
              "red is not evidence: add a check that fails today (a test for the missing behaviour).")
    else:
        print(f"cc-task: baseline RED as expected ({sum(1 for r in results if r['code'] != 0)}/{len(results)} red) — "
              "the work is done when `cc-task verify` turns them green")
    return 0


def _bind(slug):
    sid = session_id()
    if not sid:
        die("no $CLAUDE_CODE_SESSION_ID: run this from inside a Claude Code session")
    b = load_bindings()
    b[sid] = {"slug": slug, "at": now()}
    save_bindings(b)


def cmd_bind(a):
    if not read_contract(a.slug):
        die(f"no task {a.slug} (cc-task list)")
    _bind(a.slug)
    print(f"cc-task: this session is bound to {a.slug}")
    return 0


def cmd_unbind(_a):
    b = load_bindings()
    gone = b.pop(session_id(), None)
    save_bindings(b)
    print(f"cc-task: unbound{' from ' + gone['slug'] if gone else ' (was not bound)'}")
    return 0


def _slug_or_bound(a):
    slug = getattr(a, "slug", None) or bound_slug()
    if not slug:
        die("no slug given and this session is not bound (cc-task bind <slug>)")
    return slug


def cmd_show(a):
    slug = _slug_or_bound(a)
    c = read_contract(slug)
    if not c:
        die(f"no task {slug}")
    with open(os.path.join(task_dir(slug), "CONTRACT.md")) as f:
        print(f.read().rstrip())
    print()
    print(read_progress(slug).rstrip())
    return 0


def cmd_list(_a):
    try:
        names = sorted(os.listdir(TASKS))
    except OSError:
        names = []
    mine = bound_slug()
    for n in names:
        c = read_contract(n) if SLUG_RE.match(n) else None
        if not c:
            continue
        last = progress_sections(read_progress(n)).get("Last verify", "")
        state = "closed" if c.get("closed") else ("GREEN" if " GREEN" in last else "RED" if " RED" in last else "?")
        print(f"{'*' if n == mine else ' '} {n:40} {state:6} {c.get('goal', '')[:90]}")
    return 0


def cmd_note(a):
    slug = _slug_or_bound(a)
    if a.kind not in NOTE_KINDS:
        die(f"kind must be one of {', '.join(NOTE_KINDS)}")
    update_progress(slug, NOTE_KINDS[a.kind], " ".join(a.text).strip())
    print(f"cc-task: {slug} {a.kind} noted")
    return 0


def cmd_verify(a):
    slug = _slug_or_bound(a)
    c = read_contract(slug)
    if not c:
        die(f"no task {slug}")
    green, results = run_verify(c)
    stamp = record_verify(slug, green, results)
    for r in results:
        print(f"{'GREEN' if r['code'] == 0 else 'RED  '} exit {r['code']:3} {r['secs']:7}s  {r['cmd']}")
        if r["code"] != 0:
            print("      " + r["tail"].replace("\n", "\n      ")[-1500:])
    print(f"cc-task: {slug} verify {'GREEN' if green else 'RED'} (verify.log @ {stamp})")
    return 0 if green else 1


def cmd_close(a):
    slug = _slug_or_bound(a)
    c = read_contract(slug)
    if not c:
        die(f"no task {slug}")
    if a.abandon:
        update_progress(slug, "Done", f"ABANDONED: {a.abandon}")
        _mark_closed(slug, c, f"abandoned: {a.abandon}")
        print(f"cc-task: {slug} closed as abandoned")
        return 0
    green, results = run_verify(c)
    stamp = record_verify(slug, green, results, label="close")
    if not green:
        print(f"cc-task: {slug} NOT closed: verify is RED (see `cc-task verify`). 'Done' is the sensor's word, not ours.")
        return 1
    receipt = f"cc-task:{slug}:verify-{stamp}"
    update_progress(slug, "Done", f"CLOSED with a green verify (receipt {receipt})")
    _mark_closed(slug, c, receipt)
    print(f"cc-task: {slug} closed; receipt {receipt}")
    return 0


def _mark_closed(slug, c, why):
    c["closed"] = f"{now()} {why}"
    text = render_contract(c).rstrip("\n") + f"\nclosed: {c['closed']}\n"
    write_atomic(os.path.join(task_dir(slug), "CONTRACT.md"), text)
    b = load_bindings()
    for sid in [s for s, v in b.items() if v.get("slug") == slug]:
        b.pop(sid)
    save_bindings(b)


def cmd_inject(stdin_text):
    """SessionStart hook. Never fails the session: any error -> no output."""
    try:
        data = json.loads(stdin_text or "{}")
        sid = str(data.get("session_id") or "")
        slug = bound_slug(sid)
        if not slug:
            return 0
        c = read_contract(slug)
        if not c or c.get("closed"):
            return 0
        with open(os.path.join(task_dir(slug), "CONTRACT.md")) as f:
            contract = f.read().strip()
        progress = read_progress(slug).strip()
        if len(progress) > INJECT_CAP:
            progress = "…(older progress cut; full file: " + os.path.join(task_dir(slug), "PROGRESS.md") + ")\n" + \
                progress[-INJECT_CAP:]
        msg = (f"This session is bound to cc-task `{slug}` ({data.get('source', 'start')}). The contract and progress "
               f"below are the source of truth — the conversation summary is not. Keep PROGRESS.md current with "
               f"`cc-task note current|done|decision|dead-end|blocked \"...\"`; the work is done only when "
               f"`cc-task verify` is green, then `cc-task close`.\n\n{contract}\n\n{progress}")
        sys.stdout.write(json.dumps({"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": msg}}))
    except Exception:
        return 0
    return 0


def main(argv=None):
    import argparse
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["inject"]:
        return cmd_inject(sys.stdin.read())
    ap = argparse.ArgumentParser(prog="cc-task", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("start")
    s.add_argument("slug")
    s.add_argument("--goal", required=True)
    s.add_argument("--done-when", required=True)
    s.add_argument("--verify", action="append", default=[])
    s.add_argument("--root")
    s.add_argument("--scope", action="append")
    s.add_argument("--never", action="append")
    for name in ("bind",):
        p = sub.add_parser(name)
        p.add_argument("slug")
    sub.add_parser("unbind")
    sub.add_parser("list")
    for name in ("show", "verify"):
        p = sub.add_parser(name)
        p.add_argument("slug", nargs="?")
    n = sub.add_parser("note")
    n.add_argument("kind")
    n.add_argument("text", nargs="+")
    c = sub.add_parser("close")
    c.add_argument("slug", nargs="?")
    c.add_argument("--abandon")
    a = ap.parse_args(argv)
    return {"start": cmd_start, "bind": cmd_bind, "unbind": cmd_unbind, "show": cmd_show, "list": cmd_list,
            "note": cmd_note, "verify": cmd_verify, "close": cmd_close}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
