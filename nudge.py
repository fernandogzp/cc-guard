"""The learning edge: a PostToolUse hook on Write/Edit of the files where lessons get written as prose.

A lesson that stays a sentence ("never X", "always Y") is a request the next model can forget. So when a session
writes a rule-shaped sentence into CLAUDE.md, a memory note or a file you list under "lesson_files" in the config,
this hook tells it, once per file per session, to also make the rule a check (a cc-guard rule with a block and an
allow example), or to say why it cannot be one. It never blocks and never fails the call.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import sys

HOME = os.path.expanduser("~")
STATE = os.path.join(os.environ.get("CC_GUARD_STATE", os.path.join(HOME, ".local", "state", "cc-guard")), "nudged.json")
CONF = os.path.join(os.environ.get("CC_GUARD_CONF", os.path.join(HOME, ".config", "cc-guard")), "config.json")
WATCH = [os.path.join(HOME, "CLAUDE.md"), os.path.join(HOME, ".claude", "CLAUDE.md"),
         os.path.join(HOME, ".claude", "projects", "*", "memory", "*.md")]
RULEISH = re.compile(r"(⚠️|\bnever\b|\bnunca\b|\balways\b|\bsiempre\b|\bdo not\b|\bdon't\b|\bjamás\b|\bprohibido\b)",
                     re.IGNORECASE)


def _watched():
    out = list(WATCH)
    try:
        with open(CONF) as f:
            extra = json.load(f).get("lesson_files") or []
        for g in extra:
            if isinstance(g, str) and g:
                g = os.path.expanduser(g)
                out.append(g if os.path.isabs(g) else os.path.join(HOME, g))
    except Exception:
        pass
    return out


def _text(ti):
    if "content" in ti:
        return str(ti.get("content") or "")
    if "new_string" in ti:
        return str(ti.get("new_string") or "")
    if "edits" in ti and isinstance(ti["edits"], list):
        return "\n".join(str(e.get("new_string") or "") for e in ti["edits"] if isinstance(e, dict))
    return ""


def _sentence(text):
    for line in text.splitlines():
        if RULEISH.search(line) and "cc-guard" not in line:
            return line.strip()[:200]
    return None


def main(stdin_text: str) -> int:
    try:
        data = json.loads(stdin_text or "{}")
        ti = data.get("tool_input") or {}
        path = os.path.abspath(os.path.expanduser(str(ti.get("file_path") or "")))
        if not path or not any(fnmatch.fnmatchcase(path, w) for w in _watched()):
            return 0
        line = _sentence(_text(ti))
        if not line:
            return 0
        key = f"{data.get('session_id', '')}:{path}"
        try:
            with open(STATE) as f:
                seen = json.load(f)
        except (OSError, ValueError):
            seen = {}
        if key in seen:
            return 0
        seen[key] = 1
        if len(seen) > 2000:
            seen = dict(list(seen.items())[-1000:])
        os.makedirs(os.path.dirname(STATE), mode=0o700, exist_ok=True)
        tmp = STATE + f".{os.getpid()}"
        with open(tmp, "w") as f:
            json.dump(seen, f)
        os.replace(tmp, STATE)
        msg = (f"cc-guard learning edge: you just wrote a rule as prose («{line}»). A prompt is a request; a check is a "
               "fact. If a program could check it (a command shape, a path, a flag, a file state), make it a wall too: "
               "add a rule to rules.py in the cc-guard checkout with at least one `block` and one `allow` example, run "
               "`python3 cc_guard.py test` there, install with `./install.sh`, and name the rule id in your note. "
               "If it cannot be checked mechanically, say so in one line and leave it as prose.")
        sys.stdout.write(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": msg}}))
    except BaseException:
        return 0
    return 0
