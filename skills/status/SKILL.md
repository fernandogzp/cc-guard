---
name: status
description: Show what cc-guard did and how it is set up: decisions by rule, hook errors, config problems, the rule list, or why one rule exists. Use when the user asks what cc-guard blocked, why a command was denied, or whether the guard is working.
argument-hint: "[rule-id]"
---

cc-guard is a PreToolUse hook: it judged the tool calls of this session before they ran. Its command line lives in
the plugin directory. Run the one that answers the question and show the output as it came out:

- What it did lately, and whether it is healthy (hook errors, config problems, rules of the user's own):
  `python3 -I -S "${CLAUDE_PLUGIN_ROOT}/cc_guard.py" status --days 7`
- Every rule, with its decision (a `*` marks one the user changed in the config):
  `python3 -I -S "${CLAUDE_PLUGIN_ROOT}/cc_guard.py" rules`
- One rule: why it exists, what to do instead, examples it blocks and lets through, how to turn it off.
  If the user named a rule (`$ARGUMENTS`), explain that one:
  `python3 -I -S "${CLAUDE_PLUGIN_ROOT}/cc_guard.py" explain <rule-id>`
- What it would say about a command, without running the command:
  `python3 -I -S "${CLAUDE_PLUGIN_ROOT}/cc_guard.py" check -- '<command>'`

Report what the output says. Do not turn a rule off, edit `~/.config/cc-guard/`, or rephrase a denied command to get
it past the rule: those are the user's decisions. If a denial looks wrong, say which rule it was and show
`explain <rule-id>` so the user can decide.
