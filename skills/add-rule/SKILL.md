---
name: add-rule
description: Turn a lesson into a cc-guard rule of the user's own in ~/.config/cc-guard/rules.d, with examples that must block and examples that must pass. Use when a mistake happened that a program could have caught, or when the user asks for a new rule.
argument-hint: "<what went wrong>"
---

A sentence in CLAUDE.md can be forgotten; a rule cannot. Write the rule only for something a program can check from
the tool call itself (the command, its arguments, the file path). If it needs judgment, it stays a sentence.

1. Pin down the mistake: the exact command or file write that should have been stopped, and two near misses that must
   still pass. Read two existing rules for the shape:
   `python3 -I -S "${CLAUDE_PLUGIN_ROOT}/cc_guard.py" explain pkill-pgrep-f` and
   `sed -n 1,40p "${CLAUDE_PLUGIN_ROOT}/rules.py"` (the rule interface is documented at the top of that file).
2. Write one file, `~/.config/cc-guard/rules.d/<name>.py`. The user's own rules live there so plugin updates never
   overwrite them:

   ```python
   from rules import rule, _flags, _positionals, path_of

   @rule("no-prod-deploy", "ask",                    # id, decision: deny | ask | warn
         "this deploys to production",                # why: the failure that paid for the rule
         "deploy to staging first: ./deploy.sh staging",   # fix: what to do instead (the model reads it)
         "ours: the 2026-03 deploy of an unreviewed branch",  # source
         block=["./deploy.sh prod", "cd infra && ./deploy.sh prod"],
         allow=["./deploy.sh staging", "echo ./deploy.sh prod"])
   def no_prod_deploy(cmd, ctx):
       return cmd.name == "deploy.sh" and "prod" in cmd.args
   ```

   `cmd` is one parsed simple command: `cmd.name`, `cmd.args`, `cmd.cwd`, `cmd.redirs`, `cmd.wrappers` (sudo, env,
   timeout…). Quotes, heredocs, `bash -c`, `$(…)`, loops and `cd` are already unpacked, which is why the `echo`
   example passes. Return `True` or a short detail string to fire.
3. cc-guard asks the user to confirm writes under `~/.config/cc-guard/` (rule `guard-switch`): expected.
4. Run every example, the new ones included: `python3 -I -S "${CLAUDE_PLUGIN_ROOT}/cc_guard.py" test`. It must end
   with `0 failure(s)`. A file that fails to load is skipped and named there and in `status`.
5. Try it on the original mistake: `python3 -I -S "${CLAUDE_PLUGIN_ROOT}/cc_guard.py" check -- '<the command>'`.

If the rule would help anyone, not only this machine, say so: it belongs upstream as a pull request to
https://github.com/fernandogzp/cc-guard (see CONTRIBUTING.md there).
