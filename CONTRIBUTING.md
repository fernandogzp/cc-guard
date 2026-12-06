# Contributing

The most useful contribution is a rule: a mistake you watched an agent make, turned into a check.

## A new rule, or a fix to one

1. Open an issue first if the rule is opinionated (it would stop something many people do on purpose). For a plain
   bug in a rule — it blocks something harmless, or misses an ordinary spelling of what it is for — a pull request
   with the failing example is enough.
2. Add or change the rule in `rules.py`. A rule states `why` (the failure that paid for it), `fix` (what to do
   instead; the model reads it) and `source`. Be exact about the source: write "happened to us" only for something
   that happened to you, and "general" otherwise.
3. Every rule needs `block` examples that must hit it and `allow` examples that must not. The `allow` list is where
   the work is: near misses, the same words inside a commit message or an `echo`, the safe form of the command.
   A false positive in a default rule costs more than a missed case, because people turn the whole guard off.
4. Rules that work with no config go under "defaults"; rules about one machine's paths or services read
   `ctx.config()` and stay silent without it.
5. Run both, and regenerate the table:

   ```
   python3 -I -S cc_guard.py test
   python3 -m unittest -q test_cc_guard
   python3 -I -S cc_guard.py rules --md > docs/RULES.md
   ```

6. If you have Claude Code transcripts, `python3 cc_guard.py replay --days 7` runs their Bash commands through
   the rules without executing anything. Say in the pull request how many commands it replayed and how often your
   rule fired.

## The parser and the engine

`cc_guard.py` turns a Bash command into simple commands (quotes, heredocs, `$(…)`, `bash -c`, wrappers such as
`sudo` and `env`, `cd`, loops, braces) before any rule sees it. A parser fix needs a test in `test_cc_guard.py`
(`Parser`, `Parser11`) and must keep every rule example green.

Two things the engine must never do: answer "allow" (it must not widen what the session's permissions allow), and
let its own failure block a session (it fails open, and says so in `errors.log` and `cc-guard status`).

## What will not be merged

- Rules that need the network, or that run the command to see what it does.
- Dependencies: the tool is one Python standard library away from running anywhere.
- Rules whose `source` cannot be stated.

Python 3.9 or later, standard library only. Tests run on Linux and macOS in CI.
