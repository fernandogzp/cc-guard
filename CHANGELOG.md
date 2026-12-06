# Changelog

## 1.1.0

A fresh install now protects without any config, and the engine was reviewed twice by an adversarial reviewer.

### Added

- Rules that need no config: `rm-empty-var`, `git-discard-work` (looks at the work tree first; silent when there is
  nothing to lose), `force-push`, `push-default-branch`, `delete-git-dir`, `disk-overwrite`, `recursive-perms`,
  `system-power`, `crontab-remove`, `kill-by-name`, `sql-destroy`, `infra-destroy`, `unreviewed-apply`,
  `publish-package`, `print-secret-env`.
- Built-in protected paths (`/`, system directories, the home directory, `~/.config`, `~/.ssh`, shell startup
  files, SSH private keys) and secret file names (`.env`, `*.env`, `id_rsa`…). Config: `protect_defaults`,
  `secret_names`.
- Rules from the author's machine, generalized: `search-sweeps-secrets`, `mv-drops-exec-bit`,
  `playwright-install-gc`, `live-db-rw` (config `live_databases`), `backup-before-edit` (config `backup_globs`).
- `decisions` in the config: change any rule to `deny`, `ask`, `warn` or `off`.
- Rules of your own in `~/.config/cc-guard/rules.d/*.py`, loaded after the built-in ones and never touched by updates.
- `cc-guard explain <rule>`, `cc-guard rules --md` (generates `docs/RULES.md`), `cc-guard version`.
- Plugin skills: `/cc-guard:setup`, `/cc-guard:status`, `/cc-guard:add-rule`.
- The parser reads heredoc bodies fed to a command (`psql <<SQL`), brace expansion, `for` variables,
  `export`/`local` assignments, `bash -euo pipefail -c`, bundled `sudo -iu`, `flock -c`, `function f { }`, text
  piped into a shell, `$PWD`, `~user`.

### Fixed

- `guard-switch` asked on harmless commands that merely mention `/` or `~` (`df -h /`, `du -sh ~`).
- `docker-run-rm` denied `docker run -e A=1 --rm img`: it stopped reading options at the first value.
- A rule that raised threw away every other rule's verdict; each rule is now isolated.
- On macOS (no `/proc`) a probe raised and the hook failed open for the whole call.
- `$((1<<n))` was read as a heredoc and swallowed the lines after it.
- The tokenizer was quadratic on long unquoted words.
- `apt upgrade` asked about tailscale on machines without tailscale.
- The Grep tool could search a credentials directory that `grep -r` in Bash could not.
- Protected paths: globs against globs (`rm ~/notes/log/*.md`), replacement by `cp`/`mv`/`tee`/`dd`, `xargs rm`.

### Known gaps

Found by the reviews and not fixed in this version:

- `job-gate` does not see a test runner started through `uv run` or `python -m`.
- `secret-in-argv` knows the long flags (`--token`, `--password`…) but not `mysql -pSECRET`, `curl -u user:pw` or a
  password inside a connection URL.
- `bash-x-secrets` misses `bash -xc '...'`.
- Two heredocs with the same delimiter, one of them inside `$(...)`, can be read by the wrong command.
- Paths inside `docker exec` and `kubectl exec` are judged as if they were on this machine.

### Changed

- Hooks run through `hook.py` with a 20-second timeout.
- `playwright-install-gc` is a warning in this edition.
- A session without `CLAUDE_CODE_SESSION_ATTENDED` (older Claude Code) is judged by its entrypoint.

## 1.0.0

First public version: 36 rules, the parser, `cc-task`, the nudge, and the Claude Code plugin manifest.
