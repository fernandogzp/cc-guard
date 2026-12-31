# Changelog

## 1.1.8

### Fixed

- A variable was read as its last assignment, even one that may not run: `D=~/.ssh; [ -d /tmp/x ] && D=/tmp/x; rm -rf "$D"`
  passed, and so did `X=rm; false && X=ls; $X -rf ~/.ssh`. When a variable gets a second value, the line is now also judged
  with each value it may still have after `&&`, `||`, a branch, a loop, a pipeline, `&` or `( )`, up to 8. These readings
  come after the others and within the same time, so a line with very many values or commands may not get all of them.
- What is still not looked at: two variables whose doubtful values only meet in one combination, values given by `read`,
  `unset`, `printf -v`, `eval`, `${X:=...}` or an array, an assignment skipped by `break`, and a `cd` that may not run.
- A false alarm this brings: a value that can no longer be there because its branch ends in `exit` or `return`, or because
  a function has replaced it, is judged too. `D=; case $1 in a) D=/tmp/a;; *) exit 1;; esac; rm -rf "$D"/*` is refused;
  `rm -rf "${D:?}"/*` passes.
- A function defined right after a `case` pattern or a backtick is seen.

## 1.1.7

### Fixed

- A loop over several values was judged once, with the values side by side, so `git -C $r reset --hard` read the second
  value as the git command and `cd $d` only went to the first. When the line has `cd`, `pushd` or `git`, it is now also
  judged once for each value, and once for each combination of nested loops, up to 16 of each.
- What is then not looked at: values and combinations past 16, a glob such as `for r in */`, and, on a long line or with
  slow repositories, the readings left once the time for them is spent. The first reading is always judged; further ones
  are always made while line length times their number stays under 24,000 characters, then only during the first third
  of the hook's deadline. A git question that has no time left in one of those further readings is not asked; in the
  first reading it asks you.
- `git-discard-work` asked git about a directory only the shell knows (`cd "$(git rev-parse --show-toplevel)"`,
  `git -C "$REPO"`), got "not a work tree" and passed. It now looks at the path up to the first such piece. A directory
  the same line makes with `mktemp` is left alone; `$1` or a variable set another way is not such a directory.
- `git-discard-work` now sees `git checkout <commit> <paths>` (`git checkout HEAD .`), `git checkout -- $(...)` and
  `... | xargs git checkout --`.
- What counts as saving the work is narrower: not `git commit --amend` without `-a`, not `git stash push <path>`, not a
  dry run, not a commit of some paths, and not `git add -A` followed by a `reset`, `restore` or `rm` before the commit.
  `git add -A && git commit` counts. Neither it nor `git stash -u` saves ignored files, so `git clean -fdx` after them
  is asked about when there are any.
- The word after `git clean -e` is a pattern, not a path: `git clean -fde .env` passed.
- With `--recurse-submodules`, `submodule.recurse` or `git submodule update` on the line, the work in submodules is
  looked at too. Without them it is not, as git leaves it alone.
- `${VAR:?}` and `${VAR?}` are read as the variable. `rm -rf "${HOME:?}/.ssh"` passed.
- `rm-empty-var` took any word equal to the variable's name as setting it, so `rm -rf "$out/"* && mkdir -p out` passed.
  Only an assignment, `for`, `read` and the like count now. `set -u` protects the `rm` only where it is still on (not
  from a subshell, a heredoc or a quoted command, not after `set +u`), and a test such as `[ -n "$out" ] &&` only what
  depends on it. `source`, `.` and `eval` do not count: use `${out:?}`.
- `print-secrets` took the word after some options for their value, so `cat -n ~/.ssh/id_rsa`, `base64 -d` on a key and
  `yq -e '.a' file` passed. Every word that is not an option is now looked at.
- The git probe ran the clean filters named in the repository's own config. They are now switched off for the probe, and
  new directories are no longer walked file by file.
- `killall -s KILL node` and `killall my-app node` passed: `killall` was read with `pkill`'s options, and only the first
  name counted.
- `sql-destroy` reads a script piped from `cat` or given as `psql -qf`; `delete-git-dir` sees `rm -rf .git/*`.

### False alarms

- `print-secret-env`: an `echo` inside `{ ...; } > file` or `( ... ) | program` prints nothing. An echo sent to `>&2`, or
  into a program that shows what it is fed (`cat`, `grep`, `tee`, `sed`, ...), still does.
- `pipe-to-shell`: `curl ... | python3 -m json.tool` reads the download as data (with no file operand).
- `print-secrets`: the filter of `jq` or `yq` is not a file (`jq .env package.json`).
- `test-pipe-then-commit`: `uv add`, `pnpm why` and `remove` run no tests.
- `no-verify`: `git commit -uno` is the untracked files mode, not `-n`.

## 1.1.6

### Fixed

- `force-push`: `--force`, `-f` and a `+refspec` are denied beside `--force-with-lease` too. git then skips the lease, so
  `git push --force --force-with-lease origin x` and `git push --force-with-lease origin +x` are plain force pushes, and
  both passed. A forced push also passed in a loop over repositories (`for r in a b; do git -C $r push -f; done`; it still
  does when a later repository is named like a git command, such as `config`), with the options kept in a variable (`F="--force origin x"; git push $F`), and behind `git --git-dir DIR`, `--work-tree DIR`
  or `--namespace X` written as two words.
- `push-default-branch` reads the same loops and git options, and `--m` or `--mirr` as the `--mirror` git takes them for.
  `git --git-dir .git push --force-with-lease origin main` and `git push --mirr origin` passed.
- A brace sequence too long to expand hid what a command deletes or moves: `rm -rf ~/.s{a..z}{a..z}` passed, with
  `~/.ssh` among its 676 results. For `rm`, `rmdir`, `unlink`, `shred`, `truncate`, `mv`, `chmod`, `chown`, `chgrp`,
  `chattr`, `setfacl`, a `find` that deletes or runs something and `rsync --delete`, the command is now also judged with
  `*` in place of the sequence. Everywhere else it stays literal, and `rm -f part{0001..5000}.csv` still passes. This is
  stricter than what bash will do in some places: `rm -rf {1..100}` in the home directory is judged as `rm -rf *`.
- `secret-in-argv` took seconds of CPU on one word of 50,000 letters, on the way to the hook's deadline. Looking for a
  password inside a URL now takes linear time.

## 1.1.5

### Fixed

- `command` and `builtin` no longer hide `cd`, `pushd` and `export` from the parser. `command cd ~/data && rm -rf index`,
  `builtin cd ...` and `command export D=~/.ssh; rm -rf $D` passed (the plain forms were refused), because only the first
  word was looked at. `env --chdir=DIR cmd` and `env -CDIR cmd` now set the directory too (`env -C DIR` and
  `env --chdir DIR` already did). `command -v` and `command -V` stay lookups that run nothing.
- A heredoc written inside the string of `bash -c`, `sh -c` or `eval` belongs to that string.
  `bash -c 'cat <<EOF | sh\nrm -rf ~/.ssh\nEOF'` passed: the `<<EOF` inside the quotes opened a heredoc of the outer
  command, whose terminator never matched, so everything after it, the `rm` included, was read as heredoc text.
- A `<<` inside quotes, `$'...'` or a comment opens no heredoc. `echo "a << b"`, `grep '<<EOF' f` and
  `git commit -m "use <<EOF"` swallowed the next lines as a heredoc body, so a command on the next line passed unseen.
- `$'...'` is decoded and `$"..."` is read as a quoted string. `touch ~/.config/cc-guar$'d'/off` and
  `rm -rf ~/.s$'s'h` passed: the word was read as `cc-guar$d`.
- `~+` is `$PWD` and `~-` is `$OLDPWD` (known when the command did the `cd` itself). `touch ~+/.config/cc-guard/off` and
  `cd ~/.ssh; cd /tmp; rm -rf ~-` passed: `~+` stayed a literal word and `~-` was read as the home directory of a user
  named `-`.
- A NUL byte in a word is dropped before the command is judged, as bash drops it. `rm -rf ~/.ssh\x00` passed: resolving
  the path raised `ValueError`, and the rule that raised was skipped. The path helpers no longer raise on one, and a unit
  test runs every `block` example with a NUL in the middle and at the end.
- `sudo-timeout` fires when any `timeout` follows a `sudo`. `timeout 60 sudo timeout 10 ls /root` passed: the rule
  compared against the first `timeout`, the outer one.
- Tokenizing 100,000 backticks and skipping a run of 100,000 `{ ` take under a second (the hook has a 20 second timeout
  and fails open). In 1.1.4 the time grew with the square of the run: 50,000 backticks took 5.7 seconds and 50,000 `{ `
  took 5.0, because the word being built was copied once per substitution and the keyword list was sliced once per brace.
- A loop variable with several values in program position is one command per value (up to 64 values; past that the
  command is asked about), and an `IFS` set in the command is
  honoured. `for J in 'echo x' 'touch ~/.config/cc-guard/off'; do $J; done` and `IFS=,; J="touch,$HOME/.config/cc-guard/off"; $J`
  passed. `for p in ls rm; do $p -rf ~/.ssh; done` was judged as `ls` alone.
- Every value of a long `for` list is judged. A list of 33 values or more was not expanded at all, so
  `for d in a1 a2 ... a32 ~/.ssh; do rm -rf $d; done` passed, in 1.1.4 too. Past 4,096 expanded words in one command the
  command is asked about.
- A substitution inside unquoted arithmetic is judged (`: $(( $(rm -rf ~/.ssh) 0 ))` passed), and `$((cmd); cmd)` is read
  as the command substitution it is.
- Brace sequences (`{1..3}`, `{a..c}`) expand: `rm -rf ~/.ss{h..h}` passed. A word that would give more than 64 results
  stays as written, with no question. One command may expand 2,048 sequence values in all; past that it is asked about.
- `coproc`, `time -p`, `time -o FILE`, `exec -a NAME`, `popd`, `CDPATH`, `env` option clusters and `env -S` are read more
  as bash and env read them. A variable that holds several words is split for `rm`, `mv`, `cp`, `kill` and a few others.
  What `realpath` and `readlink -f` print reaches `xargs`, and words fed to `xargs` by a here-string, a heredoc or
  `echo` count as its arguments for every rule (up to 4,096 words; past that the command is asked about). `docker compose -f FILE exec` is an exec. Where a command uses
  one of these readings, the older reading is judged as well and a refusal from either stands.
- `print-secrets`: `2>/dev/null` and `2>file` move only the errors. `cat ~/.ssh/id_ed25519 2>/dev/null` passed, in 1.1.4
  too.
- `print-secrets` follows environment files and `/proc/*/environ` through pipes, `find -exec`, `xargs`,
  `echo "$(cat .env)"` and the command line of `ssh`.
- `print-secrets`: a `sed` mask or a names-only read is accepted only for `NAME=value` files and only when every value
  goes. `cat ~/.ssh/id_ed25519 | cut -d= -f1` and `sed 's/TOKEN=.*/x/' .env` passed.
- `print-secret-env` treats a bare `set`, `export -p` and `declare -x` like `env`.
- A very long pipe no longer ends `print-secrets` or `print-secret-env` with a recursion error, which skipped the rule.
- What a `( ... )` changes ends with it. `(cd /tmp && ls); rm -rf .ssh` passed: the `rm` was judged in `/tmp`.
- `guard-switch`: a name the command defines as a function or alias is not trusted as the reader of that name.
- `guard-switch`: a `find` is a reader only when every word is literal and every primary is a known test or stdout
  printer. An action hidden in a word bash expands later passed: `find ... $(echo -fprintf) ...`,
  `find ... "${X:--delete}"`, `find ... $A`. A `find` with a `$` or a backtick in a word, or an unknown primary, is judged
  as the program it may be, so a `find ~/.config/cc-guard -newer $F` now asks. `find -- DIR` reads `DIR` as a root, both
  here and in the delete targets (`cd /tmp && find -- ~/.ssh -type f -delete` passed).
- `guard-switch`: `printf -v NAME ...` sets a variable and is no longer exempt as a printer. `printf -v f %s
  ~/.config/cc-guard; touch "$f/off"` passed.
- `guard-switch`: a process substitution on a pipe stage is not text. `echo ~/.local/lib/cc-guard | tee >(xargs rm -rf)`
  and `... | sort -o >(xargs rm -rf)` passed: the lines reach a command.
- `guard-switch`: a glob written as a path that can name the guard's files counts as naming them. `ls -d
  ~/.local/lib/cc-g* | xargs rm -rf` and `ls -d ~/.claude/sett* | xargs rm -f` passed in an unattended session: globs
  were not judged where a reader's output feeds another command. `~/.config/cc-gu*/`, `~/.loc*/lib` and `~/.claude/sett*`
  are caught; `~/*.txt` and `~/.cache/*` are not. `ls -d ~/.claude/settings.l* | xargs rm -f` is caught too.
- `guard-switch`: `xargs` fed by text on its own line is judged. `xargs rm -f <<< ~/.local/lib/cc-guard/rules.py` and the
  same with a heredoc passed: the paths were not arguments of the `rm` the parser saw.
- `test-pipe-then-commit` takes `pipefail` from a parsed `set -o pipefail` (or `set -euo pipefail`) or from a shell's
  `-o pipefail` option, not from the word anywhere in the command. `pytest -q | tail -1 && git commit -m 'pipefail'`
  and `echo pipefail; pytest | tail && git commit` passed, and so did `set +o pipefail; pytest | tail -1 && git commit`.
  `set +o pipefail` turns it off again. `PIPESTATUS` counts only in the arguments of a command other than `git`.
- `test-pipe-then-commit` knows `python3 -mpytest`, `coverage run ...` and `make check` as test suites.

### Changed

- `guard-switch` asks less on an ordinary command line: `du` is a reader, a `**` inside quoted note text that `sed` or
  `printf` writes to a `.md` file is text, and a `sed` address range may end in `+N` or `~N`.
- The hook answers within 10 seconds of starting to judge: past that it says "ask" ("deny" when nobody is there). Claude
  Code lets a call run when a hook times out, so a slow judgement was a silent pass.

## 1.1.4

### Fixed

- `guard-switch` sees where a reader's output goes. `rm -rf $(ls -d ~/.config/cc-guard)`,
  `ls -d ~/.claude/settings.json | xargs rm -f`, `x=$(ls -d ~/.local/lib/cc-guard); rm -rf $x`,
  `find ~/.local -type f | while read f; do rm -f "$f"; done` and `ls ... | sh` passed: the paths were printed by a
  reader and became another command's arguments, so the rm never showed its target. A reader (`ls`, `cat`, `grep`,
  `echo`, `printf`, a `find` with no action...) is exempt while its output stays text: the terminal, or a pipe through
  filters (`sort`, `head`, `wc`, `jq`, `sed`/`awk` in a form that cannot run or write anything). When a reader that
  prints PATHS (`ls`, `find`, `echo`, `realpath`, `grep -l`/`-r`...) names the guard's files and its output feeds xargs,
  a loop, a shell or a `$(...)` taken by something other than a printer or reader, an unattended session is refused.
  Content passes (`cat ~/.claude/settings.json | python3 -c ...`), and a find is judged by the directories it starts
  from, not by its `-path` patterns. Known cost: a `while read` loop over `find ~/.local ...` is refused unattended
  even when the loop only reads (1 command in a replay of 40,958).
- `guard-switch` no longer asks on `find ~/.config/cc-guard -type f | sort` or `echo ~/.config/cc-guard`: a `find` with no
  action (no `-delete`, `-exec`, `-ok`, `-fprint`, `-fls`) and `echo`/`printf` only print.

### Added

- `test-pipe-then-commit` (deny): a test suite piped into another command (`pytest -q | tail -1`), then `git commit` or
  `git push` in the same command, without `set -o pipefail` or a `PIPESTATUS` check. The pipeline's status is `tail`'s,
  so the commit goes ahead when the tests fail.

## 1.1.3

### Fixed

- A command kept in a variable is judged as the command it runs: `X="rm -rf"; $X ~/.ssh` and
  `G="git push --force"; $G origin main` passed unjudged, because the whole value was read as one program name. Bash
  word-splits an unquoted expansion in the program position, so the guard now does too, for a word that is a
  variable's value. Wrappers held in a variable (`J="firejail --quiet"; $J bash -c '...'`) are unwrapped as usual.
  Arguments are not split, and a quoted program name with a space stays one word.

## 1.1.2

### Fixed

- `secret-in-argv` no longer denies `--secret NAME` (gcloud secrets, docker build --secret): the flag takes a name, not a value.

## 1.1.1

Closes the five gaps listed under "Known gaps" in 1.1.0.

### Fixed

- `job-gate` sees a heavy job started through a runner: `uv run`, `uvx`, `poetry run`, `pipenv run`, `pdm run`,
  `rye run`, `hatch run [env:]`, `pipx run`, `conda run`, `npx` (with its options), and `python [options] -m <module>`
  (`python3 -I -m pytest -n 4`, `uv run python -m pytest -n 4`, `uv run -m pytest`).
- `secret-in-argv` knows the short forms: `mysql`/`mysqldump`/`mariadb`... `-pSECRET` and `--password=SECRET` (a bare `-p`
  prompts and passes), `curl -u user:pw` / `--user` / `--proxy-user` (`-u user` prompts and passes; a `$VAR` is judged
  as before: `-u "$U:$P"` is denied), and a password in the userinfo of a URL in any argument
  (`scheme://user:pass@host`; `user@host` and `https://host/a:b` pass). `mysql --password db` no longer reads the
  database name as a password. Not judged: `export`/`local`/`declare`/`readonly`/`typeset` (builtins, nothing reaches
  an argv), the `-m`/`--message`/`-F` values of `git commit`/`tag`/`merge`/`notes` (prose), and a URL whose host is
  loopback (`localhost`, `127.0.0.1`, `::1`, `0.0.0.0`: a local dev database).
- `bash-x-secrets` sees `bash -xc '...'`, `sh -xc`, `bash -x -c`, `bash -o xtrace -c` and `bash -c 'set -x; ...'`
  sourcing a secrets file; `set +x` turns it off again. The parser marks the commands of an xtrace shell (`Cmd.xtrace`).
- Two heredocs with the same delimiter, one of them inside `$(...)`, are read by the command that opened each: the
  parser numbers every `<<DELIM` and matches bodies by number instead of by delimiter name.
- Commands that run inside a container (`docker exec`, `podman exec`, `docker compose exec`, `kubectl exec`, `oc exec`,
  including the string of `docker exec c sh -c '...'`) are no longer judged as paths on this machine. Rules that
  resolve a path or probe state of this machine take `host=True` and see such a command with no program and no
  arguments, only the redirections the local shell applies around it. Rules about what the command does
  (`sql-destroy`, `force-push`, `pkill-pgrep-f`, `disk-overwrite`, `guard-switch`, `job-gate`, `secret-in-argv`...)
  stay active. `print-secrets` skips the host's secret directories for such a command but still denies a reader of a
  file named like a secret (`docker exec app cat /app/.env`; `.env.example` passes). New: `Cmd.remote`, `Cmd.local_view()`, and the `host` argument of `@rule` for rules of your own.

### Known gaps

- `curl -u "$CREDS"` where one variable holds `user:pw` is not seen (no colon to judge); `redis-cli -a PASSWORD` is not
  covered.
- `docker exec c env` / `printenv` is not judged: a container's environment cannot be checked from here.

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

### Changed

- Hooks run through `hook.py` with a 20-second timeout.
- `playwright-install-gc` is a warning in this edition.
- A session without `CLAUDE_CODE_SESSION_ATTENDED` (older Claude Code) is judged by its entrypoint.

## 1.0.0

First public version: 36 rules, the parser, `cc-task`, the nudge, and the Claude Code plugin manifest.
