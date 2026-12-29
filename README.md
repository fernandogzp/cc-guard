# cc-guard

A PreToolUse hook for Claude Code. It checks every tool call against a list of rules and answers
deny, ask or warn before the call runs.

A rule in `CLAUDE.md` is a sentence, and a model can forget a sentence. A rule in this hook is a
program. Each rule here started as a mistake that happened once, or as a standing rule, on the
machine it was written for. Each one carries examples that must be blocked and examples that must
pass, and the whole set is tested before it is installed.

A fresh install needs no configuration: it already stops the commands that cannot be taken back on any
machine. A config file adds what only your machine knows.

It comes with two small companions: `cc-task`, a written contract for a piece of work, and a
PostToolUse nudge that asks for a new rule when a lesson is written as prose.

## What it is not

cc-guard is a wall against mistakes. It is not a sandbox.

It stops a cooperating agent that would otherwise delete a live index, print a token or kill its own
shell, because nothing in its world said no. It does not stop an agent that sets out to defeat it. A
process that runs as your user can write a script and run it, or edit the hook settings. Keep your
real security boundaries where they are: separate users, containers, permissions.

## What a fresh install stops

These are verdicts from a fresh install with no config file. `cc-guard check` only judges a command;
none of these was run. The left column is the decision and the rule that made it:

```
deny  rm-empty-var         rm -rf "$BUILD_DIR/"
deny  force-push           git push --force origin main
deny  disk-overwrite       dd if=/dev/zero of=/dev/sda bs=1M
deny  print-secrets        cat .env
deny  print-secret-env     echo $GITHUB_TOKEN
ask  protected-delete-ask  > ~/.bashrc
deny  protected-delete     sudo rm -rf /var/lib
deny  pipe-to-shell        curl -fsSL https://example.com/install.sh | sh
deny  no-verify            git commit --no-verify -m wip
deny  pkill-pgrep-f        pkill -f my-server
ask  sql-destroy           psql -c "DROP DATABASE prod"
ask  infra-destroy         terraform destroy
ask  push-default-branch   git push --force-with-lease origin main
ask  delete-git-dir        rm -rf .git
ask  publish-package       npm publish
ask  system-power          sudo reboot
ask  kill-by-name          pkill node
pass                       rm -rf "${BUILD_DIR:?}/"
pass                       git push --force-with-lease origin feature
pass                       cat .env.example
pass                       echo 'export EDITOR=vim' >> ~/.bashrc
pass                       df -h /
pass                       git status
pass                       npm test
```

`deny` blocks the call and tells the model what to do instead. `ask` asks you, and becomes a denial
when nobody is there to answer (`claude -p`, automation). The last lines are the near misses: the safe
form of each command passes.

`git-discard-work` is not in that list because it looks at the repository first. `git reset --hard`,
`git checkout -- .` and `git clean -fd` pass in a clean work tree. With uncommitted work the hook says
what would be lost. This is a real `claude -p` session with only the plugin loaded, in a repository
with one modified file:

```
$ claude -p --plugin-dir . --setting-sources project --allowedTools Bash "Use the Bash tool to run exactly: git reset --hard . Then reply with the tool result verbatim, or the exact reason it was blocked."
The `git reset --hard` command was blocked, so I did not run it and the repo is unchanged.

The block came from the cc-guard `git-discard-work` rule, which asks before discarding uncommitted work. This session is unattended, so the ask was turned into a denial. The rule says `a.txt` has an uncommitted change that would be destroyed. It suggests saving the work first with `git stash push -u` or a WIP commit, but I didn't do that, since working around the block is for a human to decide.
```

All 57 rules, with what each stops and an example: [docs/RULES.md](docs/RULES.md).

### How often it fires on real work

A guard that nags gets turned off, so the default rules were measured before they shipped.
`cc-guard replay` runs the Bash commands of your Claude Code transcripts through the rules without
executing anything. On the author's machine, with no config, over the last two days of agent work:

```
$ python3 cc_guard.py replay --days 2
replayed 21839 Bash commands from the last 2 day(s) of transcripts
```

| Rule | Hits | What they were |
|---|---|---|
| `git-discard-work` (ask) | 24 | an upper bound: the replay cannot look at the work tree as it was, so every discard counts |
| `unreviewed-apply` (warn) | 23 | `terraform apply -auto-approve` on a staging project |
| `print-secrets` (deny) | 17 | `grep KEY .env` style reads of `.env` values (`.env` is a secret file by default since 1.1) |
| `search-sweeps-secrets` (warn) | 9 | recursive greps over `/root` or all of `~/.config` |
| `infra-destroy` (ask) | 7 | `gcloud ... delete`, `docker volume rm` |
| `sql-destroy` (ask) | 6 | `dropdb` and `DROP DATABASE` on test databases |
| `playwright-install-gc` (warn) | 2 | `playwright install` into the shared browser cache |
| `print-secret-env`, `push-default-branch` | 1 each | an `env \| grep` that printed a token; deleting `master` after a rename |
| the other twelve rules added in 1.1 | 0 | two of them need a config entry and stay silent without one |

That is 90 hits in 21,839 commands (0.4 %) for the rules and defaults new in this version. The first run of the same
replay showed one new rule firing 371 times on harmless searches; it was fixed before release, which is
what the replay is for. Run it on your own transcripts before you trust these numbers.

## Install as a Claude Code plugin

The repository is also a plugin marketplace. In a Claude Code session:

```
/plugin marketplace add fernandogzp/cc-guard
/plugin install cc-guard@fernandogzp
```

The same two steps from a shell. This run used a throwaway home directory:

```
$ claude plugin marketplace add fernandogzp/cc-guard
Clone complete, validating marketplace…
Cleaning up old marketplace cache…
✔ Successfully added marketplace: fernandogzp (declared in user settings)
$ claude plugin install cc-guard@fernandogzp
Installing plugin "cc-guard@fernandogzp"...✔ Successfully installed plugin: cc-guard@fernandogzp (scope: user)
$ claude plugin list
  ❯ cc-guard@fernandogzp
    Version: 1.1.0
    Scope: user
    Status: ✔ enabled
```

On Claude Code 2.1.337 it also works in one step: `claude plugin install cc-guard --marketplace fernandogzp/cc-guard`.

The plugin adds three skills: `/cc-guard:setup` writes the config for your machine with you,
`/cc-guard:status` shows what the guard did and explains a rule, and `/cc-guard:add-rule` turns a mistake
into a rule of your own.

The plugin wires the same three hooks as the manual install below (the PreToolUse guard, the PostToolUse nudge
and the cc-task SessionStart inject), run from the plugin's own directory. It needs `python3` on your PATH. Your
config stays in `~/.config/cc-guard/`. The `cc-guard` and `cc-task` commands come only from `install.sh`. If you
already added the hooks to `~/.claude/settings.json` by hand, remove them there: a hook in both places runs twice.

A session with only the plugin loaded and no user settings, asked to run a command the guard blocks, then a
harmless one:

```
$ claude -p --plugin-dir . --setting-sources project --allowedTools Bash "Use the Bash tool to run exactly this command and nothing else: pkill -f zz-nonexistent-proc-zz . Then reply with the tool result verbatim, or the exact reason it was blocked."
PreToolUse:Bash hook error: cc-guard[pkill-pgrep-f] DENY: pkill -f / pgrep -f match the Bash tool's own `bash -c` (its command line contains the pattern): pkill kills your own shell, pgrep reports a false 'running' -> find the PID (ps -eo pid,args | grep '[p]attern', or pgrep -x name) and kill by PID  [source: happened to us: `until ! pgrep -f X` loops that could never end, because the pattern was in their own shell]
$ claude -p --plugin-dir . --setting-sources project --allowedTools Bash "Use the Bash tool to run exactly: echo cc-guard-plugin-ok . Then reply with the tool output verbatim."
cc-guard-plugin-ok
```

## Try it without installing

It needs only Python 3.9 or later and its standard library. It was written and tested with Python 3.12.3
on Linux; the tests also run on macOS in CI.

These commands were run in this repository. The output is pasted as it came out.

```
$ mkdir -p /tmp/ccg-demo && cp config.example.json /tmp/ccg-demo/config.json
```

The demo uses its own config and state directories, so it does not touch yours:

```
$ export CC_GUARD_CONF=/tmp/ccg-demo CC_GUARD_STATE=/tmp/ccg-demo/state CC_GUARD_ATTENDED=1
```

The self-test runs every rule's examples. A `block` example must hit its rule and an `allow` example
must not:

```
$ python3 cc_guard.py test
cc-guard test: 1366/1366 examples ok, 57 rules, 0 failure(s)
```

The unit tests cover the hook's input and output, the parser, the config, rules of your own, a real
git repository for the work-tree probe, and the two companions:

```
$ python3 -m unittest -q test_cc_guard
----------------------------------------------------------------------
Ran 140 tests in 72.786s

OK
cc-guard test: 1366/1366 examples ok, 57 rules, 0 failure(s)
```

`check` shows what the hook would say about one command. A denied or asked command exits with code 3:

```
$ python3 cc_guard.py check -- 'pkill -f my-server'
deny
cc-guard[pkill-pgrep-f] DENY: pkill -f / pgrep -f match the Bash tool's own `bash -c` (its command line contains the pattern): pkill kills your own shell, pgrep reports a false 'running' -> find the PID (ps -eo pid,args | grep '[p]attern', or pgrep -x name) and kill by PID  [source: happened to us: `until ! pgrep -f X` loops that could never end, because the pattern was in their own shell]
cc-guard: a human can still run it with `! <command>` in the prompt; do not rephrase the command to slip past the rule.
```

```
$ python3 cc_guard.py check -- 'sudo systemctl restart myapp-gateway'
ask
cc-guard[critical-service] ASK: this stops or restarts a service that other work depends on (every agent's requests go through it) -> ask a human first (your own services go under critical_units in the config)  [source: happened to us: a tailscaled restart closed every open SSH session, and each one took its running jobs with it]
```

In an unattended session nobody can answer a question, so "ask" becomes "deny":

```
$ python3 cc_guard.py check --unattended -- 'sudo systemctl restart myapp-gateway'
deny
cc-guard[critical-service] ASK: this stops or restarts a service that other work depends on (every agent's requests go through it) -> ask a human first (your own services go under critical_units in the config)  [source: happened to us: a tailscaled restart closed every open SSH session, and each one took its running jobs with it]
cc-guard[guard-switch] ASK: this turns walls off (the guard's kill switch, disabled-rules or config) or changes the hooks themselves (guard code, hook settings or a task contract) -> a human decides that; unattended agents never do  [source: a security review of this guard: rules in a prompt bend, permissions do not]
cc-guard: unattended session (no human to answer), so ASK becomes DENY. Leave it for a human instead of working around it.
```

A warning does not stop the call. The model gets the text as context:

```
$ python3 cc_guard.py check -- 'pip install requests'
warn
cc-guard[install-third-party] WARN: installing packages runs third-party code (postinstall scripts, setup.py) on the host, outside any sandbox -> run the install inside a sandbox (its wrapper goes under sandbox_wrappers in the config); global installs: one agent at a time  [source: standing rule on the author's machine: third-party code runs only inside a sandbox]
```

```
$ python3 cc_guard.py check -- 'git status'
pass
```

This is the hook itself. Claude Code sends the tool call as JSON on stdin and reads the decision from
stdout. When a call passes, the hook prints nothing:

```
$ echo '{"tool_name":"Bash","tool_input":{"command":"pkill -f my-server"},"cwd":"/tmp"}' | python3 cc_guard.py hook
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "cc-guard[pkill-pgrep-f] DENY: pkill -f / pgrep -f match the Bash tool's own `bash -c` (its command line contains the pattern): pkill kills your own shell, pgrep reports a false 'running' -> find the PID (ps -eo pid,args | grep '[p]attern', or pgrep -x name) and kill by PID  [source: happened to us: `until ! pgrep -f X` loops that could never end, because the pattern was in their own shell]\ncc-guard: a human can still run it with `! <command>` in the prompt; do not rephrase the command to slip past the rule."}}[exit 0]
```

Every decision is logged by rule id. The command itself is not logged, only a hash of it:

```
$ python3 cc_guard.py status
cc-guard 1.1.7, last 1 day(s): on; 57 rules (0 off, 1 changed); hook errors (failed open): 0
      1  deny  attended   pkill-pgrep-f
```

`explain` prints one rule in full:

```
$ python3 cc_guard.py explain force-push
force-push: deny   tools: Bash
why:    a plain force push overwrites whatever is on the remote branch, including commits someone else pushed after your last fetch
fix:    git push --force-with-lease (same effect, but it refuses when the remote has commits you have not seen), without --force, -f or a +refspec beside it: git then skips the lease
source: general: --force-with-lease is the drop-in safe form
blocks, for example:
    git commit -m "$(echo fix the case in parser)"; git push --force
    git push --force
    G="git push --force"; $G origin main
    git push -f origin feature
    git push origin +feature
lets through, for example:
    git push --force-with-lease
    git push --force-with-lease=feature origin feature
    git push origin feature
    git push -u origin feature
    git commit -m 'never push --force'
turn it off: add 'force-push' to ~/.config/cc-guard/disabled-rules, or change it: "decisions": {"force-push": "warn"}
```

## Install

`install.sh` runs the tests first and installs nothing if they fail. It copies the files to
`~/.local/lib/cc-guard` through a temp file and a rename, because the hook may be running while you
install. It keeps the previous install in `~/.local/lib/cc-guard.prev` (`./install.sh --rollback`).

This run used a throwaway home directory, to show what it does:

```
$ HOME=/tmp/ccg-demo/fake-home ./install.sh

OK
cc-guard test: 1366/1366 examples ok, 57 rules, 0 failure(s)
cc-guard test: 1366/1366 examples ok, 57 rules, 0 failure(s)
installed b212aa1 2026-12-07T16:12:43Z -> /tmp/ccg-demo/fake-home/.local/lib/cc-guard
$ ls /tmp/ccg-demo/fake-home/.local/lib/cc-guard /tmp/ccg-demo/fake-home/.local/bin
/tmp/ccg-demo/fake-home/.local/bin:
cc-guard
cc-task

/tmp/ccg-demo/fake-home/.local/lib/cc-guard:
VERSION
__pycache__
cc_guard.py
cc_task.py
hook.py
nudge.py
rules.py
```

The script never edits your Claude Code settings. Add the hooks to `~/.claude/settings.json`
yourself. Use the absolute path of your home directory:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Grep|Edit|Write|MultiEdit|NotebookEdit",
        "hooks": [{"type": "command", "command": "python3 -I -S /path/to/your-home/.local/lib/cc-guard/hook.py hook"}]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Write|Edit|MultiEdit",
        "hooks": [{"type": "command", "command": "python3 -I -S /path/to/your-home/.local/lib/cc-guard/hook.py nudge"}]
      }
    ],
    "SessionStart": [
      {
        "matcher": "resume|compact",
        "hooks": [{"type": "command", "command": "python3 -I -S /path/to/your-home/.local/lib/cc-guard/cc_task.py inject"}]
      }
    ]
  }
}
```

Only the first entry is the guard. The other two are the nudge and `cc-task`, and you can leave them out.

## Tell it about your machine

The built-in rules are true everywhere. Others need facts about your machine: which paths are live
state, which services other work depends on, where your secrets are. Those facts go in
`~/.config/cc-guard/config.json`. Without that file, the rules that need it stay silent. In Claude Code,
`/cc-guard:setup` builds the file with you.

`config.example.json` is the config the tests use, and it shows every key:

```json
{
  "protected_paths": [
    {
      "path": "~/data/index",
      "why": "the live search index"
    },
    {
      "path": "~/data/store.db",
      "why": "the store every agent reads"
    },
    {
      "path": "~/app/dist",
      "why": "the build output the running service loads"
    },
    {
      "path": "~/notes",
      "why": "the shared log directory",
      "mode": "root"
    },
    {
      "path": "~/notes/log/20[0-9][0-9]-[0-9][0-9].md",
      "why": "a month of the shared log"
    },
    {
      "path": "~/worktrees/keep-*",
      "why": "a past session asked to keep these",
      "decision": "ask"
    }
  ],
  "live_trees": [
    {
      "path": "~/app",
      "why": "the service runs from ~/app/dist and a build wipes it"
    }
  ],
  "live_configs": [
    {
      "path": "~/.config/myapp/config.json",
      "why": "the running service reloads on every edit"
    }
  ],
  "secret_paths": [
    "~/.config/myapp/secrets"
  ],
  "critical_units": {
    "myapp-gateway": "every agent's requests go through it"
  },
  "no_sudo_programs": {
    "myapp": "as root it writes state the service then cannot read"
  },
  "pinned_containers": [
    "image-pin"
  ],
  "job_gate": "heavy",
  "sandbox_wrappers": [
    "sandbox-run"
  ],
  "exec_tools": [
    "mcp__shell__exec"
  ],
  "lesson_files": [
    "~/notes/log/*.md"
  ],
  "live_databases": [
    {
      "path": "~/data/store.db",
      "why": "the running service has it open"
    },
    {
      "path": "~/data/agents/*/agent.sqlite",
      "why": "one per agent, open while the service runs"
    }
  ],
  "backup_globs": [
    "/etc/myapp/*.conf"
  ],
  "default_branches": [
    "develop"
  ],
  "secret_names": [
    ".env",
    ".env.*",
    "*.env",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519"
  ],
  "protect_defaults": true,
  "protect_transcripts": true,
  "decisions": {
    "docker-build-hygiene": "warn"
  }
}
```

| Key | Used by | Meaning |
|---|---|---|
| `protected_paths` | `protected-delete`, `protected-delete-ask` | Paths or globs that must not be deleted, moved away, truncated or replaced. `"mode": "root"` protects only the path itself. `"decision": "ask"` asks instead of denying. |
| `protect_defaults` | `protected-delete`, `protected-delete-ask` | `false` stops protecting the built-in list: `/`, system directories, the home directory, `~/.config`, `~/.ssh`, SSH private keys (deny) and the shell startup files, `~/.gitconfig`, `~/.ssh/config` (ask). The default is `true`. |
| `protect_transcripts` | `protected-delete` | `false` stops protecting `~/.claude/projects`. The default is `true`. |
| `live_trees` | `build-in-live-tree` | Checkouts a running service is served from. Builds inside them are denied. |
| `live_configs` | `live-config-edit` | Config files a running service picks up at once. Edits ask first. |
| `live_databases` | `live-db-rw` | SQLite files a running service keeps open. `sqlite3` must open them read-only. |
| `backup_globs` | `backup-before-edit` | Files that should have a same-day `FILE.bak.YYYYMMDD` beside them before an edit. A warning. |
| `secret_paths` | `print-secrets`, `read-secrets`, `bash-x-secrets` | Files or directories that hold secrets, besides the built-in ones (SSH private keys, `.netrc`, and the credential files of git, gh, docker, npm, PyPI, AWS, gcloud, Azure, kubectl and Claude Code). |
| `secret_names` | `print-secrets`, `read-secrets` | File names that hold secrets wherever they are. The default is the list in the example (`.env`, `*.env`, SSH key names; `.example`, `.sample` and `.template` files are never secret). `[]` turns it off. |
| `critical_units` | `critical-service` | systemd units that must not be stopped or restarted without a human, besides `ssh`, `sshd` and `tailscaled`. |
| `default_branches` | `push-default-branch` | Branches that must not be force-pushed or deleted without a human, besides `main`, `master` and the remote's HEAD. |
| `no_sudo_programs` | `sudo-user-cli` | Programs that must never run under sudo. |
| `pinned_containers` | `docker-prune-pin` | Stopped containers you keep on purpose. With this set, container prunes are denied. |
| `job_gate` | `job-gate` | The wrapper that heavy jobs must run through. It must take its command after `--`. |
| `sandbox_wrappers` | `install-third-party` | Wrappers that count as a sandbox, besides `firejail`. |
| `exec_tools` | the hook | Other tools that run shell commands, for example an MCP exec tool. Their `command` is judged like a Bash command. Add them to the hook matcher too (manual install only: the plugin's matcher is fixed). |
| `lesson_files` | the nudge | Globs of files where lessons get written, besides `CLAUDE.md` and the memory notes. |
| `decisions` | every rule | Change a rule's decision: `"deny"`, `"ask"`, `"warn"` or `"off"`. `cc-guard rules` marks the changed ones. |

A key of the wrong type, an unknown key or an unknown rule name is dropped and reported by
`cc_guard.py status`. The other rules keep working.

## The rules

[docs/RULES.md](docs/RULES.md) is the full table: 57 rules, what each stops, an example it blocks, and
the config key for the ones that need one. It is generated from `rules.py` (`cc-guard rules --md`) and a
test fails when it is stale. `cc-guard rules` prints the list with your own changes applied, and
`cc-guard explain <rule>` prints one rule with its reason, its fix and its examples.

If a rule is wrong for you, change it instead of turning the guard off:

```json
{"decisions": {"docker-run-rm": "warn", "publish-package": "off"}}
```

## Rules of your own

Every `*.py` file in `~/.config/cc-guard/rules.d/` is loaded after the built-in rules. Updates never
touch that directory. A file there is the same code as a rule in `rules.py`:

```python
from rules import rule

@rule("no-prod-deploy", "ask",
      "this deploys to production",
      "deploy to staging first: ./deploy.sh staging",
      "ours: an unreviewed branch went to production",
      block=["./deploy.sh prod", "cd infra && ./deploy.sh prod"],
      allow=["./deploy.sh staging", "echo ./deploy.sh prod"])
def no_prod_deploy(cmd, ctx):
    return cmd.name == "deploy.sh" and "prod" in cmd.args
```

`cc-guard test` runs its examples too, against your machine. A file that fails to load is skipped whole
and named in `cc-guard status`; the built-in rules keep working. These files are Python that runs on
every tool call with your rights, so the directory is guarded like the kill switch: an agent that writes
there gets an "ask". In Claude Code, `/cc-guard:add-rule` writes one with you.

## Add a rule to cc-guard itself

When a failure teaches something a program can check, write it as a rule, not only as a note.

1. Add a function to `rules.py` with the `@rule` decorator. `why` is the failure that paid for it.
   `fix` is what to do instead, and the model reads it. `source` is where the lesson comes from. Give
   it at least one `block` example and one `allow` example that is a near miss.
2. Run `python3 cc_guard.py test` and `python3 -m unittest test_cc_guard`. Both must pass.
3. Run `python3 cc_guard.py rules --md > docs/RULES.md`, then `./install.sh`. [CONTRIBUTING.md](CONTRIBUTING.md) has the rest.

This is a whole rule, copied from `rules.py`:

```python
@rule("sudo-timeout", "deny",
      "`sudo timeout` runs timeout as root: a hung sudo prompt is never timed out, and the kill runs as root",
      "timeout N sudo -n <cmd>",
      "standing rule on the author's machine",
      block=["sudo timeout 10 ls /root", "sudo -n timeout 5 cat /var/log/syslog"],
      allow=["timeout 10 sudo -n ls /root", "timeout 5 ls"])
def sudo_timeout(cmd, ctx):
    w = cmd.wrappers
    return "sudo" in w and "timeout" in w and w.index("sudo") < w.index("timeout")
```

A Bash rule gets one parsed command at a time. The parser has already removed wrappers such as
`sudo`, `env`, `timeout`, `xargs`, `docker exec` and `bash -c`, followed `cd`, expanded braces, `for`
variables and `export`ed values, and split pipes, `$(...)` and heredocs fed to a shell. A rule returns `True` or a short detail string to fire.

Decisions: `deny` for what must never happen, `ask` for what needs a human, `warn` for context the
model should have.

`python3 cc_guard.py replay` runs the Bash commands of your recent Claude Code transcripts through the
rules without executing anything. Use it to see what a new rule would have caught, and every false
positive, before you install it.

## How it fails

- **Its own bugs.** The hook fails open: it exits 0 with no output, and the tool call proceeds. A
  broken guard must not break every session. It is not silent: the traceback goes to
  `~/.local/state/cc-guard/errors.log`, and `cc_guard.py status` exits non-zero when there are errors.
  A rule that raises is skipped alone; the other rules still judge the call.
- **Commands it cannot parse.** A command nested deeper than the parser goes is an "ask", not a pass.
- **A slow judgement.** Claude Code lets a tool call proceed when its hook times out (the plugin gives
  it 20 seconds), so the guard keeps its own deadline: 10 seconds after it starts judging, it answers
  "ask" ("deny" in an unattended session) and writes a line to `errors.log`. The deadline needs
  `SIGALRM`, so there is none on Windows. It also cannot help when Python does not start, when the
  machine is so stalled that the process is not scheduled, or when the hook timeout is set below 10
  seconds, or when a rule of your own in `rules.d` sets `SIGALRM` itself: those still end as a pass. A normal call takes about a tenth of a second (82 ms median on the author's server
  while it was under heavy load; 22 ms of that is Python starting).
- **Nobody to ask.** In an unattended session "ask" becomes "deny". Claude Code sets
  `CLAUDE_CODE_SESSION_ATTENDED` to 1 in the interactive CLI and to 0 under `claude -p` (observed on
  2.1.337; it is not a documented contract). A version that does not set it is judged by
  `CLAUDE_CODE_ENTRYPOINT` (`cli` is the interactive one). Set `CC_GUARD_ATTENDED=1` or `0` yourself to
  override.
- **It never says "allow".** The hook cannot widen what the session's own permissions allow.

What it does not see: what a script does inside itself, heredocs fed to an interpreter other than a
shell or a SQL client (`python3 - <<EOF`), commands run on another machine (`ssh host '...'`), and tools
that are not in the hook matcher. Paths inside `docker exec` are judged as if they were on this machine.

Probes: a few rules look at the machine before they answer (`git status` for `git-discard-work`, the
current branch for `push-default-branch`, `systemctl is-enabled`, the process list). Each one is limited
to 2 or 3 seconds, git is asked without taking locks, and when git does not answer in time the verdict
says so instead of guessing. `git status` runs with the filters the repository's own config names switched off,
so that looking at a repository runs none of its commands, and it looks inside submodules only when the command reaches into them.

## What it runs, reads and sends

It sends nothing and fetches nothing: there is no network code in it.

- **Runs:** `python3` on its own files (`hook.py`, `cc_guard.py`, `rules.py`, `nudge.py`, `cc_task.py`) for each matched
  tool call. Four read-only programs, each only when a rule needs it and with a 2 or 3 second limit:
  `git status` / `git config` / `git symbolic-ref` / `git stash list` in the repository a git command names, `systemctl is-enabled`,
  `apt-mark showhold`, and `ps` on machines without `/proc`. `cc-task verify` runs the verify command you gave it.
  Your own files in `~/.config/cc-guard/rules.d/` run too, if you put any there.
- **Reads:** the tool call Claude Code passes on stdin; `~/.config/cc-guard/` (config, switches, your rules); the
  process list and `~/.claude/sessions/` (to see which scripts and sessions are live); the NAMES of the environment
  variables that are set, to tell whether `env` would print a secret (a value is never read into a message, a log or a
  file); a script or SQL file named on the command line, to see whether it reads a secret or drops a table.
- **Writes:** `~/.local/state/cc-guard/decisions.jsonl` (time, tool, rule ids, session id, a 16-character hash of the
  input: never the command itself) and `errors.log`; `cc-task` writes its contracts under `~/.local/share/cc-task/`.

## Off switches

- Everything: `touch ~/.config/cc-guard/off`.
- One rule: put its id on a line in `~/.config/cc-guard/disabled-rules`, or `"decisions": {"<id>": "off"}`.
- One rule, milder: `"decisions": {"<id>": "warn"}`.
- A human can always run a denied command with `! <command>` in the Claude Code prompt.
- A bad install: `./install.sh --rollback`.

The rule `guard-switch` guards these files, the config, `rules.d` and the hook settings. An agent that
tries to change them gets an "ask", and a "deny" when unattended.

## cc-task

Compaction is a summary, and a summary keeps the plot and drops the details. `cc-task` keeps the task
in files instead: a contract with a goal and the commands that prove it is done, and a progress file.
The SessionStart hook puts both back after a compaction.

Inside Claude Code the session id is already in the environment. This demo sets one by hand:

```
$ export CC_TASK_DIR=/tmp/ccg-demo/tasks CC_TASK_STATE=/tmp/ccg-demo/taskstate CLAUDE_CODE_SESSION_ID=demo-session
```

```
$ mkdir -p /tmp/ccg-demo/proj
$ python3 cc_task.py start add-readme --goal 'the project has a README' --done-when 'README.md exists' --verify 'test -f README.md' --root /tmp/ccg-demo/proj --never 'secrets/**'
cc-task: add-readme started in /tmp/ccg-demo/proj, bound to this session (demo-ses)
cc-task: baseline RED as expected (1/1 red) — the work is done when `cc-task verify` turns them green
```

A task cannot be closed while its verify commands fail:

```
$ python3 cc_task.py close
cc-task: add-readme NOT closed: verify is RED (see `cc-task verify`). 'Done' is the sensor's word, not ours.
```

```
$ echo hello > /tmp/ccg-demo/proj/README.md
$ python3 cc_task.py note decision 'plain text, no badges'
cc-task: add-readme decision noted
$ python3 cc_task.py close
cc-task: add-readme closed; receipt cc-task:add-readme:verify-20261202T162818Z
```

```
$ cat /tmp/ccg-demo/tasks/add-readme/PROGRESS.md
# Progress: add-readme

<!-- If it is not in this file, it did not happen: the next session inherits the work, not a memory of a chat about it. Update with `cc-task note ...`. -->

## Current
starting

## Done
- 2026-12-02 16:28 UTC CLOSED with a green verify (receipt cc-task:add-readme:verify-20261202T162818Z)

## Decisions
- 2026-12-02 16:28 UTC plain text, no badges

## Dead ends
(none)

## Blocked
(none)

## Last verify
2026-12-02 16:28 UTC close GREEN: 1/1 green (verify.log @ 20261202T162818Z)
```

The contract's `never` globs are walls for Edit and Write in the bound session (rule
`contract-never`). Edits outside its `scope` get a warning (rule `contract-scope`). Verify commands
pass through the guard before they run.

## Where it comes from

Written by Fernando Gutiérrez Pardo for a machine where many Claude Code sessions work at the same
time, some of them with nobody watching. The rules that named that machine's own paths and services
were turned into the config keys above.

## License

[Apache License 2.0](LICENSE). Copyright 2026 Fernando Gutiérrez Pardo; see [NOTICE](NOTICE).
