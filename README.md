# cc-guard

A PreToolUse hook for Claude Code. It checks every tool call against a list of rules and answers
deny, ask or warn before the call runs.

A rule in `CLAUDE.md` is a sentence, and a model can forget a sentence. A rule in this hook is a
program. Each rule here started as a mistake that happened once, or as a standing rule, on the
machine it was written for. Each one carries examples that must be blocked and examples that must
pass, and the whole set is tested before it is installed.

It comes with two small companions: `cc-task`, a written contract for a piece of work, and a
PostToolUse nudge that asks for a new rule when a lesson is written as prose.

## What it is not

cc-guard is a wall against mistakes. It is not a sandbox.

It stops a cooperating agent that would otherwise delete a live index, print a token or kill its own
shell, because nothing in its world said no. It does not stop an agent that sets out to defeat it. A
process that runs as your user can write a script and run it, or edit the hook settings. Keep your
real security boundaries where they are: separate users, containers, permissions.

## Try it without installing

It needs only Python and its standard library. It was tested with Python 3.12.3.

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
cc-guard test: 327/327 examples ok, 36 rules, 0 failure(s)
```

The unit tests cover the hook's input and output, the parser, the config and the two companions:

```
$ python3 -m unittest -q test_cc_guard
----------------------------------------------------------------------
Ran 40 tests in 8.247s

OK
cc-guard test: 327/327 examples ok, 36 rules, 0 failure(s)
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
cc-guard, last 1 day(s): on; hook errors (failed open): 0
      1  deny  attended   pkill-pgrep-f
```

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
    Version: 1.0.0
    Scope: user
    Status: ✔ enabled
```

On Claude Code 2.1.337 it also works in one step: `claude plugin install cc-guard --marketplace fernandogzp/cc-guard`.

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

## Install

`install.sh` runs the tests first and installs nothing if they fail. It copies the files to
`~/.local/lib/cc-guard` through a temp file and a rename, because the hook may be running while you
install. It keeps the previous install in `~/.local/lib/cc-guard.prev` (`./install.sh --rollback`).

This run used a throwaway home directory, to show what it does:

```
$ HOME=/tmp/ccg-demo/fake-home ./install.sh

OK
cc-guard test: 327/327 examples ok, 36 rules, 0 failure(s)
cc-guard test: 327/327 examples ok, 36 rules, 0 failure(s)
installed uncommitted 2026-12-02T16:28:32Z -> /tmp/ccg-demo/fake-home/.local/lib/cc-guard
$ ls /tmp/ccg-demo/fake-home/.local/lib/cc-guard /tmp/ccg-demo/fake-home/.local/bin
/tmp/ccg-demo/fake-home/.local/bin:
cc-guard
cc-task

/tmp/ccg-demo/fake-home/.local/lib/cc-guard:
VERSION
__pycache__
cc_guard.py
cc_task.py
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
        "hooks": [{"type": "command", "command": "python3 -I -S /path/to/your-home/.local/lib/cc-guard/cc_guard.py hook"}]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Write|Edit|MultiEdit",
        "hooks": [{"type": "command", "command": "python3 -I -S /path/to/your-home/.local/lib/cc-guard/cc_guard.py nudge"}]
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

Some rules are true everywhere: `pkill -f` matches its own shell on any machine. Others need facts
about your machine: which paths are live state, which services other work depends on, where your
secrets are. Those facts go in `~/.config/cc-guard/config.json`. Without that file, the rules that
need it stay silent.

`config.example.json` is the config the tests use:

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
  ]
}
```

| Key | Used by | Meaning |
|---|---|---|
| `protected_paths` | `protected-delete`, `protected-delete-ask` | Paths or globs that must not be deleted, moved away, truncated or replaced. `"mode": "root"` protects only the path itself. `"decision": "ask"` asks instead of denying. |
| `protect_transcripts` | `protected-delete` | `false` stops protecting `~/.claude/projects`. The default is `true`. |
| `live_trees` | `build-in-live-tree` | Checkouts a running service is served from. Builds inside them are denied. |
| `live_configs` | `live-config-edit` | Config files a running service picks up at once. Edits ask first. |
| `secret_paths` | `print-secrets`, `read-secrets`, `bash-x-secrets` | Files or directories that hold secrets, besides the built-in ones (SSH private keys, `.netrc`, and the credential files of git, gh, docker and Claude Code). |
| `critical_units` | `critical-service` | systemd units that must not be stopped or restarted without a human, besides `ssh`, `sshd` and `tailscaled`. |
| `no_sudo_programs` | `sudo-user-cli` | Programs that must never run under sudo. |
| `pinned_containers` | `docker-prune-pin` | Stopped containers you keep on purpose. With this set, container prunes are denied. |
| `job_gate` | `job-gate` | The wrapper that heavy jobs must run through. It must take its command after `--`. |
| `sandbox_wrappers` | `install-third-party` | Wrappers that count as a sandbox, besides `firejail`. |
| `exec_tools` | the hook | Other tools that run shell commands, for example an MCP exec tool. Their `command` is judged like a Bash command. Add them to the hook matcher too. |
| `lesson_files` | the nudge | Globs of files where lessons get written, besides `CLAUDE.md` and the memory notes. |

A key of the wrong type or an unknown key is dropped and reported by `cc_guard.py status`. The other
rules keep working.

## The rules

```
$ python3 cc_guard.py rules
deny  build-in-live-tree           Bash                   a build in a tree a running service is served from wipes the build output under that service (an interrupted build leaves it empty)
deny  protected-delete             Bash                   this deletes, moves away, truncates or replaces live state
ask   protected-delete-ask         Bash                   this deletes something that was marked to keep
deny  compress-transcripts         Bash                   a transcript compressed in place stops being the file Claude Code appends to and resumes from, and a backup that syncs by name ships a differe
deny  write-transcripts            Edit,Write,MultiEdit,NotebookEdit transcripts are append-only history written by Claude Code itself
deny  start-disabled-timer         Bash                   `systemctl start` on a DISABLED timer does not resume it: it fires the job now
ask   critical-service             Bash                   this stops or restarts a service that other work depends on
deny  pkill-pgrep-f                Bash                   pkill -f / pgrep -f match the Bash tool's own `bash -c` (its command line contains the pattern): pkill kills your own shell, pgrep reports a f
deny  tmux-kill-server             Bash                   tmux kill-server ends EVERY tmux session on the machine, including other people's and other agents'
deny  resume-live-session          Bash                   resuming a session whose process is still alive puts two writers on one transcript
deny  sudo-timeout                 Bash                   `sudo timeout` runs timeout as root: a hung sudo prompt is never timed out, and the kill runs as root
deny  sudo-user-cli                Bash                   this program keeps per-user state and must not run as root
deny  secret-in-argv               Bash                   a secret passed as a command-line argument is visible to every process on the machine (ps) and lands in the transcript
deny  docker-run-rm                Bash                   a throwaway container without --rm leaks itself and its anonymous volumes
deny  docker-rm-volumes            Bash                   `docker rm` without -v leaves the container's anonymous volumes behind
deny  docker-prune-pin             Bash                   pruning containers removes the STOPPED containers you keep on purpose, such as one that pins an image
warn  docker-build-hygiene         Bash                   the BuildKit cache can fill the disk while `docker system df` shows almost nothing reclaimable (a build FROM a large image unpacks a full copy
deny  job-gate                     Bash                   heavy jobs run through the machine-wide gate: several sessions that each run 'one heavy job at a time' still overload the machine together
deny  print-secrets                Bash                   this prints a secret into the conversation transcript, which is stored on disk and sent to the model provider
deny  read-secrets                 Read,Grep              this puts a secret into the conversation transcript
deny  bash-x-secrets               Bash                   xtrace (bash -x / set -x) echoes every expanded line, secrets included, into the transcript
deny  hooks-path                   Bash                   core.hooksPath replaces the hooks directory, which silently drops every hook already installed (global or per-repo) for that clone and all of 
deny  no-verify                    Bash                   --no-verify skips the gates (pre-commit checks, pre-push scans): a check the agent can bypass is not a check
ask   public-repo                  Bash                   this makes a repository public: everything in its history becomes visible, and that cannot be taken back
ask   tailscale-funnel             Bash                   Funnel publishes a local port to the whole internet
ask   tailscale-serve-reset        Bash                   `tailscale serve reset` drops EVERY serve mapping on the machine, not only the one you added
ask   apt-tailscale                Bash                   upgrading the tailscale package restarts tailscaled, which closes every SSH session that runs over Tailscale
warn  install-third-party          Bash                   installing packages runs third-party code (postinstall scripts, setup.py) on the host, outside any sandbox
deny  pipe-to-shell                Bash                   curl | sh runs downloaded third-party code on the host, with the user's secrets readable
deny  inplace-running-script       Bash                   this rewrites a RUNNING script in place; bash reads scripts incrementally, so the running copy executes a mix of the old and the new file
ask   live-config-edit             Bash,Edit,Write,MultiEdit this edits a config file that a running service picks up at once
ask   guard-switch                 Bash,Edit,Write,MultiEdit this turns walls off (the guard's kill switch, disabled-rules or config) or changes the hooks themselves
ask   opaque-command               Bash                   the command nests deeper than the guard parses ($(...), bash -c, eval inside each other): it cannot be judged
deny  contract-never               Edit,Write,MultiEdit,NotebookEdit this session's task contract (cc-task) lists this path under `never`
warn  contract-scope               Edit,Write,MultiEdit,NotebookEdit this file is outside the scope of this session's task contract (cc-task)
deny  tar-pipe-then-delete         Bash                   the status of a `tar -c ... | ...` pipeline is its LAST stage's: tar can fail to read a file while zstd/ssh/gzip succeed, and the rm that foll
```

Each line is truncated by the command. `rules.py` has the full text, what to do instead, where the
lesson comes from, and the examples.

## Add a rule

When a failure teaches something a program can check, write it as a rule, not only as a note.

1. Add a function to `rules.py` with the `@rule` decorator. `why` is the failure that paid for it.
   `fix` is what to do instead, and the model reads it. `source` is where the lesson comes from. Give
   it at least one `block` example and one `allow` example that is a near miss.
2. Run `python3 cc_guard.py test` and `python3 -m unittest test_cc_guard`. Both must pass.
3. Run `./install.sh`.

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
`sudo`, `env`, `timeout` and `bash -c`, followed `cd`, and split pipes, `$(...)` and heredocs fed to a
shell. A rule returns `True` or a short detail string to fire.

Decisions: `deny` for what must never happen, `ask` for what needs a human, `warn` for context the
model should have.

`python3 cc_guard.py replay` runs the Bash commands of your recent Claude Code transcripts through the
rules without executing anything. Use it to see what a new rule would have caught, and every false
positive, before you install it.

## How it fails

- **Its own bugs.** The hook fails open: it exits 0 with no output, and the tool call proceeds. A
  broken guard must not break every session. It is not silent: the traceback goes to
  `~/.local/state/cc-guard/errors.log`, and `cc_guard.py status` exits non-zero when there are errors.
- **Commands it cannot parse.** A command nested deeper than the parser goes is an "ask", not a pass.
- **Nobody to ask.** In an unattended session "ask" becomes "deny". A session counts as attended when
  the environment has `CLAUDE_CODE_ENTRYPOINT=cli` and `CLAUDE_CODE_SESSION_ATTENDED=1`. That is what
  Claude Code 2.1.334 sets on the author's machine; it is an observation, not a documented contract.
  If your version differs, set `CC_GUARD_ATTENDED=1` or `0` in the environment yourself. Without
  either, the hook assumes nobody is there.
- **It never says "allow".** The hook cannot widen what the session's own permissions allow.

What it does not see: what a script does inside itself, heredocs fed to an interpreter other than a
shell (`python3 - <<EOF`), and tools that are not in the hook matcher.

## Off switches

- Everything: `touch ~/.config/cc-guard/off`.
- One rule: put its id on a line in `~/.config/cc-guard/disabled-rules`.
- A human can always run a denied command with `! <command>` in the Claude Code prompt.
- A bad install: `./install.sh --rollback`.

The rule `guard-switch` guards these files, the config and the hook settings. An agent that tries to
change them gets an "ask", and a "deny" when unattended.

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
