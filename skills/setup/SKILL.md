---
name: setup
description: Tell cc-guard about this machine by writing ~/.config/cc-guard/config.json (which paths are live state, which services are critical, where secrets live). Run once after installing the plugin, or when the machine changes.
disable-model-invocation: true
---

cc-guard works with no config: the built-in rules cover the commands that cannot be taken back anywhere. A config
adds what only this machine knows. Build it with the user, in this order.

1. Read the keys and one example of each: `cat "${CLAUDE_PLUGIN_ROOT}/config.example.json"`. Read what is already
   configured: `python3 -I -S "${CLAUDE_PLUGIN_ROOT}/cc_guard.py" status` and, if it exists,
   `cat ~/.config/cc-guard/config.json`.
2. Look, without changing anything, for what belongs under each key. Ask the user instead of guessing when it is not
   obvious from the machine:
   - `protected_paths`: data that cannot be rebuilt (databases, indexes, uploads, a build output a running service
     loads). Add `"decision": "ask"` for things a human may sometimes delete; `"mode": "root"` to protect a directory
     but not the files that come and go inside it.
   - `live_trees`: checkouts a running service is served from (a build there wipes its output).
   - `live_configs`: config files a running service reloads on every edit.
   - `live_databases`: SQLite files a running service keeps open.
   - `secret_paths`: directories or files that hold credentials, beyond the built-in list.
   - `critical_units`: systemd units other work depends on.
   - `decisions`: a rule the user wants stricter or milder (`"deny"`, `"ask"`, `"warn"`, `"off"`).
   Useful read-only looks: `systemctl list-units --type=service --state=running`, `ls` of the project and data
   directories the user names. List names with `find <dir> -name`; do not run content searches over the home
   directory or credential directories.
3. Show the user the whole proposed `config.json` and say, entry by entry, what each one will stop. Leave out
   anything they did not confirm. Never copy the example's placeholder paths.
4. Write `~/.config/cc-guard/config.json` only after the user agrees. cc-guard asks the user to confirm that write
   (rule `guard-switch`): that prompt is expected.
5. Check it: `python3 -I -S "${CLAUDE_PLUGIN_ROOT}/cc_guard.py" status` must list no config problems, and for two or
   three entries show `python3 -I -S "${CLAUDE_PLUGIN_ROOT}/cc_guard.py" check -- '<a command the entry should stop>'`.
