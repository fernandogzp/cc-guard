#!/usr/bin/env bash
# Install cc-guard + cc-task from this checkout into ~/.local/lib/cc-guard (what the hooks run).
# Gate first: the rule examples and the unit tests must be green. Then every file goes in through temp + mv (a new
# inode), because the hook may be executing while we install. The previous install is kept as
# ~/.local/lib/cc-guard.prev (rollback: ./install.sh --rollback). The hooks are wired in ~/.claude/settings.json by
# hand (see README.md): this script never edits that file.
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"
DST="$HOME/.local/lib/cc-guard"
PREV="$HOME/.local/lib/cc-guard.prev"
BIN="$HOME/.local/bin"
PY="$(command -v python3)"

if [[ "${1:-}" == "--rollback" ]]; then
  [[ -d "$PREV" ]] || { echo "no previous install at $PREV" >&2; exit 1; }
  tmp="$DST.rollback.$$"; cp -a "$PREV" "$tmp"; rm -rf "$DST.old.$$"; [[ -d "$DST" ]] && mv "$DST" "$DST.old.$$"
  mv "$tmp" "$DST"; rm -rf "$DST.old.$$"; echo "rolled back to $(cat "$DST/VERSION" 2>/dev/null || echo '?')"; exit 0
fi

cd "$SRC"
"$PY" -I -S cc_guard.py test >/dev/null || { "$PY" -I -S cc_guard.py test | tail -20; echo "install: rule examples RED, nothing installed" >&2; exit 1; }
"$PY" -m unittest -q test_cc_guard 2>&1 | tail -3
"$PY" -m unittest -q test_cc_guard >/dev/null 2>&1 || { echo "install: unit tests RED, nothing installed" >&2; exit 1; }

mkdir -p "$DST"
if [[ -f "$DST/cc_guard.py" ]]; then rm -rf "$PREV.new"; cp -a "$DST" "$PREV.new"; rm -rf "$PREV"; mv "$PREV.new" "$PREV"; fi
for f in cc_guard.py rules.py cc_task.py nudge.py hook.py; do
  install -m 0644 "$f" "$DST/.$f.tmp.$$"; mv -f "$DST/.$f.tmp.$$" "$DST/$f"
done
ver="$(git -C "$SRC" rev-parse --short HEAD 2>/dev/null || echo uncommitted)$(git -C "$SRC" diff --quiet 2>/dev/null || echo +dirty) $(date -u +%FT%TZ)"
printf '%s\n' "$ver" > "$DST/.VERSION.tmp.$$"; mv -f "$DST/.VERSION.tmp.$$" "$DST/VERSION"
rm -rf "$DST/__pycache__"

mkdir -p "$BIN"
for pair in "cc-guard:cc_guard.py" "cc-task:cc_task.py"; do
  name="${pair%%:*}"; mod="${pair##*:}"
  printf '#!/bin/sh\nexec %s -I -S %s/%s "$@"\n' "$PY" "$DST" "$mod" > "$BIN/.$name.tmp.$$"
  chmod 0755 "$BIN/.$name.tmp.$$"; mv -f "$BIN/.$name.tmp.$$" "$BIN/$name"
done
# the installed copy must pass its own examples too: a positive control on what the hook will actually run
"$PY" -I -S "$DST/cc_guard.py" test | tail -1
echo "installed $ver -> $DST"
