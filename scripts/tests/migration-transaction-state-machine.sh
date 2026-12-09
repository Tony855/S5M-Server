#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$EUID" -eq 0 ]] || { echo "root is required" >&2; exit 1; }
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export S5M_MIGRATION_STATE_DIR="$tmp/state"
tool="$ROOT/scripts/s5m-migration-transaction.py"

python3 "$tool" init --direction native-to-compose >"$tmp/init.json"
id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$tmp/init.json")"
[[ "$(stat -c '%a' "$tmp/state")" == 700 ]]
[[ "$(stat -c '%a' "$tmp/state/$id.json")" == 600 ]]
[[ "$(stat -c '%a' "$tmp/state/.lock")" == 600 ]]

python3 "$tool" advance --id "$id" --to inventoried >/dev/null
python3 "$tool" advance --id "$id" --to backup_verified >/dev/null
python3 "$tool" status --id "$id" >"$tmp/status.json"
grep -Fq '"state": "backup_verified"' "$tmp/status.json"

# An invalid transition must not alter the persisted state.
if python3 "$tool" advance --id "$id" --to target_active >"$tmp/invalid.log" 2>&1; then
  echo "illegal state transition unexpectedly succeeded" >&2
  exit 1
fi
grep -Fq 'illegal transition' "$tmp/invalid.log"
python3 "$tool" status --id "$id" | grep -Fq '"state": "backup_verified"'

# A second active transaction must be rejected.
if python3 "$tool" init --direction compose-to-native >"$tmp/second.log" 2>&1; then
  echo "parallel active transaction unexpectedly succeeded" >&2
  exit 1
fi
grep -Fq 'unfinished migration transaction already exists' "$tmp/second.log"

# State symlinks and insecure permissions must fail closed.
mv "$tmp/state/$id.json" "$tmp/state/$id.real"
ln -s "$tmp/state/$id.real" "$tmp/state/$id.json"
if python3 "$tool" status --id "$id" >"$tmp/symlink.log" 2>&1; then
  echo "symlink transaction state unexpectedly succeeded" >&2
  exit 1
fi
grep -Fq 'must be a regular file' "$tmp/symlink.log"

# Refuse a state directory whose ancestor is a symlink, even if the final
# directory does not exist yet and would otherwise be created via that link.
mkdir -m 0700 "$tmp/real-state-root"
ln -s "$tmp/real-state-root" "$tmp/state-ancestor-link"
export S5M_MIGRATION_STATE_DIR="$tmp/state-ancestor-link/nested"
if python3 "$tool" init --direction native-to-compose >"$tmp/ancestor.log" 2>&1; then
  echo "symlink ancestor for transaction state unexpectedly succeeded" >&2
  exit 1
fi
grep -Fq 'state path contains a symlink directory component' "$tmp/ancestor.log"
[[ ! -e "$tmp/real-state-root/nested" ]]

echo "Migration transaction state-machine contract tests passed."
