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

# Concurrent init requests must serialize under the root-only lock: exactly one
# request may create an active transaction.
export S5M_MIGRATION_STATE_DIR="$tmp/concurrent-state"
mkdir -p "$S5M_MIGRATION_STATE_DIR"
chmod 0700 "$S5M_MIGRATION_STATE_DIR"
if python3 "$tool" init --direction native-to-compose >"$tmp/concurrent-a.json" 2>"$tmp/concurrent-a.err" &
then pid_a=$!; else echo "could not start first concurrent init" >&2; exit 1; fi
if python3 "$tool" init --direction compose-to-native >"$tmp/concurrent-b.json" 2>"$tmp/concurrent-b.err" &
then pid_b=$!; else echo "could not start second concurrent init" >&2; exit 1; fi
set +e
wait "$pid_a"; rc_a=$?
wait "$pid_b"; rc_b=$?
set -e
successes=0
[[ "$rc_a" -eq 0 ]] && successes=$((successes + 1))
[[ "$rc_b" -eq 0 ]] && successes=$((successes + 1))
[[ "$successes" -eq 1 ]] || { echo "concurrent init must have exactly one winner" >&2; exit 1; }
python3 "$tool" status | python3 -c 'import json,sys; assert len(json.load(sys.stdin)["transactions"]) == 1'

# A symlinked lock must not be followed or modify its target.
export S5M_MIGRATION_STATE_DIR="$tmp/lock-symlink-state"
mkdir -m 0700 "$S5M_MIGRATION_STATE_DIR"
printf 'do-not-touch\n' >"$tmp/lock-target"
chmod 0600 "$tmp/lock-target"
ln -s "$tmp/lock-target" "$S5M_MIGRATION_STATE_DIR/.lock"
if python3 "$tool" init --direction native-to-compose >"$tmp/lock-link.log" 2>&1; then
  echo "symlink lock unexpectedly succeeded" >&2
  exit 1
fi
grep -Fq 'cannot acquire transaction lock' "$tmp/lock-link.log"
[[ "$(cat "$tmp/lock-target")" == "do-not-touch" ]]

# A corrupt persisted transaction must never be silently skipped.
export S5M_MIGRATION_STATE_DIR="$tmp/corrupt-state"
mkdir -m 0700 "$S5M_MIGRATION_STATE_DIR"
printf '{not-json\n' >"$S5M_MIGRATION_STATE_DIR/00000000-0000-4000-8000-000000000000.json"
chmod 0600 "$S5M_MIGRATION_STATE_DIR/00000000-0000-4000-8000-000000000000.json"
if python3 "$tool" status >"$tmp/corrupt.log" 2>&1; then
  echo "corrupt transaction state unexpectedly passed" >&2
  exit 1
fi
grep -Fq 'unreadable or corrupt' "$tmp/corrupt.log"


# Persisted JSON must have a known schema, valid enum values and a canonical
# UUID that matches the filename. Each malformed record fails closed.
export S5M_MIGRATION_STATE_DIR="$tmp/persisted-contracts"
mkdir -m 0700 "$S5M_MIGRATION_STATE_DIR"
python3 - "$S5M_MIGRATION_STATE_DIR" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
base = {
    "schema": 1,
    "id": "11111111-1111-4111-8111-111111111111",
    "direction": "native-to-compose",
    "state": "created",
    "created_at": "2026-01-01T00:00:00+00:00",
    "updated_at": "2026-01-01T00:00:00+00:00",
}
cases = {
    "unknown-schema": ({**base, "schema": 2}, "11111111-1111-4111-8111-111111111111.json", "unknown transaction state schema"),
    "unknown-state": ({**base, "state": "surprise"}, "22222222-2222-4222-8222-222222222222.json", "unsupported values"),
    "unknown-direction": ({**base, "direction": "unknown"}, "33333333-3333-4333-8333-333333333333.json", "unsupported values"),
    "invalid-uuid": ({**base, "id": "not-a-uuid"}, "44444444-4444-4444-8444-444444444444.json", "not a valid UUID"),
    "filename-mismatch": ({**base, "id": "55555555-5555-4555-8555-555555555555"}, "66666666-6666-4666-8666-666666666666.json", "does not match its filename"),
}
for name, (value, filename, _) in cases.items():
    folder = root / name
    folder.mkdir(mode=0o700)
    record = folder / filename
    record.write_text(json.dumps(value) + "\\n", encoding="utf-8")
    record.chmod(0o600)
PY
while IFS='|' read -r case_name expected; do
  export S5M_MIGRATION_STATE_DIR="$tmp/persisted-contracts/$case_name"
  if python3 "$tool" status >"$tmp/$case_name.log" 2>&1; then
    echo "malformed persisted state unexpectedly passed: $case_name" >&2
    exit 1
  fi
  grep -Fq "$expected" "$tmp/$case_name.log"
done <<'CASES'
unknown-schema|unknown transaction state schema
unknown-state|unsupported values
unknown-direction|unsupported values
invalid-uuid|not a valid UUID
filename-mismatch|does not match its filename
CASES

echo "Migration transaction state-machine contract tests passed."
