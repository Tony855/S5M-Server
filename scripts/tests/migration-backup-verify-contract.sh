#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$EUID" -eq 0 ]] || { echo "root is required" >&2; exit 1; }
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/secure"
for name in database.dump roles.sql config.env runtime.env; do
  printf 'fixture-%s\n' "$name" >"$tmp/secure/$name"
  chmod 0600 "$tmp/secure/$name"
done
cat >"$tmp/bin/pg_restore" <<'SH'
#!/usr/bin/env bash
[[ "$1" == --list && -s "$2" ]]
SH
chmod +x "$tmp/bin/pg_restore"
export PATH="$tmp/bin:/usr/bin:/bin"
args=(--database-archive "$tmp/secure/database.dump"
      --roles-file "$tmp/secure/roles.sql"
      --config-file "$tmp/secure/config.env"
      --runtime-file "$tmp/secure/runtime.env")
output="$(bash "$ROOT/scripts/s5m-migration-backup-verify.sh" "${args[@]}")"
grep -Fq 'Backup artifact checks passed' <<<"$output"

# Insecure mode must fail, and the file contents must not be disclosed.
chmod 0644 "$tmp/secure/config.env"
if bash "$ROOT/scripts/s5m-migration-backup-verify.sh" "${args[@]}" >"$tmp/insecure.log" 2>&1; then
  echo "insecure config snapshot unexpectedly passed" >&2
  exit 1
fi
grep -Fq 'config snapshot must be non-empty root:root mode 0600' "$tmp/insecure.log"
! grep -Fq 'fixture-config.env' "$tmp/insecure.log"

# Symlinks are rejected even if the target is a protected regular file.
chmod 0600 "$tmp/secure/config.env"
mv "$tmp/secure/runtime.env" "$tmp/secure/runtime-target"
ln -s "$tmp/secure/runtime-target" "$tmp/secure/runtime.env"
if bash "$ROOT/scripts/s5m-migration-backup-verify.sh" "${args[@]}" >"$tmp/symlink.log" 2>&1; then
  echo "symlink runtime snapshot unexpectedly passed" >&2
  exit 1
fi
grep -Fq 'runtime snapshot is missing, non-regular, or a symlink' "$tmp/symlink.log"

echo "Migration backup artifact verification tests passed."
