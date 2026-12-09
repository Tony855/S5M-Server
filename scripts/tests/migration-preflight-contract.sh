#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$EUID" -eq 0 ]] || { echo "root is required" >&2; exit 1; }
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/state" "$tmp/bin"
printf 'native\n' >"$tmp/state/deployment-mode"
printf 'S5M_JWT_SECRET=never-print-this-value\n' >"$tmp/state/config.env"
chmod 0600 "$tmp/state/config.env"

cat >"$tmp/bin/systemctl" <<'SH'
#!/usr/bin/env bash
[[ "$1" == is-active && "$2" == --quiet && ( "$3" == s5m-server || "$3" == postgresql ) ]]
SH
cat >"$tmp/bin/pg_lsclusters" <<'SH'
#!/usr/bin/env bash
printf '17 main 5432 online postgres /var/lib/postgresql/17/main /var/log/postgresql/postgresql-17-main.log\n'
SH
cat >"$tmp/bin/ss" <<'SH'
#!/usr/bin/env bash
printf 'LISTEN 0 4096 127.0.0.1:18086 0.0.0.0:*\n'
SH
cat >"$tmp/bin/runuser" <<'SH'
#!/usr/bin/env bash
printf '1|2\n'
SH
chmod +x "$tmp/bin/"*

export PATH="$tmp/bin:/usr/bin:/bin"
export S5M_SERVER_MODE_DIR="$tmp/state"
export S5M_SERVER_MODE_FILE="$tmp/state/deployment-mode"
export S5M_SERVER_ENV_FILE="$tmp/state/config.env"
output="$(bash "$ROOT/scripts/s5m-migration-preflight.sh" --source native)"
grep -Fq 'Preflight inventory passed for source mode: native' <<<"$output"
! grep -Fq 'never-print-this-value' <<<"$output"

# A wrong source selection must fail without changing marker or config.
before="$(sha256sum "$tmp/state/deployment-mode" "$tmp/state/config.env")"
if bash "$ROOT/scripts/s5m-migration-preflight.sh" --source docker >"$tmp/mismatch.log" 2>&1; then
  echo "mismatched source unexpectedly passed" >&2
  exit 1
fi
grep -Fq 'requested source mode does not match' "$tmp/mismatch.log"
after="$(sha256sum "$tmp/state/deployment-mode" "$tmp/state/config.env")"
[[ "$before" == "$after" ]]

# Symlinked marker must fail closed and must not be followed.
mv "$tmp/state/deployment-mode" "$tmp/state/mode-target"
ln -s "$tmp/state/mode-target" "$tmp/state/deployment-mode"
if bash "$ROOT/scripts/s5m-migration-preflight.sh" >"$tmp/symlink.log" 2>&1; then
  echo "symlink marker unexpectedly passed" >&2
  exit 1
fi
grep -Fq 'directory or marker is a symlink' "$tmp/symlink.log"
! grep -Fq 'never-print-this-value' "$tmp/symlink.log"

# Restore a regular marker before testing the Compose source path.
rm -f "$tmp/state/deployment-mode"
printf 'docker\\n' >"$tmp/state/deployment-mode"

# Compose preflight must require both real services to be healthy, not merely
# accept a successful "docker compose ps" invocation.
printf 'docker\n' >"$tmp/state/deployment-mode"
: >"$tmp/state/compose.yml"
cat >"$tmp/bin/docker" <<'SH'
#!/usr/bin/env bash
case "$*" in
  info|compose\ version) exit 0 ;;
  *"ps --format json"*)
    health="${FAKE_COMPOSE_HEALTH:-healthy}"
    printf '[{"Service":"postgres","State":"running","Health":"%s"},{"Service":"s5m-server","State":"running","Health":"%s"}]\n' "$health" "$health"
    ;;
  *) exit 1 ;;
esac
SH
chmod +x "$tmp/bin/docker"
export S5M_SERVER_COMPOSE_FILE="$tmp/state/compose.yml"
export S5M_SERVER_COMPOSE_PROJECT_NAME="migration-preflight-test"
export FAKE_COMPOSE_HEALTH=healthy
output="$(bash "$ROOT/scripts/s5m-migration-preflight.sh" --source docker)"
grep -Fq 'PostgreSQL and S5M Server containers are running and healthy' <<<"$output"

export FAKE_COMPOSE_HEALTH=unhealthy
if bash "$ROOT/scripts/s5m-migration-preflight.sh" --source docker >"$tmp/unhealthy.log" 2>&1; then
  echo "unhealthy Compose services unexpectedly passed preflight" >&2
  exit 1
fi
grep -Fq 'must both be running and healthy' "$tmp/unhealthy.log"

echo "Read-only migration preflight tests passed."
