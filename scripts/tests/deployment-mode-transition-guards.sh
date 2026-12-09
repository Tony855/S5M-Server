#!/usr/bin/env bash
set -Eeuo pipefail

[[ "$EUID" -eq 0 ]] || { echo "root is required" >&2; exit 1; }
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fixture="$tmp/compose-source"
mkdir -p "$fixture/scripts/lib" "$fixture/server" "$tmp/bin" "$tmp/state"
cp "$ROOT/scripts/install-server-compose.sh" "$fixture/scripts/"
cp "$ROOT/scripts/lib/config-env-transaction.sh" "$ROOT/scripts/lib/deployment-mode.sh" "$fixture/scripts/lib/"
cat >"$tmp/bin/docker" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$DOCKER_LOG"
exit 99
SH
chmod +x "$tmp/bin/docker"
printf 'S5M_ADMIN_PASSWORD=sentinel-config-value\n' >"$tmp/config.env"
printf 'native\n' >"$tmp/state/deployment-mode"
before="$(sha256sum "$tmp/config.env" | cut -d' ' -f1)"
: >"$tmp/docker.log"

status=0
(
  export PATH="$tmp/bin:$PATH"
  export DOCKER_LOG="$tmp/docker.log"
  export S5M_SERVER_ENV_FILE="$tmp/config.env"
  export S5M_SERVER_MODE_DIR="$tmp/state"
  export S5M_SERVER_MODE_FILE="$tmp/state/deployment-mode"
  export S5M_SERVER_COMPOSE_PROJECT_NAME="transition-guard-test"
  bash "$fixture/scripts/install-server-compose.sh"
) >"$tmp/native-marker.log" 2>&1 || status=$?
[[ "$status" -ne 0 ]]
grep -Fq "检测到原生部署标记；拒绝切换到 Docker Compose" "$tmp/native-marker.log"
[[ "$(sha256sum "$tmp/config.env" | cut -d' ' -f1)" == "$before" ]]
[[ ! -s "$tmp/docker.log" ]]
echo "Compose installer refuses native-mode transition before config or Docker changes."

# A symlink that resolves to a valid docker marker must still be rejected.
printf 'docker\n' >"$tmp/docker-mode-target"
rm -f "$tmp/state/deployment-mode"
ln -s "$tmp/docker-mode-target" "$tmp/state/deployment-mode"
status=0
(
  export PATH="$tmp/bin:$PATH"
  export DOCKER_LOG="$tmp/docker.log"
  export S5M_SERVER_ENV_FILE="$tmp/config.env"
  export S5M_SERVER_MODE_DIR="$tmp/state"
  export S5M_SERVER_MODE_FILE="$tmp/state/deployment-mode"
  export S5M_SERVER_COMPOSE_PROJECT_NAME="transition-guard-test"
  bash "$fixture/scripts/install-server-compose.sh"
) >"$tmp/symlink-marker.log" 2>&1 || status=$?
[[ "$status" -ne 0 ]]
grep -Fq "部署状态目录或模式标记不能是符号链接" "$tmp/symlink-marker.log"
[[ "$(sha256sum "$tmp/config.env" | cut -d' ' -f1)" == "$before" ]]
[[ ! -s "$tmp/docker.log" ]]
echo "Compose installer refuses symlink deployment markers before config or Docker changes."

# A FIFO marker must be rejected immediately; reading it could otherwise hang
# the native installer and the Compose installer could mutate config first.
rm -f "$tmp/state/deployment-mode"
mkfifo "$tmp/state/deployment-mode"
status=0
(
  export PATH="$tmp/bin:$PATH"
  export DOCKER_LOG="$tmp/docker.log"
  export S5M_SERVER_ENV_FILE="$tmp/config.env"
  export S5M_SERVER_MODE_DIR="$tmp/state"
  export S5M_SERVER_MODE_FILE="$tmp/state/deployment-mode"
  export S5M_SERVER_COMPOSE_PROJECT_NAME="transition-guard-test"
  timeout 5 bash "$fixture/scripts/install-server-compose.sh"
) >"$tmp/fifo-marker.log" 2>&1 || status=$?
[[ "$status" -ne 0 && "$status" -ne 124 ]]
grep -Fq "部署模式标记必须是普通文件" "$tmp/fifo-marker.log"
[[ "$(sha256sum "$tmp/config.env" | cut -d' ' -f1)" == "$before" ]]
[[ ! -s "$tmp/docker.log" ]]
echo "Compose installer rejects FIFO deployment markers without blocking or mutating config."

# Native installer runs only on Debian 13, so verify its early fail-closed
# guard structurally on every CI runner rather than bypassing its OS preflight.
python3 - "$ROOT/scripts/install-server-native.sh" "$ROOT/scripts/install-server-compose.sh" <<'PY'
from pathlib import Path
import sys
native, compose = (Path(p).read_text() for p in sys.argv[1:])
native_type_guard = '[[ ! -e "$MODE_FILE" || -f "$MODE_FILE" ]] || die "部署模式标记必须是普通文件；拒绝读取 FIFO、设备或目录。"'
compose_type_guard = '[[ ! -e "$MODE_FILE" || -f "$MODE_FILE" ]] || die "部署模式标记必须是普通文件；拒绝读取 FIFO、设备或目录。"'
native_mode_guard = '[[ -z "$MODE_STATE" || "$MODE_STATE" == native || "$MODE_STATE" == native-initializing ]] || die "检测到 Docker 部署标记；禁止自动切换或覆盖。"'
compose_mode_guard = 'if [[ -f "$MODE_FILE" ]] && [[ "$(cat "$MODE_FILE")" != "docker" ]]; then'
for name, source, guard, mutations in (
    ("native marker type", native, native_type_guard, ('MODE_STATE="$(cat "$MODE_FILE" 2>/dev/null || true)"', 'install -d -o root -g root -m 0750 "$MODE_DIR"')),
    ("compose marker type", compose, compose_type_guard, ('install -d -o root -g root -m 0750 "$MODE_DIR"', 's5m_config_transaction_begin "$ENV_FILE" "$MODE_DIR"')),
    ("native opposite-mode", native, native_mode_guard, ('install -d -o root -g root -m 0750 "$MODE_DIR"', 's5m_config_transaction_begin "$ENV_FILE" "$MODE_DIR"')),
    ("compose opposite-mode", compose, compose_mode_guard, ('install -d -o root -g root -m 0750 "$MODE_DIR"', 's5m_config_transaction_begin "$ENV_FILE" "$MODE_DIR"')),
):
    position = source.find(guard)
    assert position >= 0, f"{name} guard is missing"
    for mutation in mutations:
        target = source.find(mutation)
        assert target >= 0 and position < target, f"{name} guard must precede {mutation}"
print("Native and Compose opposite-mode guards precede config mutations.")
PY

echo "Deployment mode transition guard tests passed."
