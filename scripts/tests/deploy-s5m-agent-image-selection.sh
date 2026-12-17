#!/usr/bin/env bash
set -Eeuo pipefail

run_as_root() {
  if (( EUID == 0 )); then
    "$@"
  else
    command sudo "$@"
  fi
}

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="$ROOT/scripts/deploy-s5m-agent.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Root-run tests must execute a root-owned deployment script and helper tree.
TRUSTED_DIR="$TMP/trusted"
run_as_root install -d -o root -g root -m 0755 "$TRUSTED_DIR/lib"
run_as_root install -o root -g root -m 0755 "$SCRIPT" "$TRUSTED_DIR/deploy-s5m-agent.sh"
run_as_root install -o root -g root -m 0644 "$ROOT/scripts/lib/agent-image-export.sh" "$TRUSTED_DIR/lib/agent-image-export.sh"
run_as_root install -o root -g root -m 0644 "$ROOT/scripts/lib/image-identity.sh" "$TRUSTED_DIR/lib/image-identity.sh"
SCRIPT="$TRUSTED_DIR/deploy-s5m-agent.sh"

mkdir -p "$TMP/bin"
cat > "$TMP/bin/docker" <<'DOCKER'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$DOCKER_CALL_LOG"
case "${1:-} ${2:-}" in
  "info") exit 0 ;;
  "pull"*)
    [[ "${MOCK_PULL_FAIL:-0}" != 1 ]] || exit 1
    exit 0
    ;;
  "image inspect")
    [[ "${MOCK_INSPECT_FAIL:-0}" != 1 ]] || exit 1
    if [[ "${3:-}" == "--format" && "${4:-}" == *"org.opencontainers.image.version"* ]]; then
      if [[ "${5:-}" == *"no-smartdns"* && -n "${MOCK_NO_SMARTDNS_VERSION:-}" ]]; then
        printf '%s\n' "${MOCK_NO_SMARTDNS_VERSION}"
      else
        printf '%s\n' '1.4.7'
      fi
    elif [[ "${3:-}" == "--format" ]]; then
      printf '%s|%s\n' 'https://github.com/Tony855/S5M-Server' '0123456789abcdef0123456789abcdef01234567'
    fi
    exit 0
    ;;
  "tag") exit 0 ;;
  "ps"*) exit 0 ;;
  *) exit 0 ;;
esac
DOCKER
chmod +x "$TMP/bin/docker"

run_menu() {
  local config="$1" status=0
  shift
  run_as_root chown root:root "$config"
  run_as_root chmod 0600 "$config"
  if ! printf '20\n0\n' | run_as_root env PATH="$TMP/bin:$PATH" \
    CONFIG_FILE="$config" DOCKER_CALL_LOG="$TMP/docker.log" "$@" \
    bash "$SCRIPT" menu >"$TMP/output.log" 2>&1; then
    cat "$TMP/output.log" >&2
    cat "$TMP/docker.log" >&2
    status=1
  fi
  run_as_root chown "$(id -u):$(id -g)" "$config" 2>/dev/null || true
  run_as_root chmod 0600 "$config" 2>/dev/null || true
  return "$status"
}

run_menu_exit() {
  local config="$1" status=0
  run_as_root chown root:root "$config"
  run_as_root chmod 0600 "$config"
  if ! printf '0\n' | run_as_root env PATH="$TMP/bin:$PATH" \
    CONFIG_FILE="$config" DOCKER_CALL_LOG="$TMP/docker.log" \
    bash "$SCRIPT" menu >"$TMP/output.log" 2>&1; then
    cat "$TMP/output.log" >&2
    cat "$TMP/docker.log" >&2
    status=1
  fi
  run_as_root chown "$(id -u):$(id -g)" "$config" 2>/dev/null || true
  run_as_root chmod 0600 "$config" 2>/dev/null || true
  return "$status"
}

trap 'status=$?; echo "image-selection test failed at line ${LINENO} (exit ${status})" >&2; exit "$status"' ERR

# Retired generic image references are migrated to the canonical no-SmartDNS
# package while preserving the tag; migration must not touch the running
# container or data directory.
cat > "$TMP/legacy.conf" <<'CONF'
IMAGE=ghcr.io/tony855/s5m-agent:dev
CONF
: > "$TMP/docker.log"
run_menu_exit "$TMP/legacy.conf"
grep -Fxq 'IMAGE=ghcr.io/tony855/s5m-agent-no-smartdns:dev' "$TMP/legacy.conf"
grep -Fq '已迁移为：ghcr.io/tony855/s5m-agent-no-smartdns:dev' "$TMP/output.log"
if grep -Eq '^(stop|rm|run|restart|pull) ' "$TMP/docker.log"; then
  echo "Legacy image migration unexpectedly changed Docker resources" >&2
  cat "$TMP/docker.log" >&2
  exit 1
fi

# Existing saved configs must migrate the previous loopback-only Web default
# without changing the Mihomo loopback mappings.
cat > "$TMP/legacy-ports.conf" <<'CONF'
PORT_MAP=(
  "-p" "127.0.0.1:80:80/tcp"
  "-p" "127.0.0.1:7890:7890/tcp"
  "-p" "127.0.0.1:7890:7890/udp"
)
CONF
run_menu_exit "$TMP/legacy-ports.conf"
grep -Fq '0.0.0.0:80:80/tcp' "$TMP/output.log"
grep -Fq '0.0.0.0:80:80/tcp' "$TMP/legacy-ports.conf"
grep -Fq '127.0.0.1:7890:7890/tcp' "$TMP/legacy-ports.conf"
grep -Fq '127.0.0.1:7890:7890/udp' "$TMP/legacy-ports.conf"

# The image selector is reachable from the first menu item and persists the
# selected canonical image without recreating or stopping the running container.
: > "$TMP/menu-selection.conf"
run_as_root chown root:root "$TMP/menu-selection.conf"
run_as_root chmod 0600 "$TMP/menu-selection.conf"
: > "$TMP/docker.log"
if ! printf '1\n2\n1.4.7\n0\n' | run_as_root env PATH="$TMP/bin:$PATH" \
  CONFIG_FILE="$TMP/menu-selection.conf" DOCKER_CALL_LOG="$TMP/docker.log" \
  bash "$SCRIPT" menu >"$TMP/menu-selection.log" 2>&1; then
  cat "$TMP/menu-selection.log" >&2
  cat "$TMP/docker.log" >&2
  exit 1
fi
grep -Fq '选择 Agent 镜像（SmartDNS / No-SmartDNS）' "$TMP/menu-selection.log"
grep -Fq '请选择官方 Agent 镜像类型：' "$TMP/menu-selection.log"
grep -Fq 'IMAGE=ghcr.io/tony855/s5m-agent-no-smartdns:1.4.7' "$TMP/menu-selection.conf"
grep -Fq 'pull ghcr.io/tony855/s5m-agent-no-smartdns:1.4.7' "$TMP/docker.log"
if grep -Eq '^(stop|rm|run|restart) ' "$TMP/docker.log"; then
  echo "Menu image selection unexpectedly changed container lifecycle" >&2
  cat "$TMP/docker.log" >&2
  exit 1
fi

# The interactive image selector offers only the two canonical package names.
grep -Fq 'SMARTDNS_IMAGE="ghcr.io/tony855/s5m-agent-smartdns:latest"' "$SCRIPT"
grep -Fq 'NO_SMARTDNS_IMAGE="ghcr.io/tony855/s5m-agent-no-smartdns:latest"' "$SCRIPT"
grep -Fq '只允许使用上述两个官方镜像' "$SCRIPT"
grep -Fq '0.0.0.0:80:80/tcp' "$SCRIPT"
grep -Fq '127.0.0.1:7890:7890/tcp' "$SCRIPT"
grep -Fq '127.0.0.1:7890:7890/udp' "$SCRIPT"
grep -Fq 'ALLOW_PUBLIC_WEB_BIND:-true' "$SCRIPT"
grep -Fq 'HTTP 无 TLS' "$SCRIPT"
# Generic Linux deployment must not require a host TUN device: map it and grant
# NET_ADMIN only when the host exposes the TUN character device.
grep -Fq 'if [[ -c /dev/net/tun ]]; then' "$SCRIPT"
grep -Fq 'DEVICE_MAP=("--device" "/dev/net/tun:/dev/net/tun")' "$SCRIPT"
grep -Fq 'CAP_ADD=("--cap-add" "NET_ADMIN")' "$SCRIPT"

# Successful pull selects and persists only the no-SmartDNS image.
cat > "$TMP/success.conf" <<'CONF'
IMAGE=ghcr.io/tony855/s5m-agent-smartdns:dev
CONF
: > "$TMP/docker.log"
run_menu "$TMP/success.conf"
echo '--- success output ---' >&2; cat "$TMP/output.log" >&2
echo '--- docker calls ---' >&2; cat "$TMP/docker.log" >&2
grep -Fxq 'IMAGE=ghcr.io/tony855/s5m-agent-no-smartdns:1.4.7' "$TMP/success.conf"
grep -Fq 'pull ghcr.io/tony855/s5m-agent-smartdns:latest' "$TMP/docker.log"
grep -Fq 'pull ghcr.io/tony855/s5m-agent-no-smartdns:latest' "$TMP/docker.log"
grep -Fq 'tag ghcr.io/tony855/s5m-agent-smartdns:latest ghcr.io/tony855/s5m-agent-smartdns:1.4.7' "$TMP/docker.log"
grep -Fq 'tag ghcr.io/tony855/s5m-agent-no-smartdns:latest ghcr.io/tony855/s5m-agent-no-smartdns:1.4.7' "$TMP/docker.log"
if grep -Eq '^(stop|rm|run|restart) ' "$TMP/docker.log"; then
  echo "Image selection unexpectedly changed container lifecycle" >&2
  cat "$TMP/docker.log" >&2
  exit 1
fi

# Failed pull must not change the selected image or persisted configuration.
cat > "$TMP/failure.conf" <<'CONF'
IMAGE=ghcr.io/tony855/s5m-agent-smartdns:dev
CONF
cp "$TMP/failure.conf" "$TMP/failure.expected"
: > "$TMP/docker.log"
run_menu "$TMP/failure.conf" MOCK_PULL_FAIL=1
cmp -s "$TMP/failure.expected" "$TMP/failure.conf"
if grep -Eq '^(stop|rm|run|restart) ' "$TMP/docker.log"; then
  echo "Failed image pull unexpectedly changed container lifecycle" >&2
  cat "$TMP/docker.log" >&2
  exit 1
fi

# A successful pull followed by a failed local inspect must also keep selection.
cat > "$TMP/inspect-failure.conf" <<'CONF'
IMAGE=ghcr.io/tony855/s5m-agent-smartdns:dev
CONF
cp "$TMP/inspect-failure.conf" "$TMP/inspect-failure.expected"
: > "$TMP/docker.log"
run_menu "$TMP/inspect-failure.conf" MOCK_INSPECT_FAIL=1
cmp -s "$TMP/inspect-failure.expected" "$TMP/inspect-failure.conf"

# Different stable versions must fail closed without changing config.
cat > "$TMP/version-mismatch.conf" <<'CONF'
IMAGE=ghcr.io/tony855/s5m-agent-smartdns:dev
CONF
cp "$TMP/version-mismatch.conf" "$TMP/version-mismatch.expected"
: > "$TMP/docker.log"
run_menu "$TMP/version-mismatch.conf" MOCK_NO_SMARTDNS_VERSION=1.4.8
cmp -s "$TMP/version-mismatch.expected" "$TMP/version-mismatch.conf"
grep -Fq 'GHCR latest image versions do not match' "$TMP/output.log"
if grep -Eq '^tag ' "$TMP/docker.log"; then
  echo "Mismatched image versions unexpectedly received immutable aliases" >&2
  cat "$TMP/docker.log" >&2
  exit 1
fi
if grep -Eq '^(stop|rm|run|restart) ' "$TMP/docker.log"; then
  echo "Mismatched image versions unexpectedly changed container lifecycle" >&2
  cat "$TMP/docker.log" >&2
  exit 1
fi

echo "No-SmartDNS image pull selection and failure-path tests passed."


# Explicit data wipe must verify an external archive, retain the previous
# container under a rollback name, and delete that rollback only after routed
# ingress provisioning succeeds.
grep -Fq '破坏性清理前备份持久化数据到' "$SCRIPT"
grep -Fq '数据备份、权限或完整性校验失败，拒绝删除数据' "$SCRIPT"
grep -Fq 'mktemp --suffix=.tar.gz "${DATA_DIR}.backup.' "$SCRIPT"
grep -Fq 'chmod 0600 -- "${wipe_backup_path}"' "$SCRIPT"
grep -Fq 'tar -tzf "${wipe_backup_path}"' "$SCRIPT"
grep -Fq 'validate_wipe_archive "${backup_path}" "${expected_dir}"' "$SCRIPT"
grep -Fq 'member.issym() or member.islnk()' "$SCRIPT"
grep -Fq 'not (member.isdir() or member.isfile())' "$SCRIPT"
grep -Fq 'member.mode & 0o7000' "$SCRIPT"
backup_line="$(grep -nF 'tar -C "$(dirname -- "${DATA_DIR}")" -czf "${wipe_backup_path}" "$(basename -- "${DATA_DIR}")"' "$SCRIPT" | cut -d: -f1)"
container_rename_line="$(grep -nF 'docker rename "${CONTAINER_NAME}" "${backup_container}"' "$SCRIPT" | head -n1 | cut -d: -f1)"
data_remove_line="$(grep -nF 'if ! rm -rf -- "${DATA_DIR}"; then' "$SCRIPT" | head -n1 | cut -d: -f1)"
ingress_provision_line="$(grep -nF 'if ! provision_per_client_ingress "" "" "" "$backup_container"; then' "$SCRIPT" | cut -d: -f1)"
backup_remove_line="$(grep -nF 'docker rm "${backup_container}"' "$SCRIPT" | head -n1 | cut -d: -f1)"
[[ -n "$backup_line" && -n "$container_rename_line" && -n "$data_remove_line" && -n "$ingress_provision_line" && -n "$backup_remove_line" ]]
(( backup_line < container_rename_line && container_rename_line < data_remove_line &&
   data_remove_line < ingress_provision_line && ingress_provision_line < backup_remove_line ))

# A rollback may restart the previous container only after the archived data
# has been restored successfully. A missing rollback container is not success.
rollback_start="$(grep -nF 'if [[ "${wipe_data}" == "true" ]] && ! restore_wiped_data "${backup_path}"; then' "$SCRIPT" | cut -d: -f1)"
rollback_container="$(grep -nF 'restore_previous_container "${backup_container}"' "$SCRIPT" | head -n1 | cut -d: -f1)"
grep -Fq '数据回滚备份必须由 root 拥有且权限不得宽于 0600' "$SCRIPT"
grep -Fq '持久化数据尚未恢复，拒绝启动旧 Agent' "$SCRIPT"
grep -Fq '旧容器回滚副本不存在' "$SCRIPT"
[[ -n "$rollback_start" && -n "$rollback_container" && "$rollback_start" -lt "$rollback_container" ]]

# The legacy automatic deploy entry point must preserve data by default.
grep -Fqx 'FULL_RESET="${FULL_RESET:-false}"' "$SCRIPT"
grep -Fqx 'WIPE_DATA="${WIPE_DATA:-false}"' "$SCRIPT"
grep -Fq 'if [[ "${wipe_data}" == "true" ]] && ! confirm_data_wipe; then' "$SCRIPT"

# A non-interactive full reset without an explicit path confirmation must stop
# before touching any container, image, or data directory.
: > "$TMP/docker.log"
if run_as_root env PATH="$TMP/bin:$PATH" CONFIG_FILE="$TMP/empty.conf" \
  DATA_DIR="$TMP/auto-reset-data" DOCKER_CALL_LOG="$TMP/docker.log" FULL_RESET=true \
  bash "$SCRIPT" deploy >"$TMP/auto-reset.log" 2>&1; then
  echo "Automatic full reset unexpectedly proceeded without data-wipe consent" >&2
  cat "$TMP/auto-reset.log" >&2
  exit 1
fi
if grep -Eq '^(stop|rm|run|pull|rmi|image prune) ' "$TMP/docker.log"; then
  echo "Unconfirmed full reset touched Docker resources" >&2
  cat "$TMP/docker.log" >&2
  exit 1
fi
grep -Fq 'ALLOW_DATA_WIPE=true' "$TMP/auto-reset.log"


# Config is executable shell input: reject writable files and symlinks before source.
cat > "$TMP/insecure.conf" <<'CONF'
IMAGE=ghcr.io/tony855/s5m-agent-smartdns:dev
CONF
run_as_root chown root:root "$TMP/insecure.conf"
run_as_root chmod 0666 "$TMP/insecure.conf"
if run_as_root env PATH="$TMP/bin:$PATH" CONFIG_FILE="$TMP/insecure.conf" \
  DOCKER_CALL_LOG="$TMP/docker.log" bash "$SCRIPT" menu </dev/null >"$TMP/insecure.log" 2>&1; then
  echo "group/world-writable config unexpectedly loaded" >&2
  exit 1
fi
grep -Fq '配置文件必须由 root 拥有且不得允许组或其他用户写入' "$TMP/insecure.log"

cat > "$TMP/symlink-target.conf" <<'CONF'
IMAGE=ghcr.io/tony855/s5m-agent-smartdns:dev
CONF
run_as_root chown root:root "$TMP/symlink-target.conf"
run_as_root chmod 0600 "$TMP/symlink-target.conf"
ln -s "$TMP/symlink-target.conf" "$TMP/config-link.conf"
if run_as_root env PATH="$TMP/bin:$PATH" CONFIG_FILE="$TMP/config-link.conf" \
  DOCKER_CALL_LOG="$TMP/docker.log" bash "$SCRIPT" menu </dev/null >"$TMP/symlink.log" 2>&1; then
  echo "symlink config unexpectedly loaded" >&2
  exit 1
fi
grep -Fq '拒绝加载非普通文件或符号链接配置' "$TMP/symlink.log"

# Legacy root-owned readable config remains loadable but is tightened before source.
cat > "$TMP/legacy-readable.conf" <<'CONF'
IMAGE=ghcr.io/tony855/s5m-agent-smartdns:dev
CONF
run_as_root chown root:root "$TMP/legacy-readable.conf"
run_as_root chmod 0644 "$TMP/legacy-readable.conf"
printf '0\n' | run_as_root env PATH="$TMP/bin:$PATH" CONFIG_FILE="$TMP/legacy-readable.conf" \
  DOCKER_CALL_LOG="$TMP/docker.log" bash "$SCRIPT" menu >"$TMP/legacy-readable.log" 2>&1
run_as_root test "$(stat -c '%a' "$TMP/legacy-readable.conf")" = "600"

# Atomic save must preserve array entries containing spaces and keep mode 0600.
cat > "$TMP/roundtrip.conf" <<'CONF'
CONTAINER_NAME='agent test'
IMAGE=ghcr.io/tony855/s5m-agent-smartdns:dev
PORT_MAP=("-p" "127.0.0.1:8080:80/tcp")
DEVICE_MAP=("--device" "/dev/net/tun:/dev/net/tun")
CAP_ADD=("--cap-add" "NET_ADMIN")
EXTRA_ENVS=("-e" "CUSTOM_VALUE=hello world")
CONF
run_as_root chown root:root "$TMP/roundtrip.conf"
run_as_root chmod 0600 "$TMP/roundtrip.conf"
printf '21\n0\n' | run_as_root env PATH="$TMP/bin:$PATH" \
  CONFIG_FILE="$TMP/roundtrip.conf" DOCKER_CALL_LOG="$TMP/docker.log" \
  bash "$SCRIPT" menu >"$TMP/roundtrip.log" 2>&1
run_as_root test "$(stat -c '%a' "$TMP/roundtrip.conf")" = "600"
run_as_root bash -c '
  source "$1"
  [[ "$CONTAINER_NAME" == "agent test" ]]
  [[ "${PORT_MAP[*]}" == "-p 127.0.0.1:8080:80/tcp" ]]
  [[ "${DEVICE_MAP[*]}" == "--device /dev/net/tun:/dev/net/tun" ]]
  [[ "${CAP_ADD[*]}" == "--cap-add NET_ADMIN" ]]
  [[ "${EXTRA_ENVS[*]}" == "-e CUSTOM_VALUE=hello world" ]]
' _ "$TMP/roundtrip.conf"

echo "Config ownership, symlink rejection, private permissions and atomic array round-trip tests passed."
