#!/usr/bin/env bash
set -Eeuo pipefail

CONFIG_FILE="${CONFIG_FILE:-/etc/default/s5m-agent-smartdns}"

log() { printf '[S5M-Agent] %s\n' "$*"; }
die() { printf '[S5M-Agent][ERROR] %s\n' "$*" >&2; exit 1; }

# Resolve the pulled tag/digest to its immutable local image ID before touching
# the existing container. docker run must use this ID, not a mutable tag.
resolve_image_id() {
  local image_ref="$1" image_id
  image_id="$(docker image inspect --format '{{.Id}}' "$image_ref")" || {
    printf '无法解析本地镜像 ID：%s\n' "$image_ref" >&2
    return 1
  }
  [[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    printf 'Docker 返回了无效的镜像 ID：%s\n' "$image_id" >&2
    return 1
  }
  printf '%s\n' "$image_id"
}

prepare_ingress_attestation_dir() {
  local path="/run/s5m-agent-ingress"
  [[ ! -L "$path" ]] || die "宿主机 ingress attestation 目录不能是符号链接：$path"
  [[ ! -e "$path" || -d "$path" ]] || die "宿主机 ingress attestation 路径不是目录：$path"
  install -d -o root -g root -m 0755 "$path"
  [[ -d "$path" && ! -L "$path" ]] || die "无法安全创建 ingress attestation 目录：$path"
}

validate_data_dir_path() {
  local path="$DATA_DIR" current="" component
  local -a components=()
  if [[ -z "$path" || "$path" != /* || "$path" == "/" || "$path" == */ ||
        "$path" == *"//"* || "$path" == *"/./"* || "$path" == *"/." ||
        "$path" == *"/../"* || "$path" == *"/.." ]]; then
    printf '拒绝不安全的数据目录路径：%q\n' "$path" >&2
    return 1
  fi
  IFS='/' read -r -a components <<< "${path#/}"
  if (("${#components[@]}" < 2)); then
    printf '数据目录必须是独立子目录\n' >&2
    return 1
  fi
  for component in "${components[@]}"; do
    if [[ -z "$component" || "$component" == "." || "$component" == ".." ]]; then
      printf '数据目录包含不安全路径组件：%q\n' "$path" >&2
      return 1
    fi
    current+="/$component"
    if [[ -L "$current" ]]; then
      printf '数据目录路径包含符号链接：%s\n' "$current" >&2
      return 1
    fi
    if [[ -e "$current" && ! -d "$current" ]]; then
      printf '数据目录路径组件不是目录：%s\n' "$current" >&2
      return 1
    fi
  done
}


[[ "${EUID}" -eq 0 ]] || die "请使用 root 运行。"
command -v docker >/dev/null 2>&1 || die "未检测到 Docker，请先安装并启动 Docker。"

if [[ -L "$CONFIG_FILE" ]]; then
  die "配置文件不能是符号链接：$CONFIG_FILE"
fi
if [[ ! -e "$CONFIG_FILE" ]]; then
  install -d -m 0755 "$(dirname "$CONFIG_FILE")"
  cat >"$CONFIG_FILE" <<'CONFIG'
# S5M-Agent-SmartDNS 一键部署配置
IMAGE="ghcr.io/tony855/s5m-agent-smartdns:latest"
CONTAINER_NAME="s5m-agent"
S5M_HOSTNAME=""
BIND_IP="0.0.0.0"
# Agent registration UI/API is published on all host interfaces; restrict access with the host firewall.
WEB_BIND_IP="0.0.0.0"
WEB_PORT="80"
# 代理端口默认不映射；启用时默认只绑定本机回环地址。
PROXY_PORT="0"
PROXY_BIND_IP="127.0.0.1"
# SmartDNS 容器内部端口为 6053；默认不对宿主机发布。
DNS_PORT="0"
DATA_DIR="/opt/s5m-agent/data"
RESTART_POLICY="unless-stopped"
ENABLE_TUN="1"
# Optional source-preserving routed DNS ingress. Disabled by default.
ENABLE_PER_CLIENT_INGRESS="0"
ENABLE_PER_CLIENT_INGRESS_IPV6="0"
EXTRA_ENV_FILE=""
PULL_IMAGE="1"
CONFIG
  chmod 600 "$CONFIG_FILE"
  log "已生成配置文件：$CONFIG_FILE"
fi
[[ -f "$CONFIG_FILE" ]] || die "配置路径不是普通文件：$CONFIG_FILE"
chmod 600 "$CONFIG_FILE"

# shellcheck disable=SC1090
source "$CONFIG_FILE"
# Load the shared OCI identity policy. Standalone downloads bootstrap the helper
# atomically; an invalid or unsafe helper always aborts before container changes.
identity_die() { printf '[S5M-Agent][ERROR] %s\n' "$*" >&2; exit 1; }
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
IDENTITY_HELPER_DIR="${SCRIPT_DIR}/lib"
IDENTITY_HELPER_FILE="${IDENTITY_HELPER_DIR}/image-identity.sh"
if [[ -L "${IDENTITY_HELPER_DIR}" || ( -e "${IDENTITY_HELPER_DIR}" && ! -d "${IDENTITY_HELPER_DIR}" ) ]]; then
  identity_die "辅助库目录不安全：${IDENTITY_HELPER_DIR}"
fi
if [[ -L "${IDENTITY_HELPER_FILE}" || ( -e "${IDENTITY_HELPER_FILE}" && ! -f "${IDENTITY_HELPER_FILE}" ) ]]; then
  identity_die "镜像身份辅助库不是安全的普通文件：${IDENTITY_HELPER_FILE}"
fi
if [[ ! -f "${IDENTITY_HELPER_FILE}" ]]; then
  command -v curl >/dev/null 2>&1 || identity_die "缺少镜像身份辅助库且未安装 curl。"
  SCRIPT_REF="${S5M_SCRIPT_REF:-main}"
  [[ "${SCRIPT_REF}" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ && "${SCRIPT_REF}" != *..* && "${SCRIPT_REF}" != */ && "${SCRIPT_REF}" != *//* ]] ||
    identity_die "S5M_SCRIPT_REF 格式不安全：${SCRIPT_REF}"
  install -d -m 0755 -- "${IDENTITY_HELPER_DIR}" || identity_die "无法创建辅助库目录：${IDENTITY_HELPER_DIR}"
  IDENTITY_HELPER_TMP="$(mktemp "${IDENTITY_HELPER_DIR}/.image-identity.XXXXXX")" || identity_die "无法创建镜像身份辅助库临时文件。"
  IDENTITY_HELPER_URL="https://raw.githubusercontent.com/Tony855/S5M-Server/${SCRIPT_REF}/scripts/lib/image-identity.sh"
  if ! curl --fail --location --silent --show-error "${IDENTITY_HELPER_URL}" -o "${IDENTITY_HELPER_TMP}" ||
     ! bash -n "${IDENTITY_HELPER_TMP}" ||
     ! grep -Fq 's5m_validate_image_identity()' "${IDENTITY_HELPER_TMP}"; then
    rm -f -- "${IDENTITY_HELPER_TMP}"
    identity_die "镜像身份辅助库下载或完整性检查失败，未执行部署：${IDENTITY_HELPER_URL}"
  fi
  chmod 0644 "${IDENTITY_HELPER_TMP}" && mv -f -- "${IDENTITY_HELPER_TMP}" "${IDENTITY_HELPER_FILE}" ||
    { rm -f -- "${IDENTITY_HELPER_TMP}"; identity_die "无法安全安装镜像身份辅助库。"; }
fi
bash -n "${IDENTITY_HELPER_FILE}" || identity_die "镜像身份辅助库语法无效：${IDENTITY_HELPER_FILE}"
grep -Fq 's5m_validate_image_identity()' "${IDENTITY_HELPER_FILE}" || identity_die "镜像身份辅助库缺少校验入口。"
# shellcheck source=scripts/lib/image-identity.sh
source "${IDENTITY_HELPER_FILE}"

IMAGE="${IMAGE:-ghcr.io/tony855/s5m-agent-smartdns:latest}"
CONTAINER_NAME="${CONTAINER_NAME:-s5m-agent}"
S5M_HOSTNAME="${S5M_HOSTNAME:-$(hostname)}"
BIND_IP="${BIND_IP:-0.0.0.0}"
# Registration must be reachable immediately after first install; bind the UI/API on all host interfaces.
WEB_BIND_IP="0.0.0.0"
WEB_PORT="${WEB_PORT:-80}"
PROXY_PORT="${PROXY_PORT:-0}"
# Legacy config files without PROXY_BIND_IP retain their previous BIND_IP behavior.
PROXY_BIND_IP="${PROXY_BIND_IP:-$BIND_IP}"
DNS_PORT="${DNS_PORT:-0}"
DATA_DIR="${DATA_DIR:-/opt/s5m-agent/data}"
RESTART_POLICY="${RESTART_POLICY:-unless-stopped}"
ENABLE_TUN="${ENABLE_TUN:-1}"
ENABLE_PER_CLIENT_INGRESS="${ENABLE_PER_CLIENT_INGRESS:-0}"
ENABLE_PER_CLIENT_INGRESS_IPV6="${ENABLE_PER_CLIENT_INGRESS_IPV6:-0}"
EXTRA_ENV_FILE="${EXTRA_ENV_FILE:-}"
PULL_IMAGE="${PULL_IMAGE:-1}"
WIPE_DATA="${WIPE_DATA:-0}"
FULL_RESET="${FULL_RESET:-false}"
if [[ "$FULL_RESET" == "true" ]]; then WIPE_DATA=1; fi

valid_port() {
  local p="$1" name="$2"
  [[ "$p" =~ ^[0-9]+$ ]] || die "$name 必须是 0-65535 的整数。"
  (( p >= 0 && p <= 65535 )) || die "$name 超出范围。"
}
valid_port "$WEB_PORT" WEB_PORT
(( WEB_PORT > 0 )) || die "WEB_PORT 必须大于 0，首次注册页面不能禁用。"
valid_port "$PROXY_PORT" PROXY_PORT
valid_port "$DNS_PORT" DNS_PORT
# SmartDNS currently binds only to container loopback (127.0.0.1/[::1]).
# Docker port publishing targets the container interface, so publishing 6053
# cannot reach that listener and must not be advertised as a working LAN DNS ingress.
if (( DNS_PORT > 0 )); then
  die "DNS_PORT 暂不可用：当前 SmartDNS 仅监听容器回环地址，Docker 端口映射无法转发到该监听。请保持 DNS_PORT=0；待独立 LAN DNS ingress 完成来源 IP 验收后再开放。"
fi
[[ -n "$IMAGE" && -n "$CONTAINER_NAME" && -n "$DATA_DIR" ]] || die "IMAGE、CONTAINER_NAME、DATA_DIR 不能为空。"
[[ "$CONTAINER_NAME" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || die "CONTAINER_NAME 格式不合法。"
[[ "$ENABLE_TUN" == "0" || "$ENABLE_TUN" == "1" ]] || die "ENABLE_TUN 只能是 0 或 1。"
[[ "$ENABLE_PER_CLIENT_INGRESS" == "0" || "$ENABLE_PER_CLIENT_INGRESS" == "1" ]] || die "ENABLE_PER_CLIENT_INGRESS 只能是 0 或 1。"
[[ "$ENABLE_PER_CLIENT_INGRESS_IPV6" == "0" || "$ENABLE_PER_CLIENT_INGRESS_IPV6" == "1" ]] || die "ENABLE_PER_CLIENT_INGRESS_IPV6 只能是 0 或 1。"
if [[ "$ENABLE_PER_CLIENT_INGRESS_IPV6" == "1" && "$ENABLE_PER_CLIENT_INGRESS" != "1" ]]; then
  die "ENABLE_PER_CLIENT_INGRESS_IPV6=1 requires ENABLE_PER_CLIENT_INGRESS=1."
fi
if [[ "$IMAGE" == ghcr.io/tony855/s5m-agent-no-smartdns:* && "$ENABLE_PER_CLIENT_INGRESS" == "1" ]]; then
  die "无 SmartDNS 镜像不支持 per-client DNS ingress。"
fi
if [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" ]]; then
  ingress_help="$(docker network connect --help 2>&1)"
  [[ "$ingress_help" == *"--gw-priority"* ]] || die "当前 Docker CLI 不支持 network connect --gw-priority，拒绝启用 routed ingress。"
fi
if [[ "$ENABLE_PER_CLIENT_INGRESS_IPV6" == "1" ]]; then
  python3 - /etc/s5m-agent-ingress/network.json <<'PY'
import ipaddress, json, os, stat, subprocess, sys
path = sys.argv[1]
try:
    st = os.stat(path, follow_symlinks=False)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
        raise ValueError("network.json must be root-owned mode 0600 or stricter")
    with open(path, encoding="utf-8") as stream:
        cfg = json.load(stream)
    if not all(cfg.get(key) for key in ("ipv6_subnet", "ipv6_gateway", "ipv6_address")):
        raise ValueError("network.json must define the IPv6 subnet, gateway and ingress address")
    if not any(ipaddress.ip_network(item, strict=True).version == 6 for item in cfg.get("client_cidrs", [])):
        raise ValueError("network.json must include at least one IPv6 client CIDR")
    bridge = json.loads(subprocess.check_output(["docker", "network", "inspect", "bridge"], text=True))[0]
    if not any(":" in item.get("Subnet", "") and item.get("Gateway") for item in bridge.get("IPAM", {}).get("Config", [])):
        raise ValueError("Docker default bridge must have an IPv6 gateway to preserve IPv6 egress")
    addresses = json.loads(subprocess.check_output(["ip", "-j", "addr", "show", "dev", cfg["interface"]], text=True))
    if not any(item.get("family") == "inet6" and item.get("scope") == "global" for dev in addresses for item in dev.get("addr_info", [])):
        raise ValueError("trusted host interface must have a global IPv6 address")
except Exception as exc:
    print(f"IPv6 ingress preflight failed: {exc}", file=sys.stderr)
    raise SystemExit(1)
PY
  [[ "$?" == "0" ]] || die "IPv6 routed ingress prerequisites are not satisfied; refusing container replacement."
fi
[[ "$PULL_IMAGE" == "0" || "$PULL_IMAGE" == "1" ]] || die "PULL_IMAGE 只能是 0 或 1。"
[[ "$BIND_IP" =~ ^[0-9a-fA-F:.]+$ ]] || die "BIND_IP 格式不正确。"
if (( WEB_PORT > 0 )); then
  [[ "$WEB_BIND_IP" =~ ^[0-9a-fA-F:.]+$ ]] || die "WEB_BIND_IP 格式不正确。"
fi
if (( PROXY_PORT > 0 )); then
  [[ "$PROXY_BIND_IP" =~ ^[0-9a-fA-F:.]+$ ]] || die "PROXY_BIND_IP 格式不正确。"
fi
[[ "$RESTART_POLICY" =~ ^(no|always|unless-stopped|on-failure(:[0-9]+)?)$ ]] || die "RESTART_POLICY 不合法。"

if [[ -n "$EXTRA_ENV_FILE" ]]; then
  [[ -f "$EXTRA_ENV_FILE" && ! -L "$EXTRA_ENV_FILE" ]] || die "EXTRA_ENV_FILE 必须指向普通文件且不能是符号链接。"
  chmod 600 "$EXTRA_ENV_FILE"
fi
if [[ "$ENABLE_TUN" == "1" && ! -c /dev/net/tun ]]; then
  die "已启用 TUN，但宿主机不存在字符设备 /dev/net/tun。"
fi

# Do not silently launch an existing TUN-enabled Mihomo config without the
# required NET_ADMIN capability and /dev/net/tun device.
config_uses_tun() {
  awk '
    /^tun:[[:space:]]*(#.*)?$/ { in_tun=1; next }
    in_tun && /^[^[:space:]#]/ { in_tun=0 }
    in_tun && /^[[:space:]]+enable:[[:space:]]*true([[:space:]]*(#.*)?)?$/ { found=1 }
    END { exit !found }
  ' "$1"
}
validate_data_dir_path || die "数据目录路径不安全，拒绝挂载。"
[[ "$WIPE_DATA" == "0" || "$WIPE_DATA" == "1" ]] || die "WIPE_DATA 只能是 0 或 1。"
confirm_data_wipe() {
  [[ "$WIPE_DATA" == "0" ]] && return 0
  local expected="DELETE:${DATA_DIR}"
  [[ "${CONFIRM_DATA_WIPE:-}" == "$expected" ]] || {
    printf '[S5M-Agent][ERROR] 清空数据需要显式确认：CONFIRM_DATA_WIPE=%s\n' "$expected" >&2
    return 1
  }
}
confirm_data_wipe || die "数据清空确认失败，未触碰现有 Agent。"

if [[ "$ENABLE_TUN" == "0" && -f "$DATA_DIR/config.yaml" ]] && config_uses_tun "$DATA_DIR/config.yaml"; then
  die "现有 config.yaml 中 tun.enable=true；为避免升级后 TUN 失效，请使用 ENABLE_TUN=1 或先明确关闭 TUN。"
fi

if [[ ! -d "$DATA_DIR" ]]; then install -d -m 0700 "$DATA_DIR" || die "无法创建 Agent 数据目录。"; fi
# An empty attestation directory is fail-closed; it does not provision or open DNS ingress.
prepare_ingress_attestation_dir
if [[ "$PULL_IMAGE" == "1" ]]; then
  log "拉取镜像：$IMAGE"
  docker pull "$IMAGE"
fi
# Resolve before stopping/renaming the existing container. The original IMAGE
# remains in the config; only this deployment transaction uses the immutable ID.
s5m_validate_image_identity "$IMAGE" || die "镜像来源或 revision 校验失败，未触碰现有容器。"
IMAGE_ID="$(resolve_image_id "$IMAGE")" || die "镜像校验失败，未触碰现有容器。"
log "已固定本次部署镜像：$IMAGE_ID"

BIND_ADDR="$BIND_IP"
[[ "$BIND_IP" == *:* ]] && BIND_ADDR="[$BIND_IP]"
WEB_BIND_ADDR="$WEB_BIND_IP"
[[ "$WEB_BIND_IP" == *:* ]] && WEB_BIND_ADDR="[$WEB_BIND_IP]"
PROXY_BIND_ADDR="$PROXY_BIND_IP"
[[ "$PROXY_BIND_IP" == *:* ]] && PROXY_BIND_ADDR="[$PROXY_BIND_IP]"
args=(run -d --name "$CONTAINER_NAME" --restart "$RESTART_POLICY")
args+=(-e "S5M_HOSTNAME=$S5M_HOSTNAME" -v "$DATA_DIR:/data" -v "/run/s5m-agent-ingress:/run/s5m-agent-ingress:ro")
[[ -n "$EXTRA_ENV_FILE" ]] && args+=(--env-file "$EXTRA_ENV_FILE")
(( WEB_PORT > 0 )) && args+=(-p "$WEB_BIND_ADDR:$WEB_PORT:80/tcp")
(( PROXY_PORT > 0 )) && args+=(-p "$PROXY_BIND_ADDR:$PROXY_PORT:7890/tcp")
if (( DNS_PORT > 0 )); then
  args+=(-p "$BIND_ADDR:$DNS_PORT:6053/tcp" -p "$BIND_ADDR:$DNS_PORT:6053/udp")
fi
if [[ "$ENABLE_TUN" == "1" ]]; then
  args+=(--cap-add NET_ADMIN --device /dev/net/tun:/dev/net/tun)
fi
if [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" ]]; then
  # Host-side ephemeral ports are bound only to loopback. Routed endpoints
  # are added by network-lifecycle.py with an empty Docker HostPort.
  args+=(-p "127.0.0.1::6055/udp" -p "127.0.0.1::6055/tcp")
  if [[ "$ENABLE_PER_CLIENT_INGRESS_IPV6" == "1" ]]; then
    args+=(-p "[::1]::6055/udp" -p "[::1]::6055/tcp")
  fi
fi

# A failed docker stop can still leave the container stopped (for example,
# after a daemon/timeout error). Verify the actual state and restore service
# availability before aborting if the old container is not safely stopped.
stop_existing_container_checked() {
  local name="$1" state
  if ! docker stop "$name" >/dev/null 2>&1; then
    state="$(docker inspect -f '{{.State.Status}}' "$name" 2>/dev/null)" || state="unknown"
    if [[ "$state" != "exited" && "$state" != "created" && "$state" != "dead" ]]; then
      docker start "$name" >/dev/null 2>&1 || log "警告：停止失败后无法重新启动旧容器：$name"
      log "停止旧容器失败（状态：${state}），已取消替换。"
      return 1
    fi
  fi
  state="$(docker inspect -f '{{.State.Status}}' "$name" 2>/dev/null)" || state="unknown"
  if [[ "$state" != "exited" && "$state" != "created" && "$state" != "dead" ]]; then
    docker start "$name" >/dev/null 2>&1 || log "警告：旧容器仍运行且重新启动请求失败：$name"
    log "无法确认旧容器已停止（状态：${state}），已取消替换。"
    return 1
  fi
}

# Explicit per-client opt-in is a deployment gate, not a best-effort hint.
# Keep the previous container until the routed endpoint is actually attached.
provision_per_client_ingress() {
  [[ "${ENABLE_PER_CLIENT_INGRESS}" == "1" ]] || return 0
  local helper="${1:-/usr/local/libexec/s5m-agent-ingress/network-lifecycle.py}"
  local network_config="${2:-/etc/s5m-agent-ingress/network.json}"
  local firewall_config="${3:-/etc/s5m-agent-ingress/config.json}"
  local previous_container="${4:-}"
  local -a provision_args=(provision --config "$network_config" --firewall-config "$firewall_config")
  if [[ ! -x "$helper" || ! -f "$network_config" || ! -f "$firewall_config" ]]; then
    log "错误：per-client ingress 已显式启用，但 host controller/network/firewall 配置不完整。"
    return 1
  fi
  if [[ -n "$previous_container" ]]; then
    provision_args+=(--previous-container "$previous_container")
  fi
  if ! "$helper" "${provision_args[@]}"; then
    log "错误：routed Docker ingress provisioning 失败。"
    return 1
  fi
  log "Routed DNS ingress network attached; firewall/physical proof gates remain enforced."
}

prepare_agent_data_dir() {
  if [[ "$WIPE_DATA" == "1" ]]; then
    if [[ -e "$DATA_DIR" ]]; then
      [[ -d "$DATA_DIR" && ! -L "$DATA_DIR" ]] || { log "拒绝清理非普通 Agent 数据目录：$DATA_DIR"; return 1; }
      [[ ! -e "$BACKUP_DATA_DIR" && ! -L "$BACKUP_DATA_DIR" ]] || { log "数据回滚路径已存在，拒绝覆盖：$BACKUP_DATA_DIR"; return 1; }
      mv -- "$DATA_DIR" "$BACKUP_DATA_DIR" || { log "无法暂存旧 Agent 数据目录，未清空数据。"; return 1; }
      HAD_DATA=1
    fi
    DATA_RESET=1
    install -d -m 0700 "$DATA_DIR" || { log "无法创建全新的 Agent 数据目录。"; return 1; }
    log "完整重装：已创建空 Agent 数据目录；旧数据暂存于 $BACKUP_DATA_DIR"
  else
    DATA_RESET=0
    if [[ ! -d "$DATA_DIR" ]]; then
      install -d -m 0700 "$DATA_DIR" || { log "无法确保 Agent 数据目录存在。"; return 1; }
    fi
    log "普通安装 / 更新：保留现有 Agent 数据、目录权限和主控绑定配置。"
  fi
}

# 保留旧容器直到新容器通过启动检查；失败时自动恢复旧容器。
BACKUP_NAME="${CONTAINER_NAME}.rollback.$$"
HAD_OLD=0
NEW_STARTED=0
DEPLOY_OK=0
ROLLBACK_ARMED=0
REGISTRATION_PENDING=0
DEPLOYMENT_READINESS_DEGRADED=0
DEPLOYMENT_DEGRADED_REASON=""
# Runtime data is preserved for normal deployments. An explicit full reset
# moves DATA_DIR aside on the same filesystem and keeps it until readiness passes.
BACKUP_DATA_DIR="${DATA_DIR}.rollback.${BASHPID}"
HAD_DATA=0
DATA_RESET=0
restore_data_dir() {
  (( DATA_RESET )) || return 0
  if [[ -e "$DATA_DIR" || -L "$DATA_DIR" ]]; then
    rm -rf -- "$DATA_DIR" || { log "错误：无法清理失败部署的数据目录；保留数据备份：$BACKUP_DATA_DIR"; return 1; }
  fi
  if (( HAD_DATA )); then
    [[ -d "$BACKUP_DATA_DIR" && ! -L "$BACKUP_DATA_DIR" ]] || { log "错误：找不到安全的数据回滚目录：$BACKUP_DATA_DIR"; return 1; }
    mv -- "$BACKUP_DATA_DIR" "$DATA_DIR" || { log "错误：无法恢复 Agent 数据；旧容器保持停止，数据备份保留：$BACKUP_DATA_DIR"; return 1; }
    HAD_DATA=0
    log "已恢复原 Agent 数据和运行配置。"
  fi
  DATA_RESET=0
}
restore_previous() {
  if (( NEW_STARTED )); then
    if docker container inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
      docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || { log "错误：无法移除失败的新容器；保留旧容器备份 $BACKUP_NAME"; return 1; }
    fi
    NEW_STARTED=0
  fi
  # Restore the original mounted data before the old container can be started.
  restore_data_dir || return 1
  if (( HAD_OLD )); then
    docker container inspect "$BACKUP_NAME" >/dev/null 2>&1 || { log "错误：找不到旧容器备份 ${BACKUP_NAME}；不会启动其他容器"; return 1; }
    docker rename "$BACKUP_NAME" "$CONTAINER_NAME" >/dev/null 2>&1 || { log "错误：无法恢复旧容器名称；备份仍保留：$BACKUP_NAME"; return 1; }
    HAD_OLD=0
    docker start "$CONTAINER_NAME" >/dev/null 2>&1 || { log "错误：旧容器已恢复名称但启动失败：$CONTAINER_NAME"; return 1; }
    log "已恢复原容器：$CONTAINER_NAME"
  fi
}
rollback_on_exit() { local status=$?; if (( DEPLOY_OK == 0 && ROLLBACK_ARMED == 1 )); then restore_previous || log "警告：自动回滚未能完整完成，请检查 $BACKUP_NAME"; fi; return "$status"; }
trap rollback_on_exit EXIT
deployment_failed() {
  local message="$1" had_previous="$HAD_OLD"
  docker logs --tail 100 "$CONTAINER_NAME" 2>/dev/null || true
  if restore_previous; then
    # Recreate a fresh host attestation after the failed candidate was removed.
    # This also clears stale proof after a first-install failure with no backup.
    if [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" &&
          -x /usr/local/libexec/s5m-agent-ingress/controller.py &&
          -f /etc/s5m-agent-ingress/config.json ]]; then
      if /usr/local/libexec/s5m-agent-ingress/controller.py apply; then
        # If the previous container was detached during handoff, attach it only
        # after its original name/ID has been restored and the firewall proof refreshed.
        if [[ "$had_previous" == "1" &&
              -x /usr/local/libexec/s5m-agent-ingress/network-lifecycle.py &&
              -f /etc/s5m-agent-ingress/network.json ]]; then
          /usr/local/libexec/s5m-agent-ingress/network-lifecycle.py provision \
            --config /etc/s5m-agent-ingress/network.json \
            --firewall-config /etc/s5m-agent-ingress/config.json ||
            log "错误：旧容器已恢复，但 routed ingress endpoint 重新挂载失败；per-client 保持 fail-closed。"
        fi
      else
        log "错误：旧容器回滚后无法刷新 host ingress attestation；per-client 保持 fail-closed。"
      fi
    fi
  else
    log "错误：旧容器回滚未完成；保留回滚副本供人工恢复。"
  fi
  ROLLBACK_ARMED=0
  die "$message"
}

validate_ingress_port_publication() {
  [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" ]] || return 0
  python3 - "$CONTAINER_NAME" "$ENABLE_PER_CLIENT_INGRESS_IPV6" <<'PY'
import json, subprocess, sys
name, ipv6 = sys.argv[1], sys.argv[2] == "1"
try:
    item = json.loads(subprocess.check_output(["docker", "inspect", name], text=True))[0]
    ports = item.get("NetworkSettings", {}).get("Ports") or {}
    for proto in ("udp", "tcp"):
        entries = ports.get(f"6055/{proto}") or []
        expected = 2 if ipv6 else 1
        if len(entries) != expected:
            raise ValueError(f"6055/{proto}: expected {expected} loopback-only mapping(s) before routed attach, got {entries}")
        v4 = [x for x in entries if x.get("HostIp") == "127.0.0.1" and str(x.get("HostPort", "")).isdigit() and 1 <= int(x["HostPort"]) <= 65535]
        if len(v4) != 1:
            raise ValueError(f"6055/{proto}: IPv4 mapping must bind only to 127.0.0.1 with an ephemeral host port")
        if ipv6:
            v6 = [x for x in entries if x.get("HostIp") == "::1" and str(x.get("HostPort", "")).isdigit() and 1 <= int(x["HostPort"]) <= 65535]
            if len(v6) != 1:
                raise ValueError(f"6055/{proto}: IPv6 mapping must bind only to ::1 with an ephemeral host port")
except Exception as exc:
    print(f"unsafe per-client DNS port publication: {exc}", file=sys.stderr)
    sys.exit(1)
PY
}

# A clean, unbound Agent keeps running for registration while Docker HEALTHCHECK reports not-ready.
# A first install or deliberate data reset is a normal registration state; DNS remains fail-closed.
# The container must attest the pinned MMDB independently of Docker health.
# This runs before the registration-pending branch so a clean first install
# cannot hide a missing or modified GeoIP database behind the registration UI.
agent_mmdb_readiness() {
  docker exec "$CONTAINER_NAME" sh -ec '
    expected_sha256=4d6e48b9e08fc4e7c5caa7dcda5f12d56648e515dcfc9303954b27c28963dfd9
    database=/data/Country.mmdb
    status_file=/data/mmdb-bootstrap.status
    [ -f "$status_file" ] && [ ! -L "$status_file" ] || { echo "GeoIP MMDB readiness status is missing or unsafe" >&2; exit 1; }
    grep -Fxq "state=ready" "$status_file" || { cat "$status_file" >&2; echo "GeoIP MMDB bootstrap is not ready" >&2; exit 1; }
    grep -Fxq "expected_sha256=$expected_sha256" "$status_file" || { cat "$status_file" >&2; echo "GeoIP MMDB expected digest does not match this image" >&2; exit 1; }
    grep -Fxq "actual_sha256=$expected_sha256" "$status_file" || { cat "$status_file" >&2; echo "GeoIP MMDB status digest is invalid" >&2; exit 1; }
    [ -f "$database" ] && [ ! -L "$database" ] || { echo "GeoIP MMDB database is missing or unsafe" >&2; exit 1; }
    digest_output="$(sha256sum "$database")"
    actual_sha256="${digest_output%% *}"
    [ "$actual_sha256" = "$expected_sha256" ] || { echo "GeoIP MMDB digest mismatch: $actual_sha256" >&2; exit 1; }
  '
}

run_agent_healthcheck() {
  local output status
  if output="$(docker exec "$CONTAINER_NAME" /healthcheck.sh 2>&1)"; then
    return 0
  else
    status=$?
  fi
  if printf '%s' "$output" | grep -Eqi 'healthcheck failed:.*(UDP|TCP|DNS|returned no valid|command failed)'; then
    printf '%s\n' "$output" >&2
    return 3
  fi
  printf '%s\n' "$output" >&2
  return "$status"
}

agent_business_readiness() {
  local config_json route_status
  agent_mmdb_readiness || return 1
  config_json="$(docker exec "$CONTAINER_NAME" wget -q -T 3 -O - http://127.0.0.1:80/api/config)" || return 1
  if printf '%s' "$config_json" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("config_exists") is False and d.get("config_readable") is True and d.get("config_valid") is True and d.get("has_token") is False else 1)' >/dev/null 2>&1; then
    return 2
  fi
  if [[ "$IMAGE" == *no-smartdns* ]]; then
    run_agent_healthcheck
    return $?
  fi
  if docker exec "$CONTAINER_NAME" test -f /data/smartdns.disabled >/dev/null 2>&1; then
    run_agent_healthcheck
    return $?
  fi
  if docker exec "$CONTAINER_NAME" /app/s5m-agent --validate-smartdns-upstream-for-deployment >/dev/null 2>&1; then
    :
  else
    route_status=$?
    [[ "$route_status" == "2" ]] && return 3
    return 1
  fi
  run_agent_healthcheck
  return $?
}

# An unbound first install or explicit clean reinstall keeps the registration UI.
# If data was not deliberately reset, an unbound replacement is unexpected and rolls back.
handle_agent_business_readiness() {
  local readiness_status
  if agent_business_readiness; then
    # The final readiness result is authoritative: clear any transient failure
    # observed while the container healthcheck was still starting.
    DEPLOYMENT_READINESS_DEGRADED=0
    DEPLOYMENT_DEGRADED_REASON=""
    log "Agent 生产就绪检查通过（代理路由、SmartDNS 配置与容器内 DNS 健康检查均通过）。"
    return 0
  else
    readiness_status=$?
  fi

  if [[ "$readiness_status" == "3" ]]; then
    DEPLOYMENT_READINESS_DEGRADED=1
    DEPLOYMENT_DEGRADED_REASON="proxy egress or DNS readiness failed"
    log "Agent 已绑定 Master，但代理出口或 DNS readiness 检查未通过。"
    log "保留当前容器，不执行自动回滚；请检查代理节点、代理组、SmartDNS 与 DNS 上游。"
    return 0
  fi
  if [[ "$readiness_status" == "2" && ( "$HAD_OLD" == "0" || "$DATA_RESET" == "1" ) ]]; then
    REGISTRATION_PENDING=1
    log "等待绑定主控：注册页面已启动并保留；绑定后 Docker 健康检查将重新执行代理路由、SmartDNS 配置与完整 DNS 健康检查。DNS 保持 fail-closed，当前尚未生产就绪。"
    return 0
  fi
  if [[ "$readiness_status" == "2" ]]; then
    deployment_failed "未执行数据重置但候选容器意外未绑定主控；为保护原有绑定服务，已回滚旧容器。"
    return 1
  fi
  deployment_failed "Agent 生产就绪验收失败（配置应用、代理路由或 DNS 健康检查未通过），已回滚旧容器（如存在）。"
  return 1
}

# Wait for the container process without confusing registration-pending with DNS-ready.
# An unbound clean install deliberately has an unhealthy Docker health status until binding;
# keep the running container only when this is a first install or an intentional DATA_DIR reset.
wait_for_agent_container_startup() {
  local state health readiness_status
  log "等待容器启动检查（最多 120 秒）..."
  for _ in $(seq 1 60); do
    state="$(docker inspect -f '{{.State.Status}}' "$CONTAINER_NAME" 2>/dev/null || true)"
    health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$CONTAINER_NAME" 2>/dev/null || true)"

    if [[ "$state" == "running" ]]; then
      if [[ "$health" == "healthy" || "$health" == "none" ]]; then
        return 0
      fi
      if [[ "$health" == "starting" || "$health" == "unhealthy" ]]; then
        if agent_business_readiness; then
          return 0
        else
          readiness_status=$?
        fi
        if [[ "$readiness_status" == "3" ]]; then
          DEPLOYMENT_READINESS_DEGRADED=1
          DEPLOYMENT_DEGRADED_REASON="proxy egress or DNS readiness failed"
          log "Agent 容器已运行，但代理出口或 DNS readiness 未通过；保留容器，不执行自动回滚。"
          return 0
        fi
        if [[ "$readiness_status" == "2" && ( "$HAD_OLD" == "0" || "$DATA_RESET" == "1" ) ]]; then
          log "容器进程已启动但 Agent 尚未绑定主控；保留注册页面，Docker 健康状态保持 unhealthy，直到绑定后代理路由和 DNS 完整验收通过。"
          return 0
        fi
        if [[ "$health" == "unhealthy" ]]; then
          deployment_failed "新容器启动或业务健康检查失败，已回滚旧容器（如存在）。"
          return 1
        fi
      fi
    fi

    if [[ "$state" == "exited" || "$state" == "dead" ]]; then
      deployment_failed "新容器启动失败，已回滚旧容器（如存在）。"
      return 1
    fi
    sleep 2
  done
  deployment_failed "等待新容器启动超时，已回滚旧容器（如存在）。"
  return 1
}

if docker container inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
  HAD_OLD=1
  log "暂存旧容器：$CONTAINER_NAME"
  if ! stop_existing_container_checked "$CONTAINER_NAME"; then
    die "无法安全停止旧容器，未替换现有服务。"
  fi
  if ! docker rename "$CONTAINER_NAME" "$BACKUP_NAME"; then
    docker start "$CONTAINER_NAME" >/dev/null 2>&1 || true
    HAD_OLD=0
    die "暂存旧容器失败，已取消部署。"
  fi
fi
# Only arm rollback after the old container has been safely renamed. A failed
# stop/rename must leave the original container untouched and running.
ROLLBACK_ARMED=1

# Keep runtime data and the Master binding during normal install/update.
# Only the explicit WIPE_DATA/FULL_RESET path replaces DATA_DIR.
prepare_agent_data_dir || deployment_failed "Agent 数据目录准备失败，已回滚旧容器（如存在）。"

# 不要添加 --init：镜像使用 s6-overlay 的 /init 作为 PID 1。
args+=("$IMAGE_ID")
log "启动新容器：$CONTAINER_NAME"
# docker run 失败时也可能留下已创建的容器，因此提前启用清理回滚。
NEW_STARTED=1
if ! docker "${args[@]}"; then
  deployment_failed "新容器创建失败，已回滚旧容器（如存在）。"
fi
NEW_STARTED=1
if ! validate_ingress_port_publication; then
  deployment_failed "per-client DNS ingress 端口映射不安全，已回滚旧容器。"
fi

wait_for_agent_container_startup

handle_agent_business_readiness

# If per-client ingress was explicitly requested, do not discard the rollback
# container until the routed network lifecycle has completed successfully.
previous_container=""
if (( HAD_OLD )); then previous_container="$BACKUP_NAME"; fi
if ! provision_per_client_ingress "" "" "" "$previous_container"; then
  deployment_failed "per-client ingress 未能完成安全 provisioning；已回滚新容器。"
fi

DEPLOY_OK=1
ROLLBACK_ARMED=0
DATA_RESET=0
if (( HAD_DATA )); then
  if rm -rf -- "$BACKUP_DATA_DIR"; then
    HAD_DATA=0
    log "已清理旧 Agent 数据和配置备份。"
  else
    log "警告：新 Agent 已部署成功，但旧数据备份未能删除：$BACKUP_DATA_DIR"
  fi
fi
if (( HAD_OLD )); then
  if docker rm "$BACKUP_NAME" >/dev/null; then HAD_OLD=0; else log "警告：新容器已运行，但旧容器暂存项未能删除：$BACKUP_NAME"; fi
fi

printf '\n===== 容器状态 =====\n'
docker ps --filter "name=^/${CONTAINER_NAME}$" --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
printf '\n===== 已发布端口 =====\n'
docker port "$CONTAINER_NAME" || true
printf '\n===== 最近日志 =====\n'
docker logs --tail 40 "$CONTAINER_NAME" || true
printf '\n配置文件：%s\n数据目录：%s\n' "$CONFIG_FILE" "$DATA_DIR"
if [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" ]]; then
  log "Per-client DNS ingress 端口仅绑定宿主机 loopback；配置仍需上游路由器静态路由和真实 LAN UDP/TCP 源地址验收。"
fi
if (( REGISTRATION_PENDING )); then
  log "Agent 注册模式运行中：等待绑定主控；代理路由、SmartDNS 与 DNS 完整验收尚未通过，DNS 保持 fail-closed。"
elif (( DEPLOYMENT_READINESS_DEGRADED )); then
  log "Deployment Status: DEPLOYED_WITH_WARNINGS"
  log "Container Status: RUNNING；业务 readiness 尚未通过（${DEPLOYMENT_DEGRADED_REASON}）。"
else
  log "Agent 生产就绪：代理路由、SmartDNS 配置与 DNS 健康检查全部通过。"
fi

# Business readiness degradation is a deployment warning/failure for callers,
# but the candidate container is intentionally retained and rollback is disarmed.
# Return non-zero only after commit/backup cleanup so EXIT trap cannot roll back.
if (( DEPLOYMENT_READINESS_DEGRADED )); then
  exit 2
fi
