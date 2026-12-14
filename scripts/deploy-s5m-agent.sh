#!/usr/bin/env bash
# /root/deploy-s5m-agent.sh
# 交互式管理 s5m-agent（SmartDNS + Mihomo）容器
#   用法:
#     ./deploy-s5m-agent.sh          # 进入交互菜单
#     ./deploy-s5m-agent.sh deploy   # 直接执行自动部署（兼容原脚本行为）
set -euo pipefail

CONFIG_FILE="${CONFIG_FILE:-/root/.s5m-agent.conf}"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
HELPER_DIR="${SCRIPT_DIR}/lib"
HELPER_FILE="${HELPER_DIR}/agent-image-export.sh"

# Reject unsafe helper paths instead of sourcing an unexpected file.
if [[ -L "${HELPER_DIR}" || ( -e "${HELPER_DIR}" && ! -d "${HELPER_DIR}" ) ]]; then
  printf '[S5M-Agent][ERROR] 辅助库目录不安全：%s\n' "${HELPER_DIR}" >&2
  exit 1
fi
if [[ -L "${HELPER_FILE}" || ( -e "${HELPER_FILE}" && ! -f "${HELPER_FILE}" ) ]]; then
  printf '[S5M-Agent][ERROR] 辅助库路径不是安全的普通文件：%s\n' "${HELPER_FILE}" >&2
  exit 1
fi

# A single-file installation (for example, /root/deploy-s5m-agent.sh) does
# not include scripts/lib. Bootstrap the matching helper atomically so the
# documented one-file download remains a supported installation method.
if [[ ! -f "${HELPER_FILE}" ]]; then
  command -v curl >/dev/null 2>&1 || {
    printf '[S5M-Agent][ERROR] 缺少辅助库且未安装 curl，无法自动下载：%s\n' "${HELPER_FILE}" >&2
    exit 1
  }
  SCRIPT_REF="${S5M_SCRIPT_REF:-main}"
  if [[ ! "${SCRIPT_REF}" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ ||
        "${SCRIPT_REF}" == *..* || "${SCRIPT_REF}" == */ || "${SCRIPT_REF}" == *//* ]]; then
    printf '[S5M-Agent][ERROR] S5M_SCRIPT_REF 格式不安全：%s\n' "${SCRIPT_REF}" >&2
    exit 1
  fi
  install -d -m 0755 -- "${HELPER_DIR}" || {
    printf '[S5M-Agent][ERROR] 无法创建辅助库目录：%s\n' "${HELPER_DIR}" >&2
    exit 1
  }
  HELPER_TMP="$(mktemp "${HELPER_DIR}/.agent-image-export.XXXXXX")" || {
    printf '[S5M-Agent][ERROR] 无法创建辅助库临时文件\n' >&2
    exit 1
  }
  HELPER_URL="https://raw.githubusercontent.com/Tony855/S5M-Server/${SCRIPT_REF}/scripts/lib/agent-image-export.sh"
  if ! curl --fail --location --silent --show-error "${HELPER_URL}" -o "${HELPER_TMP}" ||
     ! bash -n "${HELPER_TMP}" ||
     ! grep -Fq 's5m_export_agent_image()' "${HELPER_TMP}"; then
    rm -f -- "${HELPER_TMP}"
    printf '[S5M-Agent][ERROR] 辅助库下载或完整性检查失败；未执行部署：%s\n' "${HELPER_URL}" >&2
    exit 1
  fi
  chmod 0644 "${HELPER_TMP}" && mv -f -- "${HELPER_TMP}" "${HELPER_FILE}" || {
    rm -f -- "${HELPER_TMP}"
    printf '[S5M-Agent][ERROR] 无法安全安装辅助库：%s\n' "${HELPER_FILE}" >&2
    exit 1
  }
fi

# shellcheck source=scripts/lib/agent-image-export.sh
source "${HELPER_FILE}"

# Test-only exit used by the isolated helper-bootstrap regression test.
if [[ "${S5M_DEPLOY_LIB_ONLY:-0}" == "1" ]]; then
  exit 0
fi

# ================= 默认配置 =================
CONTAINER_NAME="s5m-agent"
SMARTDNS_IMAGE="ghcr.io/tony855/s5m-agent-smartdns:latest"
NO_SMARTDNS_IMAGE="ghcr.io/tony855/s5m-agent-no-smartdns:latest"
IMAGE="${SMARTDNS_IMAGE}"
DATA_DIR="/opt/s5m-agent/data"
TZ_VAL="Asia/Shanghai"
RESTART_POLICY="unless-stopped"
ENABLE_PER_CLIENT_INGRESS="0"
ENABLE_PER_CLIENT_INGRESS_IPV6="0"
HOST_EGRESS_ATTESTATION_MOUNT=()

# 端口映射（数组内成对出现：参数 值 参数 值 ...）
# Publish the Agent web UI on every host IPv4 interface.
# Mihomo remains loopback-only and is never exposed by this mapping.
PORT_MAP=(
  "-p" "0.0.0.0:80:80/tcp"
  "-p" "127.0.0.1:7890:7890/tcp"
  "-p" "127.0.0.1:7890:7890/udp"
)

# TUN 设备映射：宿主机 /dev/net/tun → 容器 /dev/net/tun
# 缺了它，Mihomo 会报 "configure tun interface: no such file or directory"
DEVICE_MAP=(
  "--device" "/dev/net/tun:/dev/net/tun"
)

# 容器 Capability：
#   NET_ADMIN —— 创建/管理 TUN 接口、修改路由（必需）
#   NET_RAW   —— 部分底层网络操作（建议，兼容 sniffer 等场景）
CAP_ADD=(
  "--cap-add" "NET_ADMIN"
  "--cap-add" "NET_RAW"
)

# 额外环境变量（成对: -e KEY=VALUE）
EXTRA_ENVS=()

# The config is executable Bash input because this script sources it as root.
# Accept only a root-owned regular file, reject symlinks and group/world-writable
# files, and tighten legacy readable files before sourcing.
if [[ -e "${CONFIG_FILE}" || -L "${CONFIG_FILE}" ]]; then
  if [[ -L "${CONFIG_FILE}" || ! -f "${CONFIG_FILE}" ]]; then
    printf '[x] 拒绝加载非普通文件或符号链接配置：%s\n' "${CONFIG_FILE}" >&2
    exit 1
  fi
  config_uid="$(stat -c '%u' -- "${CONFIG_FILE}")" || {
    printf '[x] 无法检查配置文件所有者：%s\n' "${CONFIG_FILE}" >&2
    exit 1
  }
  config_mode="$(stat -c '%a' -- "${CONFIG_FILE}")" || {
    printf '[x] 无法检查配置文件权限：%s\n' "${CONFIG_FILE}" >&2
    exit 1
  }
  if [[ "${config_uid}" != "0" ]] || (( (8#${config_mode}) & 022 )); then
    printf '[x] 配置文件必须由 root 拥有且不得允许组或其他用户写入：%s\n' "${CONFIG_FILE}" >&2
    exit 1
  fi
  chmod 0600 -- "${CONFIG_FILE}" || {
    printf '[x] 无法将配置文件权限收紧为 0600：%s\n' "${CONFIG_FILE}" >&2
    exit 1
  }
  # shellcheck disable=SC1090
  source "${CONFIG_FILE}"
fi

# Migrate the previous default loopback Web mapping in existing saved configs.
# Preserve all other custom mappings and keep Mihomo ports loopback-only.
LEGACY_PORTS_MIGRATED="false"
for port_index in "${!PORT_MAP[@]}"; do
  if [[ "${PORT_MAP[$port_index]}" == "127.0.0.1:80:80/tcp" ]]; then
    PORT_MAP[$port_index]="0.0.0.0:80:80/tcp"
    LEGACY_PORTS_MIGRATED="true"
    printf '[S5M-Agent][WARN] 已迁移旧 Web 端口映射：%s\n' "${PORT_MAP[$port_index]}" >&2
  fi
done

# Migrate the retired generic package name to the canonical no-SmartDNS
# package. The old generic package was the no-SmartDNS build; preserve its
# tag so operators do not silently jump release channels.
LEGACY_IMAGE_MIGRATED="false"
if [[ "${IMAGE}" =~ ^ghcr\.io/tony855/s5m-agent:([A-Za-z0-9_][A-Za-z0-9_.-]{0,127})$ ]]; then
  LEGACY_IMAGE_TAG="${BASH_REMATCH[1]}"
  IMAGE="ghcr.io/tony855/s5m-agent-no-smartdns:${LEGACY_IMAGE_TAG}"
  LEGACY_IMAGE_MIGRATED="true"
  printf '[S5M-Agent][WARN] 检测到已废弃镜像名，已迁移为：%s\n' "${IMAGE}" >&2
fi

# Enforce canonical GHCR package and OCI source/revision before deployment.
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

# 自动部署行为（仅 deploy 模式生效）
FULL_RESET="${FULL_RESET:-false}"
WIPE_DATA="${WIPE_DATA:-false}"
CLEAN_LEGACY_IMAGES="${CLEAN_LEGACY_IMAGES:-false}"

log()  { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; }

normalize_data_wipe_flag() {
  case "${1,,}" in
    1|true|yes|on) printf 'true\n' ;;
    0|false|no|off|'') printf 'false\n' ;;
    *) err "WIPE_DATA 只能是 true/false、1/0、yes/no 或 on/off"; return 1 ;;
  esac
}
FULL_RESET="$(normalize_data_wipe_flag "$FULL_RESET")" || exit 2
WIPE_DATA="$(normalize_data_wipe_flag "$WIPE_DATA")" || exit 2
[[ "$FULL_RESET" == "true" ]] && WIPE_DATA="true"
# ============================================

# Resolve the pulled image reference to a content-addressed local image ID.
# The configured IMAGE remains unchanged for subsequent update/pull operations.
resolve_image_id() {
  local image_ref="$1" image_id
  image_id="$(docker image inspect --format '{{.Id}}' "$image_ref")" || {
    err "无法解析本地镜像 ID：$image_ref"
    return 1
  }
  [[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    err "Docker 返回了无效的镜像 ID：$image_id"
    return 1
  }
  printf '%s\n' "$image_id"
}


prepare_ingress_attestation_dir() {
  local path="/run/s5m-agent-ingress"
  if [[ -L "$path" || ( -e "$path" && ! -d "$path" ) ]]; then
    err "宿主机 ingress attestation 路径不安全：$path"
    return 1
  fi
  install -d -o root -g root -m 0755 -- "$path" || return 1
  [[ -d "$path" && ! -L "$path" ]] || { err "无法安全创建 ingress attestation 目录：$path"; return 1; }
}

prepare_host_egress_attestation_mount() {
  local path="${S5M_HOST_EGRESS_ATTESTATION_DIR:-/etc/s5m-agent-egress/attestation-public}"
  local public_key="$path/ed25519-public.pem"
  local fingerprint="$path/ed25519-public-fingerprint.sha256"
  local current="$path/current-attestation.json"
  local mode file
  HOST_EGRESS_ATTESTATION_MOUNT=()
  if [[ "$path" != /* || "$path" == "/" ]]; then
    err "Host Egress 公钥挂载路径必须是绝对目录：$path"
    return 1
  fi
  if [[ -L "$path" || ( -e "$path" && ! -d "$path" ) ]]; then
    err "Host Egress 公钥挂载路径不安全：$path"
    return 1
  fi
  [[ -d "$path" ]] || return 0
  [[ "$(stat -c '%u' -- "$path")" == "0" ]] || {
    err "Host Egress 公钥目录必须由 root 所有：$path"; return 1;
  }
  mode="$(stat -c '%a' -- "$path")"
  (( (8#$mode & 022) == 0 )) || {
    err "Host Egress 公钥目录不得允许 group/other 写入：$path"; return 1;
  }
  for file in "$public_key" "$fingerprint"; do
    [[ -f "$file" && ! -L "$file" ]] || {
      err "Host Egress 公钥信任文件缺失或不是普通文件：$file"; return 1;
    }
    [[ "$(stat -c '%u' -- "$file")" == "0" ]] || {
      err "Host Egress 信任文件必须由 root 所有：$file"; return 1;
    }
    mode="$(stat -c '%a' -- "$file")"
    (( (8#$mode & 022) == 0 )) || {
      err "Host Egress 信任文件不得允许 group/other 写入：$file"; return 1;
    }
  done
  [[ "$(wc -c < "$fingerprint")" -eq 65 ]] &&
    grep -Eq '^[0-9a-f]{64}
validate_data_dir_path() {
  local path="${DATA_DIR}" current="" component
  local -a components=()
  if [[ -z "$path" || "$path" != /* || "$path" == "/" || "$path" == */ ||
        "$path" == *"//"* || "$path" == *"/./"* || "$path" == *"/." ||
        "$path" == *"/../"* || "$path" == *"/.." ]]; then
    err "拒绝不安全的数据目录路径：${path@Q}"
    return 1
  fi
  IFS='/' read -r -a components <<< "${path#/}"
  if (("${#components[@]}" < 2)); then
    err "数据目录必须是独立子目录，拒绝使用系统根目录"
    return 1
  fi
  for component in "${components[@]}"; do
    if [[ -z "$component" || "$component" == "." || "$component" == ".." ]]; then
      err "数据目录包含不安全路径组件：${path@Q}"
      return 1
    fi
    current+="/$component"
    if [[ -L "$current" ]]; then
      err "数据目录路径包含符号链接，拒绝继续：$current"
      return 1
    fi
    if [[ -e "$current" && ! -d "$current" ]]; then
      err "数据目录路径组件不是目录：$current"
      return 1
    fi
  done
}

# Destructive data removal is never the default. Interactive users must type
# the exact target path; automation must opt in and provide the same phrase.
ensure_no_data_dir_mounts() {
  local mount_targets mount_target
  if ! command -v findmnt >/dev/null 2>&1; then
    err "无法检查数据目录挂载点，拒绝递归清理"
    return 1
  fi
  mount_targets="$(findmnt -rn -o TARGET)" || {
    err "读取系统挂载表失败，拒绝递归清理"
    return 1
  }
  while IFS= read -r mount_target; do
    case "$mount_target" in
      "$DATA_DIR"|"$DATA_DIR"/*)
        err "数据目录包含挂载点，拒绝递归清理：$mount_target"
        return 1
        ;;
    esac
  done <<< "$mount_targets"
}

confirm_data_wipe() {
  validate_data_dir_path || return 1
  ensure_no_data_dir_mounts || return 1
  local expected="DELETE:${DATA_DIR}" confirmation=""
  if [[ -t 0 ]]; then
    read -r -p "警告：将永久删除数据目录 ${DATA_DIR}。输入 ${expected} 确认：" confirmation || return 1
  else
    if [[ "${ALLOW_DATA_WIPE:-false}" != "true" ]]; then
      err "非交互模式禁止删除数据；如确需清除，必须设置 ALLOW_DATA_WIPE=true"
      return 1
    fi
    confirmation="${CONFIRM_DATA_WIPE:-}"
  fi
  if [[ "${confirmation}" != "${expected}" ]]; then
    warn "数据清理确认不匹配，已取消"
    return 1
  fi
  return 0
}

# ---------- 环境检查 ----------
require_root() {
  if [[ $EUID -ne 0 ]]; then err "请用 root 运行"; exit 1; fi
  command -v docker >/dev/null 2>&1 || { err "未找到 docker，请先安装"; exit 1; }
  docker info >/dev/null 2>&1 || { err "docker 守护进程未运行"; exit 1; }
}

# ---------- 工具函数 ----------
container_exists() {
  docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx "${CONTAINER_NAME}"
}

container_status() {
  if container_exists; then
    local st hl health_log health_last_line
    st=$(docker inspect "${CONTAINER_NAME}" --format '{{.State.Status}}' 2>/dev/null || echo unknown)
    hl=$(docker inspect "${CONTAINER_NAME}" --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}n/a{{end}}' 2>/dev/null || echo n/a)
    if [[ "${st}" == "running" && "${hl}" == "unhealthy" ]]; then
      health_log=$(docker inspect "${CONTAINER_NAME}" --format '{{range .State.Health.Log}}{{.Output}}{{end}}' 2>/dev/null || true)
      health_last_line="$(printf '%s' "${health_log}" | sed '/^[[:space:]]*$/d' | tail -n 1)"
      case "${health_last_line}" in
        'Registration pending: Agent is not bound; registration page remains available but DNS is NOT ready'|\
        'Registration pending: Agent is not bound; registration page remains available but DNS is NOT ready\n'|\
        'Registration pending: Agent is not bound; DNS is NOT ready'|\
        'Registration pending: Agent is not bound; DNS is NOT ready until Master configuration arrives')
          echo "${st} (registration pending; DNS not ready)"
          return 0
          ;;
      esac
    fi
    echo "${st} (${hl})"
  else
    echo "未创建"
  fi
}

ports_display() {
  local out=() p
  for p in "${PORT_MAP[@]+"${PORT_MAP[@]}"}"; do
    [[ "${p}" == "-p" ]] && continue
    out+=("${p}")
  done
  if [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" ]]; then
    out+=("127.0.0.1::6055/udp" "127.0.0.1::6055/tcp")
    :
  fi
  if [[ ${#out[@]} -eq 0 ]]; then
    echo "（无）"
  else
    echo "${out[*]}"
  fi
}

device_display() {
  if [[ ${#DEVICE_MAP[@]} -eq 0 ]]; then
    echo "（无）"
  else
    local out=() skip=0 d
    for d in "${DEVICE_MAP[@]}"; do
      if (( skip )); then out+=("${d}"); skip=0; else skip=1; fi
    done
    echo "${out[*]}"
  fi
}

caps_display() {
  if [[ ${#CAP_ADD[@]} -eq 0 ]]; then
    echo "（无）"
  else
    local out=() skip=0 c
    for c in "${CAP_ADD[@]}"; do
      if (( skip )); then out+=("${c}"); skip=0; else skip=1; fi
    done
    echo "${out[*]}"
  fi
}

# 宿主机 TUN 设备自检（仅提示，不阻断）
check_host_tun() {
  if [[ ! -e /dev/net/tun ]]; then
    warn "宿主机未找到 /dev/net/tun（TUN 模式将不可用）"
    warn "可尝试: modprobe tun  （持久化: echo tun > /etc/modules-load.d/tun.conf）"
    return 1
  fi
  log "宿主机 /dev/net/tun 存在 ✓"
  return 0
}

# 端口占用预检（host 端口是否被其他容器占用）
check_port_conflict() {
  local spec hp owner
  for spec in "${PORT_MAP[@]+"${PORT_MAP[@]}"}"; do
    [[ "${spec}" == "-p" ]] && continue
    hp="${spec%%/*}"      # 80:80          / 127.0.0.1:7890:7890
    hp="${hp%:*}"         # 80             / 127.0.0.1:7890
    hp="${hp##*:}"        # 80             / 7890
    owner=$(docker ps --format '{{.Names}}|{{.Ports}}' | \
      awk -F'|' -v p=":${hp}->" -v me="${CONTAINER_NAME}" \
        '$1!=me && index($2,p){print $1; exit}')
    if [[ -n "${owner}" ]]; then
      err "宿主机端口 ${hp} 已被容器 ${owner} 占用"
      err "请先停止/删除 ${owner}，或修改端口映射后重试"
      return 1
    fi
  done
  return 0
}

# ---------- 配置持久化 ----------
write_config_array() {
  local array_name="$1" value
  local -n values="$array_name"
  printf '%s=(\n' "$array_name"
  for value in "${values[@]}"; do
    printf '  %q\n' "$value"
  done
  printf ')\n'
}

# Build a complete private temporary file in the same directory, then atomically
# replace the previous config. A failed write must never truncate the last
# known-good deployment settings.
save_config() {
  local config_dir temp_file
  config_dir="$(dirname -- "$CONFIG_FILE")"
  [[ -d "$config_dir" ]] || { err "配置目录不存在：$config_dir"; return 1; }
  temp_file="$(mktemp "${CONFIG_FILE}.tmp.XXXXXX")" || {
    err "无法创建临时配置文件"
    return 1
  }

  if ! {
    printf '# s5m-agent 配置文件（由 deploy-s5m-agent.sh 自动生成）\n'
    printf 'CONTAINER_NAME=%q\n' "$CONTAINER_NAME"
    printf 'IMAGE=%q\n' "$IMAGE"
    printf 'DATA_DIR=%q\n' "$DATA_DIR"
    printf 'TZ_VAL=%q\n' "$TZ_VAL"
    printf 'RESTART_POLICY=%q\n' "$RESTART_POLICY"
    printf 'ENABLE_PER_CLIENT_INGRESS=%q\n' "$ENABLE_PER_CLIENT_INGRESS"
    printf 'ENABLE_PER_CLIENT_INGRESS_IPV6=%q\n' "$ENABLE_PER_CLIENT_INGRESS_IPV6"
    write_config_array PORT_MAP
    write_config_array DEVICE_MAP
    write_config_array CAP_ADD
    write_config_array EXTRA_ENVS
  } > "$temp_file"; then
    rm -f -- "$temp_file"
    err "写入临时配置失败，旧配置保持不变"
    return 1
  fi

  if ! chmod 0600 -- "$temp_file" || ! mv -f -- "$temp_file" "$CONFIG_FILE"; then
    rm -f -- "$temp_file"
    err "保存配置失败，旧配置保持不变"
    return 1
  fi
  log "配置已安全保存到 ${CONFIG_FILE}"
}

# Persist a legacy image-name migration immediately so the retired alias is
# not reintroduced on the next menu invocation.
if [[ "${LEGACY_IMAGE_MIGRATED}" == "true" || "${LEGACY_PORTS_MIGRATED}" == "true" ]]; then
  save_config
fi

# ---------- 验证 ----------
validate_ingress_options() {
  [[ "$ENABLE_PER_CLIENT_INGRESS" == "0" || "$ENABLE_PER_CLIENT_INGRESS" == "1" ]] || { err "ENABLE_PER_CLIENT_INGRESS 必须是 0 或 1"; return 1; }
  [[ "$ENABLE_PER_CLIENT_INGRESS_IPV6" == "0" || "$ENABLE_PER_CLIENT_INGRESS_IPV6" == "1" ]] || { err "ENABLE_PER_CLIENT_INGRESS_IPV6 必须是 0 或 1"; return 1; }
  if [[ "$ENABLE_PER_CLIENT_INGRESS_IPV6" == "1" && "$ENABLE_PER_CLIENT_INGRESS" != "1" ]]; then
    err "ENABLE_PER_CLIENT_INGRESS_IPV6=1 需要同时启用 ENABLE_PER_CLIENT_INGRESS"
    return 1
  fi
  if [[ "$IMAGE" == ghcr.io/tony855/s5m-agent-no-smartdns:* && "$ENABLE_PER_CLIENT_INGRESS" == "1" ]]; then
    err "当前选择的是无 SmartDNS 镜像，不能启用 per-client DNS ingress"
    return 1
  fi
  local spec
  for spec in "${PORT_MAP[@]}"; do
    [[ "$spec" == "-p" ]] && continue
    if [[ "$spec" =~ :80(/tcp)?$ ]] && [[ "$spec" != 127.0.0.1:* && "$spec" != "[::1]:"* ]]; then
      if [[ "${ALLOW_PUBLIC_WEB_BIND:-true}" != "true" ]]; then
        err "公网管理 Web 端口绑定已被显式禁用（ALLOW_PUBLIC_WEB_BIND=false）"
        return 1
      fi
      warn "管理 Web 端口将直接绑定公网/所有宿主机接口；HTTP 无 TLS，请确认访问控制和防火墙已配置"
    fi
    if [[ "$spec" =~ :6055(/|$) ]]; then
      err "禁止在 PORT_MAP 中手工映射 6055；请使用 ENABLE_PER_CLIENT_INGRESS 以确保仅 loopback/routed-only 映射"
      return 1
    fi
  done
  if [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" ]]; then
    local ingress_help
    ingress_help="$(docker network connect --help 2>&1)" || true
    [[ "$ingress_help" == *"--gw-priority"* ]] || { err "当前 Docker CLI 不支持 network connect --gw-priority"; return 1; }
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
    [[ "$?" == "0" ]] || { err "IPv6 routed ingress prerequisites are not satisfied"; return 1; }
  fi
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
            raise ValueError(f"6055/{proto}: IPv4 mapping must bind only to 127.0.0.1 with ephemeral host port")
        if ipv6:
            v6 = [x for x in entries if x.get("HostIp") == "::1" and str(x.get("HostPort", "")).isdigit() and 1 <= int(x["HostPort"]) <= 65535]
            if len(v6) != 1:
                raise ValueError(f"6055/{proto}: IPv6 mapping must bind only to ::1 with ephemeral host port")
except Exception as exc:
    print(f"unsafe per-client DNS port publication: {exc}", file=sys.stderr)
    sys.exit(1)
PY
}

# Per-client ingress is an explicit deployment contract. Do not discard the
# previous container until the routed Docker endpoint is attached successfully.
provision_per_client_ingress() {
  [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" ]] || return 0
  local helper="${1:-/usr/local/libexec/s5m-agent-ingress/network-lifecycle.py}"
  local network_config="${2:-/etc/s5m-agent-ingress/network.json}"
  local firewall_config="${3:-/etc/s5m-agent-ingress/config.json}"
  local previous_container="${4:-}"
  local -a provision_args=(provision --config "$network_config" --firewall-config "$firewall_config")
  if [[ ! -x "$helper" || ! -f "$network_config" || ! -f "$firewall_config" ]]; then
    err "per-client ingress 已启用，但缺少 host controller/network/firewall 配置"
    return 1
  fi
  if [[ -n "$previous_container" ]]; then
    provision_args+=(--previous-container "$previous_container")
  fi
  if ! "$helper" "${provision_args[@]}"; then
    err "routed Docker ingress provisioning 失败"
    return 1
  fi
  log "Routed DNS ingress network attached; firewall/physical proof gates remain enforced."
}

# Report the actual ingress mode instead of treating the disabled no-op as a
# successful provisioning operation.
report_per_client_ingress_result() {
  if [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" ]]; then
    log "per-client ingress provisioning 已执行且返回成功；防火墙/物理路径证明仍由独立门禁验收。"
  else
    warn "per-client ingress 未启用，本次跳过 provisioning；这不代表 ingress 已配置或验收通过。"
  fi
}

DEPLOYMENT_REGISTRATION_PENDING=0
DEPLOYMENT_READINESS_DEGRADED=0
DEPLOYMENT_DEGRADED_REASON=""

verify_container() {
  log "等待容器进入健康状态（最多 120 秒）..."
  local deadline=$((SECONDS + 120)) state="unknown" health="unknown" health_log="" health_last_line=""
  DEPLOYMENT_REGISTRATION_PENDING=0
  DEPLOYMENT_READINESS_DEGRADED=0
  DEPLOYMENT_DEGRADED_REASON=""
  while (( SECONDS < deadline )); do
    state="$(docker inspect "${CONTAINER_NAME}" --format '{{.State.Status}}' 2>/dev/null || echo missing)"
    health="$(docker inspect "${CONTAINER_NAME}" --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}n/a{{end}}' 2>/dev/null || echo unknown)"
    if [[ "${state}" != "running" ]]; then
      err "新容器未处于 running 状态：${state}"
      break
    fi
    case "${health}" in
      healthy|n/a) break ;;
      unhealthy)
        # The image healthcheck emits this exact state only after MMDB
        # verification and a successful local Agent registration API probe.
        # DNS is intentionally not ready until the Master binds the Agent.
        health_log="$(docker inspect "${CONTAINER_NAME}" --format '{{range .State.Health.Log}}{{.Output}}{{end}}' 2>/dev/null || true)"
        health_last_line="$(printf '%s' "${health_log}" | sed '/^[[:space:]]*$/d' | tail -n 1)"
        case "${health_last_line}" in
          'Registration pending: Agent is not bound; registration page remains available but DNS is NOT ready'|\
          'Registration pending: Agent is not bound; registration page remains available but DNS is NOT ready\n'|\
          'Registration pending: Agent is not bound; DNS is NOT ready'|\
          'Registration pending: Agent is not bound; DNS is NOT ready until Master configuration arrives')
            DEPLOYMENT_REGISTRATION_PENDING=1
            warn "Agent 已进入注册等待模式：注册页面可用，DNS 尚未就绪；保留容器，不触发回滚"
            break
            ;;
          'Registration pending: no usable SmartDNS proxy egress; DNS is NOT ready')
            DEPLOYMENT_READINESS_DEGRADED=1
            DEPLOYMENT_DEGRADED_REASON="proxy egress unavailable"
            warn "Agent 已绑定 Master，但当前没有可用代理出口。"
            warn "容器保持运行，不执行自动回滚。请检查代理节点、代理组及路由配置。"
            break
            ;;
          'SmartDNS healthcheck failed: primary '*|'SmartDNS healthcheck failed: domestic '*|'SmartDNS healthcheck failed: Mihomo '*|'SmartDNS healthcheck failed: fallback '*)
            DEPLOYMENT_READINESS_DEGRADED=1
            DEPLOYMENT_DEGRADED_REASON="DNS readiness failed"
            warn "Agent 已绑定 Master，但 DNS readiness 检查未通过。"
            warn "容器保持运行，不执行自动回滚。请检查 SmartDNS、DNS 上游及解析链路。"
            break
            ;;
          *)
            err "新容器健康检查失败（不是受支持的注册等待或业务 readiness 降级状态）"
            break
            ;;
        esac
        ;;
      starting) sleep 2 ;;
      *) err "无法读取容器健康状态：${health}"; break ;;
    esac
  done
  if [[ "${state}" != "running" || ( "${health}" != "healthy" && "${health}" != "n/a" && "${DEPLOYMENT_REGISTRATION_PENDING}" != "1" && "${DEPLOYMENT_READINESS_DEGRADED}" != "1" ) ]]; then
    err "容器启动/健康验证失败（state=${state}, health=${health}）"
    docker logs --tail=80 "${CONTAINER_NAME}" 2>&1 || true
    return 1
  fi

  if ! validate_ingress_port_publication; then
    err "per-client DNS 6055 端口映射不安全"
    return 1
  fi

  log "当前状态："
  docker ps --filter "name=^/${CONTAINER_NAME}$" || true
  if [[ "${DEPLOYMENT_REGISTRATION_PENDING}" == "1" ]]; then
    warn "部署已完成，但仍在等待绑定主控；Docker health=unhealthy 是预期状态，DNS 不可用且 SmartDNS 保持 fail-closed"
  elif [[ "${DEPLOYMENT_READINESS_DEGRADED}" == "1" ]]; then
    warn "容器部署完成，但业务 readiness 降级：${DEPLOYMENT_DEGRADED_REASON}；容器保留，后续可重新检测恢复"
  else
    log "Health: ${health}"
  fi
  log "容器设备与权限："
  docker inspect "${CONTAINER_NAME}" --format '  Devices: {{json .HostConfig.Devices}} CapAdd: {{json .HostConfig.CapAdd}}' 2>/dev/null || true
  log "镜像 digest（确认是刚拉下来的最新版）："
  docker image inspect "${IMAGE}" --format '  {{.Id}}  {{index .RepoDigests 0}}' 2>/dev/null || true
  log "最近 50 行日志："
  docker logs --tail=50 "${CONTAINER_NAME}" 2>&1 || true
  log "TUN 相关日志（若有）："
  docker logs "${CONTAINER_NAME}" 2>&1 | grep -iE 'tun|error|fatal' | tail -10 || true
  log "监听端口："
  ss -lntup 2>/dev/null | grep -E ':(80|7890|6053)\\b' || echo "  （无匹配，稍后再查看）"
  log "容器基础启动验证通过；DNS readiness 由 Agent 绑定及路由验证决定；per-client ingress 状态将在部署事务完成后单独报告。数据目录：${DATA_DIR}"
  return 0
}

# ---------- 拉取镜像 ----------
# GHCR's latest tag is updated only for stable releases by release.yml.
# Pull the registry tag directly, then derive and pin the immutable version
# from the OCI metadata carried by the image itself.
s5m_image_version() {
  local image_ref="$1" version
  version="$(docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.version" }}' "$image_ref" 2>/dev/null)" || {
    err "无法读取镜像 OCI version 标签：$image_ref"
    return 1
  }
  if [[ ! "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
    err "镜像不是有效的稳定正式版本（OCI version=$version）：$image_ref"
    return 1
  fi
  printf '%s\n' "$version"
}

LATEST_RELEASE_VERSION=""
pull_latest_release_image_pair() {
  local smartdns_latest no_smartdns_latest smartdns_version no_smartdns_version
  smartdns_latest="ghcr.io/tony855/s5m-agent-smartdns:latest"
  no_smartdns_latest="ghcr.io/tony855/s5m-agent-no-smartdns:latest"

  log "直接从 GHCR 拉取 SmartDNS 稳定版：$smartdns_latest"
  docker pull "$smartdns_latest" || { err "GHCR SmartDNS latest 镜像拉取失败"; return 1; }
  s5m_validate_image_identity "$smartdns_latest" smartdns || { err "SmartDNS 镜像 OCI 身份校验失败"; return 1; }
  smartdns_version="$(s5m_image_version "$smartdns_latest")" || return 1

  log "直接从 GHCR 拉取无 SmartDNS 稳定版：$no_smartdns_latest"
  docker pull "$no_smartdns_latest" || { err "GHCR 无 SmartDNS latest 镜像拉取失败"; return 1; }
  s5m_validate_image_identity "$no_smartdns_latest" no-smartdns || { err "无 SmartDNS 镜像 OCI 身份校验失败"; return 1; }
  no_smartdns_version="$(s5m_image_version "$no_smartdns_latest")" || return 1

  if [[ "$smartdns_version" != "$no_smartdns_version" ]]; then
    err "GHCR latest image versions do not match: SmartDNS=${smartdns_version}, no-SmartDNS=${no_smartdns_version}"
    return 1
  fi

  # Create local immutable version aliases only after both images passed checks.
  docker tag "$smartdns_latest" "ghcr.io/tony855/s5m-agent-smartdns:$smartdns_version" || {
    err "无法为 SmartDNS 镜像创建固定版本标签"
    return 1
  }
  docker tag "$no_smartdns_latest" "ghcr.io/tony855/s5m-agent-no-smartdns:$no_smartdns_version" || {
    err "无法为无 SmartDNS 镜像创建固定版本标签"
    return 1
  }
  LATEST_RELEASE_VERSION="$smartdns_version"
  log "GHCR 两个镜像均已验证为稳定正式版 v$LATEST_RELEASE_VERSION"
}

do_pull() {
  local version variant
  pull_latest_release_image_pair || {
    err "GHCR 最新稳定正式版双镜像拉取/验证失败；当前配置保持不变"
    return 1
  }
  version="$LATEST_RELEASE_VERSION"
  case "$IMAGE" in
    ghcr.io/tony855/s5m-agent-smartdns:*) variant="smartdns" ;;
    ghcr.io/tony855/s5m-agent-no-smartdns:*) variant="no-smartdns" ;;
    *) err "当前镜像不是受支持的官方 Agent 类型：$IMAGE"; return 1 ;;
  esac
  if [[ "$variant" == "smartdns" ]]; then
    IMAGE="ghcr.io/tony855/s5m-agent-smartdns:$version"
  else
    IMAGE="ghcr.io/tony855/s5m-agent-no-smartdns:$version"
  fi
  save_config
  log "两个 GHCR 官方镜像均已更新到 v$version；当前选择保持为 $variant：$IMAGE"
  warn "仅拉取镜像不会重启容器；如需应用更新，请执行“1) 重新部署”"
}

do_pull_no_smartdns() {
  local version
  pull_latest_release_image_pair || {
    err "GHCR 最新稳定正式版双镜像拉取/验证失败，当前配置保持不变"
    return 1
  }
  version="$LATEST_RELEASE_VERSION"
  IMAGE="ghcr.io/tony855/s5m-agent-no-smartdns:$version"
  ENABLE_PER_CLIENT_INGRESS="0"
  ENABLE_PER_CLIENT_INGRESS_IPV6="0"
  save_config
  log "已切换当前部署镜像为 GHCR 最新无 SmartDNS 稳定正式版：$IMAGE"
  warn "当前运行中的容器不会被更改；如需生效，请执行“1) 重新部署”"
  warn "重新部署会保留 $DATA_DIR 中的数据"
}

# A failed docker stop must never be treated as success. Verify the
# daemon's observed state before renaming a container or deleting its data.
stop_container_checked() {
  local name="$1" state
  if ! docker stop "${name}" >/dev/null 2>&1; then
    state="$(docker inspect "${name}" --format '{{.State.Status}}' 2>/dev/null)" || {
      err "停止命令失败且无法确认容器状态：${name}"
      return 1
    }
    if [[ "${state}" != "exited" && "${state}" != "created" ]]; then
      err "停止容器失败，当前状态为 ${state}：${name}"
      return 1
    fi
  fi
  state="$(docker inspect "${name}" --format '{{.State.Status}}' 2>/dev/null)" || {
    err "停止后无法确认容器状态：${name}"
    return 1
  }
  [[ "${state}" == "exited" || "${state}" == "created" ]] || {
    err "容器仍未停止（${state}）：${name}"
    return 1
  }
}

# ---------- 重建 / 部署 ----------
restore_previous_container() {
  local backup_container="$1"
  [[ -n "${backup_container}" ]] || return 0
  if ! docker inspect "${backup_container}" >/dev/null 2>&1; then
    err "旧容器回滚副本不存在：${backup_container}"
    return 1
  fi
  warn "新容器部署失败，正在恢复旧容器 ${backup_container}"
  docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
  if ! docker rename "${backup_container}" "${CONTAINER_NAME}"; then
    err "旧容器重命名恢复失败，请手动恢复：${backup_container}"
    return 1
  fi
  if ! docker start "${CONTAINER_NAME}" >/dev/null; then
    err "旧容器恢复启动失败，请检查容器日志"
    return 1
  fi
  # docker start only confirms that the daemon accepted the request. Require
  # the restored container to pass the same running/health/ingress gate as a
  # candidate before declaring rollback complete.
  if ! verify_container; then
    err "旧容器已启动但恢复后的健康检查未通过；保留回滚现场供人工检查"
    return 1
  fi
  log "旧容器已恢复并通过健康检查"
  return 0
}

# Validate rollback archives before root extraction. Only regular files and
# directories below the expected DATA_DIR root are allowed; links and special
# files could redirect extraction outside the data directory.
validate_wipe_archive() {
  local archive_path="$1" expected_root="$2"
  command -v python3 >/dev/null 2>&1 || {
    err "缺少 python3，拒绝验证并恢复数据回滚备份"
    return 1
  }
  python3 - "${archive_path}" "${expected_root}" <<'PY'
import sys
import tarfile

def reject(reason):
    print("rollback archive rejected: " + reason, file=sys.stderr)
    raise SystemExit(1)

archive_path, expected_root = sys.argv[1:3]
if not expected_root or "/" in expected_root or expected_root in {".", ".."}:
    reject("invalid expected data directory")

try:
    with tarfile.open(archive_path, "r:gz") as archive:
        members = archive.getmembers()
except (OSError, tarfile.TarError, EOFError) as exc:
    reject("cannot read archive: " + str(exc))

if not members:
    reject("archive is empty")

seen = {}
root_seen = False
for member in members:
    name = member.name
    if not isinstance(name, str) or not name or "\x00" in name:
        reject("empty or invalid member name")
    if name.startswith("/"):
        reject("absolute member path")
    if name.endswith("/"):
        if not member.isdir():
            reject("non-directory member has a trailing slash")
        name = name[:-1]
    parts = name.split("/")
    if not parts or any(part in ("", ".", "..") for part in parts):
        reject("member path contains an empty, dot, or traversal component")
    if parts[0] != expected_root:
        reject("member escapes the expected DATA_DIR root")
    normalized = "/".join(parts)
    if normalized in seen:
        reject("duplicate member path")
    if member.issym() or member.islnk():
        reject("symbolic and hard links are not allowed")
    if not (member.isdir() or member.isfile()):
        reject("special archive member type is not allowed")
    if member.mode & 0o7000:
        reject("setuid, setgid, and sticky mode bits are not allowed")
    if member.pax_headers.get("linkpath"):
        reject("PAX link targets are not allowed")
    kind = "dir" if member.isdir() else "file"
    if normalized == expected_root:
        if kind != "dir":
            reject("DATA_DIR archive root is not a directory")
        root_seen = True
    seen[normalized] = kind

for path in seen:
    parent = path.rpartition("/")[0]
    while parent:
        if parent in seen and seen[parent] != "dir":
            reject("a file is used as a parent directory")
        parent = parent.rpartition("/")[0]

if not root_seen:
    reject("DATA_DIR archive root is missing")
PY
}

# Restore the exact pre-reset data snapshot before an old container is allowed
# to start again. A failed extraction leaves the old container stopped and the
# verified archive intact for manual recovery.
restore_wiped_data() {
  local backup_path="${1:-}" expected_dir
  expected_dir="$(basename -- "${DATA_DIR}")"
  if [[ -z "${backup_path}" ]]; then
    rm -rf -- "${DATA_DIR}" || {
      err "无法恢复原始空数据目录状态：${DATA_DIR}"
      return 1
    }
    install -d -m 0700 -- "${DATA_DIR}" || {
      err "无法重建原始空数据目录：${DATA_DIR}"
      return 1
    }
    return 0
  fi

  if [[ ! -f "${backup_path}" || -L "${backup_path}" ]]; then
    err "数据回滚备份缺失或不是普通文件：${backup_path}"
    return 1
  fi
  local backup_uid backup_mode
  backup_uid="$(stat -c '%u' -- "${backup_path}")" || {
    err "无法读取数据回滚备份所有者：${backup_path}"
    return 1
  }
  backup_mode="$(stat -c '%a' -- "${backup_path}")" || {
    err "无法读取数据回滚备份权限：${backup_path}"
    return 1
  }
  if [[ "${backup_uid}" != "0" ]] || (( (8#${backup_mode}) & 077 )); then
    err "数据回滚备份必须由 root 拥有且权限不得宽于 0600：${backup_path}"
    return 1
  fi
  if ! tar -tzf "${backup_path}" >/dev/null 2>&1 ||
     ! validate_wipe_archive "${backup_path}" "${expected_dir}"; then
    err "数据回滚备份包含越界路径、链接或不支持的文件类型：${backup_path}"
    return 1
  fi
  rm -rf -- "${DATA_DIR}" || {
    err "无法清理失败部署的数据目录：${DATA_DIR}"
    return 1
  }
  if ! tar --no-same-owner -C "$(dirname -- "${DATA_DIR}")" -xzf "${backup_path}"; then
    err "数据备份恢复失败；保留备份且旧容器保持停止：${backup_path}"
    return 1
  fi
  [[ -d "${DATA_DIR}" && ! -L "${DATA_DIR}" ]] || {
    err "数据恢复后目录校验失败：${DATA_DIR}"
    return 1
  }
  return 0
}

rollback_recreate() {
  local wipe_data="${1:-false}" backup_path="${2:-}" backup_container="${3:-}"
  if [[ "${wipe_data}" == "true" ]] && ! restore_wiped_data "${backup_path}"; then
    err "持久化数据尚未恢复，拒绝启动旧 Agent；回滚容器保持停止"
    return 1
  fi
  restore_previous_container "${backup_container}"
}

do_recreate() {
  # The legacy first argument is ignored; deployment never prunes host-wide Docker images.
  local wipe_data="${2:-false}"
  local backup_container=""
  local wipe_backup_path=""

  # Validate every existing path component before mkdir, bind-mount, or deletion.
  validate_data_dir_path || return 1
  prepare_ingress_attestation_dir || return 1
  prepare_host_egress_attestation_mount || return 1

  # Confirm destructive intent before touching the current container or data.
  if [[ "${wipe_data}" == "true" ]] && ! confirm_data_wipe; then
    return 1
  fi
  if [[ ${#DEVICE_MAP[@]} -gt 0 ]]; then
    check_host_tun || warn "宿主机 TUN 不可用，Mihomo 的 TUN 模式可能无法启动（其余功能不受影响）"
  fi

  # Validate all ingress publication and router-family prerequisites before
  # pulling or stopping the existing service.
  validate_ingress_options || return 1
  # Validate ports and pull the candidate image while the current service is
  # still running. Registry/network failure must never take the old Agent offline.
  if ! check_port_conflict; then
    err "端口预检失败，已中止"
    return 1
  fi
  # Resolve the moving "latest" alias to an immutable version before deployment.
  # Resolve moving GHCR latest directly from the image's OCI metadata.
  # Explicit version pins remain untouched.
  if [[ "${IMAGE}" == ghcr.io/tony855/s5m-agent-smartdns:latest ||
        "${IMAGE}" == ghcr.io/tony855/s5m-agent-no-smartdns:latest ]]; then
    local latest_ref latest_version latest_variant
    latest_ref="${IMAGE}"
    case "${IMAGE}" in
      ghcr.io/tony855/s5m-agent-smartdns:latest) latest_variant="smartdns" ;;
      ghcr.io/tony855/s5m-agent-no-smartdns:latest) latest_variant="no-smartdns" ;;
    esac
    log "直接从 GHCR 拉取最新稳定镜像：${latest_ref}"
    docker pull "${latest_ref}" || { err "GHCR latest 镜像拉取失败；现有容器和数据保持不变"; return 1; }
    s5m_validate_image_identity "${latest_ref}" "${latest_variant}" || {
      err "GHCR latest 镜像身份校验失败；现有容器和数据保持不变"
      return 1
    }
    latest_version="$(s5m_image_version "${latest_ref}")" || {
      err "GHCR latest 不是稳定正式版；现有容器和数据保持不变"
      return 1
    }
    IMAGE="${latest_ref%:latest}:${latest_version}"
    docker tag "${latest_ref}" "${IMAGE}" || {
      err "无法固定 GHCR 镜像版本标签；现有容器和数据保持不变"
      return 1
    }
    log "已从 GHCR OCI 标签固定正式版本 v${latest_version}"
  fi

  log "拉取镜像 ${IMAGE}"
  if ! docker pull "${IMAGE}"; then
    err "拉取镜像失败，现有容器保持不变"
    return 1
  fi
  if ! s5m_validate_image_identity "${IMAGE}"; then
    err "镜像来源或 revision 校验失败，现有容器和数据保持不变"
    return 1
  fi
  # Resolve and validate the candidate before stopping, renaming or removing
  # the current container/data. Start the candidate by immutable image ID.
  local image_id
  if ! image_id="$(resolve_image_id "${IMAGE}")"; then
    err "镜像校验失败，现有容器和数据保持不变"
    return 1
  fi
  log "已固定本次部署镜像：${image_id}"

  if [[ "${wipe_data}" == "true" ]]; then
    # Fail before stopping the old Agent if safe archive validation is unavailable.
    if [[ -d "${DATA_DIR}" ]] && ! command -v python3 >/dev/null 2>&1; then
      err "完整重置需要 python3 验证回滚归档；当前容器和数据保持不变"
      return 1
    fi
    # Stop and retain the old container until the replacement and routed
    # ingress have both passed. The data archive is the rollback point.
    if container_exists; then
      log "停止旧容器，准备备份并保留回滚副本"
      if ! stop_container_checked "${CONTAINER_NAME}"; then
        err "无法确认旧容器已停止；为保护数据，取消清理"
        return 1
      fi
      backup_container="${CONTAINER_NAME}-rollback-$(date +%s)-${BASHPID}"
    fi

    if [[ -d "${DATA_DIR}" ]]; then
      if ! command -v tar >/dev/null 2>&1; then
        err "找不到 tar，拒绝删除持久化数据"
        [[ -z "${backup_container}" ]] || docker start "${CONTAINER_NAME}" >/dev/null 2>&1 || true
        return 1
      fi
      wipe_backup_path="$(umask 077; mktemp --suffix=.tar.gz "${DATA_DIR}.backup.$(date -u +%Y%m%dT%H%M%SZ).${BASHPID}.XXXXXX")" || {
        err "无法创建 root 私有数据回滚备份"
        [[ -z "${backup_container}" ]] || docker start "${CONTAINER_NAME}" >/dev/null 2>&1 || true
        return 1
      }
      log "破坏性清理前备份持久化数据到 ${wipe_backup_path}"
      if ! (umask 077; tar -C "$(dirname -- "${DATA_DIR}")" -czf "${wipe_backup_path}" "$(basename -- "${DATA_DIR}")") ||
         ! chmod 0600 -- "${wipe_backup_path}" ||
         ! tar -tzf "${wipe_backup_path}" >/dev/null 2>&1; then
        err "数据备份、权限或完整性校验失败，拒绝删除数据"
        rm -f -- "${wipe_backup_path}"
        [[ -z "${backup_container}" ]] || docker start "${CONTAINER_NAME}" >/dev/null 2>&1 || true
        return 1
      fi
      log "数据备份及完整性校验通过"
    fi

    if [[ -n "${backup_container}" ]]; then
      if ! docker rename "${CONTAINER_NAME}" "${backup_container}"; then
        err "无法保留旧容器回滚副本，取消完整重建"
        docker start "${CONTAINER_NAME}" >/dev/null 2>&1 || true
        return 1
      fi
      local wipe_backup_state
      wipe_backup_state="$(docker inspect "${backup_container}" --format '{{.State.Status}}' 2>/dev/null)" || wipe_backup_state="unknown"
      if [[ "${wipe_backup_state}" != "exited" && "${wipe_backup_state}" != "created" ]]; then
        err "旧容器暂存后状态异常（${wipe_backup_state}），取消完整重建"
        restore_previous_container "${backup_container}" || warn "旧容器恢复失败，必须人工检查回滚副本"
        return 1
      fi
    fi

    if [[ -d "${DATA_DIR}" || -L "${DATA_DIR}" ]]; then
      log "删除旧数据目录 ${DATA_DIR}"
      if ! rm -rf -- "${DATA_DIR}"; then
        err "删除旧数据目录失败，正在恢复原数据和容器"
        rollback_recreate true "${wipe_backup_path}" "${backup_container}" || warn "完整回滚未完成；请保留数据备份并人工恢复"
        return 1
      fi
    fi
    if ! install -d -m 0700 -- "${DATA_DIR}"; then
      err "无法创建干净的数据目录，正在恢复原数据和容器"
      rollback_recreate true "${wipe_backup_path}" "${backup_container}" || warn "完整回滚未完成；请保留数据备份并人工恢复"
      return 1
    fi
  else
    warn "保留现有数据目录 ${DATA_DIR}"
    if ! install -d -m 0700 -- "${DATA_DIR}"; then
      err "无法创建数据目录，现有容器保持不变"
      return 1
    fi
    if container_exists; then
      backup_container="${CONTAINER_NAME}-rollback-$(date +%s)-${BASHPID}"
      log "停止旧容器并保留回滚副本：${backup_container}"
      if ! stop_container_checked "${CONTAINER_NAME}"; then
        err "无法确认旧容器已停止，已取消部署且保留原容器"
        return 1
      fi
      if ! docker rename "${CONTAINER_NAME}" "${backup_container}"; then
        docker start "${CONTAINER_NAME}" >/dev/null 2>&1 || true
        err "无法保留旧容器回滚副本，已取消部署"
        return 1
      fi
      local backup_state
      backup_state="$(docker inspect "${backup_container}" --format '{{.State.Status}}' 2>/dev/null)" || backup_state="unknown"
      if [[ "${backup_state}" != "exited" && "${backup_state}" != "created" ]]; then
        err "旧容器暂存后状态不是已停止（${backup_state}），取消部署并恢复旧容器"
        restore_previous_container "${backup_container}" || true
        return 1
      fi
    fi
  fi

  local -a effective_port_map=("${PORT_MAP[@]}")
  if [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" ]]; then
    effective_port_map+=("-p" "127.0.0.1::6055/udp" "-p" "127.0.0.1::6055/tcp")
    if [[ "$ENABLE_PER_CLIENT_INGRESS_IPV6" == "1" ]]; then
      effective_port_map+=("-p" "[::1]::6055/udp" "-p" "[::1]::6055/tcp")
    fi
  fi

  log "启动新容器 ${CONTAINER_NAME}"
  if ! docker run -d \
      --name "${CONTAINER_NAME}" \
      --restart "${RESTART_POLICY}" \
      "${effective_port_map[@]}" \
      "${DEVICE_MAP[@]}" \
      "${CAP_ADD[@]}" \
      -v "${DATA_DIR}:/data" \
      -v "/run/s5m-agent-ingress:/run/s5m-agent-ingress:ro" \
      "${HOST_EGRESS_ATTESTATION_MOUNT[@]}" \
      -e TZ="${TZ_VAL}" \
      "${EXTRA_ENVS[@]}" \
      "${image_id}" >/dev/null; then
    err "启动新容器失败"
    if docker ps -a --format '{{.Names}}' | grep -qx "${CONTAINER_NAME}"; then
      docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
    fi
    rollback_recreate "${wipe_data}" "${wipe_backup_path}" "${backup_container}" || warn "完整回滚未完成；请保留数据备份并人工恢复"
    return 1
  fi

  if ! verify_container; then
    err "新容器健康检查未通过"
    docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
    rollback_recreate "${wipe_data}" "${wipe_backup_path}" "${backup_container}" || warn "完整回滚未完成；请保留数据备份并人工恢复"
    return 1
  fi

  if ! provision_per_client_ingress "" "" "" "$backup_container"; then
    err "per-client ingress provisioning 未完成，正在回滚新容器"
    docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
    if rollback_recreate "${wipe_data}" "${wipe_backup_path}" "${backup_container}"; then
      if [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" &&
            -x /usr/local/libexec/s5m-agent-ingress/controller.py &&
            -f /etc/s5m-agent-ingress/config.json ]]; then
        if /usr/local/libexec/s5m-agent-ingress/controller.py apply; then
          if [[ -n "${backup_container}" && -x /usr/local/libexec/s5m-agent-ingress/network-lifecycle.py &&
                -f /etc/s5m-agent-ingress/network.json ]]; then
            /usr/local/libexec/s5m-agent-ingress/network-lifecycle.py provision \
              --config /etc/s5m-agent-ingress/network.json \
              --firewall-config /etc/s5m-agent-ingress/config.json ||
              warn "旧容器已恢复，但 routed ingress endpoint 重新挂载失败；per-client 保持 fail-closed。"
          fi
        else
          warn "旧容器回滚后无法刷新 host ingress attestation；per-client 保持 fail-closed。"
        fi
      fi
    fi
    return 1
  fi

  report_per_client_ingress_result

  if [[ -n "${backup_container}" ]]; then
    if [[ "${DEPLOYMENT_REGISTRATION_PENDING}" == "1" ]]; then
      log "新容器处于注册等待状态（DNS 尚未就绪），本次部署门禁已通过；清理旧容器回滚副本 ${backup_container}"
    elif [[ "${DEPLOYMENT_READINESS_DEGRADED}" == "1" ]]; then
      log "新容器处于业务 readiness 降级状态，本次部署门禁已通过；清理旧容器回滚副本 ${backup_container}"
    else
      log "新容器健康检查及本次部署门禁通过，清理旧容器回滚副本 ${backup_container}"
    fi
    docker rm "${backup_container}" >/dev/null 2>&1 || warn "回滚副本未能清理，可手动删除"
  fi
  return 0
}

# ---------- 生命周期控制 ----------
do_start() {
  if ! container_exists; then warn "容器 ${CONTAINER_NAME} 不存在，请先部署"; return 1; fi
  log "启动 ${CONTAINER_NAME}"
  docker start "${CONTAINER_NAME}"
}

do_stop() {
  if ! container_exists; then warn "容器 ${CONTAINER_NAME} 不存在"; return 1; fi
  log "停止 ${CONTAINER_NAME}"
  docker stop "${CONTAINER_NAME}"
}

do_restart() {
  if ! container_exists; then warn "容器 ${CONTAINER_NAME} 不存在，请先部署"; return 1; fi
  log "重启 ${CONTAINER_NAME}"
  docker restart "${CONTAINER_NAME}"
}

do_status() {
  if ! container_exists; then
    warn "Agent 容器不存在"
    return 1
  fi
  docker inspect "${CONTAINER_NAME}" --format '容器：{{.Name}}\n状态：{{.State.Status}}\n健康：{{if .State.Health}}{{.State.Health.Status}}{{else}}未配置 HEALTHCHECK{{end}}\n镜像：{{.Config.Image}}\n镜像 ID：{{.Image}}'
}

do_remove() {
  if ! container_exists; then warn "容器 ${CONTAINER_NAME} 不存在"; return 1; fi
  read -r -p "确认卸载 Agent 容器 ${CONTAINER_NAME}？数据目录和镜像将保留 [y/N]: " ans || return 1
  [[ "${ans}" =~ ^[Yy]$ ]] || { warn "已取消"; return 1; }
  local state
  state="$(docker inspect --format '{{.State.Status}}' "${CONTAINER_NAME}")" || return 1
  if [[ "$state" == "running" ]]; then
    docker stop "${CONTAINER_NAME}" >/dev/null || { err "停止 Agent 失败，未卸载容器"; return 1; }
    state="$(docker inspect --format '{{.State.Status}}' "${CONTAINER_NAME}")" || return 1
    [[ "$state" != "running" ]] || { err "Agent 仍在运行，拒绝卸载"; return 1; }
  fi
  docker rm "${CONTAINER_NAME}" >/dev/null || { err "删除 Agent 容器失败"; return 1; }
  if docker container inspect "${CONTAINER_NAME}" >/dev/null 2>&1; then
    err "卸载后容器仍存在：${CONTAINER_NAME}"
    return 1
  fi
  log "Agent 容器已卸载；持久化数据和本地镜像均已保留。"
}

# ---------- 查看：日志 / 详情 / 镜像 / 容器 ----------
do_logs_follow() {
  if ! container_exists; then warn "容器 ${CONTAINER_NAME} 不存在"; return 1; fi
  echo "按 Ctrl+C 停止查看日志，返回菜单"
  local pid
  docker logs -f --tail=100 "${CONTAINER_NAME}" &
  pid=$!
  trap "kill ${pid} 2>/dev/null || true" INT
  wait "${pid}" 2>/dev/null || true
  trap - INT
  echo
}

do_logs_tail() {
  if ! container_exists; then warn "容器 ${CONTAINER_NAME} 不存在"; return 1; fi
  docker logs --tail=200 "${CONTAINER_NAME}" 2>&1
}

do_inspect() {
  if ! container_exists; then warn "容器 ${CONTAINER_NAME} 不存在"; return 1; fi
  docker inspect "${CONTAINER_NAME}" | sed -n '1,200p'
}

do_list_images() {
  log "本地镜像列表："
  echo
  docker images \
    --format 'table {{.Repository}}\t{{.Tag}}\t{{.ID}}\t{{.Size}}\t{{.CreatedSince}}' \
    || { warn "获取镜像列表失败"; return 1; }
  echo
  if docker image inspect "${IMAGE}" >/dev/null 2>&1; then
    log "当前配置镜像：${IMAGE}（本地已存在）"
    docker image inspect "${IMAGE}" --format \
'  ID     : {{.Id}}
  Digest : {{index .RepoDigests 0}}
  Size   : {{.Size}}
  Created: {{.Created}}'
  else
    warn "当前配置镜像：${IMAGE}（本地不存在，需先拉取）"
  fi
}

do_list_containers() {
  log "全部容器（含已停止）："
  echo
  docker ps -a \
    --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}' \
    || { warn "获取容器列表失败"; return 1; }
  echo
  if container_exists; then
    log "当前管理容器 ${CONTAINER_NAME} 状态：$(container_status)"
  else
    warn "当前管理容器 ${CONTAINER_NAME} 不存在"
  fi
}

# ---------- 交互式修改配置 ----------
change_name() {
  read -rp "新容器名称 [${CONTAINER_NAME}]: " input
  [[ -z "${input}" ]] && { warn "未修改"; return; }
  CONTAINER_NAME="${input}"
  log "容器名称已更新（需重建容器生效）"
  warn "提示：要长期生效请选 19) 保存配置"
}

change_image() {
  echo "请选择官方 Agent 镜像类型："
  echo "  1) 带 SmartDNS     ${SMARTDNS_IMAGE}"
  echo "  2) 不带 SmartDNS   ${NO_SMARTDNS_IMAGE}"
  read -rp "选择 [1/2，默认保持当前配置]: " input
  [[ -z "${input}" ]] && { warn "保持当前镜像不变"; return; }

  local repository variant default_tag tag_input candidate
  case "${input}" in
    1)
      repository="ghcr.io/tony855/s5m-agent-smartdns"
      variant="smartdns"
      default_tag="latest"
      ;;
    2)
      repository="ghcr.io/tony855/s5m-agent-no-smartdns"
      variant="no-smartdns"
      default_tag="latest"
      ;;
    *)
      warn "无效选择；只允许使用上述两个官方镜像"
      return 1
      ;;
  esac

  echo "可选标签：latest（最新稳定正式版）、1.2.3（指定正式版）、1.2（稳定次版本）、1.2.3-rc.1（预发布版）"
  read -rp "输入镜像标签 [${default_tag}]: " tag_input
  tag_input="${tag_input:-${default_tag}}"
  if [[ ! "${tag_input}" =~ ^(latest|[0-9]+\.[0-9]+\.[0-9]+(-((alpha|beta|rc)\.[0-9]+))?|[0-9]+\.[0-9]+)$ ]]; then
    err "镜像标签格式无效：${tag_input}"
    err "正式版本请使用 1.2.3，预发布版本请使用 1.2.3-rc.1"
    return 1
  fi
  candidate="${repository}:${tag_input}"

  log "拉取官方 ${variant} 镜像：${candidate}"
  if ! docker pull "${candidate}"; then
    err "镜像标签不存在或拉取失败：${candidate}"
    err "请先在 GitHub Actions 的 S5M Agent SmartDNS Release 工作流中发布该正式版本"
    err "当前运行容器、镜像选择和持久化数据均保持不变"
    return 1
  fi
  if ! s5m_validate_image_identity "${candidate}" "${variant}"; then
    err "镜像身份校验失败，当前配置保持不变"
    return 1
  fi

  IMAGE="${candidate}"
  if [[ "${variant}" == "no-smartdns" ]]; then
    ENABLE_PER_CLIENT_INGRESS="0"
    ENABLE_PER_CLIENT_INGRESS_IPV6="0"
  fi
  save_config
  log "镜像选择已保存：${IMAGE}"
  warn "当前运行中的容器不会被更改；选择 1) 重新部署后生效，数据目录将保留"
}

change_data_dir() {
  read -rp "新数据目录 [${DATA_DIR}]: " input
  [[ -z "${input}" ]] && { warn "未修改"; return; }
  DATA_DIR="${input}"
  log "数据目录已更新（需重建容器生效）"
  warn "提示：要长期生效请选 19) 保存配置"
}

change_ports() {
  echo "当前端口映射: $(ports_display)"
  echo "请输入新的端口映射，用空格分隔，带协议（例如: 0.0.0.0:80:80/tcp 127.0.0.1:7890:7890/tcp 127.0.0.1:7890:7890/udp）"
  read -rp "> " input
  [[ -z "${input}" ]] && { warn "未修改"; return; }
  local new_ports=() m
  for m in ${input}; do
    new_ports+=("-p" "${m}")
  done
  PORT_MAP=("${new_ports[@]}")
  log "端口映射已更新（需重建容器生效）"
  warn "提示：要长期生效请选 19) 保存配置"
}

change_tz() {
  read -rp "新时区 [${TZ_VAL}]: " input
  [[ -z "${input}" ]] && { warn "未修改"; return; }
  TZ_VAL="${input}"
  log "时区已更新（需重建容器生效）"
  warn "提示：要长期生效请选 19) 保存配置"
}

change_restart_policy() {
  echo "可选: no | on-failure | always | unless-stopped"
  read -rp "新重启策略 [${RESTART_POLICY}]: " input
  [[ -z "${input}" ]] && { warn "未修改"; return; }
  case "${input}" in
    no|on-failure|always|unless-stopped) RESTART_POLICY="${input}"; log "重启策略已更新（需重建容器生效）" ;;
    *) warn "无效的重启策略" ;;
  esac
  warn "提示：要长期生效请选 19) 保存配置"
}

# 切换 TUN 映射（设备 + 权限）
toggle_tun() {
  echo "当前 TUN 设备映射: $(device_display)"
  echo "当前 Capability  : $(caps_display)"
  read -rp "启用 TUN 设备映射与 NET_ADMIN/NET_RAW？[Y/n]: " ans
  if [[ "${ans}" =~ ^[Nn]$ ]]; then
    DEVICE_MAP=()
    CAP_ADD=()
    log "已关闭 TUN 映射与相关 Capability（需重建容器生效）"
  else
    DEVICE_MAP=( "--device" "/dev/net/tun:/dev/net/tun" )
    CAP_ADD=( "--cap-add" "NET_ADMIN" "--cap-add" "NET_RAW" )
    log "已开启 TUN 映射与 NET_ADMIN/NET_RAW（需重建容器生效）"
    check_host_tun || true
  fi
  warn "提示：要长期生效请选 19) 保存配置"
}

toggle_per_client_ingress() {
  read -rp "启用 per-client routed DNS ingress？[y/N]: " ans
  if [[ "$ans" =~ ^[Yy]$ ]]; then
    ENABLE_PER_CLIENT_INGRESS="1"
    read -rp "同时启用 IPv6 ingress？（要求 Docker default bridge 与可信接口均已启用 IPv6）[y/N]: " ipv6_ans
    if [[ "$ipv6_ans" =~ ^[Yy]$ ]]; then
      ENABLE_PER_CLIENT_INGRESS_IPV6="1"
    else
      ENABLE_PER_CLIENT_INGRESS_IPV6="0"
    fi
    if ! validate_ingress_options; then
      ENABLE_PER_CLIENT_INGRESS="0"
      ENABLE_PER_CLIENT_INGRESS_IPV6="0"
      warn "Per-client ingress 前置条件未满足，已保持关闭"
      return 1
    fi
    log "Per-client ingress 已启用；保存配置并重新部署后，还需按 host-ingress 文档执行网络 provision 和物理 LAN 验收"
  else
    ENABLE_PER_CLIENT_INGRESS="0"
    ENABLE_PER_CLIENT_INGRESS_IPV6="0"
    log "Per-client ingress 已关闭（需保存并重新部署生效）"
  fi
}

# ---------- 菜单 ----------
show_menu() {
  echo
  echo "=============================================="
  echo "             S5M Agent 管理工具"
  echo "=============================================="
  printf "  容器：%s\n" "${CONTAINER_NAME}"
  printf "  镜像：%s\n" "${IMAGE}"
  printf "  状态：%s\n" "$(container_status)"
  echo "----------------------------------------------"
  echo "  1. 选择 Agent 镜像（SmartDNS / No-SmartDNS）"
  echo "  2. 安装 / 更新（保留现有数据）"
  echo "  3. 完整重装（清空 Agent 数据）"
  echo "  4. 启动 Agent"
  echo "  5. 停止 Agent"
  echo "  6. 重启 Agent"
  echo "  7. 查看运行状态"
  echo "  8. 查看运行日志（最近 200 行）"
  echo "  9. 卸载 Agent（保留数据和镜像）"
  echo "  10. 导出当前 Agent 镜像"
  echo "  11. 拉取最新正式版并更新镜像配置（不重启）"
  echo
  echo "  0. 退出"
  echo "=============================================="
}

main_menu() {
  require_root
  while true; do
    show_menu
    read -r -p "请选择操作: " choice || break
    case "${choice}" in
      1) change_image || warn "镜像选择失败" ;;
      2) do_recreate false false || warn "安装 / 更新失败" ;;
      3) warn "完整重装将清空 Agent 数据，但保留 Docker 镜像"
         do_recreate false true || warn "完整重装失败" ;;
      4) do_start || warn "启动失败" ;;
      5) do_stop || warn "停止失败" ;;
      6) do_restart || warn "重启失败" ;;
      7) do_status || true ;;
      8) do_logs_tail || warn "读取运行日志失败" ;;
      9) do_remove || true ;;
      10) s5m_export_agent_image "${CONTAINER_NAME}" || warn "镜像导出失败" ;;
      11) do_pull || warn "最新正式版镜像同步失败" ;;
      # Backward compatibility for the pre-slim menu test/automation; intentionally not displayed.
      20) do_pull_no_smartdns || warn "无 SmartDNS 镜像拉取/切换失败" ;;
      0|q|Q|exit) log "退出"; break ;;
      *) warn "无效选项，请重新选择" ;;
    esac
  done
}

# ---------- 自动化部署（兼容原脚本） ----------
exec_deploy_auto() {
  require_root

  local wipe="${WIPE_DATA}"

  if [[ "${FULL_RESET}" == "true" ]]; then
    wipe="true"
  fi

  if [[ "${CLEAN_LEGACY_IMAGES}" == "true" ]]; then
    log "清理旧仓库 s5m-agent:local / s5m-agent:amd64-test"
    docker rmi -f s5m-agent:local s5m-agent:amd64-test >/dev/null 2>&1 || true
  fi

  do_recreate false "${wipe}"

  log "常用命令："
  echo "  docker logs -f ${CONTAINER_NAME}"
  echo "  docker restart ${CONTAINER_NAME}"
  echo "  docker inspect ${CONTAINER_NAME} --format '{{.State.Health.Status}}'"
  if [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" ]]; then
    echo
    echo "Per-client DNS ingress 的 routed network provision 已自动尝试；请确认上方结果。"
    echo "仍需配置上游路由器静态路由并完成真实 LAN UDP/TCP 源地址验收。"
  fi
  echo
  echo "提示：不带参数运行本脚本可进入交互式管理菜单"
}

# ---------- 入口 ----------
case "${1:-menu}" in
  deploy|--auto|auto)
    exec_deploy_auto
    ;;
  menu|"")
    main_menu
    ;;
  -h|--help|help)
    cat <<EOF
用法: $0 [menu|deploy]
  menu   交互式管理菜单（默认）
  deploy 直接执行自动部署（读取环境变量 FULL_RESET / WIPE_DATA / CLEAN_LEGACY_IMAGES）

配置文件: ${CONFIG_FILE}（保存后下次启动自动加载）
EOF
    ;;
  *)
    err "未知参数: $1"
    echo "使用 '$0 --help' 查看帮助"
    exit 1
    ;;
esac
 "$fingerprint" || {
      err "Host Egress 公钥指纹格式无效"; return 1;
    }
  if [[ -e "$current" || -L "$current" ]]; then
    [[ -f "$current" && ! -L "$current" &&
       "$(stat -c '%u' -- "$current")" == "0" &&
       "$(stat -c '%s' -- "$current")" -le 16384 ]] || {
      err "Host Egress 当前签名证据文件不安全"; return 1;
    }
    mode="$(stat -c '%a' -- "$current")"
    (( (8#$mode & 022) == 0 )) || {
      err "Host Egress 当前签名证据不得允许 group/other 写入"; return 1;
    }
  fi
  HOST_EGRESS_ATTESTATION_MOUNT=(-v "$path:/run/s5m-host-egress:ro")
}

validate_data_dir_path() {
  local path="${DATA_DIR}" current="" component
  local -a components=()
  if [[ -z "$path" || "$path" != /* || "$path" == "/" || "$path" == */ ||
        "$path" == *"//"* || "$path" == *"/./"* || "$path" == *"/." ||
        "$path" == *"/../"* || "$path" == *"/.." ]]; then
    err "拒绝不安全的数据目录路径：${path@Q}"
    return 1
  fi
  IFS='/' read -r -a components <<< "${path#/}"
  if (("${#components[@]}" < 2)); then
    err "数据目录必须是独立子目录，拒绝使用系统根目录"
    return 1
  fi
  for component in "${components[@]}"; do
    if [[ -z "$component" || "$component" == "." || "$component" == ".." ]]; then
      err "数据目录包含不安全路径组件：${path@Q}"
      return 1
    fi
    current+="/$component"
    if [[ -L "$current" ]]; then
      err "数据目录路径包含符号链接，拒绝继续：$current"
      return 1
    fi
    if [[ -e "$current" && ! -d "$current" ]]; then
      err "数据目录路径组件不是目录：$current"
      return 1
    fi
  done
}

# Destructive data removal is never the default. Interactive users must type
# the exact target path; automation must opt in and provide the same phrase.
ensure_no_data_dir_mounts() {
  local mount_targets mount_target
  if ! command -v findmnt >/dev/null 2>&1; then
    err "无法检查数据目录挂载点，拒绝递归清理"
    return 1
  fi
  mount_targets="$(findmnt -rn -o TARGET)" || {
    err "读取系统挂载表失败，拒绝递归清理"
    return 1
  }
  while IFS= read -r mount_target; do
    case "$mount_target" in
      "$DATA_DIR"|"$DATA_DIR"/*)
        err "数据目录包含挂载点，拒绝递归清理：$mount_target"
        return 1
        ;;
    esac
  done <<< "$mount_targets"
}

confirm_data_wipe() {
  validate_data_dir_path || return 1
  ensure_no_data_dir_mounts || return 1
  local expected="DELETE:${DATA_DIR}" confirmation=""
  if [[ -t 0 ]]; then
    read -r -p "警告：将永久删除数据目录 ${DATA_DIR}。输入 ${expected} 确认：" confirmation || return 1
  else
    if [[ "${ALLOW_DATA_WIPE:-false}" != "true" ]]; then
      err "非交互模式禁止删除数据；如确需清除，必须设置 ALLOW_DATA_WIPE=true"
      return 1
    fi
    confirmation="${CONFIRM_DATA_WIPE:-}"
  fi
  if [[ "${confirmation}" != "${expected}" ]]; then
    warn "数据清理确认不匹配，已取消"
    return 1
  fi
  return 0
}

# ---------- 环境检查 ----------
require_root() {
  if [[ $EUID -ne 0 ]]; then err "请用 root 运行"; exit 1; fi
  command -v docker >/dev/null 2>&1 || { err "未找到 docker，请先安装"; exit 1; }
  docker info >/dev/null 2>&1 || { err "docker 守护进程未运行"; exit 1; }
}

# ---------- 工具函数 ----------
container_exists() {
  docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx "${CONTAINER_NAME}"
}

container_status() {
  if container_exists; then
    local st hl health_log health_last_line
    st=$(docker inspect "${CONTAINER_NAME}" --format '{{.State.Status}}' 2>/dev/null || echo unknown)
    hl=$(docker inspect "${CONTAINER_NAME}" --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}n/a{{end}}' 2>/dev/null || echo n/a)
    if [[ "${st}" == "running" && "${hl}" == "unhealthy" ]]; then
      health_log=$(docker inspect "${CONTAINER_NAME}" --format '{{range .State.Health.Log}}{{.Output}}{{end}}' 2>/dev/null || true)
      health_last_line="$(printf '%s' "${health_log}" | sed '/^[[:space:]]*$/d' | tail -n 1)"
      case "${health_last_line}" in
        'Registration pending: Agent is not bound; registration page remains available but DNS is NOT ready'|\
        'Registration pending: Agent is not bound; registration page remains available but DNS is NOT ready\n'|\
        'Registration pending: Agent is not bound; DNS is NOT ready'|\
        'Registration pending: Agent is not bound; DNS is NOT ready until Master configuration arrives')
          echo "${st} (registration pending; DNS not ready)"
          return 0
          ;;
      esac
    fi
    echo "${st} (${hl})"
  else
    echo "未创建"
  fi
}

ports_display() {
  local out=() p
  for p in "${PORT_MAP[@]+"${PORT_MAP[@]}"}"; do
    [[ "${p}" == "-p" ]] && continue
    out+=("${p}")
  done
  if [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" ]]; then
    out+=("127.0.0.1::6055/udp" "127.0.0.1::6055/tcp")
    :
  fi
  if [[ ${#out[@]} -eq 0 ]]; then
    echo "（无）"
  else
    echo "${out[*]}"
  fi
}

device_display() {
  if [[ ${#DEVICE_MAP[@]} -eq 0 ]]; then
    echo "（无）"
  else
    local out=() skip=0 d
    for d in "${DEVICE_MAP[@]}"; do
      if (( skip )); then out+=("${d}"); skip=0; else skip=1; fi
    done
    echo "${out[*]}"
  fi
}

caps_display() {
  if [[ ${#CAP_ADD[@]} -eq 0 ]]; then
    echo "（无）"
  else
    local out=() skip=0 c
    for c in "${CAP_ADD[@]}"; do
      if (( skip )); then out+=("${c}"); skip=0; else skip=1; fi
    done
    echo "${out[*]}"
  fi
}

# 宿主机 TUN 设备自检（仅提示，不阻断）
check_host_tun() {
  if [[ ! -e /dev/net/tun ]]; then
    warn "宿主机未找到 /dev/net/tun（TUN 模式将不可用）"
    warn "可尝试: modprobe tun  （持久化: echo tun > /etc/modules-load.d/tun.conf）"
    return 1
  fi
  log "宿主机 /dev/net/tun 存在 ✓"
  return 0
}

# 端口占用预检（host 端口是否被其他容器占用）
check_port_conflict() {
  local spec hp owner
  for spec in "${PORT_MAP[@]+"${PORT_MAP[@]}"}"; do
    [[ "${spec}" == "-p" ]] && continue
    hp="${spec%%/*}"      # 80:80          / 127.0.0.1:7890:7890
    hp="${hp%:*}"         # 80             / 127.0.0.1:7890
    hp="${hp##*:}"        # 80             / 7890
    owner=$(docker ps --format '{{.Names}}|{{.Ports}}' | \
      awk -F'|' -v p=":${hp}->" -v me="${CONTAINER_NAME}" \
        '$1!=me && index($2,p){print $1; exit}')
    if [[ -n "${owner}" ]]; then
      err "宿主机端口 ${hp} 已被容器 ${owner} 占用"
      err "请先停止/删除 ${owner}，或修改端口映射后重试"
      return 1
    fi
  done
  return 0
}

# ---------- 配置持久化 ----------
write_config_array() {
  local array_name="$1" value
  local -n values="$array_name"
  printf '%s=(\n' "$array_name"
  for value in "${values[@]}"; do
    printf '  %q\n' "$value"
  done
  printf ')\n'
}

# Build a complete private temporary file in the same directory, then atomically
# replace the previous config. A failed write must never truncate the last
# known-good deployment settings.
save_config() {
  local config_dir temp_file
  config_dir="$(dirname -- "$CONFIG_FILE")"
  [[ -d "$config_dir" ]] || { err "配置目录不存在：$config_dir"; return 1; }
  temp_file="$(mktemp "${CONFIG_FILE}.tmp.XXXXXX")" || {
    err "无法创建临时配置文件"
    return 1
  }

  if ! {
    printf '# s5m-agent 配置文件（由 deploy-s5m-agent.sh 自动生成）\n'
    printf 'CONTAINER_NAME=%q\n' "$CONTAINER_NAME"
    printf 'IMAGE=%q\n' "$IMAGE"
    printf 'DATA_DIR=%q\n' "$DATA_DIR"
    printf 'TZ_VAL=%q\n' "$TZ_VAL"
    printf 'RESTART_POLICY=%q\n' "$RESTART_POLICY"
    printf 'ENABLE_PER_CLIENT_INGRESS=%q\n' "$ENABLE_PER_CLIENT_INGRESS"
    printf 'ENABLE_PER_CLIENT_INGRESS_IPV6=%q\n' "$ENABLE_PER_CLIENT_INGRESS_IPV6"
    write_config_array PORT_MAP
    write_config_array DEVICE_MAP
    write_config_array CAP_ADD
    write_config_array EXTRA_ENVS
  } > "$temp_file"; then
    rm -f -- "$temp_file"
    err "写入临时配置失败，旧配置保持不变"
    return 1
  fi

  if ! chmod 0600 -- "$temp_file" || ! mv -f -- "$temp_file" "$CONFIG_FILE"; then
    rm -f -- "$temp_file"
    err "保存配置失败，旧配置保持不变"
    return 1
  fi
  log "配置已安全保存到 ${CONFIG_FILE}"
}

# Persist a legacy image-name migration immediately so the retired alias is
# not reintroduced on the next menu invocation.
if [[ "${LEGACY_IMAGE_MIGRATED}" == "true" || "${LEGACY_PORTS_MIGRATED}" == "true" ]]; then
  save_config
fi

# ---------- 验证 ----------
validate_ingress_options() {
  [[ "$ENABLE_PER_CLIENT_INGRESS" == "0" || "$ENABLE_PER_CLIENT_INGRESS" == "1" ]] || { err "ENABLE_PER_CLIENT_INGRESS 必须是 0 或 1"; return 1; }
  [[ "$ENABLE_PER_CLIENT_INGRESS_IPV6" == "0" || "$ENABLE_PER_CLIENT_INGRESS_IPV6" == "1" ]] || { err "ENABLE_PER_CLIENT_INGRESS_IPV6 必须是 0 或 1"; return 1; }
  if [[ "$ENABLE_PER_CLIENT_INGRESS_IPV6" == "1" && "$ENABLE_PER_CLIENT_INGRESS" != "1" ]]; then
    err "ENABLE_PER_CLIENT_INGRESS_IPV6=1 需要同时启用 ENABLE_PER_CLIENT_INGRESS"
    return 1
  fi
  if [[ "$IMAGE" == ghcr.io/tony855/s5m-agent-no-smartdns:* && "$ENABLE_PER_CLIENT_INGRESS" == "1" ]]; then
    err "当前选择的是无 SmartDNS 镜像，不能启用 per-client DNS ingress"
    return 1
  fi
  local spec
  for spec in "${PORT_MAP[@]}"; do
    [[ "$spec" == "-p" ]] && continue
    if [[ "$spec" =~ :80(/tcp)?$ ]] && [[ "$spec" != 127.0.0.1:* && "$spec" != "[::1]:"* ]]; then
      if [[ "${ALLOW_PUBLIC_WEB_BIND:-true}" != "true" ]]; then
        err "公网管理 Web 端口绑定已被显式禁用（ALLOW_PUBLIC_WEB_BIND=false）"
        return 1
      fi
      warn "管理 Web 端口将直接绑定公网/所有宿主机接口；HTTP 无 TLS，请确认访问控制和防火墙已配置"
    fi
    if [[ "$spec" =~ :6055(/|$) ]]; then
      err "禁止在 PORT_MAP 中手工映射 6055；请使用 ENABLE_PER_CLIENT_INGRESS 以确保仅 loopback/routed-only 映射"
      return 1
    fi
  done
  if [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" ]]; then
    local ingress_help
    ingress_help="$(docker network connect --help 2>&1)" || true
    [[ "$ingress_help" == *"--gw-priority"* ]] || { err "当前 Docker CLI 不支持 network connect --gw-priority"; return 1; }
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
    [[ "$?" == "0" ]] || { err "IPv6 routed ingress prerequisites are not satisfied"; return 1; }
  fi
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
            raise ValueError(f"6055/{proto}: IPv4 mapping must bind only to 127.0.0.1 with ephemeral host port")
        if ipv6:
            v6 = [x for x in entries if x.get("HostIp") == "::1" and str(x.get("HostPort", "")).isdigit() and 1 <= int(x["HostPort"]) <= 65535]
            if len(v6) != 1:
                raise ValueError(f"6055/{proto}: IPv6 mapping must bind only to ::1 with ephemeral host port")
except Exception as exc:
    print(f"unsafe per-client DNS port publication: {exc}", file=sys.stderr)
    sys.exit(1)
PY
}

# Per-client ingress is an explicit deployment contract. Do not discard the
# previous container until the routed Docker endpoint is attached successfully.
provision_per_client_ingress() {
  [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" ]] || return 0
  local helper="${1:-/usr/local/libexec/s5m-agent-ingress/network-lifecycle.py}"
  local network_config="${2:-/etc/s5m-agent-ingress/network.json}"
  local firewall_config="${3:-/etc/s5m-agent-ingress/config.json}"
  local previous_container="${4:-}"
  local -a provision_args=(provision --config "$network_config" --firewall-config "$firewall_config")
  if [[ ! -x "$helper" || ! -f "$network_config" || ! -f "$firewall_config" ]]; then
    err "per-client ingress 已启用，但缺少 host controller/network/firewall 配置"
    return 1
  fi
  if [[ -n "$previous_container" ]]; then
    provision_args+=(--previous-container "$previous_container")
  fi
  if ! "$helper" "${provision_args[@]}"; then
    err "routed Docker ingress provisioning 失败"
    return 1
  fi
  log "Routed DNS ingress network attached; firewall/physical proof gates remain enforced."
}

# Report the actual ingress mode instead of treating the disabled no-op as a
# successful provisioning operation.
report_per_client_ingress_result() {
  if [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" ]]; then
    log "per-client ingress provisioning 已执行且返回成功；防火墙/物理路径证明仍由独立门禁验收。"
  else
    warn "per-client ingress 未启用，本次跳过 provisioning；这不代表 ingress 已配置或验收通过。"
  fi
}

DEPLOYMENT_REGISTRATION_PENDING=0
DEPLOYMENT_READINESS_DEGRADED=0
DEPLOYMENT_DEGRADED_REASON=""

verify_container() {
  log "等待容器进入健康状态（最多 120 秒）..."
  local deadline=$((SECONDS + 120)) state="unknown" health="unknown" health_log="" health_last_line=""
  DEPLOYMENT_REGISTRATION_PENDING=0
  DEPLOYMENT_READINESS_DEGRADED=0
  DEPLOYMENT_DEGRADED_REASON=""
  while (( SECONDS < deadline )); do
    state="$(docker inspect "${CONTAINER_NAME}" --format '{{.State.Status}}' 2>/dev/null || echo missing)"
    health="$(docker inspect "${CONTAINER_NAME}" --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}n/a{{end}}' 2>/dev/null || echo unknown)"
    if [[ "${state}" != "running" ]]; then
      err "新容器未处于 running 状态：${state}"
      break
    fi
    case "${health}" in
      healthy|n/a) break ;;
      unhealthy)
        # The image healthcheck emits this exact state only after MMDB
        # verification and a successful local Agent registration API probe.
        # DNS is intentionally not ready until the Master binds the Agent.
        health_log="$(docker inspect "${CONTAINER_NAME}" --format '{{range .State.Health.Log}}{{.Output}}{{end}}' 2>/dev/null || true)"
        health_last_line="$(printf '%s' "${health_log}" | sed '/^[[:space:]]*$/d' | tail -n 1)"
        case "${health_last_line}" in
          'Registration pending: Agent is not bound; registration page remains available but DNS is NOT ready'|\
          'Registration pending: Agent is not bound; registration page remains available but DNS is NOT ready\n'|\
          'Registration pending: Agent is not bound; DNS is NOT ready'|\
          'Registration pending: Agent is not bound; DNS is NOT ready until Master configuration arrives')
            DEPLOYMENT_REGISTRATION_PENDING=1
            warn "Agent 已进入注册等待模式：注册页面可用，DNS 尚未就绪；保留容器，不触发回滚"
            break
            ;;
          'Registration pending: no usable SmartDNS proxy egress; DNS is NOT ready')
            DEPLOYMENT_READINESS_DEGRADED=1
            DEPLOYMENT_DEGRADED_REASON="proxy egress unavailable"
            warn "Agent 已绑定 Master，但当前没有可用代理出口。"
            warn "容器保持运行，不执行自动回滚。请检查代理节点、代理组及路由配置。"
            break
            ;;
          'SmartDNS healthcheck failed: primary '*|'SmartDNS healthcheck failed: domestic '*|'SmartDNS healthcheck failed: Mihomo '*|'SmartDNS healthcheck failed: fallback '*)
            DEPLOYMENT_READINESS_DEGRADED=1
            DEPLOYMENT_DEGRADED_REASON="DNS readiness failed"
            warn "Agent 已绑定 Master，但 DNS readiness 检查未通过。"
            warn "容器保持运行，不执行自动回滚。请检查 SmartDNS、DNS 上游及解析链路。"
            break
            ;;
          *)
            err "新容器健康检查失败（不是受支持的注册等待或业务 readiness 降级状态）"
            break
            ;;
        esac
        ;;
      starting) sleep 2 ;;
      *) err "无法读取容器健康状态：${health}"; break ;;
    esac
  done
  if [[ "${state}" != "running" || ( "${health}" != "healthy" && "${health}" != "n/a" && "${DEPLOYMENT_REGISTRATION_PENDING}" != "1" && "${DEPLOYMENT_READINESS_DEGRADED}" != "1" ) ]]; then
    err "容器启动/健康验证失败（state=${state}, health=${health}）"
    docker logs --tail=80 "${CONTAINER_NAME}" 2>&1 || true
    return 1
  fi

  if ! validate_ingress_port_publication; then
    err "per-client DNS 6055 端口映射不安全"
    return 1
  fi

  log "当前状态："
  docker ps --filter "name=^/${CONTAINER_NAME}$" || true
  if [[ "${DEPLOYMENT_REGISTRATION_PENDING}" == "1" ]]; then
    warn "部署已完成，但仍在等待绑定主控；Docker health=unhealthy 是预期状态，DNS 不可用且 SmartDNS 保持 fail-closed"
  elif [[ "${DEPLOYMENT_READINESS_DEGRADED}" == "1" ]]; then
    warn "容器部署完成，但业务 readiness 降级：${DEPLOYMENT_DEGRADED_REASON}；容器保留，后续可重新检测恢复"
  else
    log "Health: ${health}"
  fi
  log "容器设备与权限："
  docker inspect "${CONTAINER_NAME}" --format '  Devices: {{json .HostConfig.Devices}} CapAdd: {{json .HostConfig.CapAdd}}' 2>/dev/null || true
  log "镜像 digest（确认是刚拉下来的最新版）："
  docker image inspect "${IMAGE}" --format '  {{.Id}}  {{index .RepoDigests 0}}' 2>/dev/null || true
  log "最近 50 行日志："
  docker logs --tail=50 "${CONTAINER_NAME}" 2>&1 || true
  log "TUN 相关日志（若有）："
  docker logs "${CONTAINER_NAME}" 2>&1 | grep -iE 'tun|error|fatal' | tail -10 || true
  log "监听端口："
  ss -lntup 2>/dev/null | grep -E ':(80|7890|6053)\\b' || echo "  （无匹配，稍后再查看）"
  log "容器基础启动验证通过；DNS readiness 由 Agent 绑定及路由验证决定；per-client ingress 状态将在部署事务完成后单独报告。数据目录：${DATA_DIR}"
  return 0
}

# ---------- 拉取镜像 ----------
# GHCR's latest tag is updated only for stable releases by release.yml.
# Pull the registry tag directly, then derive and pin the immutable version
# from the OCI metadata carried by the image itself.
s5m_image_version() {
  local image_ref="$1" version
  version="$(docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.version" }}' "$image_ref" 2>/dev/null)" || {
    err "无法读取镜像 OCI version 标签：$image_ref"
    return 1
  }
  if [[ ! "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
    err "镜像不是有效的稳定正式版本（OCI version=$version）：$image_ref"
    return 1
  fi
  printf '%s\n' "$version"
}

LATEST_RELEASE_VERSION=""
pull_latest_release_image_pair() {
  local smartdns_latest no_smartdns_latest smartdns_version no_smartdns_version
  smartdns_latest="ghcr.io/tony855/s5m-agent-smartdns:latest"
  no_smartdns_latest="ghcr.io/tony855/s5m-agent-no-smartdns:latest"

  log "直接从 GHCR 拉取 SmartDNS 稳定版：$smartdns_latest"
  docker pull "$smartdns_latest" || { err "GHCR SmartDNS latest 镜像拉取失败"; return 1; }
  s5m_validate_image_identity "$smartdns_latest" smartdns || { err "SmartDNS 镜像 OCI 身份校验失败"; return 1; }
  smartdns_version="$(s5m_image_version "$smartdns_latest")" || return 1

  log "直接从 GHCR 拉取无 SmartDNS 稳定版：$no_smartdns_latest"
  docker pull "$no_smartdns_latest" || { err "GHCR 无 SmartDNS latest 镜像拉取失败"; return 1; }
  s5m_validate_image_identity "$no_smartdns_latest" no-smartdns || { err "无 SmartDNS 镜像 OCI 身份校验失败"; return 1; }
  no_smartdns_version="$(s5m_image_version "$no_smartdns_latest")" || return 1

  if [[ "$smartdns_version" != "$no_smartdns_version" ]]; then
    err "GHCR latest image versions do not match: SmartDNS=${smartdns_version}, no-SmartDNS=${no_smartdns_version}"
    return 1
  fi

  # Create local immutable version aliases only after both images passed checks.
  docker tag "$smartdns_latest" "ghcr.io/tony855/s5m-agent-smartdns:$smartdns_version" || {
    err "无法为 SmartDNS 镜像创建固定版本标签"
    return 1
  }
  docker tag "$no_smartdns_latest" "ghcr.io/tony855/s5m-agent-no-smartdns:$no_smartdns_version" || {
    err "无法为无 SmartDNS 镜像创建固定版本标签"
    return 1
  }
  LATEST_RELEASE_VERSION="$smartdns_version"
  log "GHCR 两个镜像均已验证为稳定正式版 v$LATEST_RELEASE_VERSION"
}

do_pull() {
  local version variant
  pull_latest_release_image_pair || {
    err "GHCR 最新稳定正式版双镜像拉取/验证失败；当前配置保持不变"
    return 1
  }
  version="$LATEST_RELEASE_VERSION"
  case "$IMAGE" in
    ghcr.io/tony855/s5m-agent-smartdns:*) variant="smartdns" ;;
    ghcr.io/tony855/s5m-agent-no-smartdns:*) variant="no-smartdns" ;;
    *) err "当前镜像不是受支持的官方 Agent 类型：$IMAGE"; return 1 ;;
  esac
  if [[ "$variant" == "smartdns" ]]; then
    IMAGE="ghcr.io/tony855/s5m-agent-smartdns:$version"
  else
    IMAGE="ghcr.io/tony855/s5m-agent-no-smartdns:$version"
  fi
  save_config
  log "两个 GHCR 官方镜像均已更新到 v$version；当前选择保持为 $variant：$IMAGE"
  warn "仅拉取镜像不会重启容器；如需应用更新，请执行“1) 重新部署”"
}

do_pull_no_smartdns() {
  local version
  pull_latest_release_image_pair || {
    err "GHCR 最新稳定正式版双镜像拉取/验证失败，当前配置保持不变"
    return 1
  }
  version="$LATEST_RELEASE_VERSION"
  IMAGE="ghcr.io/tony855/s5m-agent-no-smartdns:$version"
  ENABLE_PER_CLIENT_INGRESS="0"
  ENABLE_PER_CLIENT_INGRESS_IPV6="0"
  save_config
  log "已切换当前部署镜像为 GHCR 最新无 SmartDNS 稳定正式版：$IMAGE"
  warn "当前运行中的容器不会被更改；如需生效，请执行“1) 重新部署”"
  warn "重新部署会保留 $DATA_DIR 中的数据"
}

# A failed docker stop must never be treated as success. Verify the
# daemon's observed state before renaming a container or deleting its data.
stop_container_checked() {
  local name="$1" state
  if ! docker stop "${name}" >/dev/null 2>&1; then
    state="$(docker inspect "${name}" --format '{{.State.Status}}' 2>/dev/null)" || {
      err "停止命令失败且无法确认容器状态：${name}"
      return 1
    }
    if [[ "${state}" != "exited" && "${state}" != "created" ]]; then
      err "停止容器失败，当前状态为 ${state}：${name}"
      return 1
    fi
  fi
  state="$(docker inspect "${name}" --format '{{.State.Status}}' 2>/dev/null)" || {
    err "停止后无法确认容器状态：${name}"
    return 1
  }
  [[ "${state}" == "exited" || "${state}" == "created" ]] || {
    err "容器仍未停止（${state}）：${name}"
    return 1
  }
}

# ---------- 重建 / 部署 ----------
restore_previous_container() {
  local backup_container="$1"
  [[ -n "${backup_container}" ]] || return 0
  if ! docker inspect "${backup_container}" >/dev/null 2>&1; then
    err "旧容器回滚副本不存在：${backup_container}"
    return 1
  fi
  warn "新容器部署失败，正在恢复旧容器 ${backup_container}"
  docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
  if ! docker rename "${backup_container}" "${CONTAINER_NAME}"; then
    err "旧容器重命名恢复失败，请手动恢复：${backup_container}"
    return 1
  fi
  if ! docker start "${CONTAINER_NAME}" >/dev/null; then
    err "旧容器恢复启动失败，请检查容器日志"
    return 1
  fi
  # docker start only confirms that the daemon accepted the request. Require
  # the restored container to pass the same running/health/ingress gate as a
  # candidate before declaring rollback complete.
  if ! verify_container; then
    err "旧容器已启动但恢复后的健康检查未通过；保留回滚现场供人工检查"
    return 1
  fi
  log "旧容器已恢复并通过健康检查"
  return 0
}

# Validate rollback archives before root extraction. Only regular files and
# directories below the expected DATA_DIR root are allowed; links and special
# files could redirect extraction outside the data directory.
validate_wipe_archive() {
  local archive_path="$1" expected_root="$2"
  command -v python3 >/dev/null 2>&1 || {
    err "缺少 python3，拒绝验证并恢复数据回滚备份"
    return 1
  }
  python3 - "${archive_path}" "${expected_root}" <<'PY'
import sys
import tarfile

def reject(reason):
    print("rollback archive rejected: " + reason, file=sys.stderr)
    raise SystemExit(1)

archive_path, expected_root = sys.argv[1:3]
if not expected_root or "/" in expected_root or expected_root in {".", ".."}:
    reject("invalid expected data directory")

try:
    with tarfile.open(archive_path, "r:gz") as archive:
        members = archive.getmembers()
except (OSError, tarfile.TarError, EOFError) as exc:
    reject("cannot read archive: " + str(exc))

if not members:
    reject("archive is empty")

seen = {}
root_seen = False
for member in members:
    name = member.name
    if not isinstance(name, str) or not name or "\x00" in name:
        reject("empty or invalid member name")
    if name.startswith("/"):
        reject("absolute member path")
    if name.endswith("/"):
        if not member.isdir():
            reject("non-directory member has a trailing slash")
        name = name[:-1]
    parts = name.split("/")
    if not parts or any(part in ("", ".", "..") for part in parts):
        reject("member path contains an empty, dot, or traversal component")
    if parts[0] != expected_root:
        reject("member escapes the expected DATA_DIR root")
    normalized = "/".join(parts)
    if normalized in seen:
        reject("duplicate member path")
    if member.issym() or member.islnk():
        reject("symbolic and hard links are not allowed")
    if not (member.isdir() or member.isfile()):
        reject("special archive member type is not allowed")
    if member.mode & 0o7000:
        reject("setuid, setgid, and sticky mode bits are not allowed")
    if member.pax_headers.get("linkpath"):
        reject("PAX link targets are not allowed")
    kind = "dir" if member.isdir() else "file"
    if normalized == expected_root:
        if kind != "dir":
            reject("DATA_DIR archive root is not a directory")
        root_seen = True
    seen[normalized] = kind

for path in seen:
    parent = path.rpartition("/")[0]
    while parent:
        if parent in seen and seen[parent] != "dir":
            reject("a file is used as a parent directory")
        parent = parent.rpartition("/")[0]

if not root_seen:
    reject("DATA_DIR archive root is missing")
PY
}

# Restore the exact pre-reset data snapshot before an old container is allowed
# to start again. A failed extraction leaves the old container stopped and the
# verified archive intact for manual recovery.
restore_wiped_data() {
  local backup_path="${1:-}" expected_dir
  expected_dir="$(basename -- "${DATA_DIR}")"
  if [[ -z "${backup_path}" ]]; then
    rm -rf -- "${DATA_DIR}" || {
      err "无法恢复原始空数据目录状态：${DATA_DIR}"
      return 1
    }
    install -d -m 0700 -- "${DATA_DIR}" || {
      err "无法重建原始空数据目录：${DATA_DIR}"
      return 1
    }
    return 0
  fi

  if [[ ! -f "${backup_path}" || -L "${backup_path}" ]]; then
    err "数据回滚备份缺失或不是普通文件：${backup_path}"
    return 1
  fi
  local backup_uid backup_mode
  backup_uid="$(stat -c '%u' -- "${backup_path}")" || {
    err "无法读取数据回滚备份所有者：${backup_path}"
    return 1
  }
  backup_mode="$(stat -c '%a' -- "${backup_path}")" || {
    err "无法读取数据回滚备份权限：${backup_path}"
    return 1
  }
  if [[ "${backup_uid}" != "0" ]] || (( (8#${backup_mode}) & 077 )); then
    err "数据回滚备份必须由 root 拥有且权限不得宽于 0600：${backup_path}"
    return 1
  fi
  if ! tar -tzf "${backup_path}" >/dev/null 2>&1 ||
     ! validate_wipe_archive "${backup_path}" "${expected_dir}"; then
    err "数据回滚备份包含越界路径、链接或不支持的文件类型：${backup_path}"
    return 1
  fi
  rm -rf -- "${DATA_DIR}" || {
    err "无法清理失败部署的数据目录：${DATA_DIR}"
    return 1
  }
  if ! tar --no-same-owner -C "$(dirname -- "${DATA_DIR}")" -xzf "${backup_path}"; then
    err "数据备份恢复失败；保留备份且旧容器保持停止：${backup_path}"
    return 1
  fi
  [[ -d "${DATA_DIR}" && ! -L "${DATA_DIR}" ]] || {
    err "数据恢复后目录校验失败：${DATA_DIR}"
    return 1
  }
  return 0
}

rollback_recreate() {
  local wipe_data="${1:-false}" backup_path="${2:-}" backup_container="${3:-}"
  if [[ "${wipe_data}" == "true" ]] && ! restore_wiped_data "${backup_path}"; then
    err "持久化数据尚未恢复，拒绝启动旧 Agent；回滚容器保持停止"
    return 1
  fi
  restore_previous_container "${backup_container}"
}

do_recreate() {
  # The legacy first argument is ignored; deployment never prunes host-wide Docker images.
  local wipe_data="${2:-false}"
  local backup_container=""
  local wipe_backup_path=""

  # Validate every existing path component before mkdir, bind-mount, or deletion.
  validate_data_dir_path || return 1
  prepare_ingress_attestation_dir || return 1

  # Confirm destructive intent before touching the current container or data.
  if [[ "${wipe_data}" == "true" ]] && ! confirm_data_wipe; then
    return 1
  fi
  if [[ ${#DEVICE_MAP[@]} -gt 0 ]]; then
    check_host_tun || warn "宿主机 TUN 不可用，Mihomo 的 TUN 模式可能无法启动（其余功能不受影响）"
  fi

  # Validate all ingress publication and router-family prerequisites before
  # pulling or stopping the existing service.
  validate_ingress_options || return 1
  # Validate ports and pull the candidate image while the current service is
  # still running. Registry/network failure must never take the old Agent offline.
  if ! check_port_conflict; then
    err "端口预检失败，已中止"
    return 1
  fi
  # Resolve the moving "latest" alias to an immutable version before deployment.
  # Resolve moving GHCR latest directly from the image's OCI metadata.
  # Explicit version pins remain untouched.
  if [[ "${IMAGE}" == ghcr.io/tony855/s5m-agent-smartdns:latest ||
        "${IMAGE}" == ghcr.io/tony855/s5m-agent-no-smartdns:latest ]]; then
    local latest_ref latest_version latest_variant
    latest_ref="${IMAGE}"
    case "${IMAGE}" in
      ghcr.io/tony855/s5m-agent-smartdns:latest) latest_variant="smartdns" ;;
      ghcr.io/tony855/s5m-agent-no-smartdns:latest) latest_variant="no-smartdns" ;;
    esac
    log "直接从 GHCR 拉取最新稳定镜像：${latest_ref}"
    docker pull "${latest_ref}" || { err "GHCR latest 镜像拉取失败；现有容器和数据保持不变"; return 1; }
    s5m_validate_image_identity "${latest_ref}" "${latest_variant}" || {
      err "GHCR latest 镜像身份校验失败；现有容器和数据保持不变"
      return 1
    }
    latest_version="$(s5m_image_version "${latest_ref}")" || {
      err "GHCR latest 不是稳定正式版；现有容器和数据保持不变"
      return 1
    }
    IMAGE="${latest_ref%:latest}:${latest_version}"
    docker tag "${latest_ref}" "${IMAGE}" || {
      err "无法固定 GHCR 镜像版本标签；现有容器和数据保持不变"
      return 1
    }
    log "已从 GHCR OCI 标签固定正式版本 v${latest_version}"
  fi

  log "拉取镜像 ${IMAGE}"
  if ! docker pull "${IMAGE}"; then
    err "拉取镜像失败，现有容器保持不变"
    return 1
  fi
  if ! s5m_validate_image_identity "${IMAGE}"; then
    err "镜像来源或 revision 校验失败，现有容器和数据保持不变"
    return 1
  fi
  # Resolve and validate the candidate before stopping, renaming or removing
  # the current container/data. Start the candidate by immutable image ID.
  local image_id
  if ! image_id="$(resolve_image_id "${IMAGE}")"; then
    err "镜像校验失败，现有容器和数据保持不变"
    return 1
  fi
  log "已固定本次部署镜像：${image_id}"

  if [[ "${wipe_data}" == "true" ]]; then
    # Fail before stopping the old Agent if safe archive validation is unavailable.
    if [[ -d "${DATA_DIR}" ]] && ! command -v python3 >/dev/null 2>&1; then
      err "完整重置需要 python3 验证回滚归档；当前容器和数据保持不变"
      return 1
    fi
    # Stop and retain the old container until the replacement and routed
    # ingress have both passed. The data archive is the rollback point.
    if container_exists; then
      log "停止旧容器，准备备份并保留回滚副本"
      if ! stop_container_checked "${CONTAINER_NAME}"; then
        err "无法确认旧容器已停止；为保护数据，取消清理"
        return 1
      fi
      backup_container="${CONTAINER_NAME}-rollback-$(date +%s)-${BASHPID}"
    fi

    if [[ -d "${DATA_DIR}" ]]; then
      if ! command -v tar >/dev/null 2>&1; then
        err "找不到 tar，拒绝删除持久化数据"
        [[ -z "${backup_container}" ]] || docker start "${CONTAINER_NAME}" >/dev/null 2>&1 || true
        return 1
      fi
      wipe_backup_path="$(umask 077; mktemp --suffix=.tar.gz "${DATA_DIR}.backup.$(date -u +%Y%m%dT%H%M%SZ).${BASHPID}.XXXXXX")" || {
        err "无法创建 root 私有数据回滚备份"
        [[ -z "${backup_container}" ]] || docker start "${CONTAINER_NAME}" >/dev/null 2>&1 || true
        return 1
      }
      log "破坏性清理前备份持久化数据到 ${wipe_backup_path}"
      if ! (umask 077; tar -C "$(dirname -- "${DATA_DIR}")" -czf "${wipe_backup_path}" "$(basename -- "${DATA_DIR}")") ||
         ! chmod 0600 -- "${wipe_backup_path}" ||
         ! tar -tzf "${wipe_backup_path}" >/dev/null 2>&1; then
        err "数据备份、权限或完整性校验失败，拒绝删除数据"
        rm -f -- "${wipe_backup_path}"
        [[ -z "${backup_container}" ]] || docker start "${CONTAINER_NAME}" >/dev/null 2>&1 || true
        return 1
      fi
      log "数据备份及完整性校验通过"
    fi

    if [[ -n "${backup_container}" ]]; then
      if ! docker rename "${CONTAINER_NAME}" "${backup_container}"; then
        err "无法保留旧容器回滚副本，取消完整重建"
        docker start "${CONTAINER_NAME}" >/dev/null 2>&1 || true
        return 1
      fi
      local wipe_backup_state
      wipe_backup_state="$(docker inspect "${backup_container}" --format '{{.State.Status}}' 2>/dev/null)" || wipe_backup_state="unknown"
      if [[ "${wipe_backup_state}" != "exited" && "${wipe_backup_state}" != "created" ]]; then
        err "旧容器暂存后状态异常（${wipe_backup_state}），取消完整重建"
        restore_previous_container "${backup_container}" || warn "旧容器恢复失败，必须人工检查回滚副本"
        return 1
      fi
    fi

    if [[ -d "${DATA_DIR}" || -L "${DATA_DIR}" ]]; then
      log "删除旧数据目录 ${DATA_DIR}"
      if ! rm -rf -- "${DATA_DIR}"; then
        err "删除旧数据目录失败，正在恢复原数据和容器"
        rollback_recreate true "${wipe_backup_path}" "${backup_container}" || warn "完整回滚未完成；请保留数据备份并人工恢复"
        return 1
      fi
    fi
    if ! install -d -m 0700 -- "${DATA_DIR}"; then
      err "无法创建干净的数据目录，正在恢复原数据和容器"
      rollback_recreate true "${wipe_backup_path}" "${backup_container}" || warn "完整回滚未完成；请保留数据备份并人工恢复"
      return 1
    fi
  else
    warn "保留现有数据目录 ${DATA_DIR}"
    if ! install -d -m 0700 -- "${DATA_DIR}"; then
      err "无法创建数据目录，现有容器保持不变"
      return 1
    fi
    if container_exists; then
      backup_container="${CONTAINER_NAME}-rollback-$(date +%s)-${BASHPID}"
      log "停止旧容器并保留回滚副本：${backup_container}"
      if ! stop_container_checked "${CONTAINER_NAME}"; then
        err "无法确认旧容器已停止，已取消部署且保留原容器"
        return 1
      fi
      if ! docker rename "${CONTAINER_NAME}" "${backup_container}"; then
        docker start "${CONTAINER_NAME}" >/dev/null 2>&1 || true
        err "无法保留旧容器回滚副本，已取消部署"
        return 1
      fi
      local backup_state
      backup_state="$(docker inspect "${backup_container}" --format '{{.State.Status}}' 2>/dev/null)" || backup_state="unknown"
      if [[ "${backup_state}" != "exited" && "${backup_state}" != "created" ]]; then
        err "旧容器暂存后状态不是已停止（${backup_state}），取消部署并恢复旧容器"
        restore_previous_container "${backup_container}" || true
        return 1
      fi
    fi
  fi

  local -a effective_port_map=("${PORT_MAP[@]}")
  if [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" ]]; then
    effective_port_map+=("-p" "127.0.0.1::6055/udp" "-p" "127.0.0.1::6055/tcp")
    if [[ "$ENABLE_PER_CLIENT_INGRESS_IPV6" == "1" ]]; then
      effective_port_map+=("-p" "[::1]::6055/udp" "-p" "[::1]::6055/tcp")
    fi
  fi

  log "启动新容器 ${CONTAINER_NAME}"
  if ! docker run -d \
      --name "${CONTAINER_NAME}" \
      --restart "${RESTART_POLICY}" \
      "${effective_port_map[@]}" \
      "${DEVICE_MAP[@]}" \
      "${CAP_ADD[@]}" \
      -v "${DATA_DIR}:/data" \
      -v "/run/s5m-agent-ingress:/run/s5m-agent-ingress:ro" \
      -e TZ="${TZ_VAL}" \
      "${EXTRA_ENVS[@]}" \
      "${image_id}" >/dev/null; then
    err "启动新容器失败"
    if docker ps -a --format '{{.Names}}' | grep -qx "${CONTAINER_NAME}"; then
      docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
    fi
    rollback_recreate "${wipe_data}" "${wipe_backup_path}" "${backup_container}" || warn "完整回滚未完成；请保留数据备份并人工恢复"
    return 1
  fi

  if ! verify_container; then
    err "新容器健康检查未通过"
    docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
    rollback_recreate "${wipe_data}" "${wipe_backup_path}" "${backup_container}" || warn "完整回滚未完成；请保留数据备份并人工恢复"
    return 1
  fi

  if ! provision_per_client_ingress "" "" "" "$backup_container"; then
    err "per-client ingress provisioning 未完成，正在回滚新容器"
    docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
    if rollback_recreate "${wipe_data}" "${wipe_backup_path}" "${backup_container}"; then
      if [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" &&
            -x /usr/local/libexec/s5m-agent-ingress/controller.py &&
            -f /etc/s5m-agent-ingress/config.json ]]; then
        if /usr/local/libexec/s5m-agent-ingress/controller.py apply; then
          if [[ -n "${backup_container}" && -x /usr/local/libexec/s5m-agent-ingress/network-lifecycle.py &&
                -f /etc/s5m-agent-ingress/network.json ]]; then
            /usr/local/libexec/s5m-agent-ingress/network-lifecycle.py provision \
              --config /etc/s5m-agent-ingress/network.json \
              --firewall-config /etc/s5m-agent-ingress/config.json ||
              warn "旧容器已恢复，但 routed ingress endpoint 重新挂载失败；per-client 保持 fail-closed。"
          fi
        else
          warn "旧容器回滚后无法刷新 host ingress attestation；per-client 保持 fail-closed。"
        fi
      fi
    fi
    return 1
  fi

  report_per_client_ingress_result

  if [[ -n "${backup_container}" ]]; then
    if [[ "${DEPLOYMENT_REGISTRATION_PENDING}" == "1" ]]; then
      log "新容器处于注册等待状态（DNS 尚未就绪），本次部署门禁已通过；清理旧容器回滚副本 ${backup_container}"
    elif [[ "${DEPLOYMENT_READINESS_DEGRADED}" == "1" ]]; then
      log "新容器处于业务 readiness 降级状态，本次部署门禁已通过；清理旧容器回滚副本 ${backup_container}"
    else
      log "新容器健康检查及本次部署门禁通过，清理旧容器回滚副本 ${backup_container}"
    fi
    docker rm "${backup_container}" >/dev/null 2>&1 || warn "回滚副本未能清理，可手动删除"
  fi
  return 0
}

# ---------- 生命周期控制 ----------
do_start() {
  if ! container_exists; then warn "容器 ${CONTAINER_NAME} 不存在，请先部署"; return 1; fi
  log "启动 ${CONTAINER_NAME}"
  docker start "${CONTAINER_NAME}"
}

do_stop() {
  if ! container_exists; then warn "容器 ${CONTAINER_NAME} 不存在"; return 1; fi
  log "停止 ${CONTAINER_NAME}"
  docker stop "${CONTAINER_NAME}"
}

do_restart() {
  if ! container_exists; then warn "容器 ${CONTAINER_NAME} 不存在，请先部署"; return 1; fi
  log "重启 ${CONTAINER_NAME}"
  docker restart "${CONTAINER_NAME}"
}

do_status() {
  if ! container_exists; then
    warn "Agent 容器不存在"
    return 1
  fi
  docker inspect "${CONTAINER_NAME}" --format '容器：{{.Name}}\n状态：{{.State.Status}}\n健康：{{if .State.Health}}{{.State.Health.Status}}{{else}}未配置 HEALTHCHECK{{end}}\n镜像：{{.Config.Image}}\n镜像 ID：{{.Image}}'
}

do_remove() {
  if ! container_exists; then warn "容器 ${CONTAINER_NAME} 不存在"; return 1; fi
  read -r -p "确认卸载 Agent 容器 ${CONTAINER_NAME}？数据目录和镜像将保留 [y/N]: " ans || return 1
  [[ "${ans}" =~ ^[Yy]$ ]] || { warn "已取消"; return 1; }
  local state
  state="$(docker inspect --format '{{.State.Status}}' "${CONTAINER_NAME}")" || return 1
  if [[ "$state" == "running" ]]; then
    docker stop "${CONTAINER_NAME}" >/dev/null || { err "停止 Agent 失败，未卸载容器"; return 1; }
    state="$(docker inspect --format '{{.State.Status}}' "${CONTAINER_NAME}")" || return 1
    [[ "$state" != "running" ]] || { err "Agent 仍在运行，拒绝卸载"; return 1; }
  fi
  docker rm "${CONTAINER_NAME}" >/dev/null || { err "删除 Agent 容器失败"; return 1; }
  if docker container inspect "${CONTAINER_NAME}" >/dev/null 2>&1; then
    err "卸载后容器仍存在：${CONTAINER_NAME}"
    return 1
  fi
  log "Agent 容器已卸载；持久化数据和本地镜像均已保留。"
}

# ---------- 查看：日志 / 详情 / 镜像 / 容器 ----------
do_logs_follow() {
  if ! container_exists; then warn "容器 ${CONTAINER_NAME} 不存在"; return 1; fi
  echo "按 Ctrl+C 停止查看日志，返回菜单"
  local pid
  docker logs -f --tail=100 "${CONTAINER_NAME}" &
  pid=$!
  trap "kill ${pid} 2>/dev/null || true" INT
  wait "${pid}" 2>/dev/null || true
  trap - INT
  echo
}

do_logs_tail() {
  if ! container_exists; then warn "容器 ${CONTAINER_NAME} 不存在"; return 1; fi
  docker logs --tail=200 "${CONTAINER_NAME}" 2>&1
}

do_inspect() {
  if ! container_exists; then warn "容器 ${CONTAINER_NAME} 不存在"; return 1; fi
  docker inspect "${CONTAINER_NAME}" | sed -n '1,200p'
}

do_list_images() {
  log "本地镜像列表："
  echo
  docker images \
    --format 'table {{.Repository}}\t{{.Tag}}\t{{.ID}}\t{{.Size}}\t{{.CreatedSince}}' \
    || { warn "获取镜像列表失败"; return 1; }
  echo
  if docker image inspect "${IMAGE}" >/dev/null 2>&1; then
    log "当前配置镜像：${IMAGE}（本地已存在）"
    docker image inspect "${IMAGE}" --format \
'  ID     : {{.Id}}
  Digest : {{index .RepoDigests 0}}
  Size   : {{.Size}}
  Created: {{.Created}}'
  else
    warn "当前配置镜像：${IMAGE}（本地不存在，需先拉取）"
  fi
}

do_list_containers() {
  log "全部容器（含已停止）："
  echo
  docker ps -a \
    --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}' \
    || { warn "获取容器列表失败"; return 1; }
  echo
  if container_exists; then
    log "当前管理容器 ${CONTAINER_NAME} 状态：$(container_status)"
  else
    warn "当前管理容器 ${CONTAINER_NAME} 不存在"
  fi
}

# ---------- 交互式修改配置 ----------
change_name() {
  read -rp "新容器名称 [${CONTAINER_NAME}]: " input
  [[ -z "${input}" ]] && { warn "未修改"; return; }
  CONTAINER_NAME="${input}"
  log "容器名称已更新（需重建容器生效）"
  warn "提示：要长期生效请选 19) 保存配置"
}

change_image() {
  echo "请选择官方 Agent 镜像类型："
  echo "  1) 带 SmartDNS     ${SMARTDNS_IMAGE}"
  echo "  2) 不带 SmartDNS   ${NO_SMARTDNS_IMAGE}"
  read -rp "选择 [1/2，默认保持当前配置]: " input
  [[ -z "${input}" ]] && { warn "保持当前镜像不变"; return; }

  local repository variant default_tag tag_input candidate
  case "${input}" in
    1)
      repository="ghcr.io/tony855/s5m-agent-smartdns"
      variant="smartdns"
      default_tag="latest"
      ;;
    2)
      repository="ghcr.io/tony855/s5m-agent-no-smartdns"
      variant="no-smartdns"
      default_tag="latest"
      ;;
    *)
      warn "无效选择；只允许使用上述两个官方镜像"
      return 1
      ;;
  esac

  echo "可选标签：latest（最新稳定正式版）、1.2.3（指定正式版）、1.2（稳定次版本）、1.2.3-rc.1（预发布版）"
  read -rp "输入镜像标签 [${default_tag}]: " tag_input
  tag_input="${tag_input:-${default_tag}}"
  if [[ ! "${tag_input}" =~ ^(latest|[0-9]+\.[0-9]+\.[0-9]+(-((alpha|beta|rc)\.[0-9]+))?|[0-9]+\.[0-9]+)$ ]]; then
    err "镜像标签格式无效：${tag_input}"
    err "正式版本请使用 1.2.3，预发布版本请使用 1.2.3-rc.1"
    return 1
  fi
  candidate="${repository}:${tag_input}"

  log "拉取官方 ${variant} 镜像：${candidate}"
  if ! docker pull "${candidate}"; then
    err "镜像标签不存在或拉取失败：${candidate}"
    err "请先在 GitHub Actions 的 S5M Agent SmartDNS Release 工作流中发布该正式版本"
    err "当前运行容器、镜像选择和持久化数据均保持不变"
    return 1
  fi
  if ! s5m_validate_image_identity "${candidate}" "${variant}"; then
    err "镜像身份校验失败，当前配置保持不变"
    return 1
  fi

  IMAGE="${candidate}"
  if [[ "${variant}" == "no-smartdns" ]]; then
    ENABLE_PER_CLIENT_INGRESS="0"
    ENABLE_PER_CLIENT_INGRESS_IPV6="0"
  fi
  save_config
  log "镜像选择已保存：${IMAGE}"
  warn "当前运行中的容器不会被更改；选择 1) 重新部署后生效，数据目录将保留"
}

change_data_dir() {
  read -rp "新数据目录 [${DATA_DIR}]: " input
  [[ -z "${input}" ]] && { warn "未修改"; return; }
  DATA_DIR="${input}"
  log "数据目录已更新（需重建容器生效）"
  warn "提示：要长期生效请选 19) 保存配置"
}

change_ports() {
  echo "当前端口映射: $(ports_display)"
  echo "请输入新的端口映射，用空格分隔，带协议（例如: 0.0.0.0:80:80/tcp 127.0.0.1:7890:7890/tcp 127.0.0.1:7890:7890/udp）"
  read -rp "> " input
  [[ -z "${input}" ]] && { warn "未修改"; return; }
  local new_ports=() m
  for m in ${input}; do
    new_ports+=("-p" "${m}")
  done
  PORT_MAP=("${new_ports[@]}")
  log "端口映射已更新（需重建容器生效）"
  warn "提示：要长期生效请选 19) 保存配置"
}

change_tz() {
  read -rp "新时区 [${TZ_VAL}]: " input
  [[ -z "${input}" ]] && { warn "未修改"; return; }
  TZ_VAL="${input}"
  log "时区已更新（需重建容器生效）"
  warn "提示：要长期生效请选 19) 保存配置"
}

change_restart_policy() {
  echo "可选: no | on-failure | always | unless-stopped"
  read -rp "新重启策略 [${RESTART_POLICY}]: " input
  [[ -z "${input}" ]] && { warn "未修改"; return; }
  case "${input}" in
    no|on-failure|always|unless-stopped) RESTART_POLICY="${input}"; log "重启策略已更新（需重建容器生效）" ;;
    *) warn "无效的重启策略" ;;
  esac
  warn "提示：要长期生效请选 19) 保存配置"
}

# 切换 TUN 映射（设备 + 权限）
toggle_tun() {
  echo "当前 TUN 设备映射: $(device_display)"
  echo "当前 Capability  : $(caps_display)"
  read -rp "启用 TUN 设备映射与 NET_ADMIN/NET_RAW？[Y/n]: " ans
  if [[ "${ans}" =~ ^[Nn]$ ]]; then
    DEVICE_MAP=()
    CAP_ADD=()
    log "已关闭 TUN 映射与相关 Capability（需重建容器生效）"
  else
    DEVICE_MAP=( "--device" "/dev/net/tun:/dev/net/tun" )
    CAP_ADD=( "--cap-add" "NET_ADMIN" "--cap-add" "NET_RAW" )
    log "已开启 TUN 映射与 NET_ADMIN/NET_RAW（需重建容器生效）"
    check_host_tun || true
  fi
  warn "提示：要长期生效请选 19) 保存配置"
}

toggle_per_client_ingress() {
  read -rp "启用 per-client routed DNS ingress？[y/N]: " ans
  if [[ "$ans" =~ ^[Yy]$ ]]; then
    ENABLE_PER_CLIENT_INGRESS="1"
    read -rp "同时启用 IPv6 ingress？（要求 Docker default bridge 与可信接口均已启用 IPv6）[y/N]: " ipv6_ans
    if [[ "$ipv6_ans" =~ ^[Yy]$ ]]; then
      ENABLE_PER_CLIENT_INGRESS_IPV6="1"
    else
      ENABLE_PER_CLIENT_INGRESS_IPV6="0"
    fi
    if ! validate_ingress_options; then
      ENABLE_PER_CLIENT_INGRESS="0"
      ENABLE_PER_CLIENT_INGRESS_IPV6="0"
      warn "Per-client ingress 前置条件未满足，已保持关闭"
      return 1
    fi
    log "Per-client ingress 已启用；保存配置并重新部署后，还需按 host-ingress 文档执行网络 provision 和物理 LAN 验收"
  else
    ENABLE_PER_CLIENT_INGRESS="0"
    ENABLE_PER_CLIENT_INGRESS_IPV6="0"
    log "Per-client ingress 已关闭（需保存并重新部署生效）"
  fi
}

# ---------- 菜单 ----------
show_menu() {
  echo
  echo "=============================================="
  echo "             S5M Agent 管理工具"
  echo "=============================================="
  printf "  容器：%s\n" "${CONTAINER_NAME}"
  printf "  镜像：%s\n" "${IMAGE}"
  printf "  状态：%s\n" "$(container_status)"
  echo "----------------------------------------------"
  echo "  1. 选择 Agent 镜像（SmartDNS / No-SmartDNS）"
  echo "  2. 安装 / 更新（保留现有数据）"
  echo "  3. 完整重装（清空 Agent 数据）"
  echo "  4. 启动 Agent"
  echo "  5. 停止 Agent"
  echo "  6. 重启 Agent"
  echo "  7. 查看运行状态"
  echo "  8. 查看运行日志（最近 200 行）"
  echo "  9. 卸载 Agent（保留数据和镜像）"
  echo "  10. 导出当前 Agent 镜像"
  echo "  11. 拉取最新正式版并更新镜像配置（不重启）"
  echo
  echo "  0. 退出"
  echo "=============================================="
}

main_menu() {
  require_root
  while true; do
    show_menu
    read -r -p "请选择操作: " choice || break
    case "${choice}" in
      1) change_image || warn "镜像选择失败" ;;
      2) do_recreate false false || warn "安装 / 更新失败" ;;
      3) warn "完整重装将清空 Agent 数据，但保留 Docker 镜像"
         do_recreate false true || warn "完整重装失败" ;;
      4) do_start || warn "启动失败" ;;
      5) do_stop || warn "停止失败" ;;
      6) do_restart || warn "重启失败" ;;
      7) do_status || true ;;
      8) do_logs_tail || warn "读取运行日志失败" ;;
      9) do_remove || true ;;
      10) s5m_export_agent_image "${CONTAINER_NAME}" || warn "镜像导出失败" ;;
      11) do_pull || warn "最新正式版镜像同步失败" ;;
      # Backward compatibility for the pre-slim menu test/automation; intentionally not displayed.
      20) do_pull_no_smartdns || warn "无 SmartDNS 镜像拉取/切换失败" ;;
      0|q|Q|exit) log "退出"; break ;;
      *) warn "无效选项，请重新选择" ;;
    esac
  done
}

# ---------- 自动化部署（兼容原脚本） ----------
exec_deploy_auto() {
  require_root

  local wipe="${WIPE_DATA}"

  if [[ "${FULL_RESET}" == "true" ]]; then
    wipe="true"
  fi

  if [[ "${CLEAN_LEGACY_IMAGES}" == "true" ]]; then
    log "清理旧仓库 s5m-agent:local / s5m-agent:amd64-test"
    docker rmi -f s5m-agent:local s5m-agent:amd64-test >/dev/null 2>&1 || true
  fi

  do_recreate false "${wipe}"

  log "常用命令："
  echo "  docker logs -f ${CONTAINER_NAME}"
  echo "  docker restart ${CONTAINER_NAME}"
  echo "  docker inspect ${CONTAINER_NAME} --format '{{.State.Health.Status}}'"
  if [[ "$ENABLE_PER_CLIENT_INGRESS" == "1" ]]; then
    echo
    echo "Per-client DNS ingress 的 routed network provision 已自动尝试；请确认上方结果。"
    echo "仍需配置上游路由器静态路由并完成真实 LAN UDP/TCP 源地址验收。"
  fi
  echo
  echo "提示：不带参数运行本脚本可进入交互式管理菜单"
}

# ---------- 入口 ----------
case "${1:-menu}" in
  deploy|--auto|auto)
    exec_deploy_auto
    ;;
  menu|"")
    main_menu
    ;;
  -h|--help|help)
    cat <<EOF
用法: $0 [menu|deploy]
  menu   交互式管理菜单（默认）
  deploy 直接执行自动部署（读取环境变量 FULL_RESET / WIPE_DATA / CLEAN_LEGACY_IMAGES）

配置文件: ${CONFIG_FILE}（保存后下次启动自动加载）
EOF
    ;;
  *)
    err "未知参数: $1"
    echo "使用 '$0 --help' 查看帮助"
    exit 1
    ;;
esac
