#!/usr/bin/env bash
# S5M Agent 安全部署/更新：只替换 Agent 容器，保留数据和宿主机其他 Docker 资源
set -Eeuo pipefail

IMAGE_NAME="s5m-agent-linux-amd64.tar"
IMAGE_SRC="s5m-agent:amd64-test"
IMAGE_LOCAL="s5m-agent:local"
CONTAINER="s5m-agent"
DATA_DIR="/opt/s5m-agent/data"
PORT_WEB=80
# 管理 Web 默认仅绑定本机；公网访问请显式设置 PORT_WEB_BIND 并配置防火墙/反向代理。
PORT_WEB_BIND="${PORT_WEB_BIND:-127.0.0.1}"
ENABLE_TUN="${ENABLE_TUN:-auto}"
BACKUP_NAME="${CONTAINER}.rollback.${BASHPID}"
HAD_OLD=0
NEW_STARTED=0
DEPLOY_OK=0

log()  { echo -e "\033[32m[+]\033[0m $*"; }
warn() { echo -e "\033[33m[!]\033[0m $*"; }
die()  { echo -e "\033[31m[x]\033[0m $*"; exit 1; }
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


restore_previous() {
  if (( NEW_STARTED )); then
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  fi
  if (( HAD_OLD )); then
    if docker container inspect "$BACKUP_NAME" >/dev/null 2>&1; then
      docker rename "$BACKUP_NAME" "$CONTAINER" >/dev/null 2>&1 || {
        warn "无法恢复旧容器名称；备份仍保留：$BACKUP_NAME"
        return 1
      }
    fi
    docker start "$CONTAINER" >/dev/null 2>&1 || {
      warn "旧 Agent 容器恢复名称成功，但启动失败：$CONTAINER"
      return 1
    }
    log "已恢复旧 Agent 容器：$CONTAINER"
  fi
}
rollback_on_exit() {
  local status=$?
  if (( DEPLOY_OK == 0 )); then
    warn "部署未完成，开始回滚..."
    restore_previous || true
  fi
  return "$status"
}
trap rollback_on_exit EXIT


http_get() {
  local url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 5 "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO- -T 5 "$url"
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "$url" <<'PYHTTP'
import sys
import urllib.request
try:
    with urllib.request.urlopen(sys.argv[1], timeout=5) as response:
        sys.stdout.write(response.read().decode("utf-8", "replace"))
except Exception as exc:
    print("HTTP probe failed: " + str(exc), file=sys.stderr)
    sys.exit(1)
PYHTTP
  else
    warn "缺少 curl、wget 和 python3，跳过 HTTP 检查"
    return 127
  fi
}

http_head() {
  local url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -sSI --max-time 5 "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -S --spider -T 5 "$url" 2>&1 | grep -E 'HTTP/[0-9.]+' | head -n1
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "$url" <<'PYHEAD'
import sys
import urllib.request
request = urllib.request.Request(sys.argv[1], method="HEAD")
try:
    with urllib.request.urlopen(request, timeout=5) as response:
        print("HTTP", response.status, response.reason)
except Exception as exc:
    print("HTTP HEAD probe failed: " + str(exc), file=sys.stderr)
    sys.exit(1)
PYHEAD
  else
    warn "缺少 curl、wget 和 python3，跳过 HTTP 检查"
    return 127
  fi
}

find_image_tar() {
  local dirs=("$PWD" "$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)" /root /tmp)
  local d
  for d in "${dirs[@]}"; do
    [ -n "$d" ] && [ -f "$d/$IMAGE_NAME" ] && { echo "$d/$IMAGE_NAME"; return 0; }
  done
  return 1
}

# The legacy offline bundle is explicitly an AMD64 image. Never guess a source
# tag from the local Docker cache: an unrelated/old image may match first.
pin_imported_image() {
  local platform source_id local_id
  platform="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$IMAGE_SRC")" || {
    die "导入包中缺少预期镜像：$IMAGE_SRC"
    return 1
  }
  [[ "$platform" == "linux/amd64" ]] || {
    die "镜像架构不匹配：$IMAGE_SRC 为 ${platform}，当前离线安装包要求 linux/amd64"
    return 1
  }
  source_id="$(docker image inspect --format '{{.Id}}' "$IMAGE_SRC")" || {
    die "无法读取导入镜像 ID：$IMAGE_SRC"
    return 1
  }
  [[ "$source_id" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    die "导入镜像 ID 格式无效：$source_id"
    return 1
  }
  docker tag "$IMAGE_SRC" "$IMAGE_LOCAL" || {
    die "无法将已验证镜像标记为 $IMAGE_LOCAL"
    return 1
  }
  local_id="$(docker image inspect --format '{{.Id}}' "$IMAGE_LOCAL")" || {
    die "无法核实本地部署镜像 ID：$IMAGE_LOCAL"
    return 1
  }
  [[ "$local_id" == "$source_id" ]] || {
    die "本地部署标签与已验证镜像 ID 不一致，拒绝启动"
    return 1
  }
  log "已验证离线镜像：$platform $source_id"
}

case "$ENABLE_TUN" in
  auto)
    if [[ -c /dev/net/tun ]]; then ENABLE_TUN=1; else ENABLE_TUN=0; fi
    ;;
  0) ;;
  1) [ -c /dev/net/tun ] || die "ENABLE_TUN=1 但宿主机缺少字符设备 /dev/net/tun" ;;
  *) die "ENABLE_TUN 只允许 auto、0 或 1" ;;
esac

if [ -z "${IMAGE_TAR:-}" ]; then
  IMAGE_TAR="$(find_image_tar)" || IMAGE_TAR=""
fi
[ -n "$IMAGE_TAR" ] && [ -f "$IMAGE_TAR" ] || \
  die "未找到 ${IMAGE_NAME}。可指定：IMAGE_TAR=/path/to/$IMAGE_NAME $0"
[ "$(id -u)" -eq 0 ] || die "请用 root 运行"
log "使用镜像文件：$IMAGE_TAR"

# 确保 Docker 可用；绝不执行全局容器/镜像/卷清理。
if ! command -v docker >/dev/null 2>&1 || ! docker version >/dev/null 2>&1; then
  log "未检测到可用 Docker，正在安装 docker.io ..."
  apt-get update || die "apt-get update 失败"
  DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io || die "docker.io 安装失败"
fi
systemctl enable --now docker >/dev/null 2>&1 || die "Docker 服务启动失败"

# 保留现有数据目录和 Docker/containerd 状态，只导入指定镜像。
log "加载镜像 ${IMAGE_TAR}（不会删除旧镜像或重启 Docker）..."
ok=0
for i in 1 2 3; do
  if docker load -i "$IMAGE_TAR"; then ok=1; break; fi
  warn "第 $i 次加载失败，3 秒后重试..."
  sleep 3
done
[ "$ok" -eq 1 ] || die "docker load 失败；检查镜像文件、磁盘空间和权限"

pin_imported_image || die "离线镜像身份校验失败，拒绝继续部署"

validate_data_dir_path || die "数据目录路径不安全，拒绝挂载。"
log "保留持久化数据目录：$DATA_DIR"
install -d -m 0700 -- "$DATA_DIR"

config_uses_tun() {
  awk '
    /^tun:[[:space:]]*$/ { in_tun=1; next }
    /^[^[:space:]#]/ { in_tun=0 }
    in_tun && /^[[:space:]]+enable:[[:space:]]*true([[:space:]]*(#.*)?)?$/ { found=1 }
    END { exit !found }
  ' "$1"
}
if [[ "$ENABLE_TUN" == "0" && -f "$DATA_DIR/config.yaml" ]] && config_uses_tun "$DATA_DIR/config.yaml"; then
  die "现有 config.yaml 中 tun.enable=true；为避免升级后 TUN 失效，请使用 ENABLE_TUN=1 或先明确关闭 TUN。"
fi

# TUN 默认自动检测；也可显式设置 ENABLE_TUN=1/0。
TUN_ARGS=()
if [ "$ENABLE_TUN" = "1" ]; then
  TUN_ARGS+=(--cap-add=NET_ADMIN --device=/dev/net/tun:/dev/net/tun)
  log "已显式启用容器内 TUN；继续使用 bridge 网络隔离。"
else
  log "已显式关闭 TUN：未授予 NET_ADMIN，也未挂载 /dev/net/tun。"
fi

# 只替换目标 Agent 容器；不触碰其他容器、镜像、卷或网络。
if docker container inspect "$CONTAINER" >/dev/null 2>&1; then
  docker container inspect "$BACKUP_NAME" >/dev/null 2>&1 && die "回滚容器名称已存在：$BACKUP_NAME"
  HAD_OLD=1
  log "暂存旧 Agent 容器：$CONTAINER"
  docker stop "$CONTAINER" >/dev/null || die "停止旧 Agent 容器失败"
  docker rename "$CONTAINER" "$BACKUP_NAME" || die "暂存旧 Agent 容器失败"
fi

log "启动容器 $CONTAINER ..."
# Keep Mihomo TUN routes inside the Agent container's network namespace.
# Do not use --network host: changing the host namespace's routes can lock out SSH.
NEW_STARTED=1
docker run -d \
  --name "$CONTAINER" \
  --restart unless-stopped \
  --network bridge \
  "${TUN_ARGS[@]}" \
  -e "S5M_HOSTNAME=$(hostname)" \
  -p "${PORT_WEB_BIND}:${PORT_WEB}:80" \
  -v "$DATA_DIR":/data \
  "$IMAGE_LOCAL" || die "容器启动失败"

# Runtime guard: fail closed if Docker did not keep the Agent in bridge mode.
network_mode="$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$CONTAINER")" || die "无法核实 Agent 容器网络模式"
[ "$network_mode" = "bridge" ] || die "拒绝保留非 bridge 网络模式的 Agent 容器；宿主机 SSH 安全检查未通过"

log "等待 Agent 容器启动检查（最多 120 秒）..."
ready=0
for _ in $(seq 1 60); do
  state="$(docker inspect -f '{{.State.Status}}' "$CONTAINER" 2>/dev/null || true)"
  health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$CONTAINER" 2>/dev/null || true)"
  if [ "$state" = "running" ] && { [ "$health" = "healthy" ] || [ "$health" = "none" ]; }; then
    ready=1
    break
  fi
  if [ "$state" = "exited" ] || [ "$state" = "dead" ] || [ "$health" = "unhealthy" ]; then
    docker logs --tail 100 "$CONTAINER" 2>&1 || true
    die "Agent 容器启动或健康检查失败"
  fi
  sleep 2
done
[ "$ready" -eq 1 ] || die "等待 Agent 容器启动超时"

DEPLOY_OK=1
if (( HAD_OLD )); then
  if docker rm "$BACKUP_NAME" >/dev/null; then
    HAD_OLD=0
  else
    warn "新容器已运行，但旧容器备份暂未删除：$BACKUP_NAME"
  fi
fi
echo
log "===== 部署结果 ====="
docker ps --filter "name=^/${CONTAINER}$" --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
echo
log "容器日志（末 20 行）："
docker logs --tail 20 "$CONTAINER" 2>&1 || true
echo
log "machine-id："
http_get "http://127.0.0.1:${PORT_WEB}/api/machine-id" || warn "API 暂无响应，请检查容器日志"
echo
log "Web 探活："
http_head "http://127.0.0.1:${PORT_WEB}" || warn "80 端口未响应"
echo
log "管理页面绑定地址：${PORT_WEB_BIND}:${PORT_WEB}"
if [[ "$PORT_WEB_BIND" == "127.0.0.1" || "$PORT_WEB_BIND" == "::1" ]]; then
  log "当前默认仅允许宿主机本地访问；远程管理请使用 SSH 隧道：ssh -L ${PORT_WEB}:127.0.0.1:${PORT_WEB} <用户>@<服务器地址>"
  log "建立隧道后，在本机浏览器访问：http://127.0.0.1:${PORT_WEB}/"
else
  warn "管理页面绑定到显式地址 ${PORT_WEB_BIND}；请仅允许可信管理网段访问，并配置主机防火墙。"
fi
warn "不要开放 7890 显式代理端口；管理端口是否对外可达取决于绑定地址和主机防火墙。"
echo
log "查看实时日志：docker logs -f ${CONTAINER}（Ctrl+C 只退出日志查看）"
