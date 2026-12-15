#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
SERVER_DIR="${ROOT_DIR}/server"
COMPOSE_FILE="${SERVER_DIR}/docker-compose.yml"
ENV_FILE="${S5M_SERVER_ENV_FILE:-/etc/s5m-server/config.env}"
PROJECT_NAME="${S5M_SERVER_COMPOSE_PROJECT_NAME:-s5m-agent-smartdns}"

log() { printf '[S5M-Server] %s\n' "$*"; }
die() { printf '[S5M-Server][ERROR] %s\n' "$*" >&2; exit 1; }
source "$ROOT_DIR/scripts/lib/config-env-transaction.sh"
source "$ROOT_DIR/scripts/lib/deployment-mode.sh"

[[ "${EUID}" -eq 0 ]] || die "请使用 root 运行：sudo bash scripts/install-server.sh --mode docker"
MODE_DIR="${S5M_SERVER_MODE_DIR:-/etc/s5m-server}"
MODE_FILE="${S5M_SERVER_MODE_FILE:-$MODE_DIR/deployment-mode}"
if [[ -f "$MODE_FILE" ]] && [[ "$(cat "$MODE_FILE")" != "docker" ]]; then
  die "检测到原生部署标记；拒绝切换到 Docker Compose。请先执行明确的迁移流程。"
fi
[[ ! -L "$MODE_DIR" && ! -L "$MODE_FILE" ]] || die "部署状态目录或模式标记不能是符号链接。"
[[ ! -e "$MODE_FILE" || -f "$MODE_FILE" ]] || die "部署模式标记必须是普通文件；拒绝读取 FIFO、设备或目录。"
[[ -f "$COMPOSE_FILE" && ! -L "$COMPOSE_FILE" ]] || die "Server Compose 文件缺失或不安全：$COMPOSE_FILE"
[[ "$PROJECT_NAME" =~ ^[a-z0-9][a-z0-9_-]{0,62}$ ]] || die "Compose 项目名称格式无效。"

install -d -o root -g root -m 0750 "$MODE_DIR"
if [[ ! -e "$ENV_FILE" && ! -L "$ENV_FILE" ]]; then
  if [[ -f "${SERVER_DIR}/.env" && ! -L "${SERVER_DIR}/.env" ]]; then
    install -o root -g root -m 0600 "${SERVER_DIR}/.env" "$ENV_FILE" || die "无法迁移旧环境文件：$ENV_FILE"
    log "已将旧源码目录环境文件迁移副本到 $ENV_FILE。"
  else
    [[ -f "${SERVER_DIR}/.env.example" ]] || die "缺少环境模板：${SERVER_DIR}/.env.example"
    install -o root -g root -m 0600 "${SERVER_DIR}/.env.example" "$ENV_FILE" || die "无法创建环境文件：$ENV_FILE"
    log "已创建 ${ENV_FILE}；首次管理员密码使用默认初始密码，其他随机密钥将在配置预检中自动生成。"
  fi
fi
[[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || die "环境文件必须是普通文件，且不能是符号链接：$ENV_FILE"
# Lock and snapshot before changing ownership, permissions, secrets or TLS settings.
s5m_config_transaction_begin "$ENV_FILE" "$MODE_DIR" || die "无法建立 config.env 事务或检测到另一个安装进程。"
compose_config_cleanup() {
  local status=$?
  if (( status != 0 )); then
    s5m_config_transaction_finish "$status" || log "警告：config.env 自动恢复失败，备份保留在 ${S5M_CONFIG_TXN_BACKUP:-unknown}。"
  else
    s5m_config_transaction_commit
    s5m_config_transaction_finish 0
  fi
  return "$status"
}
trap compose_config_cleanup EXIT
chown root:root "$ENV_FILE" || die "无法将环境文件所有者设置为 root：$ENV_FILE"
chmod 0600 "$ENV_FILE" || die "无法将环境文件权限收紧为 0600：$ENV_FILE"

# Generate missing credentials once; the helper preserves existing configured values.
python3 "$ROOT_DIR/scripts/lib/ensure-server-secrets.py" "$ENV_FILE" || die "自动生成或保存密钥失败。"

# Validate required runtime prerequisites before asking for optional domain/TLS choices.
command -v docker >/dev/null 2>&1 || die "未检测到 Docker。请先安装并启动 Docker。"
docker compose version >/dev/null 2>&1 || die "未检测到 Docker Compose v2 插件。"
docker info >/dev/null 2>&1 || die "Docker daemon 未运行或当前用户无权访问。"
command -v python3 >/dev/null 2>&1 || die "缺少 python3，无法安全验证环境文件。"

# Collect and validate domain/TLS choices before image pulls or container changes.
bash "$ROOT_DIR/scripts/lib/configure-server-domain.sh" --prepare "$ENV_FILE" || die "域名/TLS 预配置失败；尚未更改容器或数据卷。"

SERVER_PORT="$(python3 - "$ENV_FILE" <<'PY'
import re
import sys

values = {}
for raw in open(sys.argv[1], encoding="utf-8"):
    line = raw.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    key, value = line.split("=", 1)
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"" + "'":
        value = value[1:-1]
    values[key.strip()] = value

required = ("S5M_ADMIN_USER", "S5M_ADMIN_PASSWORD", "S5M_JWT_SECRET",
            "S5M_DATABASE_PASSWORD", "S5M_DATABASE_ADMIN_PASSWORD",
            "S5M_DATABASE_BOOTSTRAP_PASSWORD")
for key in required:
    value = values.get(key, "")
    if not value or "REPLACE_WITH" in value:
        raise SystemExit(f"{key} 未设置或仍是模板占位符")
if len(values["S5M_ADMIN_PASSWORD"]) < 12:
    raise SystemExit("S5M_ADMIN_PASSWORD 至少需要 12 个字符")
if len(values["S5M_JWT_SECRET"]) < 64:
    raise SystemExit("S5M_JWT_SECRET 至少需要 64 个字符（建议 openssl rand -hex 32）")
db_keys = ("S5M_DATABASE_PASSWORD", "S5M_DATABASE_ADMIN_PASSWORD", "S5M_DATABASE_BOOTSTRAP_PASSWORD")
for key in db_keys:
    if not re.fullmatch(r"[0-9a-fA-F]{64}", values[key]):
        raise SystemExit(f"{key} 必须是 64 位十六进制随机密钥")
if len({values[key] for key in db_keys}) != len(db_keys):
    raise SystemExit("三个 PostgreSQL 密钥必须彼此不同")
mihomo = values.get("MIHOMO_SECRET", "")
if mihomo and ("REPLACE_WITH" in mihomo or len(mihomo) < 32):
    raise SystemExit("MIHOMO_SECRET 若设置，必须替换模板并至少包含 32 个字符")
port = values.get("S5M_SERVER_PORT", "18086")
if not port.isdigit() or not 1 <= int(port) <= 65535:
    raise SystemExit("S5M_SERVER_PORT 必须是 1-65535 的端口")
print(port)
PY
)" || die "环境文件验证失败；未启动或替换任何容器。"

compose() {
  docker compose --project-directory "$SERVER_DIR" -f "$COMPOSE_FILE" --env-file "$ENV_FILE" -p "$PROJECT_NAME" "$@"
}

log "验证 Server Compose 配置和持久化服务定义..."
compose config --quiet || die "Docker Compose 配置验证失败；未更改现有服务。"

# Record the selected Compose mode before any image pull or container mutation.
# A failed deployment remains fail-closed and can be safely resumed in Compose mode.
s5m_write_deployment_mode "$MODE_FILE" docker || die "无法原子写入 Docker 部署状态标记；尚未更改容器或数据卷。"

SERVER_IMAGE="$(python3 - "$ENV_FILE" <<'PY'
import sys
values = {}
for raw in open(sys.argv[1], encoding="utf-8"):
    line = raw.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    key, value = line.split("=", 1)
    value = value.strip().strip(chr(34)).strip(chr(39))
    values[key.strip()] = value
print(values.get("S5M_SERVER_IMAGE", ""))
PY
)" || die "无法读取 S5M_SERVER_IMAGE。"

if [[ -n "$SERVER_IMAGE" ]]; then
  [[ "$SERVER_IMAGE" =~ ^ghcr\.io/tony855/s5m-server:(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || die "S5M_SERVER_IMAGE 必须使用固定的 MAJOR.MINOR.PATCH 版本标签。"
  log "拉取固定版本 Server 镜像：$SERVER_IMAGE"
  compose pull s5m-server || die "Server 镜像拉取失败；现有容器和数据卷保持不变。"
  log "使用预构建镜像启动 S5M-Server 与 PostgreSQL 17..."
  compose up -d --no-build || {
    compose logs --tail=100 s5m-server postgres >&2 || true
    die "服务启动失败。未删除任何卷或执行破坏性清理；请检查日志后修复重试。"
  }
else
  log "从当前源码构建并启动 S5M-Server 与 PostgreSQL 17..."
  compose up -d --build || {
    compose logs --tail=100 s5m-server postgres >&2 || true
    die "服务启动失败。未删除任何卷或执行破坏性清理；请检查日志后修复重试。"
  }
fi

health_url="http://127.0.0.1:${SERVER_PORT}/api/v1/health"
log "等待 Server 与 PostgreSQL 健康检查：$health_url"
ready=0
for _ in $(seq 1 60); do
  response=""
  if command -v curl >/dev/null 2>&1; then
    response="$(curl -fsS --max-time 4 "$health_url" 2>/dev/null || true)"
  elif command -v wget >/dev/null 2>&1; then
    response="$(wget -q -T 4 -O - "$health_url" 2>/dev/null || true)"
  else
    die "缺少 curl 或 wget，无法验证 Server 健康状态。"
  fi
  if printf '%s' "$response" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("status") == "ok" and d.get("database") == "ok" else 1)' >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done

if (( ready == 0 )); then
  compose ps >&2 || true
  compose logs --tail=100 s5m-server postgres >&2 || true
  die "Server/数据库健康检查未通过。现有数据卷保持不变，未执行自动清理。"
fi

# Verify the complete public UI payload before declaring the deployment ready.
bash "$ROOT_DIR/scripts/lib/check-server-readiness.sh" "http://127.0.0.1:${SERVER_PORT}" "compose-local" || die "前端/后端安装验收失败；容器和数据卷保持运行且未删除，请检查日志后修复。"

# Commit installer-generated config only after Compose mode is durably recorded and services are healthy.
s5m_config_transaction_commit

# Optional post-health TLS setup must never tear down healthy containers.
TLS_CONFIGURED=0
if bash "$ROOT_DIR/scripts/lib/configure-server-domain.sh" --apply "$SERVER_PORT" "$ENV_FILE"; then
  TLS_CONFIGURED=1
else
  log "警告：域名/HTTPS 配置未完成；Server 容器已健康运行，可独立修复 TLS 后重试。"
fi
DOMAIN="$(python3 - "$ENV_FILE" <<'PY'
import sys
values = {}
for raw in open(sys.argv[1], encoding="utf-8"):
    line = raw.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    key, value = line.split("=", 1)
    values[key.strip()] = value.strip().strip('"').strip("'")
print(values.get("S5M_SERVER_DOMAIN", ""))
PY
)"
if [[ -n "$DOMAIN" && "$TLS_CONFIGURED" == 1 ]]; then
  bash "$ROOT_DIR/scripts/lib/check-server-readiness.sh" "https://$DOMAIN" "public-https" || die "HTTPS 已配置但公网前端验收失败；容器与数据库保持运行，数据卷未删除，请修复入口后重试。"
elif [[ -n "$DOMAIN" ]]; then
  log "跳过公网 HTTPS 验收：TLS 尚未成功配置；Server 容器保持健康运行。"
fi
log "S5M-Server 已启动并通过后端、数据库和前端静态资源检查。"
log "管理地址：http://127.0.0.1:${SERVER_PORT}/"
log "数据卷保留策略：升级不删除卷；禁止对生产项目执行 down -v。"
