#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
SERVER_DIR="${ROOT_DIR}/server"
COMPOSE_FILE="${SERVER_DIR}/docker-compose.yml"
ENV_FILE="${S5M_SERVER_ENV_FILE:-/etc/s5m-server/config.env}"
PROJECT_NAME="${S5M_SERVER_COMPOSE_PROJECT_NAME:-s5m-agent-smartdns}"

log() { printf '[S5M-Server] %s\n' "$*"; }
die() { printf '[S5M-Server][ERROR] %s\n' "$*" >&2; exit 1; }

[[ "${EUID}" -eq 0 ]] || die "请使用 root 运行：sudo bash scripts/install-server.sh --mode docker"
MODE_DIR="${S5M_SERVER_MODE_DIR:-/etc/s5m-server}"
MODE_FILE="${S5M_SERVER_MODE_FILE:-$MODE_DIR/deployment-mode}"
if [[ -f "$MODE_FILE" ]] && [[ "$(cat "$MODE_FILE")" != "docker" ]]; then
  die "检测到原生部署标记；拒绝切换到 Docker Compose。请先执行明确的迁移流程。"
fi
[[ ! -L "$MODE_DIR" && ! -L "$MODE_FILE" ]] || die "部署状态目录或模式标记不能是符号链接。"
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
    die "已创建 ${ENV_FILE}。请先替换全部占位符和生成独立强密钥，再重新运行安装脚本。"
  fi
fi
[[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || die "环境文件必须是普通文件，且不能是符号链接：$ENV_FILE"
chown root:root "$ENV_FILE" || die "无法将环境文件所有者设置为 root：$ENV_FILE"
chmod 0600 "$ENV_FILE" || die "无法将环境文件权限收紧为 0600：$ENV_FILE"

# Generate missing production credentials once; preserve all existing configured secrets.
python3 - "$ENV_FILE" <<'PY'
import os, secrets, sys, tempfile
path = sys.argv[1]
with open(path, encoding="utf-8") as stream:
    lines = stream.readlines()
values = {}
for line in lines:
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or "=" not in stripped:
        continue
    key, value = stripped.split("=", 1)
    values[key.strip()] = value.strip().strip('"').strip("'")
defaults = {
    "S5M_ADMIN_USER": "admin",
    "S5M_ADMIN_PASSWORD": "hcd1008610086",
    "S5M_JWT_SECRET": secrets.token_hex(32),
    "S5M_DATABASE_PASSWORD": secrets.token_hex(32),
    "S5M_DATABASE_ADMIN_PASSWORD": secrets.token_hex(32),
    "S5M_DATABASE_BOOTSTRAP_PASSWORD": secrets.token_hex(32),
}
replace = lambda value: (not value) or "REPLACE_WITH" in value
for key, generated in defaults.items():
    if replace(values.get(key, "")):
        values[key] = generated
# Keep MIHOMO_SECRET optional; never create a controller-side Mihomo dependency.
values.setdefault("MIHOMO_SECRET", "")
known = set(defaults) | {"S5M_ADMIN_USER", "MIHOMO_SECRET"}
seen = set()
output = []
for line in lines:
    stripped = line.strip()
    if stripped and not stripped.startswith("#") and "=" in stripped:
        key = stripped.split("=", 1)[0].strip()
        if key in known:
            output.append(f"{key}={values.get(key, '')}\\n")
            seen.add(key)
            continue
    output.append(line if line.endswith("\\n") else line + "\\n")
for key in sorted(known - seen):
    output.append(f"{key}={values.get(key, '')}\\n")
fd, temporary = tempfile.mkstemp(prefix=".config.env.", dir=os.path.dirname(path))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.writelines(output)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temporary, 0o600)
    os.chown(temporary, 0, 0)
    os.replace(temporary, path)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
PY

command -v docker >/dev/null 2>&1 || die "未检测到 Docker。请先安装并启动 Docker。"
docker compose version >/dev/null 2>&1 || die "未检测到 Docker Compose v2 插件。"
docker info >/dev/null 2>&1 || die "Docker daemon 未运行或当前用户无权访问。"
command -v python3 >/dev/null 2>&1 || die "缺少 python3，无法安全验证环境文件。"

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
port = values.get("S5M_SERVER_PORT", "18082")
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

log "S5M-Server 已启动并通过数据库健康检查。"
log "管理地址：http://127.0.0.1:${SERVER_PORT}/"
log "数据卷保留策略：升级不删除卷；禁止对生产项目执行 down -v。"
install -d -o root -g root -m 0750 "$MODE_DIR"
printf '%s\n' docker >"$MODE_FILE"
chmod 0644 "$MODE_FILE"
