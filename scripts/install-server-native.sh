#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
SERVER="$ROOT/server"
MODE_DIR="${S5M_SERVER_MODE_DIR:-/etc/s5m-server}"
MODE_FILE="${S5M_SERVER_MODE_FILE:-$MODE_DIR/deployment-mode}"
ENV_FILE="${S5M_SERVER_ENV_FILE:-$MODE_DIR/config.env}"
SYS_ENV="$MODE_DIR/runtime.env"
INSTALL_DIR=/opt/S5M-Server
BIN_DIR="$INSTALL_DIR/bin"
LEGACY_INSTALL_DIR=/usr/local/libexec/s5m-server
DATA_DIR=/var/lib/s5m-server
BACKUP_DIR=/var/backups/s5m-server
APP_ROLE=s5m_agent_smartdns_app
MAINT_ROLE=s5m_agent_smartdns_maintenance
DB_NAME=s5m_agent_smartdns
log(){ printf '[S5M-Server][native] %s\n' "$*"; }
die(){ printf '[S5M-Server][native][ERROR] %s\n' "$*" >&2; exit 1; }

[[ "$EUID" -eq 0 ]] || die "请使用 root 运行。"
[[ -f "$SERVER/go.mod" && -f "$SERVER/postgres/init/10-create-app-db.sh" && -f "$ROOT/server/systemd/s5m-server.service" ]] || die "Server 源码、PostgreSQL 初始化脚本或 systemd 模板缺失。"
[[ ! -L "$MODE_DIR" && ! -L "$MODE_FILE" && ! -L "$SYS_ENV" ]] || die "部署状态目录、模式标记或系统环境文件不能是符号链接。"
[[ ! -L "$DATA_DIR" && ! -L "$INSTALL_DIR" && ! -L "$BIN_DIR" ]] || die "Server 数据目录或二进制安装目录不能是符号链接。"
if [[ "$ROOT" == "$INSTALL_DIR" || -d "$INSTALL_DIR/.git" || -f "$INSTALL_DIR/server/go.mod" ]]; then
  die "检测到源码 checkout 占用运行目录 $INSTALL_DIR；请将源码放到 /usr/local/src/S5M-Server 后重新运行。"
fi
MODE_STATE="$(cat "$MODE_FILE" 2>/dev/null || true)"
[[ -z "$MODE_STATE" || "$MODE_STATE" == native || "$MODE_STATE" == native-initializing ]] || die "检测到 Docker 部署标记；禁止自动切换或覆盖。"
for v in s5m-agent-smartdns-postgres-data s5m-agent-smartdns-data; do
  [[ ! -d "/var/lib/docker/volumes/$v/_data" ]] || die "检测到 Docker 数据目录 $v；拒绝创建空白原生实例。"
done
if [[ -z "$MODE_STATE" ]] && command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then
    running_containers="$(docker ps -a --filter label=com.docker.compose.project=s5m-agent-smartdns --format '{{.ID}}')" || die "无法检查 Docker 中的旧主控容器；拒绝继续原生安装。"
    [[ -z "$running_containers" ]] || die "检测到旧 Compose 主控容器；必须先做显式迁移。"
    for v in s5m-agent-smartdns-postgres-data s5m-agent-smartdns-data; do
      docker volume inspect "$v" >/dev/null 2>&1 && die "检测到现有 Docker 数据卷 $v；拒绝创建空白原生实例。"
    done
  else
    # A stopped Docker daemon is not itself a conflict. Inspect persisted
    # metadata and known named volumes before allowing native installation.
    docker_root=/var/lib/docker
    if [[ -f /etc/docker/daemon.json ]]; then
      command -v python3 >/dev/null 2>&1 || die "Docker daemon 未运行且缺少 Python 3，无法安全检查自定义 data-root。"
      docker_root="$(python3 -c 'import json; print(json.load(open("/etc/docker/daemon.json")).get("data-root", "/var/lib/docker"))' 2>/dev/null)" || die "无法读取 Docker data-root；拒绝跳过旧部署检查。"
      [[ -n "$docker_root" ]] || die "Docker data-root 为空；拒绝跳过旧部署检查。"
    fi
    for v in s5m-agent-smartdns-postgres-data s5m-agent-smartdns-data; do
      [[ ! -d "$docker_root/volumes/$v/_data" ]] || die "Docker daemon 未运行，但发现旧 Docker 数据卷 $v；必须先做显式迁移。"
    done
    if [[ -d "$docker_root/containers" ]] && grep -RIlq '"com.docker.compose.project":"s5m-agent-smartdns"' "$docker_root"/containers/*/config.v2.json 2>/dev/null; then
      die "Docker daemon 未运行，但磁盘元数据表明存在旧 Compose 主控容器；必须先做显式迁移。"
    fi
  fi
fi
install -d -o root -g root -m 0750 "$MODE_DIR"
if [[ ! -e "$ENV_FILE" ]]; then
  if [[ -f "$SERVER/.env" && ! -L "$SERVER/.env" ]]; then
    install -o root -g root -m 0600 "$SERVER/.env" "$ENV_FILE"
    log "已将旧源码目录环境文件迁移副本到 $ENV_FILE。"
  else
    install -o root -g root -m 0600 "$SERVER/.env.example" "$ENV_FILE"
    die "已创建 $ENV_FILE，请替换占位符和强密钥后重试。"
  fi
fi
[[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || die "环境文件必须是普通文件。"
chown root:root "$ENV_FILE"; chmod 0600 "$ENV_FILE"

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

command -v python3 >/dev/null 2>&1 || { apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y python3; }
[[ -r /etc/os-release ]] || die "无法识别系统。"
. /etc/os-release
[[ "${ID:-}" == debian && "${VERSION_CODENAME:-}" == trixie ]] || die "原生安装当前只支持 Debian 13 (Trixie)。"

python3 - "$ENV_FILE" "$SYS_ENV" "$BACKUP_DIR" <<'PY'
import re,sys,urllib.parse,os
src,dst,data=sys.argv[1:]; v={}
for raw in open(src,encoding="utf-8"):
 s=raw.strip()
 if not s or s.startswith("#") or "=" not in s: continue
 k,x=s.split("=",1); x=x.strip()
 if len(x)>1 and x[0]==x[-1] and x[0] in "\"'": x=x[1:-1]
 v[k.strip()]=x
req=("S5M_ADMIN_USER","S5M_ADMIN_PASSWORD","S5M_JWT_SECRET","S5M_DATABASE_PASSWORD","S5M_DATABASE_ADMIN_PASSWORD")
for k in req:
 if not v.get(k) or "REPLACE_WITH" in v[k]: raise SystemExit(k+" 未设置或仍为占位符")
if len(v["S5M_ADMIN_PASSWORD"])<12 or len(v["S5M_JWT_SECRET"])<64: raise SystemExit("管理员密码至少12字符，JWT密钥至少64字符")
for k in req[3:]:
 if not re.fullmatch(r"[0-9a-fA-F]{64}",v[k]): raise SystemExit(k+" 必须为64位十六进制")
if len({v[k] for k in req[3:]})!=2: raise SystemExit("应用和维护数据库密码必须彼此不同")
mihomo_secret=v.get("MIHOMO_SECRET","")
if "REPLACE_WITH" in mihomo_secret: mihomo_secret=""
if mihomo_secret and len(mihomo_secret)<32: raise SystemExit("MIHOMO_SECRET 若设置，至少需要32字符")
bootstrap=v.get("S5M_DATABASE_BOOTSTRAP_PASSWORD","")
if bootstrap and "REPLACE_WITH" not in bootstrap:
 if not re.fullmatch(r"[0-9a-fA-F]{64}",bootstrap) or bootstrap in {v[k] for k in req[3:]}: raise SystemExit("Docker 模式 bootstrap 密码必须是独立的64位十六进制密钥")
port=v.get("S5M_SERVER_PORT","18082")
if not port.isdigit() or not 1<=int(port)<=65535: raise SystemExit("S5M_SERVER_PORT 无效")
q=lambda x:urllib.parse.quote(x,safe="")
app="postgres://s5m_agent_smartdns_app:"+q(v["S5M_DATABASE_PASSWORD"])+"@127.0.0.1:5432/s5m_agent_smartdns?sslmode=disable"
maint="postgres://s5m_agent_smartdns_maintenance:"+q(v["S5M_DATABASE_ADMIN_PASSWORD"])+"@127.0.0.1:5432/postgres?sslmode=disable"
out={"S5M_ADDR":"127.0.0.1:"+port,"S5M_DATABASE_URL":app,"S5M_DATABASE_ADMIN_URL":maint,"S5M_BACKUP":data+"/database","S5M_ADMIN_USER":v["S5M_ADMIN_USER"],"S5M_ADMIN_PASSWORD":v["S5M_ADMIN_PASSWORD"],"S5M_JWT_SECRET":v["S5M_JWT_SECRET"],"MIHOMO_SECRET":mihomo_secret}
if not os.path.exists(dst):
 os.makedirs(os.path.dirname(dst),mode=0o750,exist_ok=True)
 with open(dst,"w",encoding="utf-8") as f:
  for k,x in out.items():
   if "\n" in x or "\r" in x: raise SystemExit(k+" 包含换行")
   f.write(k+'="'+x.replace("\\","\\\\").replace('"','\\"')+'"\n')
 os.chmod(dst,0o600)
PY
install -d -o root -g root -m 0750 "$MODE_DIR"
chown root:root "$SYS_ENV"; chmod 0600 "$SYS_ENV"
eval "$(python3 - "$SYS_ENV" <<'PY'
import shlex,sys
allow={"S5M_ADDR","S5M_DATABASE_URL","S5M_DATABASE_ADMIN_URL","S5M_BACKUP","MIHOMO_SECRET"}
for line in open(sys.argv[1]):
 if "=" in line:
  k,v=line.rstrip("\n").split("=",1)
  if k in allow:
   parsed=shlex.split(v, posix=True)
   if len(parsed)!=1: raise SystemExit("invalid EnvironmentFile entry: "+k)
   print("export "+k+"="+shlex.quote(parsed[0]))
PY
)"
[[ "$S5M_ADDR" =~ ^127\.0\.0\.1:([0-9]{1,5})$ ]] || die "Server 仅允许绑定本机回环地址。"
PORT="${BASH_REMATCH[1]}"
APP_PASS="$(python3 - "$S5M_DATABASE_URL" <<'PY'
import sys,urllib.parse
print(urllib.parse.urlparse(sys.argv[1]).password or "")
PY
)"
MAINT_PASS="$(python3 - "$S5M_DATABASE_ADMIN_URL" <<'PY'
import sys,urllib.parse
print(urllib.parse.urlparse(sys.argv[1]).password or "")
PY
)"
[[ "$APP_PASS" =~ ^[0-9a-fA-F]{64}$ && "$MAINT_PASS" =~ ^[0-9a-fA-F]{64}$ ]] || die "系统环境文件中的数据库凭据无效。"

log "安装 PostgreSQL 17、客户端、Go 和运行工具。"
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y postgresql-17 postgresql-client-17 golang-go curl ca-certificates iproute2 python3
command -v pg_dump >/dev/null && command -v pg_restore >/dev/null || die "缺少 PostgreSQL 备份/恢复工具。"
go version | grep -Eq 'go1\.(2[3-9]|[3-9][0-9])' || die "需要 Go 1.23 或更高版本。"
if ss -ltnH | awk -v p=":$PORT" '$4 ~ p"$"{f=1} END{exit !f}'; then
 [[ -f "$MODE_FILE" ]] || die "端口 127.0.0.1:$PORT 已被占用。"
fi
systemctl enable --now postgresql
systemctl is-active --quiet postgresql || die "PostgreSQL 未运行。"
cluster_port="$(pg_lsclusters --no-header | awk '$1 == 17 && $2 == "main" { print $3; exit }')"
[[ "$cluster_port" == 5432 ]] || die "PostgreSQL 17/main 必须监听 5432；当前端口为 ${cluster_port:-unknown}。为避免连接错误，拒绝继续。"

if [[ "$MODE_STATE" != native ]]; then
 exists="$(runuser -u postgres -- psql -X -Atqc "SELECT (SELECT count(*) FROM pg_roles WHERE rolname IN ('$APP_ROLE','$MAINT_ROLE')) || ':' || (SELECT count(*) FROM pg_database WHERE datname='$DB_NAME')")"
 if [[ "$exists" == 0:0 ]]; then
   printf 'native-initializing\n' >"$MODE_FILE"; chmod 0644 "$MODE_FILE"
   runuser -u postgres -- env POSTGRES_USER=postgres POSTGRES_DB=postgres \
     S5M_APP_USER="$APP_ROLE" S5M_DATABASE_PASSWORD="$APP_PASS" S5M_APP_DATABASE="$DB_NAME" \
     S5M_MAINTENANCE_USER="$MAINT_ROLE" S5M_MAINTENANCE_PASSWORD="$MAINT_PASS" \
     bash "$SERVER/postgres/init/10-create-app-db.sh"
 elif [[ "$exists" != 2:1 ]]; then die "原生初始化状态不完整 ($exists)；请人工审计 PostgreSQL 后再继续。"; fi
fi
PGPASSWORD="$APP_PASS" psql "$S5M_DATABASE_URL" -X -v ON_ERROR_STOP=1 -Atqc "SELECT current_user" | grep -Fx "$APP_ROLE" >/dev/null || die "PostgreSQL 应用账号连接验证失败。"
PGPASSWORD="$MAINT_PASS" psql "$S5M_DATABASE_ADMIN_URL" -X -v ON_ERROR_STOP=1 -Atqc "SELECT current_user" | grep -Fx "$MAINT_ROLE" >/dev/null || die "PostgreSQL 维护账号连接验证失败。"

getent group s5m-server >/dev/null || groupadd --system s5m-server
id s5m-server >/dev/null 2>&1 || useradd --system --gid s5m-server --home-dir /nonexistent --shell /usr/sbin/nologin s5m-server
getent group systemd-journal >/dev/null || die "缺少 systemd-journal 组，无法安全提供主控日志读取权限。"
usermod -aG systemd-journal s5m-server
install -d -o s5m-server -g s5m-server -m 0750 "$DATA_DIR"
install -d -o s5m-server -g s5m-server -m 0750 "$BACKUP_DIR" "$BACKUP_DIR/database"
install -d -o root -g root -m 0700 "$BACKUP_DIR/releases"
install -d -o root -g root -m 0755 "$INSTALL_DIR" "$BIN_DIR"
# Migrate the previous binary location without deleting the legacy copy.
if [[ ! -x "$BIN_DIR/S5M-Server" && -x "$LEGACY_INSTALL_DIR/S5M-Server" ]]; then
  install -o root -g root -m 0755 "$LEGACY_INSTALL_DIR/S5M-Server" "$BIN_DIR/S5M-Server"
fi
if [[ -f "$MODE_FILE" && -x "$BIN_DIR/S5M-Server" ]]; then
 stamp="$(date -u +%Y%m%dT%H%M%SZ)"
 PGPASSWORD="$APP_PASS" pg_dump --format=custom --no-owner --no-privileges --file="$BACKUP_DIR/database/pre-upgrade-$stamp.dump" "$S5M_DATABASE_URL" || die "升级前数据库备份失败，停止替换。"
 pg_restore --list "$BACKUP_DIR/database/pre-upgrade-$stamp.dump" >/dev/null || die "升级前数据库备份完整性检查失败，停止替换。"
 chown s5m-server:s5m-server "$BACKUP_DIR/database/pre-upgrade-$stamp.dump"; chmod 0600 "$BACKUP_DIR/database/pre-upgrade-$stamp.dump"
fi
build="$(mktemp -d)"
trap 'rm -rf "$build"' EXIT
log "构建 Server 原生二进制。"
(cd "$SERVER" && GOTOOLCHAIN=local CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$build/S5M-Server" .)
unit=/etc/systemd/system/s5m-server.service
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
release_backup_dir="$BACKUP_DIR/releases/$stamp"
old="$release_backup_dir/S5M-Server"
old_unit="$release_backup_dir/s5m-server.service"
unit_was_present=0
if [[ -x "$BIN_DIR/S5M-Server" || -e "$unit" || -L "$unit" ]]; then
  install -d -o root -g root -m 0700 "$release_backup_dir"
fi
[[ ! -x "$BIN_DIR/S5M-Server" ]] || install -o root -g root -m 0755 "$BIN_DIR/S5M-Server" "$old"
if [[ -e "$unit" || -L "$unit" ]]; then
  [[ -f "$unit" && ! -L "$unit" ]] || die "现有 systemd 单元不是普通文件；拒绝覆盖。"
  install -o root -g root -m 0644 "$unit" "$old_unit"
  unit_was_present=1
fi
restore_previous_binary() {
  if [[ -f "$old" ]]; then
    install -o root -g root -m 0755 "$old" "$BIN_DIR/S5M-Server" || return 1
  else
    rm -f "$BIN_DIR/S5M-Server" || return 1
  fi
  if (( unit_was_present )); then
    [[ -f "$old_unit" ]] || return 1
    install -o root -g root -m 0644 "$old_unit" "$unit" || return 1
  else
    rm -f "$unit" || return 1
  fi
  systemctl daemon-reload || return 1
  if [[ -x "$BIN_DIR/S5M-Server" ]]; then
    systemctl restart s5m-server || return 1
  else
    systemctl stop s5m-server || true
  fi
}
install -o root -g root -m 0755 "$build/S5M-Server" "$BIN_DIR/S5M-Server.new"
mv -f "$BIN_DIR/S5M-Server.new" "$BIN_DIR/S5M-Server"
if ! install -o root -g root -m 0644 "$ROOT/server/systemd/s5m-server.service" "$unit"; then
  restore_previous_binary || true
  die "安装 systemd 服务定义失败；已尝试恢复旧版 Server。"
fi
if ! systemctl daemon-reload || ! systemctl enable s5m-server || ! systemctl restart s5m-server; then
  restore_previous_binary || true
  die "systemd 部署/重启失败；已尝试恢复旧版 Server。"
fi
ready=0
for _ in $(seq 1 45); do
 if curl -fsS --max-time 3 "http://127.0.0.1:$PORT/api/v1/health" 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("status")=="ok" and d.get("database")=="ok" else 1)' >/dev/null 2>&1; then ready=1; break; fi
 sleep 2
done
if (( ready == 0 )); then
 journalctl -u s5m-server -n 80 --no-pager >&2 || true
 if [[ -f "$old" ]]; then restore_previous_binary || true; die "健康检查失败，已尝试恢复旧版二进制与 systemd 单元；数据库备份保留，迁移未自动回滚。"; fi
 die "首次启动健康检查失败；保留数据库、配置和二进制供排查。"
fi
printf 'native\n' >"$MODE_FILE"; chmod 0644 "$MODE_FILE"
log "原生部署成功：s5m-server + PostgreSQL 17，监听 127.0.0.1:$PORT。"
log "主控端不安装、不启动 Mihomo；代理内核由 Agent 节点独立运行。"
log "运行目录：$INSTALL_DIR；配置目录：$MODE_DIR；状态目录：$DATA_DIR。"
log "升级前数据库备份保留于 $BACKUP_DIR/database；旧版程序与 unit 保留于 $BACKUP_DIR/releases。"
