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
source "$ROOT/scripts/lib/config-env-transaction.sh"
source "$ROOT/scripts/lib/deployment-mode.sh"
source "$ROOT/scripts/lib/native-first-install-rollback.sh"
source "$ROOT/scripts/lib/native-platform.sh"

# CI also exercises this installer end-to-end in an isolated Debian 13 systemd container.
[[ "$EUID" -eq 0 ]] || die "请使用 root 运行。"

s5m_native_validate_os
[[ -f "$SERVER/go.mod" && -f "$SERVER/postgres/init/10-create-app-db.sh" && -f "$ROOT/server/systemd/s5m-server.service" ]] || die "Server 源码、PostgreSQL 初始化脚本或 systemd 模板缺失。"
[[ ! -L "$MODE_DIR" && ! -L "$MODE_FILE" && ! -L "$SYS_ENV" ]] || die "部署状态目录、模式标记或系统环境文件不能是符号链接。"
[[ ! -e "$MODE_FILE" || -f "$MODE_FILE" ]] || die "部署模式标记必须是普通文件；拒绝读取 FIFO、设备或目录。"
[[ ! -L "$DATA_DIR" && ! -L "$INSTALL_DIR" && ! -L "$BIN_DIR" ]] || die "Server 数据目录或二进制安装目录不能是符号链接。"
if [[ "$ROOT" == "$INSTALL_DIR" || -d "$INSTALL_DIR/.git" || -f "$INSTALL_DIR/server/go.mod" ]]; then
  die "检测到源码 checkout 占用运行目录 ${INSTALL_DIR}；请将源码放到 /usr/local/src/S5M-Server 后重新运行。"
fi
MODE_STATE="$(cat "$MODE_FILE" 2>/dev/null || true)"
POSTGRES_VERSION="${S5M_POSTGRES_VERSION:-18}"
[[ "$POSTGRES_VERSION" == 17 || "$POSTGRES_VERSION" == 18 ]] || die "S5M_POSTGRES_VERSION 仅支持 17 或 18。"
# Preserve the installed major version on native upgrades. Major-version changes
# are refused here; they require a separately validated database migration.
if [[ "$MODE_STATE" == native || "$MODE_STATE" == native-initializing ]] && command -v pg_lsclusters >/dev/null 2>&1; then
  existing_pg_clusters="$(pg_lsclusters --no-header | awk '$2 == "main" { print $1 ":" $3 }')"
  if [[ -n "$existing_pg_clusters" ]]; then
    [[ "$(wc -l <<<"$existing_pg_clusters")" -eq 1 ]] || die "检测到多个 PostgreSQL main 集群；拒绝猜测现有数据库所在版本。"
    existing_pg_version="${existing_pg_clusters%%:*}"
    [[ "$existing_pg_version" == 17 || "$existing_pg_version" == 18 ]] || die "现有 PostgreSQL 主版本 $existing_pg_version 不在安装器支持范围内；拒绝创建空白数据库。"
    if [[ -n "${S5M_POSTGRES_VERSION:-}" && "$existing_pg_version" != "$POSTGRES_VERSION" ]]; then
      die "现有 PostgreSQL $existing_pg_version 与请求版本 $POSTGRES_VERSION 不同；安装器不会自动执行数据库主版本迁移。"
    fi
    [[ -n "${S5M_POSTGRES_VERSION:-}" ]] || POSTGRES_VERSION="$existing_pg_version"
  fi
fi
export S5M_POSTGRES_VERSION="$POSTGRES_VERSION"
[[ -z "$MODE_STATE" || "$MODE_STATE" == native || "$MODE_STATE" == native-initializing ]] || die "检测到 Docker 部署标记；禁止自动切换或覆盖。"
for v in s5m-agent-smartdns-postgres-data s5m-agent-smartdns-data; do
  [[ ! -d "/var/lib/docker/volumes/$v/_data" ]] || die "检测到 Docker 数据目录 ${v}；拒绝创建空白原生实例。"
done
if [[ -z "$MODE_STATE" ]] && command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then
    running_containers="$(docker ps -a --filter label=com.docker.compose.project=s5m-agent-smartdns --format '{{.ID}}')" || die "无法检查 Docker 中的旧主控容器；拒绝继续原生安装。"
    [[ -z "$running_containers" ]] || die "检测到旧 Compose 主控容器；必须先做显式迁移。"
    for v in s5m-agent-smartdns-postgres-data s5m-agent-smartdns-data; do
      docker volume inspect "$v" >/dev/null 2>&1 && die "检测到现有 Docker 数据卷 ${v}；拒绝创建空白原生实例。"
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
      [[ ! -d "$docker_root/volumes/$v/_data" ]] || die "Docker daemon 未运行，但发现旧 Docker 数据卷 ${v}；必须先做显式迁移。"
    done
    if [[ -d "$docker_root/containers" ]] && grep -RIlq '"com.docker.compose.project":"s5m-agent-smartdns"' "$docker_root"/containers/*/config.v2.json 2>/dev/null; then
      die "Docker daemon 未运行，但磁盘元数据表明存在旧 Compose 主控容器；必须先做显式迁移。"
    fi
  fi
fi
# Python 3 is an installer bootstrap dependency: secret/config helpers run before
# the full runtime package set is installed. Minimal Debian images may omit it.
if ! command -v python3 >/dev/null 2>&1; then
  command -v apt-get >/dev/null 2>&1 || die "缺少 apt-get，无法安装 Python 3 安装器引导依赖。"
  log "安装 Python 3 安装器引导依赖（仅在系统缺失时执行）。"
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y python3
fi
command -v python3 >/dev/null 2>&1 || die "Python 3 安装器引导依赖安装失败。"

install -d -o root -g root -m 0750 "$MODE_DIR"
if [[ ! -e "$ENV_FILE" ]]; then
  if [[ -e "$MODE_DIR/server.env" || -L "$MODE_DIR/server.env" ]]; then
    [[ -f "$MODE_DIR/server.env" && ! -L "$MODE_DIR/server.env" ]] || die "旧版 systemd 环境文件不是安全的普通文件；拒绝迁移。"
    command -v python3 >/dev/null 2>&1 || die "安装前置检查需要 Python 3；请先安装 python3 后重新运行。"
    python3 "$ROOT/scripts/lib/migrate-legacy-server-env.py" "$MODE_DIR/server.env" "$ENV_FILE" || die "旧版 systemd 环境文件迁移失败；保留旧文件并停止安装。"
    log "已从旧版 $MODE_DIR/server.env 迁移现有数据库凭据和管理员配置；旧文件保留。"
  elif [[ -f "$SERVER/.env" && ! -L "$SERVER/.env" ]]; then
    install -o root -g root -m 0600 "$SERVER/.env" "$ENV_FILE"
    log "已将旧源码目录环境文件迁移副本到 ${ENV_FILE}。"
  else
    install -o root -g root -m 0600 "$SERVER/.env.example" "$ENV_FILE"
    die "已创建 ${ENV_FILE}，请替换占位符和强密钥后重试。"
  fi
fi
[[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || die "环境文件必须是普通文件。"
# Snapshot and lock config.env before any installer-owned mutation (secrets, chmod,
# port migration, or interactive domain/TLS preconfiguration).
s5m_config_transaction_begin "$ENV_FILE" "$MODE_DIR" || die "无法建立 config.env 事务或检测到另一个安装进程。"
CONFIG_BACKUP="$S5M_CONFIG_TXN_BACKUP"
CONFIG_COMMITTED=0
# Install a rollback trap immediately: secret generation and interactive TLS
# preparation can fail before the full native cleanup handler is initialized.
cleanup_native_config_transaction_early() {
  local status=$?
  if (( CONFIG_COMMITTED == 0 )); then
    if ! s5m_config_transaction_finish "${status:-1}"; then
      log "警告：早期 config.env 回滚失败，快照保留在 ${CONFIG_BACKUP:-unknown}。"
    fi
  fi
  return "$status"
}
trap cleanup_native_config_transaction_early EXIT
chown root:root "$ENV_FILE"; chmod 0600 "$ENV_FILE"

# Generate missing credentials once; the helper preserves existing configured values.
python3 "$ROOT/scripts/lib/ensure-server-secrets.py" "$ENV_FILE" || die "自动生成或保存密钥失败。"

# Collect and validate all interactive domain/TLS choices before touching packages or PostgreSQL.
bash "$ROOT/scripts/lib/configure-server-domain.sh" --prepare "$ENV_FILE" || die "域名/TLS 预配置失败；尚未修改服务或数据库。"

# Keep the previous systemd environment until the new binary passes health checks.
RUNTIME_BACKUP="$(mktemp)"
RUNTIME_WAS_PRESENT=0
if [[ -e "$SYS_ENV" ]]; then
  install -o root -g root -m 0600 "$SYS_ENV" "$RUNTIME_BACKUP" || die "无法备份现有 runtime.env。"
  RUNTIME_WAS_PRESENT=1
fi
RUNTIME_COMMITTED=0
RUNTIME_BACKUP_KEEP=0
CONFIG_BACKUP_KEEP=0
cleanup_native_installer() {
  local status=$?
  if (( status != 0 && CONFIG_COMMITTED == 0 )); then
    if ! s5m_config_transaction_finish "$status"; then
      CONFIG_BACKUP_KEEP=1
      log "警告：自动恢复 config.env 失败，备份保留在 ${CONFIG_BACKUP}。"
    fi
  else
    s5m_config_transaction_commit
    s5m_config_transaction_finish 0
  fi
  if (( status != 0 && RUNTIME_COMMITTED == 0 )); then
    if (( RUNTIME_WAS_PRESENT )); then
      if ! install -o root -g root -m 0600 "$RUNTIME_BACKUP" "$SYS_ENV"; then RUNTIME_BACKUP_KEEP=1; log "警告：自动恢复旧 runtime.env 失败，备份保留在 ${RUNTIME_BACKUP}。"; fi
    else
      rm -f "$SYS_ENV" || log "警告：无法清理首次安装生成的 runtime.env。"
    fi
  fi
  [[ -z "${build:-}" ]] || rm -rf "$build"
  (( RUNTIME_BACKUP_KEEP )) || rm -f "$RUNTIME_BACKUP"
  return "$status"
}
trap cleanup_native_installer EXIT

command -v python3 >/dev/null 2>&1 || die "安装前置检查需要 Python 3；请先安装 python3 后重新运行。"

# Standardize only the historical default port. Explicit operator-selected ports remain unchanged.
python3 "$ROOT/scripts/lib/migrate-server-port.py" "$ENV_FILE" || die "迁移旧版默认端口失败；配置保持可回滚。"
python3 "$ROOT/scripts/lib/generate-server-runtime-env.py" "$ENV_FILE" "$SYS_ENV" "$BACKUP_DIR" || die "生成或同步 systemd 运行环境失败；原运行环境文件保持不变。"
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
# Derive the port from the already-validated address instead of relying on
# BASH_REMATCH, whose contents are transient shell state. Keep it immutable
# for the remainder of the installer so later commands cannot clobber it.
PORT="${S5M_ADDR##*:}"
[[ "${PORT}" =~ ^[0-9]{1,5}$ ]] && (( 10#${PORT} >= 1 && 10#${PORT} <= 65535 )) || die "Server 监听端口无效。"
readonly PORT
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

log "安装 PostgreSQL ${POSTGRES_VERSION}、客户端、Go 和运行工具。"
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl gnupg
s5m_native_configure_pgdg
DEBIAN_FRONTEND=noninteractive apt-get install -y postgresql-${POSTGRES_VERSION} postgresql-client-${POSTGRES_VERSION} golang-go iproute2 python3
s5m_native_install_go
command -v pg_dump >/dev/null && command -v pg_restore >/dev/null || die "缺少 PostgreSQL 备份/恢复工具。"
if ss -ltnH | awk -v p=":${PORT}" '$4 ~ p"$"{f=1} END{exit !f}'; then
 [[ -f "$MODE_FILE" ]] || die "端口 127.0.0.1:${PORT} 已被占用。"
fi
systemctl enable --now postgresql
systemctl is-active --quiet postgresql || die "PostgreSQL 未运行。"
cluster_port="$(pg_lsclusters --no-header | awk -v version="$POSTGRES_VERSION" '$1 == version && $2 == "main" { print $3; exit }')"
[[ "$cluster_port" == 5432 ]] || die "PostgreSQL ${POSTGRES_VERSION}/main 必须监听 5432；当前端口为 ${cluster_port:-unknown}。为避免连接错误，拒绝继续。"

if [[ "$MODE_STATE" != native ]]; then
 exists="$(runuser -u postgres -- psql -X -Atqc "SELECT (SELECT count(*) FROM pg_roles WHERE rolname IN ('$APP_ROLE','$MAINT_ROLE')) || ':' || (SELECT count(*) FROM pg_database WHERE datname='$DB_NAME')")"
 if [[ "$exists" == 0:0 ]]; then
   s5m_write_deployment_mode "$MODE_FILE" native-initializing || die "无法原子写入原生部署初始化标记。"
   runuser -u postgres -- env POSTGRES_USER=postgres POSTGRES_DB=postgres \
     S5M_APP_USER="$APP_ROLE" S5M_DATABASE_PASSWORD="$APP_PASS" S5M_APP_DATABASE="$DB_NAME" \
     S5M_MAINTENANCE_USER="$MAINT_ROLE" S5M_MAINTENANCE_PASSWORD="$MAINT_PASS" \
     bash "$SERVER/postgres/init/10-create-app-db.sh"
 elif [[ "$exists" == 1:0 || "$exists" == 2:0 ]]; then
   # Bootstrap creates the application role, maintenance role, then database.
   # Only these no-database partial states can be attributed to interruption.
   app_role_exists="$(runuser -u postgres -- psql -X -Atqc "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='$APP_ROLE')")"
   maintenance_role_exists="$(runuser -u postgres -- psql -X -Atqc "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='$MAINT_ROLE')")"
   if [[ "$exists" == 1:0 && "$app_role_exists" != t ]]; then
     die "PostgreSQL 1:0 状态不符合安装器创建顺序；未修改任何对象，请人工审计。"
   fi
   log "检测到中断的 PostgreSQL 初始化 ($exists)；验证现有角色凭据后补建缺失对象。"
   if [[ "$app_role_exists" == t ]]; then
     if ! PGPASSWORD="$APP_PASS" psql -h 127.0.0.1 -p 5432 -U "$APP_ROLE" -d postgres -X -v ON_ERROR_STOP=1 -Atqc "SELECT current_user" | grep -Fxq "$APP_ROLE"; then
       die "PostgreSQL 应用角色凭据验证失败；未修改角色、数据库或数据。请人工核对 config.env 与 PostgreSQL。"
     fi
   fi
   if [[ "$maintenance_role_exists" == t ]]; then
     if ! PGPASSWORD="$MAINT_PASS" psql -h 127.0.0.1 -p 5432 -U "$MAINT_ROLE" -d postgres -X -v ON_ERROR_STOP=1 -Atqc "SELECT current_user" | grep -Fxq "$MAINT_ROLE"; then
       die "PostgreSQL 维护角色凭据验证失败；未修改角色、数据库或数据。请人工核对 config.env 与 PostgreSQL。"
     fi
   fi
   runuser -u postgres -- env POSTGRES_USER=postgres POSTGRES_DB=postgres \
     S5M_APP_USER="$APP_ROLE" S5M_DATABASE_PASSWORD="$APP_PASS" S5M_APP_DATABASE="$DB_NAME" \
     S5M_MAINTENANCE_USER="$MAINT_ROLE" S5M_MAINTENANCE_PASSWORD="$MAINT_PASS" \
     bash "$SERVER/postgres/init/10-create-app-db.sh"
   exists="$(runuser -u postgres -- psql -X -Atqc "SELECT (SELECT count(*) FROM pg_roles WHERE rolname IN ('$APP_ROLE','$MAINT_ROLE')) || ':' || (SELECT count(*) FROM pg_database WHERE datname='$DB_NAME')")"
   [[ "$exists" == 2:1 ]] || die "PostgreSQL 中断初始化恢复后状态仍不完整 ($exists)；未删除任何现有对象。"
 elif [[ "$exists" != 2:1 ]]; then
   die "原生初始化状态不完整 ($exists)；未自动修改 PostgreSQL。请人工审计 PostgreSQL 后再继续。"
 fi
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
log "构建 Server 原生二进制。"
(cd "$SERVER" && GOTOOLCHAIN=local CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$build/S5M-Server" .)
unit=/etc/systemd/system/s5m-server.service
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
release_backup_dir="$BACKUP_DIR/releases/$stamp"
old="$release_backup_dir/S5M-Server"
old_unit="$release_backup_dir/s5m-server.service"
binary_was_present=0
unit_was_present=0
if [[ -x "$BIN_DIR/S5M-Server" || -e "$unit" || -L "$unit" ]]; then
  install -d -o root -g root -m 0700 "$release_backup_dir"
fi
if [[ -x "$BIN_DIR/S5M-Server" ]]; then
  install -o root -g root -m 0755 "$BIN_DIR/S5M-Server" "$old"
  binary_was_present=1
fi
if [[ -e "$unit" || -L "$unit" ]]; then
  [[ -f "$unit" && ! -L "$unit" ]] || die "现有 systemd 单元不是普通文件；拒绝覆盖。"
  install -o root -g root -m 0644 "$unit" "$old_unit"
  unit_was_present=1
fi
restore_previous_binary() {
  local rollback_failed=0
  if (( binary_was_present )); then
    if [[ -f "$old" ]]; then
      install -o root -g root -m 0755 "$old" "$BIN_DIR/S5M-Server" || rollback_failed=1
    else
      log "ERROR: previous Server binary backup is missing: $old"
      rollback_failed=1
    fi
  else
    rm -f "$BIN_DIR/S5M-Server" || rollback_failed=1
  fi
  if (( unit_was_present )); then
    if [[ -f "$old_unit" ]]; then
      install -o root -g root -m 0644 "$old_unit" "$unit" || rollback_failed=1
    else
      log "ERROR: previous systemd unit backup is missing: $old_unit"
      rollback_failed=1
    fi
  else
    rm -f "$unit" || rollback_failed=1
  fi
  install -o root -g root -m 0600 "$CONFIG_BACKUP" "$ENV_FILE" || rollback_failed=1
  if (( RUNTIME_WAS_PRESENT )); then
    if [[ -f "$RUNTIME_BACKUP" ]]; then
      install -o root -g root -m 0600 "$RUNTIME_BACKUP" "$SYS_ENV" || rollback_failed=1
    else
      log "ERROR: previous runtime.env backup is missing: $RUNTIME_BACKUP"
      rollback_failed=1
    fi
  else
    rm -f "$SYS_ENV" || rollback_failed=1
  fi
  if ! systemctl daemon-reload; then
    log "ERROR: systemd daemon-reload failed during rollback."
    rollback_failed=1
  fi
  if [[ -x "$BIN_DIR/S5M-Server" ]]; then
    if (( rollback_failed != 0 )); then
      log "ERROR: previous release files were not fully restored; refusing to restart with mixed-version artifacts."
      return 1
    fi
    if ! systemctl restart s5m-server; then
      log "ERROR: previous s5m-server service could not be restarted."
      rollback_failed=1
    fi
  else
    if ! systemctl stop s5m-server; then
      log "ERROR: failed to stop incomplete first-install service."
      rollback_failed=1
    fi
    if ! systemctl disable s5m-server; then
      log "ERROR: failed to disable incomplete first-install service."
      rollback_failed=1
    fi
  fi
  (( rollback_failed == 0 ))
}
install -o root -g root -m 0755 "$build/S5M-Server" "$BIN_DIR/S5M-Server.new"
mv -f "$BIN_DIR/S5M-Server.new" "$BIN_DIR/S5M-Server"
if ! install -o root -g root -m 0644 "$ROOT/server/systemd/s5m-server.service" "$unit"; then
  if ! restore_previous_binary; then log "ERROR: rollback incomplete; preserve backups and perform manual recovery."; fi
  die "安装 systemd 服务定义失败；已尝试恢复旧版 Server。"
fi
if ! systemctl daemon-reload || ! systemctl enable s5m-server || ! systemctl restart s5m-server; then
  if ! restore_previous_binary; then log "ERROR: rollback incomplete; preserve backups and perform manual recovery."; fi
  die "systemd 部署/重启失败；已尝试恢复旧版 Server。"
fi
ready=0
for _ in $(seq 1 45); do
 if curl -fsS --max-time 3 "http://127.0.0.1:${PORT}/api/v1/health" 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("status")=="ok" and d.get("database")=="ok" else 1)' >/dev/null 2>&1; then ready=1; break; fi
 sleep 2
done
if (( ready == 0 )); then
 journalctl -u s5m-server -n 80 --no-pager >&2 || true
 if [[ -f "$old" ]]; then
   if ! restore_previous_binary; then log "ERROR: rollback incomplete; preserve backups and perform manual recovery."; fi
   die "健康检查失败，已尝试恢复旧版二进制与 systemd 单元；数据库备份保留，迁移未自动回滚。"
 fi
 if ! s5m_rollback_failed_first_install "$BIN_DIR/S5M-Server" "$unit" "$BACKUP_DIR/releases"; then
   log "警告：首次安装失败后的服务清理未完整完成；活动文件保留以便人工排查。"
 fi
 die "首次启动健康检查失败；失败二进制和 unit 已尝试归档，活动服务已尝试停止并禁用；数据库保留供排查。"
fi
if ! bash "$ROOT/scripts/lib/check-server-readiness.sh" "http://127.0.0.1:${PORT}" "native-local"; then
  if ! restore_previous_binary; then log "ERROR: rollback incomplete; preserve backups and perform manual recovery."; fi
  die "前端/后端安装验收失败；已尝试恢复旧版 Server，数据库与备份保持不变。"
fi
if ! s5m_write_deployment_mode "$MODE_FILE" native; then
  if ! restore_previous_binary; then log "ERROR: rollback incomplete; preserve backups and perform manual recovery."; fi
  die "部署状态标记写入失败；已尝试恢复旧版 Server 与 runtime.env。"
fi
RUNTIME_COMMITTED=1
CONFIG_COMMITTED=1
# Optional post-health TLS setup must never roll back a healthy Server.
if ! bash "$ROOT/scripts/lib/configure-server-domain.sh" --apply "$PORT" "$ENV_FILE"; then
  log "警告：域名/HTTPS 配置未完成；Server 本体已健康运行，可修复 TLS 后重试。"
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
if [[ -n "$DOMAIN" ]]; then
  bash "$ROOT/scripts/lib/check-server-readiness.sh" "https://$DOMAIN" "public-https" || die "公网 HTTPS 前端验收失败；Server 与数据库保持运行，配置和备份均已保留，请修复入口后重试。"
fi
log "原生部署成功：s5m-server + PostgreSQL ${POSTGRES_VERSION}，监听 127.0.0.1:${PORT}。"
log "主控端不安装、不启动 Mihomo；代理内核由 Agent 节点独立运行。"
log "运行目录：${INSTALL_DIR}；配置目录：${MODE_DIR}；状态目录：${DATA_DIR}。"
log "升级前数据库备份保留于 $BACKUP_DIR/database；旧版程序与 unit 保留于 $BACKUP_DIR/releases。"
