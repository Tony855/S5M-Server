#!/usr/bin/env bash
set -Eeuo pipefail

APP="S5M-Server"
UNIT="s5m-server"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/source"

ENV_FILE="/etc/s5m-server.env"
OLD_ENV_FILE="/etc/s5m-server/server.env"
DB_DIR="/var/lib/s5m-server"
BIN="/opt/S5M-Server/S5M-Server"

[[ $EUID -eq 0 ]] || { echo "请使用 sudo bash scripts/install.sh" >&2; exit 1; }
[[ -f "$SRC/go.mod" && -f "$SRC/main.go" ]] || { echo "源码目录不完整: $SRC" >&2; exit 1; }

if systemctl is-active --quiet s5m-next 2>/dev/null || [[ -x /opt/s5m-next/bin/s5m-next ]]; then
  echo "检测到现有 S5M Next 部署。为防止覆盖数据库/服务，安装器已停止。" >&2
  exit 2
fi

# 前端 vendor 资源必须齐全，否则 embed 成功但运行 404
for f in \
  web/index.html \
  web/app.js \
  web/vendor/vue.global.prod.js \
  web/vendor/element-plus.full.js \
  web/vendor/element-plus.css
do
  if [[ ! -s "$SRC/$f" ]]; then
    echo "❌ 缺少前端资源: $SRC/$f" >&2
    echo "   请先把 vendor 资源放到 source/web/vendor/ 下再安装" >&2
    exit 1
  fi
done

for c in apt-get curl openssl install setcap; do
  command -v "$c" >/dev/null || { echo "缺少命令: $c（apt install libcap2-bin 提供 setcap）" >&2; exit 1; }
done

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y ca-certificates curl git build-essential golang-go sqlite3 libcap2-bin

command -v go >/dev/null || { echo "Go 安装失败" >&2; exit 1; }
GO_VERSION="$(go version | awk '{print $3}' | sed 's/^go//')"
if [[ "$(printf '%s\n' 1.22 "$GO_VERSION" | sort -V | head -n1)" != "1.22" ]]; then
  echo "需要 Go >= 1.22，当前 $GO_VERSION" >&2
  exit 1
fi

if ! getent passwd s5m-server >/dev/null; then
  useradd --system --home-dir "$DB_DIR" --shell /usr/sbin/nologin s5m-server
fi

install -d -o s5m-server -g s5m-server -m 0750 "$DB_DIR" "$DB_DIR/backups"
install -d -m 0755 /opt/S5M-Server
install -d -m 0750 /opt/S5M-Server/source

# 修复历史遗留属主（root 建过 / scp 过来的）
chown -R s5m-server:s5m-server "$DB_DIR"
chmod -R go-rwx "$DB_DIR"

STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP="/var/backups/s5m-server-install-$STAMP"
install -d -m 0700 "$BACKUP"
if [[ -f "$DB_DIR/s5m.db" ]]; then
  sqlite3 "$DB_DIR/s5m.db" ".backup '$BACKUP/s5m.db'"
fi
if [[ -f "$BIN" ]]; then
  cp -a "$BIN" "$BACKUP/S5M-Server.bin"
fi

if [[ -f "$OLD_ENV_FILE" && ! -f "$ENV_FILE" ]]; then
  echo "🔁 迁移 $OLD_ENV_FILE → $ENV_FILE"
  mv "$OLD_ENV_FILE" "$ENV_FILE"
elif [[ -f "$OLD_ENV_FILE" && -f "$ENV_FILE" ]]; then
  echo "⚠️ 两份 env 同时存在，保留 $ENV_FILE，备份旧版：$OLD_ENV_FILE.unused.$STAMP"
  mv "$OLD_ENV_FILE" "$OLD_ENV_FILE.unused.$STAMP"
fi

if [[ -f "$ENV_FILE" ]]; then
  echo "⚠️ 保留现有 $ENV_FILE（若在 Web 上改过密码，请手动同步 S5M_ADMIN_PASSWORD）"
else
  ADMIN_PASS="$(tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 32)"
  JWT_SECRET="$(openssl rand -hex 32)"
  cat > "$ENV_FILE" <<EOF
S5M_ADDR=:80
S5M_DB=$DB_DIR/s5m.db
S5M_CONFIG=$DB_DIR/config.yaml
S5M_BACKUP=$DB_DIR/backups
S5M_ADMIN_USER=admin
S5M_ADMIN_PASSWORD=$ADMIN_PASS
S5M_JWT_SECRET=$JWT_SECRET
MIHOMO_API=http://127.0.0.1:8088
MIHOMO_SECRET=$(openssl rand -hex 24)
MIHOMO_CONFIG_PATH=$DB_DIR/config.yaml
EOF
  chmod 0600 "$ENV_FILE"
  printf 'S5M-Server 首次登录凭据\n用户名: admin\n密码: %s\n请立即登录并修改密码。\n' "$ADMIN_PASS" \
    > /root/S5M-Server-credentials.txt
  chmod 0600 /root/S5M-Server-credentials.txt
fi

if ! grep -qE '^S5M_ADDR=:80$' "$ENV_FILE"; then
  echo "ℹ️ S5M_ADDR 不是 :80，跳过端口占用检查"
elif ss -lnt 2>/dev/null | awk '{print $4}' | grep -qE '[:.]80$'; then
  echo "⚠️ 80 端口已被占用，无法绑定 S5M_ADDR=:80：" >&2
  ss -lntp | grep -E '[:.]80\s' >&2 || true
  echo "请停用占用服务，或先手动把 $ENV_FILE 里的 S5M_ADDR 改为 :18081 后重跑" >&2
  exit 1
fi

rm -rf /opt/S5M-Server/source
install -d -m 0755 /opt/S5M-Server/source
cp -a "$SRC/." /opt/S5M-Server/source/

cd /opt/S5M-Server/source
go mod download

if [[ "${SKIP_TEST:-0}" = "1" ]]; then
  echo "⚠️ SKIP_TEST=1，跳过 go test"
else
  go test ./... || { echo "❌ go test 失败，可用 SKIP_TEST=1 bash scripts/install.sh 跳过" >&2; exit 1; }
fi

go build -trimpath -ldflags='-s -w' -o /opt/S5M-Server/S5M-Server.new .
install -o root -g root -m 0755 /opt/S5M-Server/S5M-Server.new "$BIN"
rm -f /opt/S5M-Server/S5M-Server.new
chown -R root:root /opt/S5M-Server

setcap cap_net_bind_service=+ep "$BIN" \
  || echo "⚠️ setcap 失败（systemd AmbientCapabilities 仍可生效）" >&2

cat > /etc/systemd/system/s5m-server.service <<EOF
[Unit]
Description=S5M-Server Control Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=s5m-server
Group=s5m-server
EnvironmentFile=$ENV_FILE
ExecStart=$BIN
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$DB_DIR
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
LockPersonality=true
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "$UNIT"
systemctl restart "$UNIT"

ADDR="$(grep -E '^S5M_ADDR=' "$ENV_FILE" | cut -d= -f2-)"
PORT="${ADDR##*:}"
[[ -z "$PORT" ]] && PORT=80

HEALTH_OK=0
for _ in $(seq 1 20); do
  if curl -fsS --max-time 2 "http://127.0.0.1:${PORT}/api/v1/health" >/tmp/s5m-server-health.json 2>/dev/null; then
    HEALTH_OK=1
    break
  fi
  sleep 1
done

if [[ "$HEALTH_OK" -ne 1 ]] || ! grep -q '"status":"ok"' /tmp/s5m-server-health.json 2>/dev/null; then
  echo "❌ 健康检查失败（端口 $PORT），正在回滚二进制..." >&2
  systemctl stop "$UNIT" || true
  if [[ -f "$BACKUP/S5M-Server.bin" ]]; then
    install -o root -g root -m 0755 "$BACKUP/S5M-Server.bin" "$BIN"
    setcap cap_net_bind_service=+ep "$BIN" 2>/dev/null || true
    systemctl start "$UNIT"
    echo "↩️ 已回滚到旧二进制，服务已尝试重启" >&2
  fi
  echo "查看日志: journalctl -u $UNIT -n 100 --no-pager" >&2
  exit 1
fi

echo "✅ S5M-Server 安装成功"
echo "   服务: $UNIT（端口 $PORT）"
echo "   健康: $(cat /tmp/s5m-server-health.json)"
echo "   env : $ENV_FILE"
echo "   凭据: /root/S5M-Server-credentials.txt（仅首次生成）"
echo "   日志: journalctl -u $UNIT -n 100 --no-pager"
