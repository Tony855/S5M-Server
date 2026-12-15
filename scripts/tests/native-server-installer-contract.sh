#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
entry="$ROOT/scripts/install-server.sh"
native="$ROOT/scripts/install-server-native.sh"
compose="$ROOT/scripts/install-server-compose.sh"
unit="$ROOT/server/systemd/s5m-server.service"

for script in "$entry" "$native" "$compose"; do bash -n "$script"; done

# ACME webroot must remain traversable by the unprivileged Nginx worker even
# when the installer is rerun against directories created with umask 077.
tls="$ROOT/scripts/lib/configure-server-domain.sh"
bash -n "$tls"
grep -Fq 'chmod 0755 "$WEBROOT" "$WEBROOT/.well-known" "$WEBROOT/.well-known/acme-challenge"' "$tls"
grep -Fq '( umask 022; certbot certonly --webroot' "$tls"
grep -Fq 'TLS_CONFIGURED=0' "$native"
grep -Fq 'TLS_CONFIGURED=0' "$compose"
grep -Fq '跳过公网 HTTPS 验收：TLS 尚未成功配置' "$native"
grep -Fq '跳过公网 HTTPS 验收：TLS 尚未成功配置' "$compose"
grep -Fq 'MODE="native"' "$entry"
source "$ROOT/scripts/lib/native-platform.sh"
bash "$ROOT/scripts/tests/native-platform-support.sh"
grep -Fq 's5m_native_validate_os' "$native"
grep -Fq 's5m_native_configure_pgdg' "$native"
grep -Fq 's5m_native_install_go' "$native"
grep -Fq 'install-server-native.sh' "$entry"
grep -Fq 'install-server-compose.sh' "$entry"
grep -Fq 'POSTGRES_VERSION=17' "$native"
grep -Fq 'postgresql-${POSTGRES_VERSION} postgresql-client-${POSTGRES_VERSION}' "$native"
grep -Fq '当前安装器仅支持 PostgreSQL 17' "$native"
grep -Fq '不会自动执行数据库主版本迁移' "$native"
grep -Fq '10-create-app-db.sh' "$native"
grep -Fq 'go build' "$native"
grep -Fq '127.0.0.1:${PORT}。' "$native"
grep -Fq 'pg_dump --format=custom' "$native"
grep -Fq 'pg_restore --list' "$native"
grep -Fq 'S5M_DATABASE_ADMIN_URL' "$native"
grep -Fq 'ensure-server-secrets.py' "$native"
grep -Fq 'Python 3 安装器引导依赖' "$native"
grep -Fq 'generate-server-runtime-env.py' "$native"
grep -Fq 'migrate-server-port.py' "$native"
grep -Fq 'CONFIG_BACKUP' "$native"
grep -Fq 'CONFIG_COMMITTED=1' "$native"
grep -Fq 'database credentials changed in config.env' "$ROOT/scripts/lib/generate-server-runtime-env.py"
grep -Fq 'ensure-server-secrets.py' "$compose"
grep -Fq 'config-env-transaction.sh' "$native"
grep -Fq 'deployment-mode.sh' "$native"
grep -Fq 'native-first-install-rollback.sh' "$native"
bash "$ROOT/scripts/tests/native-first-install-rollback.sh"
grep -Fq 's5m_rollback_failed_first_install "$BIN_DIR/S5M-Server" "$unit" "$BACKUP_DIR/releases"' "$native"
grep -Fq 'deployment-mode.sh' "$compose"
bash "$ROOT/scripts/tests/deployment-mode-atomic-write.sh"
grep -Fq 'config-env-transaction.sh' "$compose"
grep -Fq 's5m_config_transaction_begin "$ENV_FILE" "$MODE_DIR"' "$native"
grep -Fq 's5m_config_transaction_begin "$ENV_FILE" "$MODE_DIR"' "$compose"
bash "$ROOT/scripts/tests/config-env-transaction.sh"
grep -Fq 'S5M_ADMIN_PASSWORD=Hcd@1008610086' "$ROOT/server/.env.example"
grep -Fq '默认初始密码' "$native"
grep -Fq '默认初始密码' "$compose"
grep -Fq 'restore_previous_binary' "$native"
grep -Fq 'RUNTIME_BACKUP' "$native"
grep -Fq 'RUNTIME_COMMITTED=1' "$native"
grep -Fq 'install -o root -g root -m 0600 "$RUNTIME_BACKUP" "$SYS_ENV"' "$native"
grep -Fq 'S5M_DATABASE_URL' "$native"
grep -Fq 'native-initializing' "$native"
grep -Fq '迁移未自动回滚' "$native"
grep -Fq 'docker compose' "$compose"
grep -Fq 'docker compose version' "$compose"
if grep -Eq 'docker[[:space:]]+compose.*down[[:space:]]+-v' "$compose"; then echo "Compose installer must never remove production volumes." >&2; exit 1; fi
grep -Fq 's5m_write_deployment_mode "$MODE_FILE" docker' "$compose"
compose_marker_line="$(grep -nF 's5m_write_deployment_mode "$MODE_FILE" docker' "$compose" | cut -d: -f1)"
compose_pull_line="$(grep -nF 'compose pull s5m-server' "$compose" | cut -d: -f1)"
compose_up_line="$(grep -nF 'compose up -d' "$compose" | head -n1 | cut -d: -f1)"
(( compose_marker_line < compose_pull_line && compose_marker_line < compose_up_line ))
grep -Fq 's5m_write_deployment_mode "$MODE_FILE" native' "$native"
grep -Fq 'User=s5m-server' "$unit"
grep -Fq 'ExecStart=/opt/S5M-Server/bin/S5M-Server' "$unit"
grep -Fq 'EnvironmentFile=/etc/s5m-server/runtime.env' "$unit"
grep -Fq 'ReadWritePaths=/var/lib/s5m-server /var/backups/s5m-server' "$unit"
grep -Fq 'ENV_FILE="${S5M_SERVER_ENV_FILE:-$MODE_DIR/config.env}"' "$native"
grep -Fq 'SYS_ENV="$MODE_DIR/runtime.env"' "$native"
grep -Fq 'DATA_DIR=/var/lib/s5m-server' "$native"
grep -Fq 'BACKUP_DIR=/var/backups/s5m-server' "$native"
grep -Fq 'INSTALL_DIR=/opt/S5M-Server' "$native"
grep -Fq '源码 checkout 占用运行目录' "$native"
grep -Fq 'ProtectSystem=strict' "$unit"
grep -Fq 'ReadWritePaths=/var/lib/s5m-server /var/backups/s5m-server' "$unit"
if grep -Eq 'docker compose version|command -v docker.*die' "$native"; then
  echo "Native installer must not require or invoke Docker." >&2
  exit 1
fi
# systemd-analyze verify needs the installed binary and service account; those are
# validated by the real Debian host acceptance, not fabricated in this static test.
bash "$ROOT/scripts/tests/installer-secret-generation.sh"
bash "$ROOT/scripts/tests/native-runtime-env-sync.sh"
bash "$ROOT/scripts/tests/native-server-port-migration.sh"
bash "$ROOT/scripts/tests/native-postgres-partial-init-recovery.sh"
bash "$ROOT/scripts/tests/legacy-server-env-migration.sh"
rollback_body="$(sed -n '/^restore_previous_binary() {/,/^}/p' "$native")"
[[ -n "$rollback_body" ]]
if grep -Fq '|| true' <<<"$rollback_body"; then
  echo "Native rollback must not suppress systemd or file restoration failures." >&2
  exit 1
fi
grep -Fq 'previous s5m-server service could not be restarted' <<<"$rollback_body"
grep -Fq 'failed to stop incomplete first-install service' <<<"$rollback_body"
grep -Fq 'failed to disable incomplete first-install service' <<<"$rollback_body"
if grep -Fq 'restore_previous_binary || true' "$native"; then
  echo "Native installer must surface rollback failures at every call site." >&2
  exit 1
fi
bash "$ROOT/scripts/tests/native-upgrade-rollback-fault-injection.sh"
echo "Native-default / Docker-opt-in installer contract passed."

# Controller deployments must never provision or depend on a local Mihomo runtime.
if grep -Eiq "mihomo:|MIHOMO_API|MIHOMO_IMAGE|mihomo-config" "$ROOT/server/docker-compose.yml"; then
  echo "Server Compose must not define or depend on a controller-side Mihomo runtime." >&2
  exit 1
fi
if grep -Eq "MIHOMO_API|mihomo-config" "$native"; then
  echo "Native Server installer must not configure a controller-side Mihomo runtime." >&2
  exit 1
fi

# Controller runtime must not expose local Mihomo API, binary update, or traffic commands.
if grep -Eq 'MIHOMO_API:|mihomo:|MIHOMO_IMAGE|mihomo-config' "$ROOT/server/docker-compose.yml"; then
  echo "Controller Compose must not install or depend on Mihomo." >&2; exit 1
fi
if grep -Eq 'MIHOMO_API|mihomo-config' "$native"; then
  echo "Native installer must not configure controller-local Mihomo." >&2; exit 1
fi
if grep -Eq 'MIHOMO_API.*127\.0\.0\.1:8088|MihomoAPI:.*127\.0\.0\.1:8088' "$ROOT/server/internal/app/config.go"; then
  echo "Server must not default to a local Mihomo API." >&2; exit 1
fi
if grep -Eq 'mihomo\.status\.get|mihomo\.update\.start|mihomo\.update\.status\.get|mihomo\.update\.latest\.get|handleMihomoStatus|handleUpdateMihomo' "$ROOT/server/internal/app/agent_websocket.go" "$ROOT/server/internal/app/router.go" "$ROOT/server/web/app.js" "$ROOT/server/web/index.html"; then
  echo "Controller-local Mihomo UI/API controls must be absent." >&2; exit 1
fi

if grep -Eq 'MihomoInfo\(|mihomoReq\(|handleMihomoStatus|handleUpdateMihomo|MIHOMO_API|MihomoAPI' "$ROOT/server/internal/app/handlers.go" "$ROOT/server/internal/app/config.go"; then
  echo "Controller handlers/config must not contain a local Mihomo runtime client." >&2; exit 1
fi
if grep -Eq '/opt/mihomo/mihomo|local-mihomo-binary|exec\.CommandContext' "$ROOT/server/internal/app/template.go"; then
  echo "Server template validation must not execute a local Mihomo binary." >&2; exit 1
fi
for obsolete in mihomo.go mihomo_update_task.go; do
  if [[ -e "$ROOT/server/internal/app/$obsolete" ]]; then
    echo "Obsolete controller-local Mihomo implementation remains: $obsolete" >&2; exit 1
  fi
done
grep -Fq 'docker ps -a --filter label=com.docker.compose.project=s5m-agent-smartdns' "$native"
grep -Fq 'Docker daemon 未运行' "$native"
grep -Fq 'MIHOMO_SECRET' "$native"

# A failed native upgrade restores both the previous binary and systemd unit.
grep -Fq 'old_unit="$release_backup_dir/s5m-server.service"' "$native"
grep -Fq 'install -o root -g root -m 0644 "$old_unit" "$unit"' "$native"
grep -Fq '"S5M_BACKUP": backup_dir + "/database"' "$ROOT/scripts/lib/generate-server-runtime-env.py"
grep -Fq 'ENV_FILE="${S5M_SERVER_ENV_FILE:-/etc/s5m-server/config.env}"' "$compose"
grep -Fq 'S5M_BACKUP=/data/backups' "$ROOT/server/Dockerfile"

# Compose management API must stay on loopback behind the HTTPS reverse proxy.
grep -Fq '"127.0.0.1:${S5M_SERVER_PORT:-18086}:8080"' "$ROOT/server/docker-compose.yml"
if grep -Eq '^[[:space:]]+-[[:space:]]+"\$\{S5M_SERVER_PORT:-18086\}:8080"' "$ROOT/server/docker-compose.yml"; then
  echo "Server Compose must not publish the management API on every host interface." >&2
  exit 1
fi
