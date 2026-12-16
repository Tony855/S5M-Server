#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
TLS="$ROOT/scripts/lib/configure-server-domain.sh"
NATIVE="$ROOT/scripts/install-server-native.sh"
COMPOSE="$ROOT/scripts/install-server-compose.sh"
[[ -f "$TLS" && -f "$NATIVE" && -f "$COMPOSE" ]]
bash -n "$TLS" "$NATIVE" "$COMPOSE"
grep -Fq 'listen [::]:80;' "$TLS"
grep -Fq 'listen [::]:443 ssl;' "$TLS"
grep -Fq 'proxy_pass http://127.0.0.1:$PORT;' "$TLS"
grep -Fq 'LEGACY_CONF="$NGINX_AVAILABLE_DIR/s5m-server"' "$TLS"
grep -Fq 'LEGACY_ENABLED="$NGINX_ENABLED_DIR/s5m-server"' "$TLS"
grep -Fq 'LEGACY_ADOPTED=1' "$TLS"
grep -Fq 'legacy_domain_names' "$TLS"
grep -Fq 'legacy_proxy_count' "$TLS"
grep -Fq 'adopting verified legacy S5M-Server Nginx vhost' "$TLS"
grep -Fq 'LEGACY_ADOPTED" != 1' "$TLS"
grep -Fq 'mktemp "$NGINX_AVAILABLE_DIR/.s5m-server.XXXXXX"' "$TLS"
grep -Fq 'CERT="$(realpath -e -- "$CERT")"' "$TLS"
grep -Fq 'KEY="$(realpath -e -- "$KEY")"' "$TLS"
grep -Fq 'openssl x509 -in "$CERT" -pubkey -noout' "$TLS"
grep -Fq 'apt-get update' "$TLS"
grep -Fq 'certificate and private key do not match' "$TLS"
grep -Fq 'certbot.timer' "$TLS"
grep -Fq '50-s5m-server-nginx-reload' "$TLS"
grep -Fq 'S5M_SERVER_DOMAIN' "$TLS"
grep -Fq 'S5M_SERVER_TLS_MODE' "$TLS"
grep -Fq 'configure-server-domain.sh" --prepare "$ENV_FILE"' "$NATIVE"
grep -Fq 'configure-server-domain.sh" --apply "$PORT" "$ENV_FILE"' "$NATIVE"
grep -Fq 'configure-server-domain.sh" --prepare "$ENV_FILE"' "$COMPOSE"
grep -Fq 'configure-server-domain.sh" --apply "$SERVER_PORT" "$ENV_FILE"' "$COMPOSE"
grep -Fq 'TLS 配置失败不会回滚已健康的 Server/数据库部署' "$ROOT/docs/deployment/INSTALL_DEPLOY_RUNBOOK_CN.md"
# Domain/TLS choices must precede installation of the full runtime dependency
# set and all database/container mutations. Python 3 is the sole bootstrap
# dependency and is installed earlier only when a minimal image lacks it.
native_prepare="$(grep -nF 'configure-server-domain.sh" --prepare' "$NATIVE" | cut -d: -f1)"
native_python_bootstrap="$(grep -nF 'apt-get install -y python3' "$NATIVE" | cut -d: -f1)"
grep -Fq 'POSTGRES_VERSION=17' "$NATIVE"
native_runtime_packages="$(grep -nF 'apt-get install -y postgresql-${POSTGRES_VERSION} postgresql-client-${POSTGRES_VERSION}' "$NATIVE" | cut -d: -f1)"
native_health="$(grep -nF 'if (( ready == 0 )); then' "$NATIVE" | cut -d: -f1)"
native_apply="$(grep -nF 'configure-server-domain.sh" --apply' "$NATIVE" | cut -d: -f1)"
(( native_python_bootstrap < native_prepare && native_prepare < native_runtime_packages && native_runtime_packages < native_health && native_health < native_apply ))
compose_prepare="$(grep -nF 'configure-server-domain.sh" --prepare' "$COMPOSE" | cut -d: -f1)"
compose_docker="$(grep -nF 'docker info' "$COMPOSE" | head -n1 | cut -d: -f1)"
compose_health="$(grep -nF 'if (( ready == 0 )); then' "$COMPOSE" | cut -d: -f1)"
compose_apply="$(grep -nF 'configure-server-domain.sh" --apply' "$COMPOSE" | cut -d: -f1)"
(( compose_docker < compose_prepare && compose_prepare < compose_health && compose_health < compose_apply ))

bash "$ROOT/scripts/tests/server-domain-tls-preflight.sh"

# Public HTTPS reverse proxy must preserve both authenticated WebSocket upgrade routes.
grep -Fq 'location ~ ^/api/v1/(agent|events)/ws$ {' "$TLS"
grep -Fq 'proxy_set_header Upgrade \$http_upgrade;' "$TLS"
grep -Fq 'proxy_set_header Connection "upgrade";' "$TLS"
grep -Fq 'proxy_read_timeout 3600s;' "$TLS"
grep -Fq 'proxy_buffering off;' "$TLS"
echo "Server domain/TLS installer contract checks passed."
