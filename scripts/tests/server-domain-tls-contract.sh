#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
TLS="$ROOT/scripts/lib/configure-server-domain.sh"
NATIVE="$ROOT/scripts/install-server-native.sh"
COMPOSE="$ROOT/scripts/install-server-compose.sh"
[[ -f "$TLS" && -f "$NATIVE" && -f "$COMPOSE" ]]
bash -n "$TLS" "$NATIVE" "$COMPOSE"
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
grep -Fq 'configure-server-domain.sh" "$PORT" "$ENV_FILE"' "$NATIVE"
grep -Fq 'configure-server-domain.sh" "$SERVER_PORT" "$ENV_FILE"' "$COMPOSE"
grep -Fq 'TLS 配置失败不会回滚已健康的 Server/数据库部署' "$ROOT/docs/INSTALL_DEPLOY_RUNBOOK_CN.md"
# Configuration collection must happen before dependency/database/container changes;
# Nginx activation is delayed until after the Server health check.
native_prepare="$(grep -nF 'configure-server-domain.sh" --prepare' "$NATIVE" | cut -d: -f1)"
native_apt="$(grep -nF 'apt-get update' "$NATIVE" | head -n1 | cut -d: -f1)"
native_health="$(grep -nF 'if (( ready == 0 )); then' "$NATIVE" | cut -d: -f1)"
native_apply="$(grep -nF 'configure-server-domain.sh" --apply' "$NATIVE" | cut -d: -f1)"
(( native_prepare < native_apt && native_apt < native_health && native_health < native_apply ))
compose_prepare="$(grep -nF 'configure-server-domain.sh" --prepare' "$COMPOSE" | cut -d: -f1)"
compose_docker="$(grep -nF 'docker info' "$COMPOSE" | head -n1 | cut -d: -f1)"
compose_health="$(grep -nF 'if (( ready == 0 )); then' "$COMPOSE" | cut -d: -f1)"
compose_apply="$(grep -nF 'configure-server-domain.sh" --apply' "$COMPOSE" | cut -d: -f1)"
(( compose_prepare < compose_docker && compose_docker < compose_health && compose_health < compose_apply ))

bash "$ROOT/scripts/tests/server-domain-tls-preflight.sh"
echo "Server domain/TLS installer contract checks passed."
