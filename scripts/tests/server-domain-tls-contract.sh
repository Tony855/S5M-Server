#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
TLS="$ROOT/scripts/lib/configure-server-domain.sh"
NATIVE="$ROOT/scripts/install-server-native.sh"
COMPOSE="$ROOT/scripts/install-server-compose.sh"
[[ -f "$TLS" && -f "$NATIVE" && -f "$COMPOSE" ]]
bash -n "$TLS" "$NATIVE" "$COMPOSE"
grep -Fq 'proxy_pass http://127.0.0.1:$PORT;' "$TLS"
grep -Fq 'openssl x509 -in "$CERT" -pubkey -noout' "$TLS"
grep -Fq 'certificate and private key do not match' "$TLS"
grep -Fq 'certbot.timer' "$TLS"
grep -Fq '50-s5m-server-nginx-reload' "$TLS"
grep -Fq 'S5M_SERVER_DOMAIN' "$TLS"
grep -Fq 'S5M_SERVER_TLS_MODE' "$TLS"
grep -Fq 'configure-server-domain.sh" "$PORT" "$ENV_FILE"' "$NATIVE"
grep -Fq 'configure-server-domain.sh" "$SERVER_PORT" "$ENV_FILE"' "$COMPOSE"
grep -Fq 'TLS 配置失败不会回滚已健康的 Server/数据库部署' "$ROOT/docs/INSTALL_DEPLOY_RUNBOOK_CN.md"
echo "Server domain/TLS installer contract checks passed."
