#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
installer="$ROOT/scripts/install-server-compose.sh"
compose_file="$ROOT/server/docker-compose.yml"

bash -n "$installer"

line() {
  local result
  result="$(grep -nF "$1" "$installer" | head -n1 | cut -d: -f1)"
  [[ "$result" =~ ^[0-9]+$ ]] || {
    echo "missing Compose installer contract: $1" >&2
    exit 1
  }
  printf '%s' "$result"
}

# Validate and persist the chosen mode before any pull or container mutation.
config_line="$(line 'compose config --quiet')"
mode_line="$(line 's5m_write_deployment_mode "$MODE_FILE" docker')"
pull_line="$(line 'compose pull s5m-server')"
up_line="$(line 'compose up -d')"
(( config_line < mode_line && mode_line < pull_line && mode_line < up_line ))

# A pull failure must stop before any compose up; existing containers/volumes
# are not touched and the installer emits an actionable failure.
pull_block="$(sed -n '/compose pull s5m-server || die/,/log "使用预构建镜像启动/p' "$installer")"
grep -Fq 'Server 镜像拉取失败；现有容器和数据卷保持不变。' <<<"$pull_block"
! grep -Fq 'compose up' <<<"$pull_block"
! grep -Eq 'compose[[:space:]]+(down|rm|stop)|docker[[:space:]]+volume[[:space:]]+rm' <<<"$installer"

# Both prebuilt-image and source-build startup failures retain volumes and
# preserve logs for diagnosis rather than attempting destructive cleanup.
grep -Fq 'compose up -d --no-build || {' "$installer"
grep -Fq 'compose up -d --build || {' "$installer"
grep -Fq '服务启动失败。未删除任何卷或执行破坏性清理' "$installer"

# Health/readiness failures are fail-closed but intentionally leave containers
# and volumes available for diagnosis and a corrected retry.
health_block="$(sed -n '/if (( ready == 0 )); then/,/^fi$/p' "$installer")"
grep -Fq 'compose ps' <<<"$health_block"
grep -Fq 'compose logs --tail=100 s5m-server postgres' <<<"$health_block"
grep -Fq '现有数据卷保持不变，未执行自动清理' <<<"$health_block"
! grep -Eq 'compose[[:space:]]+(down|rm|stop)|docker[[:space:]]+volume[[:space:]]+rm' <<<"$health_block"

readiness_line="$(line 'compose-local')"
commit_line="$(grep -nF 's5m_config_transaction_commit' "$installer" | tail -n1 | cut -d: -f1)"
(( readiness_line < commit_line ))

# Assert stable named persistent volumes and service mounts remain wired.
grep -Fq 'postgres-data:/var/lib/postgresql/data' "$compose_file"
grep -Fq 's5m-data:/data' "$compose_file"
grep -Fq 'name: s5m-agent-smartdns-postgres-data' "$compose_file"
grep -Fq 'name: s5m-agent-smartdns-data' "$compose_file"

echo "Compose installer failure and persistent-volume safety contracts passed."
