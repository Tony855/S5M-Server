#!/usr/bin/env bash
set -Eeuo pipefail

for binary in docker timeout; do
  command -v "$binary" >/dev/null 2>&1 || { echo "missing required command: $binary" >&2; exit 1; }
done
docker info >/dev/null
docker compose version >/dev/null

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
tmp="$(mktemp -d)"
project="s5m-compose-daemon-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-$$"
volumes=()
cleanup() {
  docker compose -p "$project" -f "$tmp/startup.yml" down --remove-orphans >/dev/null 2>&1 || true
  docker compose -p "$project" -f "$tmp/health.yml" down --remove-orphans >/dev/null 2>&1 || true
  for volume in "${volumes[@]}"; do
    docker volume rm "$volume" >/dev/null 2>&1 || true
  done
  rm -rf "$tmp"
}
trap cleanup EXIT

image="alpine:3.20"
docker pull "$image" >/dev/null

write_compose() {
  local file="$1" volume="$2" command="$3" healthcheck="$4"
  cat >"$file" <<YAML
services:
  fault-target:
    image: $image
    command: $command
    volumes:
      - $volume:/persistent
    $healthcheck
volumes:
  $volume:
    name: $volume
YAML
}

assert_volume_sentinel() {
  local volume="$1"
  docker volume inspect "$volume" >/dev/null
  local value
  value="$(docker run --rm -v "$volume:/persistent" "$image" cat /persistent/sentinel)"
  [[ "$value" == "s5m-volume-must-survive" ]]
}

# Scenario 1: container startup exits non-zero. Compose teardown must not
# implicitly remove the named volume or its sentinel data.
startup_volume="${project}-startup-data"
volumes+=("$startup_volume")
write_compose "$tmp/startup.yml" "$startup_volume" "sh -c 'echo s5m-volume-must-survive >/persistent/sentinel; exit 17'" ""
docker compose -p "$project" -f "$tmp/startup.yml" up -d
state="$(docker inspect -f '{{.State.Status}}' "${project}-fault-target-1")"
exit_code="$(docker inspect -f '{{.State.ExitCode}}' "${project}-fault-target-1")"
[[ "$state" == exited && "$exit_code" == 17 ]]
docker compose -p "$project" -f "$tmp/startup.yml" down --remove-orphans
assert_volume_sentinel "$startup_volume"
echo "Real Docker daemon startup-failure volume-retention scenario passed."

# Scenario 2: service remains running but becomes unhealthy. Again, teardown
# without -v must preserve the named volume and its contents.
health_volume="${project}-health-data"
volumes+=("$health_volume")
write_compose "$tmp/health.yml" "$health_volume" "sh -c 'echo s5m-volume-must-survive >/persistent/sentinel; sleep 300'" "healthcheck:
      test: [\"CMD-SHELL\", \"exit 1\"]
      interval: 1s
      timeout: 1s
      retries: 2"
docker compose -p "$project" -f "$tmp/health.yml" up -d
deadline=$((SECONDS + 30))
health=""
while (( SECONDS < deadline )); do
  health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "${project}-fault-target-1")"
  [[ "$health" == unhealthy ]] && break
  sleep 1
done
[[ "$health" == unhealthy ]] || { echo "healthcheck did not reach unhealthy (got: $health)" >&2; exit 1; }
docker compose -p "$project" -f "$tmp/health.yml" down --remove-orphans
assert_volume_sentinel "$health_volume"
echo "Real Docker daemon unhealthy-service volume-retention scenario passed."

echo "Compose real Docker daemon failure-injection tests passed."
