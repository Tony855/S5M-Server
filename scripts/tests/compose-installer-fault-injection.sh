#!/usr/bin/env bash
set -Eeuo pipefail

if [[ "$EUID" -ne 0 ]]; then
  command -v sudo >/dev/null 2>&1 || { echo "root or sudo is required" >&2; exit 1; }
  exec sudo --preserve-env=PATH bash "$0" --as-root
fi

ROOT="$(cd -- "$(dirname -- "$0")/../.." && pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fixture="$tmp/source"
bin="$tmp/bin"
mkdir -p "$fixture/scripts/lib" "$fixture/server" "$bin"
cp "$ROOT/scripts/install-server-compose.sh" "$fixture/scripts/"
cp "$ROOT/scripts/lib/config-env-transaction.sh" "$ROOT/scripts/lib/deployment-mode.sh" "$ROOT/scripts/lib/ensure-server-secrets.py" "$fixture/scripts/lib/"
cp "$ROOT/server/docker-compose.yml" "$fixture/server/"
cp "$ROOT/server/.env.example" "$tmp/config.env"

# Keep external TLS/readiness dependencies deterministic while exercising the
# real installer, secret helper, config transaction, mode writer and Docker CLI.
cat >"$fixture/scripts/lib/configure-server-domain.sh" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
exit 0
SH
cat >"$fixture/scripts/lib/check-server-readiness.sh" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ "${READINESS_FAIL:-0}" != 1 ]]
SH
cat >"$bin/docker" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
printf '%s\n' "$*" >>"$DOCKER_LOG"
if [[ "$*" == "compose version" || "$1" == "info" ]]; then exit 0; fi
case " $* " in
  *" config --quiet "*) exit 0 ;;
  *" pull "*) [[ "${DOCKER_FAIL:-}" != pull ]] || exit 41 ;;
  *" up "*) [[ "${DOCKER_FAIL:-}" != up ]] || exit 42 ;;
  *" logs "*) exit 0 ;;
  *" ps "*) exit 0 ;;
esac
exit 0
SH
cat >"$bin/curl" <<'SH'
#!/usr/bin/env bash
[[ "${HEALTH_FAIL:-0}" != 1 ]] || exit 7
printf '{"status":"ok","database":"ok"}\n'
SH
cat >"$bin/sleep" <<'SH'
#!/usr/bin/env bash
exit 0
SH
chmod +x "$bin/"*

run_case() {
  local name="$1" docker_fail="$2" health_fail="$3" readiness_fail="$4" image="$5"
  local case_dir="$tmp/$name"
  mkdir -p "$case_dir"
  cp "$tmp/config.env" "$case_dir/config.env"
  if [[ -n "$image" ]]; then
    sed -i 's|^S5M_SERVER_IMAGE=.*|S5M_SERVER_IMAGE=ghcr.io/tony855/s5m-server:1.2.3|' "$case_dir/config.env"
  fi
  : >"$case_dir/docker.log"
  local status=0
  (
    export PATH="$bin:$PATH"
    export DOCKER_LOG="$case_dir/docker.log"
    export DOCKER_FAIL="$docker_fail"
    export HEALTH_FAIL="$health_fail"
    export READINESS_FAIL="$readiness_fail"
    export S5M_SERVER_ENV_FILE="$case_dir/config.env"
    export S5M_SERVER_MODE_DIR="$case_dir/state"
    export S5M_SERVER_MODE_FILE="$case_dir/state/deployment-mode"
    export S5M_SERVER_COMPOSE_PROJECT_NAME="fault-$name"
    bash "$fixture/scripts/install-server-compose.sh"
  ) >"$case_dir/stdout.log" 2>&1 || status=$?

  case "$name" in
    pull-failure)
      [[ "$status" -ne 0 ]]
      grep -Fq 'pull s5m-server' "$case_dir/docker.log"
      ! grep -Eq ' up ' "$case_dir/docker.log"
      grep -Fq 'Server 镜像拉取失败' "$case_dir/stdout.log"
      ;;
    startup-failure)
      [[ "$status" -ne 0 ]]
      grep -Fq 'up -d --no-build' "$case_dir/docker.log"
      grep -Fq 'logs --tail=100 s5m-server postgres' "$case_dir/docker.log"
      grep -Fq '未删除任何卷或执行破坏性清理' "$case_dir/stdout.log"
      ;;
    health-failure)
      [[ "$status" -ne 0 ]]
      grep -Fq 'up -d --build' "$case_dir/docker.log"
      grep -Fq ' ps' "$case_dir/docker.log"
      grep -Fq 'logs --tail=100 s5m-server postgres' "$case_dir/docker.log"
      grep -Fq '现有数据卷保持不变' "$case_dir/stdout.log"
      ;;
    readiness-failure)
      [[ "$status" -ne 0 ]]
      grep -Fq 'up -d --build' "$case_dir/docker.log"
      grep -Fq '前端/后端安装验收失败' "$case_dir/stdout.log"
      ;;
  esac
  [[ "$(cat "$case_dir/state/deployment-mode")" == docker ]]
  echo "Compose $name fault-injection scenario passed."
}

run_case pull-failure pull 0 0 1
run_case startup-failure up 0 0 1
run_case health-failure "" 1 0 ""
run_case readiness-failure "" 0 1 ""

echo "Compose installer Docker-command fault-injection tests passed."
