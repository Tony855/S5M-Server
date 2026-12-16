#!/usr/bin/env bash
set -euo pipefail
ROOT="$(git rev-parse --show-toplevel)"
DEPLOY="$ROOT/scripts/deploy-agent.sh"
tmp="$(mktemp)"
ingress_tmp="$(mktemp -d)"
trap 'rm -f "$tmp"; rm -rf "$ingress_tmp"' EXIT
awk '
  /^stop_existing_container_checked\(\)/ { copy=1 }
  /^if docker container inspect "\$CONTAINER_NAME"/ { copy=0 }
  copy { print }
' "$DEPLOY" >"$tmp"
# shellcheck disable=SC1090
CONTAINER_NAME=s5m-agent
export DATA_DIR="$ingress_tmp/data"
log() { :; }
source "$tmp"
trap - EXIT
trap 'rm -f "$tmp"; rm -rf "$ingress_tmp"' EXIT
assert_eq() {
  [[ "$1" == "$2" ]] || { printf 'expected %s, got %s: %s\n' "$2" "$1" "$3" >&2; exit 1; }
}
test_successful_restore() (
  CONTAINER_NAME=s5m-agent BACKUP_NAME=s5m-agent.rollback.test
  HAD_OLD=1 NEW_STARTED=1 NEW_PRESENT=1 BACKUP_PRESENT=1 OLD_RUNNING=0
  DATA_RESET=1 HAD_DATA=1
  BACKUP_DATA_DIR="$ingress_tmp/data.rollback.test"
  mkdir -p "$BACKUP_DATA_DIR" "$DATA_DIR"
  printf '%s\n' 'previous-agent-config' >"$BACKUP_DATA_DIR/config.yaml"
  printf '%s\n' 'candidate-agent-config' >"$DATA_DIR/config.yaml"
  docker() {
    case "$1" in
      container)
        [[ "$2" == inspect ]] || return 90
        if [[ "$3" == "$CONTAINER_NAME" ]]; then [[ "$NEW_PRESENT" == 1 ]]
        elif [[ "$3" == "$BACKUP_NAME" ]]; then [[ "$BACKUP_PRESENT" == 1 ]]
        else return 91; fi ;;
      rm) [[ "$2" == -f && "$3" == "$CONTAINER_NAME" ]] || return 92; NEW_PRESENT=0 ;;
      rename) [[ "$2" == "$BACKUP_NAME" && "$3" == "$CONTAINER_NAME" ]] || return 93; BACKUP_PRESENT=0 ;;
      start) [[ "$2" == "$CONTAINER_NAME" ]] || return 94; OLD_RUNNING=1 ;;
      *) return 95 ;;
    esac
  }
  restore_previous
  assert_eq "$NEW_PRESENT" 0 "failed new container removed"
  assert_eq "$BACKUP_PRESENT" 0 "old backup renamed back"
  assert_eq "$OLD_RUNNING" 1 "old container restarted"
  assert_eq "$HAD_OLD" 0 "rollback state cleared"
  grep -Fxq 'previous-agent-config' "$DATA_DIR/config.yaml"
  assert_eq "$DATA_RESET" 0 "data rollback state cleared"
  [[ ! -e "$BACKUP_DATA_DIR" ]] || { echo "data backup should have been restored" >&2; exit 1; }
)
test_failed_new_container_removal_preserves_backup() (
  CONTAINER_NAME=s5m-agent BACKUP_NAME=s5m-agent.rollback.test
  HAD_OLD=1 NEW_STARTED=1 NEW_PRESENT=1 BACKUP_PRESENT=1 OLD_RUNNING=0
  docker() {
    case "$1" in
      container) [[ "$2" == inspect ]] || return 90; return 0 ;;
      rm) return 1 ;;
      rename|start) echo "must not rename or start old container while new container remains" >&2; return 91 ;;
      *) return 92 ;;
    esac
  }
  if restore_previous; then echo "expected rollback failure" >&2; exit 1; fi
  assert_eq "$BACKUP_PRESENT" 1 "old backup remains available"
  assert_eq "$OLD_RUNNING" 0 "must not start possibly wrong container"
)
bash -n "$DEPLOY"
test_successful_restore
test_failed_new_container_removal_preserves_backup

test_per_client_ingress_provisioning_is_fail_closed() (
  ENABLE_PER_CLIENT_INGRESS=0
  provision_per_client_ingress "$ingress_tmp/missing-helper" "$ingress_tmp/missing-network" "$ingress_tmp/missing-firewall"

  ENABLE_PER_CLIENT_INGRESS=1
  if provision_per_client_ingress "$ingress_tmp/missing-helper" "$ingress_tmp/missing-network" "$ingress_tmp/missing-firewall"; then
    echo "enabled per-client ingress unexpectedly accepted missing host controller/config" >&2
    exit 1
  fi

  cat >"$ingress_tmp/helper" <<'HELPER'
#!/usr/bin/env bash
printf '%s\n' "$*" >"$INGRESS_HELPER_LOG"
exit "${INGRESS_HELPER_EXIT:-0}"
HELPER
  chmod +x "$ingress_tmp/helper"
  : >"$ingress_tmp/network.json"
  : >"$ingress_tmp/firewall.json"
  export INGRESS_HELPER_LOG="$ingress_tmp/helper.log"
  export INGRESS_HELPER_EXIT=0
  provision_per_client_ingress "$ingress_tmp/helper" "$ingress_tmp/network.json" "$ingress_tmp/firewall.json" "s5m-agent.rollback.test"
  grep -Fxq "provision --config $ingress_tmp/network.json --firewall-config $ingress_tmp/firewall.json --previous-container s5m-agent.rollback.test" "$INGRESS_HELPER_LOG"
  export INGRESS_HELPER_EXIT=1
  if provision_per_client_ingress "$ingress_tmp/helper" "$ingress_tmp/network.json" "$ingress_tmp/firewall.json"; then
    echo "enabled per-client ingress unexpectedly accepted a failed routed network provision" >&2
    exit 1
  fi
)

test_stop_failure_keeps_old_service_available() (
  MOCK_STATE=running
  start_calls=0
  docker() {
    case "$1" in
      stop) return 1 ;;
      inspect) printf '%s\n' "$MOCK_STATE" ;;
      start) start_calls=$((start_calls + 1)); MOCK_STATE=running ;;
      *) return 90 ;;
    esac
  }
  if stop_existing_container_checked s5m-agent; then
    echo "stop helper unexpectedly accepted a running container" >&2
    exit 1
  fi
  assert_eq "$MOCK_STATE" running "old service remains running after failed stop"
  assert_eq "$start_calls" 1 "helper attempts to restore old service"
)

test_stop_error_with_confirmed_exit_is_safe() (
  MOCK_STATE=exited
  docker() {
    case "$1" in
      stop) return 1 ;;
      inspect) printf '%s\n' "$MOCK_STATE" ;;
      *) return 90 ;;
    esac
  }
  stop_existing_container_checked s5m-agent
)

test_successful_stop_is_verified() (
  MOCK_STATE=running
  docker() {
    case "$1" in
      stop) MOCK_STATE=exited ;;
      inspect) printf '%s\n' "$MOCK_STATE" ;;
      *) return 90 ;;
    esac
  }
  stop_existing_container_checked s5m-agent
)

bash -n "$DEPLOY"
test_stop_failure_keeps_old_service_available
test_stop_error_with_confirmed_exit_is_safe
test_successful_stop_is_verified
test_per_client_ingress_provisioning_is_fail_closed

# The explicit ingress lifecycle must finish before the old rollback container
# is deleted or the deployment is marked successful.
provision_call_line="$(grep -n '^if ! provision_per_client_ingress "" "" "" "$previous_container"; then' "$DEPLOY" | cut -d: -f1)"
deploy_ok_line="$(grep -n '^DEPLOY_OK=1$' "$DEPLOY" | cut -d: -f1)"
backup_delete_line="$(grep -n 'if docker rm "$BACKUP_NAME"' "$DEPLOY" | cut -d: -f1)"
rollback_restore_line="$(grep -n 'if restore_previous; then' "$DEPLOY" | head -n1 | cut -d: -f1)"
rollback_apply_line="$(grep -n 'controller.py apply' "$DEPLOY" | head -n1 | cut -d: -f1)"
rollback_reprovision_line="$(grep -n 'network-lifecycle.py provision' "$DEPLOY" | head -n1 | cut -d: -f1)"
[[ -n "$provision_call_line" && -n "$deploy_ok_line" && -n "$backup_delete_line" && -n "$rollback_restore_line" && -n "$rollback_apply_line" && -n "$rollback_reprovision_line" ]]
(( provision_call_line < deploy_ok_line && provision_call_line < backup_delete_line && rollback_restore_line < rollback_apply_line && rollback_apply_line < rollback_reprovision_line )) || {
  echo "per-client ingress provisioning must precede deploy commit and old-container deletion" >&2
  exit 1
}

# DNS_PORT used to publish host:port -> container:6053, but SmartDNS only
# binds container loopback. Reject the misleading mapping until a dedicated
# source-preserving LAN ingress has passed network acceptance.
grep -Fq 'if (( DNS_PORT > 0 )); then' "$DEPLOY"
grep -Fq 'DNS_PORT 暂不可用：当前 SmartDNS 仅监听容器回环地址' "$DEPLOY"


# Business readiness must not confuse Docker healthy with proxy/DNS readiness.
test_mmdb_readiness_failure_blocks_api_and_dns_probes() (
  CONTAINER_NAME=s5m-agent
  api_calls=0
  docker() {
    case "$3" in
      sh) return 1 ;;
      wget) api_calls=$((api_calls + 1)); return 91 ;;
      *) return 92 ;;
    esac
  }
  if agent_business_readiness; then
    echo "Agent unexpectedly passed readiness with failed MMDB attestation" >&2
    exit 1
  else
    assert_eq "$?" 1 "failed MMDB attestation blocks production readiness"
  fi
  assert_eq "$api_calls" 0 "Agent API is not queried after MMDB readiness fails"
)

test_mmdb_readiness_invokes_container_integrity_contract() (
  CONTAINER_NAME=s5m-agent
  command_seen=0
  docker() {
    [[ "$1" == exec && "$2" == "$CONTAINER_NAME" && "$3" == sh && "$4" == -ec ]] || return 90
    [[ "$5" == *"state=ready"* && "$5" == *"sha256sum"* && "$5" == *"mmdb-bootstrap.status"* ]] || return 91
    command_seen=1
  }
  agent_mmdb_readiness
  assert_eq "$command_seen" 1 "deployment independently verifies MMDB status and file digest"
)

test_unbound_first_install_enters_registration_mode_automatically() (
  IMAGE=ghcr.io/tony855/s5m-master-agent-smartdns:latest
  CONTAINER_NAME=s5m-agent
  agent_mmdb_readiness() { return 0; }
  HAD_OLD=0
  DATA_RESET=0
  REGISTRATION_PENDING=0
  agent_business_readiness() { return 2; }
  deployment_failed() { echo "first-install registration must not roll back: $*" >&2; exit 1; }
  handle_agent_business_readiness
  assert_eq "$REGISTRATION_PENDING" 1 "fresh unbound install enters registration mode by default"
)

test_unbound_healthcheck_keeps_container_without_ready_status() (
  CONTAINER_NAME=s5m-agent
  agent_mmdb_readiness() { return 0; }
  HAD_OLD=0
  DATA_RESET=0
  docker() {
    [[ "$1" == inspect && "$2" == -f ]] || return 90
    if [[ "$3" == '{{.State.Status}}' ]]; then
      printf 'running\n'
    else
      printf 'unhealthy\n'
    fi
  }
  agent_business_readiness() { return 2; }
  deployment_failed() { echo "unbound first install must not roll back: $*" >&2; exit 1; }
  wait_for_agent_container_startup
  assert_eq "$?" 0 "unbound first install remains running while Docker reports unhealthy"
)

test_unbound_upgrade_healthcheck_rolls_back_without_data_reset() (
  CONTAINER_NAME=s5m-agent
  agent_mmdb_readiness() { return 0; }
  HAD_OLD=1
  DATA_RESET=0
  failure_message=""
  docker() {
    [[ "$1" == inspect && "$2" == -f ]] || return 90
    if [[ "$3" == '{{.State.Status}}' ]]; then printf 'running\n'; else printf 'unhealthy\n'; fi
  }
  agent_business_readiness() { return 2; }
  deployment_failed() { failure_message="$1"; }
  if wait_for_agent_container_startup; then
    echo "unexpected unbound upgrade was kept without a data reset" >&2
    exit 1
  fi
  [[ "$failure_message" == *"业务健康检查失败"* ]] || {
    echo "unbound upgrade did not enter rollback path: $failure_message" >&2
    exit 1
  }
)

test_unbound_upgrade_restores_previous_container() (
  IMAGE=ghcr.io/tony855/s5m-master-agent-smartdns:latest
  CONTAINER_NAME=s5m-agent
  agent_mmdb_readiness() { return 0; }
  HAD_OLD=1
  DATA_RESET=0
  REGISTRATION_PENDING=0
  failure_message=""
  agent_business_readiness() { return 2; }
  deployment_failed() { failure_message="$1"; }
  if handle_agent_business_readiness; then
    echo "unbound upgrade unexpectedly kept the candidate container" >&2
    exit 1
  fi
  [[ "$failure_message" == *"保护原有绑定服务"* ]] || {
    echo "unbound upgrade did not request rollback: $failure_message" >&2
    exit 1
  }
  assert_eq "$REGISTRATION_PENDING" 0 "upgrade never enters first-install registration mode"
)

test_clean_reinstall_unbound_keeps_registration_mode() (
  IMAGE=ghcr.io/tony855/s5m-master-agent-smartdns:latest
  CONTAINER_NAME=s5m-agent
  agent_mmdb_readiness() { return 0; }
  HAD_OLD=1
  DATA_RESET=1
  REGISTRATION_PENDING=0
  agent_business_readiness() { return 2; }
  deployment_failed() { echo "intentional clean reinstall must keep registration: $*" >&2; exit 1; }
  handle_agent_business_readiness
  assert_eq "$REGISTRATION_PENDING" 1 "clean reinstall enters registration mode after intentional data reset"
)

test_bound_route_failure_is_hard_failure() (
  IMAGE=ghcr.io/tony855/s5m-master-agent-smartdns:latest
  CONTAINER_NAME=s5m-agent
  agent_mmdb_readiness() { return 0; }
  docker() {
    case "$3" in
      wget) printf '%s\n' '{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true}' ;;
      /app/s5m-agent) return 2 ;;
      /healthcheck.sh) echo "DNS healthcheck must not run after route failure" >&2; return 91 ;;
      *) return 92 ;;
    esac
  }
  if agent_business_readiness; then
    echo "bound Agent without a usable route unexpectedly passed" >&2
    exit 1
  else
    assert_eq "$?" 3 "bound route failure is a degraded readiness state"
  fi
)

test_bound_agent_requires_full_dns_healthcheck() (
  IMAGE=ghcr.io/tony855/s5m-master-agent-smartdns:latest
  CONTAINER_NAME=s5m-agent
  agent_mmdb_readiness() { return 0; }
  healthcheck_log="$ingress_tmp/bound-dns-healthcheck.log"
  : >"$healthcheck_log"
  docker() {
    case "$3" in
      wget) printf '%s\n' '{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true}' ;;
      /app/s5m-agent) return 0 ;;
      /healthcheck.sh) printf '%s\n' called >>"$healthcheck_log"; echo "SmartDNS healthcheck failed: primary UDP A command failed: timeout"; return 1 ;;
      *) return 92 ;;
    esac
  }
  if agent_business_readiness; then
    echo "failed DNS healthcheck unexpectedly passed" >&2
    exit 1
  else
    assert_eq "$?" 3 "DNS healthcheck failure is a degraded readiness state"
  fi
  assert_eq "$(wc -l <"$healthcheck_log")" 1 "full DNS healthcheck was executed"
)

test_bound_readiness_degradation_keeps_candidate() (
  CONTAINER_NAME=s5m-agent
  HAD_OLD=1
  DATA_RESET=0
  REGISTRATION_PENDING=0
  DEPLOYMENT_READINESS_DEGRADED=0
  agent_business_readiness() { return 3; }
  deployment_failed() { echo "readiness degradation must not roll back: $*" >&2; exit 1; }
  handle_agent_business_readiness
  assert_eq "$DEPLOYMENT_READINESS_DEGRADED" 1 "bound proxy/DNS readiness degradation is retained"
  assert_eq "$REGISTRATION_PENDING" 0 "bound degradation is not first-install registration"
)

test_bound_agent_passes_only_after_dns_healthcheck() (
  IMAGE=ghcr.io/tony855/s5m-master-agent-smartdns:latest
  CONTAINER_NAME=s5m-agent
  agent_mmdb_readiness() { return 0; }
  healthcheck_log="$ingress_tmp/bound-dns-healthcheck-success.log"
  : >"$healthcheck_log"
  docker() {
    case "$3" in
      wget) printf '%s\n' '{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true}' ;;
      /app/s5m-agent) return 0 ;;
      /healthcheck.sh) printf '%s\n' called >>"$healthcheck_log"; return 0 ;;
      *) return 92 ;;
    esac
  }
  agent_business_readiness
  assert_eq "$(wc -l <"$healthcheck_log")" 1 "full DNS healthcheck passed before readiness"
)

test_explicit_smartdns_disable_uses_mihomo_healthcheck() (
  IMAGE=ghcr.io/tony855/s5m-master-agent-smartdns:latest
  CONTAINER_NAME=s5m-agent
  agent_mmdb_readiness() { return 0; }
  route_calls=0
  docker() {
    case "$3" in
      wget) printf '%s\n' '{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true}' ;;
      test) return 0 ;;
      /healthcheck.sh) return 0 ;;
      /app/s5m-agent) route_calls=$((route_calls + 1)); return 91 ;;
      *) return 92 ;;
    esac
  }
  agent_business_readiness
  assert_eq "$route_calls" 0 "explicit SmartDNS disable skips SmartDNS route guard"
)

test_no_smartdns_first_install_enters_registration_mode() (
  IMAGE=ghcr.io/tony855/s5m-master-agent-no-smartdns:latest
  CONTAINER_NAME=s5m-agent
  agent_mmdb_readiness() { return 0; }
  docker() {
    case "$3" in
      wget) printf '%s\n' '{"config_exists":false,"config_readable":true,"config_valid":true,"has_token":false}' ;;
      /healthcheck.sh) echo "unbound no-SmartDNS image must not claim readiness" >&2; return 91 ;;
      *) return 92 ;;
    esac
  }
  if agent_business_readiness; then
    echo "unbound no-SmartDNS image unexpectedly passed readiness" >&2
    exit 1
  else
    assert_eq "$?" 2 "unbound no-SmartDNS image enters registration-pending state"
  fi
)

test_no_smartdns_variant_uses_its_image_healthcheck() (
  IMAGE=ghcr.io/tony855/s5m-master-agent-no-smartdns:latest
  CONTAINER_NAME=s5m-agent
  agent_mmdb_readiness() { return 0; }
  docker() {
    case "$3" in
      wget) printf '%s\n' '{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true,"connected":true}' ;;
      /healthcheck.sh) return 0 ;;
      *) return 92 ;;
    esac
  }
  agent_business_readiness
)

test_mmdb_readiness_failure_blocks_api_and_dns_probes
test_mmdb_readiness_invokes_container_integrity_contract
test_unbound_first_install_enters_registration_mode_automatically
test_unbound_healthcheck_keeps_container_without_ready_status
test_clean_reinstall_unbound_keeps_registration_mode
test_unbound_upgrade_restores_previous_container
test_bound_route_failure_is_hard_failure
test_bound_agent_requires_full_dns_healthcheck
test_bound_readiness_degradation_keeps_candidate
test_bound_agent_passes_only_after_dns_healthcheck
test_no_smartdns_first_install_enters_registration_mode
test_no_smartdns_variant_uses_its_image_healthcheck

grep -Fq 'WEB_BIND_IP="0.0.0.0"' "$DEPLOY"
grep -Fq 'WEB_PORT 必须大于 0' "$DEPLOY"
! grep -Fq 'ALLOW_DEGRADED_BOOTSTRAP' "$DEPLOY"
grep -Fq '等待绑定主控' "$DEPLOY"
grep -Fq 'Agent 注册模式运行中' "$DEPLOY"

HEALTHCHECK="$ROOT/s5m-agent/healthcheck.sh"
SMARTDNS_HEALTHCHECK="$ROOT/s5m-agent/smartdns/healthcheck.sh"
SMARTDNS_DOCKERFILE="$ROOT/s5m-agent/Dockerfile.smartdns"
grep -Fq 'COPY s5m-agent/smartdns/healthcheck.sh /healthcheck.sh' "$SMARTDNS_DOCKERFILE"
grep -Fq '/app/s5m-agent --validate-smartdns-upstream-for-deployment' "$HEALTHCHECK"
grep -Fq 'Registration pending: Agent is not bound' "$SMARTDNS_HEALTHCHECK"
grep -Fq 'exit 1' "$SMARTDNS_HEALTHCHECK"
smartdns_registration_line="$(grep -n 'Registration pending: Agent is not bound' "$SMARTDNS_HEALTHCHECK" | cut -d: -f1)"
smartdns_disabled_line="$(grep -nF 'if [ -f "$SMARTDNS_DISABLED_PATH" ]' "$SMARTDNS_HEALTHCHECK" | cut -d: -f1)"
smartdns_mihomo_line="$(grep -nF 'pidof mihomo' "$SMARTDNS_HEALTHCHECK" | cut -d: -f1)"
[[ -n "$smartdns_registration_line" && -n "$smartdns_disabled_line" && -n "$smartdns_mihomo_line" ]]
(( smartdns_registration_line < smartdns_disabled_line && smartdns_registration_line < smartdns_mihomo_line )) || {
  echo "SmartDNS registration gate must precede disabled-mode and Mihomo readiness checks" >&2
  exit 1
}
NO_SMARTDNS_HEALTHCHECK="$ROOT/s5m-agent/healthcheck-no-smartdns.sh"
NO_SMARTDNS_DOCKERFILE="$ROOT/s5m-agent/Dockerfile"
grep -Fq 'COPY s5m-agent/healthcheck-no-smartdns.sh /healthcheck.sh' "$NO_SMARTDNS_DOCKERFILE"
grep -Fq 'Registration pending: Agent is not bound' "$NO_SMARTDNS_HEALTHCHECK"
grep -Fq 'exit 1' "$NO_SMARTDNS_HEALTHCHECK"
no_smartdns_registration_line="$(grep -n 'Registration pending: Agent is not bound' "$NO_SMARTDNS_HEALTHCHECK" | cut -d: -f1)"
no_smartdns_config_line="$(grep -nF '[ -s "$CONFIG_FILE" ]' "$NO_SMARTDNS_HEALTHCHECK" | cut -d: -f1)"
no_smartdns_mihomo_line="$(grep -nF 'pidof mihomo' "$NO_SMARTDNS_HEALTHCHECK" | cut -d: -f1)"
[[ -n "$no_smartdns_registration_line" && -n "$no_smartdns_config_line" && -n "$no_smartdns_mihomo_line" ]]
(( no_smartdns_registration_line < no_smartdns_config_line && no_smartdns_registration_line < no_smartdns_mihomo_line )) || {
  echo "no-SmartDNS registration gate must run before config and Mihomo readiness checks" >&2
  exit 1
}
ROUTEROS_HEALTHCHECK="$ROOT/s5m-agent/healthcheck-routeros.sh"
ROUTEROS_DOCKERFILE="$ROOT/s5m-agent/Dockerfile.routeros"
grep -Fq 'COPY s5m-agent/healthcheck-routeros.sh /healthcheck.sh' "$ROUTEROS_DOCKERFILE"
grep -Fq 'Registration pending: Agent is not bound' "$ROUTEROS_HEALTHCHECK"
grep -Fq 'exit 1' "$ROUTEROS_HEALTHCHECK"
routeros_registration_line="$(grep -n 'Registration pending: Agent is not bound' "$ROUTEROS_HEALTHCHECK" | cut -d: -f1)"
routeros_mihomo_line="$(grep -nF 'pidof mihomo' "$ROUTEROS_HEALTHCHECK" | cut -d: -f1)"
[[ -n "$routeros_registration_line" && -n "$routeros_mihomo_line" ]]
(( routeros_registration_line < routeros_mihomo_line )) || {
  echo "RouterOS registration gate must run before Mihomo readiness checks" >&2
  exit 1
}
unbound_health_block="$(sed -n '/Registration pending: Agent is not bound/,/fi/p' "$HEALTHCHECK")"
grep -Fq 'exit 1' <<<"$unbound_health_block"
! grep -Fq 'exit 0' <<<"$unbound_health_block"
registration_line="$(grep -n 'Registration pending: Agent is not bound' "$HEALTHCHECK" | cut -d: -f1)"
disabled_line="$(grep -nF 'if [ -f "$SMARTDNS_DISABLED_PATH" ]' "$HEALTHCHECK" | head -n1 | cut -d: -f1)"
mihomo_line="$(grep -nF 'pidof mihomo' "$HEALTHCHECK" | head -n1 | cut -d: -f1)"
[[ -n "$registration_line" && -n "$disabled_line" && -n "$mihomo_line" ]]
(( registration_line < disabled_line && registration_line < mihomo_line )) || {
  echo "unbound registration gate must run before SmartDNS-disabled and Mihomo readiness branches" >&2
  exit 1
}
route_guard_line="$(grep -n '/app/s5m-agent --validate-smartdns-upstream-for-deployment' "$HEALTHCHECK" | cut -d: -f1)"
dns_probe_line="$(grep -n 'pidof smartdns' "$HEALTHCHECK" | tail -n1 | cut -d: -f1)"
[[ -n "$registration_line" && -n "$route_guard_line" && -n "$dns_probe_line" ]]
(( registration_line < route_guard_line && route_guard_line < dns_probe_line )) || {
  echo "healthcheck must skip route/DNS readiness while unbound, then validate proxy route before DNS probes" >&2
  exit 1
}

REGISTRATION_PAGE="$ROOT/s5m-agent/index.html"
grep -Fq '等待绑定主控' "$REGISTRATION_PAGE"
grep -Fq "btn.innerText = data.has_token ? '重新绑定主控' : '绑定主控';" "$REGISTRATION_PAGE"
grep -Fq "btn.innerText = '绑定主控';" "$REGISTRATION_PAGE"
grep -Fq "正在绑定主控…" "$REGISTRATION_PAGE"


# Every image variant requires the machine-readable MMDB attestation and rechecks the file hash.
for healthcheck in "$ROOT/s5m-agent/healthcheck.sh" "$ROOT/s5m-agent/healthcheck-no-smartdns.sh" "$ROOT/s5m-agent/healthcheck-routeros.sh"; do
  grep -Fq 'state=ready' "$healthcheck"
  grep -Fq 'sha256sum "$database"' "$healthcheck"
done
grep -Fq 'write_status stale' "$ROOT/s5m-agent/cont-init.d/18-mmdb-bootstrap"
grep -Fq 'write_status corrupt' "$ROOT/s5m-agent/cont-init.d/18-mmdb-bootstrap"
grep -Fq 'write_status ready' "$ROOT/s5m-agent/cont-init.d/18-mmdb-bootstrap"
grep -Fq 'agent_mmdb_readiness || return 1' "$DEPLOY"

# The final readiness result is authoritative and clears transient failures
# observed during container startup.
readiness_handler="$(sed -n '/^handle_agent_business_readiness()/,/^}/p' "$DEPLOY")"
grep -Fq 'DEPLOYMENT_READINESS_DEGRADED=0' <<<"$readiness_handler"
grep -Fq 'DEPLOYMENT_DEGRADED_REASON=""' <<<"$readiness_handler"

# A bound Agent whose proxy/DNS readiness is degraded must report a non-zero
# deployment result only after rollback is disarmed; it must not be mistaken
# for first-install registration or trigger the EXIT rollback trap.
rollback_disarm_line="$(grep -nF 'ROLLBACK_ARMED=0' "$DEPLOY" | tail -n1 | cut -d: -f1)"
degraded_status_line="$(grep -nF 'elif (( DEPLOYMENT_READINESS_DEGRADED )); then' "$DEPLOY" | tail -n1 | cut -d: -f1)"
degraded_exit_line="$(grep -nF 'exit 2' "$DEPLOY" | tail -n1 | cut -d: -f1)"
[[ -n "$rollback_disarm_line" && -n "$degraded_status_line" && -n "$degraded_exit_line" ]]
(( rollback_disarm_line < degraded_status_line && degraded_status_line < degraded_exit_line )) || {
  echo "degraded readiness must return non-zero only after rollback is disarmed" >&2
  exit 1
}

echo "Agent deployment stop/rollback and DNS ingress guard tests passed"
 
# Clean-install data must be replaced only after the old container handoff,
# and its rollback copy must survive until the candidate is accepted.
data_move_line="$(grep -nF 'mv -- "$DATA_DIR" "$BACKUP_DATA_DIR"' "$DEPLOY" | cut -d: -f1)"
data_create_line="$(grep -nF 'install -d -m 0700 "$DATA_DIR" || { log "无法创建全新的 Agent 数据目录。"; return 1; }' "$DEPLOY" | cut -d: -f1)"
old_container_handoff_line="$(grep -nF 'docker rename "$CONTAINER_NAME" "$BACKUP_NAME"' "$DEPLOY" | cut -d: -f1)"
data_prepare_call_line="$(grep -nF 'prepare_agent_data_dir || deployment_failed' "$DEPLOY" | cut -d: -f1)"
candidate_run_line="$(grep -nF 'if ! docker "${args[@]}"; then' "$DEPLOY" | cut -d: -f1)"
data_backup_cleanup_line="$(grep -nF 'if rm -rf -- "$BACKUP_DATA_DIR"; then' "$DEPLOY" | cut -d: -f1)"
[[ -n "$data_move_line" && -n "$data_create_line" && -n "$old_container_handoff_line" && -n "$data_prepare_call_line" && -n "$candidate_run_line" && -n "$data_backup_cleanup_line" ]]
(( data_move_line < data_create_line && old_container_handoff_line < data_prepare_call_line && data_prepare_call_line < candidate_run_line && candidate_run_line < data_backup_cleanup_line )) || {
  echo "Agent data reset/cleanup ordering is unsafe" >&2
  exit 1
}
