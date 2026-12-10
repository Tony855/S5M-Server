#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEPLOY_SCRIPT="$ROOT/scripts/deploy-s5m-agent.sh"
TMP="$(mktemp -d)"
trap 'sudo rm -rf "$TMP"' EXIT

mkdir -p "$TMP/bin"
: > "$TMP/docker.log"
cat > "$TMP/bin/docker" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$DOCKER_CALL_LOG"
cmd="$1"; shift || true
get_status() {
  awk -F'|' -v n="$1" '$1 == n { print $2; found=1 } END { if (!found) exit 1 }' "$STATE_FILE"
}
write_state() {
  local name="$1" status="$2" tmp="${STATE_FILE}.tmp"
  awk -F'|' -v n="$name" '$1 != n { print }' "$STATE_FILE" > "$tmp" || true
  printf '%s|%s\n' "$name" "$status" >> "$tmp"
  mv "$tmp" "$STATE_FILE"
  chmod 666 "$STATE_FILE"
}
delete_state() {
  local name="$1" tmp="${STATE_FILE}.tmp"
  awk -F'|' -v n="$name" '$1 != n { print }' "$STATE_FILE" > "$tmp" || true
  mv "$tmp" "$STATE_FILE"
  chmod 666 "$STATE_FILE"
}
case "$cmd" in
  info) exit 0 ;;
  ps)
    if [[ " $* " == *" -a "* ]]; then cut -d'|' -f1 "$STATE_FILE"; fi
    exit 0
    ;;
  pull)
    [[ "${FAIL_PULL:-false}" != "true" ]] || exit 1
    exit 0
    ;;
  stop)
    status="$(get_status "$1")" || exit 1
    [[ "${FAIL_STOP:-false}" != "true" ]] || exit 1
    write_state "$1" exited
    exit 0
    ;;
  rename)
    [[ "${FAIL_RENAME:-false}" != "true" ]] || exit 1
    status="$(get_status "$1")" || exit 1
    delete_state "$1"
    write_state "$2" "$status"
    exit 0
    ;;
  start)
    write_state "$1" running
    exit 0
    ;;
  run)
    printf '%q\n' "$@" >> "$DOCKER_RUN_ARGS_LOG"
    if [[ -n "${TAMPER_ARCHIVE_TYPE:-}" ]]; then
      archive_path="$(find "$(dirname -- "$TAMPER_DATA_DIR")" -maxdepth 1 -type f -name "$(basename -- "$TAMPER_DATA_DIR").backup.*.tar.gz" -print -quit)"
      [[ -n "$archive_path" ]] || exit 1
      python3 - "$archive_path" "$(basename -- "$TAMPER_DATA_DIR")" "$TAMPER_ARCHIVE_TYPE" "${TAMPER_ESCAPE_TARGET:-}" <<'PY'
import io
import sys
import tarfile

archive_path, root_name, kind, escape_target = sys.argv[1:5]
payload = b"unsafe rollback archive fixture\n"
with tarfile.open(archive_path, "w:gz") as archive:
    root = tarfile.TarInfo(root_name + "/")
    root.type = tarfile.DIRTYPE
    root.mode = 0o700
    archive.addfile(root)
    if kind == "symlink":
        link = tarfile.TarInfo(root_name + "/escape")
        link.type = tarfile.SYMTYPE
        link.linkname = escape_target
        archive.addfile(link)
        marker = tarfile.TarInfo(root_name + "/escape/marker")
        marker.size = len(payload)
        archive.addfile(marker, io.BytesIO(payload))
    elif kind == "hardlink":
        source = tarfile.TarInfo(root_name + "/payload")
        source.size = len(payload)
        archive.addfile(source, io.BytesIO(payload))
        link = tarfile.TarInfo(root_name + "/hardlink")
        link.type = tarfile.LNKTYPE
        link.linkname = "../../outside"
        archive.addfile(link)
    elif kind == "traversal":
        marker = tarfile.TarInfo(root_name + "/../escape")
        marker.size = len(payload)
        archive.addfile(marker, io.BytesIO(payload))
    else:
        raise SystemExit("unknown archive fixture")
PY
    fi
    [[ "${FAIL_RUN:-false}" != "true" ]] || exit 1
    write_state "s5m-agent" running
    echo mock-container-id
    exit 0
    ;;
  inspect)
    name="$1"
    status="$(get_status "$name")" || exit 1
    format=""
    while (($#)); do
      if [[ "$1" == "--format" ]]; then format="$2"; break; fi
      shift
    done
    case "$format" in
      "{{.State.Status}}") printf '%s\n' "$status" ;;
      "{{if .State.Health}}{{.State.Health.Status}}{{else}}n/a{{end}}") printf '%s\n' "${VERIFY_HEALTH:-healthy}" ;;
      "{{range .State.Health.Log}}{{.Output}}{{end}}") printf '%s\n' "${VERIFY_REGISTRATION_PENDING_MESSAGE:-}" ;;
      *) printf '{}\n' ;;
    esac
    exit 0
    ;;
  rm)
    [[ "${FAIL_RM:-false}" != "true" ]] || exit 1
    delete_state "${@: -1}"
    exit 0
    ;;
  image)
    if [[ "${1:-}" == "inspect" ]]; then
      if [[ "${2:-}" == "--format" && "${3:-}" == *"org.opencontainers.image.version"* ]]; then
        printf '%s\n' '1.4.7'
      elif [[ "${2:-}" == "--format" && "${3:-}" == *"org.opencontainers.image.source"* ]]; then
        printf '%s|%s\n' 'https://github.com/Tony855/S5M-Server' '0123456789abcdef0123456789abcdef01234567'
      else
        printf '%s\n' "${MOCK_IMAGE_ID:-sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}"
      fi
    fi
    exit 0
    ;;
  rmi) exit 0 ;;
  logs) exit 0 ;;
  *) exit 0 ;;
esac
MOCK
chmod +x "$TMP/bin/docker"

cat > "$TMP/bin/tar" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${FAIL_TAR_EXTRACT:-false}" == "true" && " $* " == *"-xzf"* ]]; then
  exit 1
fi
exec /usr/bin/tar "$@"
MOCK
chmod +x "$TMP/bin/tar"

cat > "$TMP/agent.conf" <<EOF
DATA_DIR="$TMP/data"
EOF
printf 's5m-agent|running\n' > "$TMP/state"

run_deploy() {
  local config_file="$TMP/agent.conf" arg
  for arg in "$@"; do
    case "$arg" in
      CONFIG_FILE=*) config_file="${arg#CONFIG_FILE=}" ;;
    esac
  done
  sudo chown root:root "$config_file"
  sudo chmod 0600 "$config_file"
  sudo env PATH="$TMP/bin:$PATH" \
    DOCKER_CALL_LOG="$TMP/docker.log" DOCKER_RUN_ARGS_LOG="$TMP/docker-run-args.log" \
    STATE_FILE="$TMP/state" CONFIG_FILE="$config_file" "${@:1}" bash "$DEPLOY_SCRIPT" deploy
}

# Registry failure must leave the old container running and untouched.
: > "$TMP/docker.log"
if run_deploy FAIL_PULL=true; then
  echo "deploy unexpectedly succeeded when image pull failed" >&2
  exit 1
fi
[[ "$(cat "$TMP/state")" == "s5m-agent|running" ]]

# A failed stop must abort before rename/run and must preserve the original
# running container and persistent data.
mkdir -p "$TMP/stop-failure-data"
printf 'preserve-me\n' > "$TMP/stop-failure-data/identity"
cat > "$TMP/stop-failure.conf" <<EOF
DATA_DIR="$TMP/stop-failure-data"
EOF
printf 's5m-agent|running\n' > "$TMP/state"
: > "$TMP/docker.log"
if run_deploy CONFIG_FILE="$TMP/stop-failure.conf" FAIL_STOP=true; then
  echo "deploy unexpectedly proceeded after docker stop failure" >&2
  exit 1
fi
[[ "$(cat "$TMP/state")" == "s5m-agent|running" ]]
[[ "$(cat "$TMP/stop-failure-data/identity")" == "preserve-me" ]]
if grep -Eq '^(rename|run) ' "$TMP/docker.log"; then
  echo "stop failure must abort before rename or new container creation" >&2
  cat "$TMP/docker.log" >&2
  exit 1
fi

# A failed replacement after a full reset must restore both the verified
# data archive and the old container before allowing it to start.
mkdir -p "$TMP/reset-rollback-data"
printf 'restore-this-state\n' > "$TMP/reset-rollback-data/identity"
cat > "$TMP/reset-rollback.conf" <<EOF
DATA_DIR="$TMP/reset-rollback-data"
EOF
printf 's5m-agent|running\n' > "$TMP/state"
: > "$TMP/docker.log"
if run_deploy CONFIG_FILE="$TMP/reset-rollback.conf" FAIL_RUN=true FULL_RESET=true \
  WIPE_DATA=true ALLOW_DATA_WIPE=true CONFIRM_DATA_WIPE="DELETE:$TMP/reset-rollback-data"; then
  echo "full reset unexpectedly succeeded after replacement container failure" >&2
  exit 1
fi
[[ -f "$TMP/reset-rollback-data/identity" ]]
[[ "$(cat "$TMP/reset-rollback-data/identity")" == "restore-this-state" ]]
[[ "$(cat "$TMP/state")" == "s5m-agent|running" ]]
grep -Eq '^rename s5m-agent s5m-agent-rollback-' "$TMP/docker.log"
grep -Eq '^rename s5m-agent-rollback-[^ ]+ s5m-agent$' "$TMP/docker.log"
compgen -G "$TMP/reset-rollback-data.backup.*.tar.gz" >/dev/null || {
  echo "verified pre-reset archive should be retained for manual recovery" >&2
  exit 1
}
backup_file="$(compgen -G "$TMP/reset-rollback-data.backup.*.tar.gz" | head -n1)"
[[ "$(stat -c '%u' "$backup_file")" == "0" ]]
[[ "$(stat -c '%a' "$backup_file")" == "600" ]]

# A candidate that starts but fails health validation must follow the same
# data-first rollback ordering.
mkdir -p "$TMP/health-rollback-data"
printf 'restore-after-health-failure\n' > "$TMP/health-rollback-data/identity"
cat > "$TMP/health-rollback.conf" <<EOF
DATA_DIR="$TMP/health-rollback-data"
EOF
printf 's5m-agent|running\n' > "$TMP/state"
: > "$TMP/docker.log"
if run_deploy CONFIG_FILE="$TMP/health-rollback.conf" VERIFY_HEALTH=unhealthy FULL_RESET=true \
  WIPE_DATA=true ALLOW_DATA_WIPE=true CONFIRM_DATA_WIPE="DELETE:$TMP/health-rollback-data"; then
  echo "full reset unexpectedly succeeded with an unhealthy candidate" >&2
  exit 1
fi
[[ "$(cat "$TMP/health-rollback-data/identity")" == "restore-after-health-failure" ]]
[[ "$(cat "$TMP/state")" == "s5m-agent|running" ]]
grep -Eq '^rename s5m-agent-rollback-[^ ]+ s5m-agent$' "$TMP/docker.log"

# A fresh full reset may legitimately remain unbound. The healthcheck keeps
# Docker unhealthy (DNS is not ready), but the registration endpoint is ready;
# deployment must retain the new container instead of rolling back to old data.
mkdir -p "$TMP/registration-pending-data"
printf 'old-state-archived\n' > "$TMP/registration-pending-data/identity"
cat > "$TMP/registration-pending.conf" <<EOF
DATA_DIR="$TMP/registration-pending-data"
EOF
printf 's5m-agent|running\n' > "$TMP/state"
: > "$TMP/docker.log"
if ! run_deploy CONFIG_FILE="$TMP/registration-pending.conf" VERIFY_HEALTH=unhealthy \
  VERIFY_REGISTRATION_PENDING_MESSAGE='Registration pending: Agent is not bound; registration page remains available but DNS is NOT ready' \
  FULL_RESET=true WIPE_DATA=true ALLOW_DATA_WIPE=true \
  CONFIRM_DATA_WIPE="DELETE:$TMP/registration-pending-data"; then
  echo "fresh unbound Agent must remain deployed in registration-pending mode" >&2
  exit 1
fi
[[ "$(cat "$TMP/state")" == "s5m-agent|running" ]]
grep -Eq '^run ' "$TMP/docker.log"
if grep -Eq '^rename s5m-agent-rollback-[^ ]+ s5m-agent$' "$TMP/docker.log"; then
  echo "registration-pending deployment must not restore the old container" >&2
  exit 1
fi
compgen -G "$TMP/registration-pending-data.backup.*.tar.gz" >/dev/null || {
  echo "pre-reset data archive must remain available after registration-pending deployment" >&2
  exit 1
}

# No-SmartDNS uses a literal backslash-n suffix in its pending health message.
# The deployer must normalize that image-specific output and keep registration available.
mkdir -p "$TMP/no-smartdns-pending-data"
cat > "$TMP/no-smartdns-pending.conf" <<EOF
DATA_DIR="$TMP/no-smartdns-pending-data"
EOF
if ! run_deploy CONFIG_FILE="$TMP/no-smartdns-pending.conf" VERIFY_HEALTH=unhealthy \
  VERIFY_REGISTRATION_PENDING_MESSAGE='Registration pending: Agent is not bound; registration page remains available but DNS is NOT ready\n'; then
  echo "No-SmartDNS registration-pending health output must be accepted" >&2
  exit 1
fi
[[ "$(cat "$TMP/state")" == "s5m-agent|running" ]]

# The current SmartDNS healthcheck wording explicitly identifies the clean,
# unbound first-install state. It must be accepted without weakening the
# exact-message allowlist.
mkdir -p "$TMP/current-registration-pending-data"
cat > "$TMP/current-registration-pending.conf" <<EOF
DATA_DIR="$TMP/current-registration-pending-data"
EOF
printf 's5m-agent|running\n' > "$TMP/state"
: > "$TMP/docker.log"
if ! run_deploy CONFIG_FILE="$TMP/current-registration-pending.conf" VERIFY_HEALTH=unhealthy \
  VERIFY_REGISTRATION_PENDING_MESSAGE='Registration pending: Agent is not bound; DNS is NOT ready until Master configuration arrives'; then
  echo "current clean-unbound healthcheck message must be accepted" >&2
  exit 1
fi
[[ "$(cat "$TMP/state")" == "s5m-agent|running" ]]

# A bound Agent without usable proxy egress is not a first-install registration
# wait. It must fail candidate validation and restore the previous container.
mkdir -p "$TMP/no-egress-data"
cat > "$TMP/no-egress.conf" <<EOF
DATA_DIR="$TMP/no-egress-data"
EOF
printf 's5m-agent|running\n' > "$TMP/state"
: > "$TMP/docker.log"
if run_deploy CONFIG_FILE="$TMP/no-egress.conf" VERIFY_HEALTH=unhealthy \
  VERIFY_REGISTRATION_PENDING_MESSAGE='Registration pending: no usable SmartDNS proxy egress; DNS is NOT ready'; then
  echo "bound Agent without usable proxy egress must not be accepted as registration pending" >&2
  exit 1
fi
grep -Eq '^rename s5m-agent-rollback-[^ ]+ s5m-agent
printf 'must-not-start-with-empty-data\n' > "$TMP/restore-failure-data/identity"
cat > "$TMP/restore-failure.conf" <<EOF
DATA_DIR="$TMP/restore-failure-data"
EOF
printf 's5m-agent|running\n' > "$TMP/state"
: > "$TMP/docker.log"
if run_deploy CONFIG_FILE="$TMP/restore-failure.conf" FAIL_RUN=true FAIL_TAR_EXTRACT=true FULL_RESET=true \
  WIPE_DATA=true ALLOW_DATA_WIPE=true CONFIRM_DATA_WIPE="DELETE:$TMP/restore-failure-data"; then
  echo "deploy unexpectedly succeeded after rollback archive extraction failed" >&2
  exit 1
fi
if grep -Eq '^s5m-agent\|running$' "$TMP/state"; then
  echo "old container must remain stopped when its data restore fails" >&2
  exit 1
fi
grep -Eq '^s5m-agent-rollback-[^|]+\|exited$' "$TMP/state"
[[ ! -e "$TMP/restore-failure-data" ]]
compgen -G "$TMP/restore-failure-data.backup.*.tar.gz" >/dev/null
if grep -Fq 'start s5m-agent' "$TMP/docker.log"; then
  echo "old container was started despite failed data restoration" >&2
  exit 1
fi

# Archives containing links or traversal paths must be rejected before extraction.
assert_unsafe_archive_rejected() {
  local kind="$1" data_dir="$2" config_file
  config_file="$TMP/${kind}-archive.conf"
  mkdir -p "$data_dir"
  printf 'preserve-before-unsafe-restore\n' > "$data_dir/identity"
  cat > "$config_file" <<EOF
DATA_DIR="$data_dir"
EOF
  printf 's5m-agent|running\n' > "$TMP/state"
  : > "$TMP/docker.log"
  if run_deploy CONFIG_FILE="$config_file" FAIL_RUN=true FULL_RESET=true \
      WIPE_DATA=true ALLOW_DATA_WIPE=true CONFIRM_DATA_WIPE="DELETE:$data_dir" \
      TAMPER_ARCHIVE_TYPE="$kind" TAMPER_DATA_DIR="$data_dir" \
      TAMPER_ESCAPE_TARGET="$TMP/${kind}-escape"; then
    echo "full reset unexpectedly accepted unsafe $kind archive" >&2
    exit 1
  fi
  grep -Eq "^s5m-agent-rollback-[^|]+[|]exited$" "$TMP/state"
  if grep -Eq "^s5m-agent[|]running$" "$TMP/state"; then
    echo "old Agent must remain stopped after unsafe archive rejection" >&2
    exit 1
  fi
  [[ -d "$data_dir" ]]
  [[ -z "$(sudo find "$data_dir" -mindepth 1 -print -quit)" ]]
  [[ ! -e "$TMP/${kind}-escape" ]]
  compgen -G "$data_dir.backup.*.tar.gz" >/dev/null
  if grep -Fq "start s5m-agent" "$TMP/docker.log"; then
    echo "old Agent was started after unsafe archive rejection" >&2
    exit 1
  fi
}

assert_unsafe_archive_rejected symlink "$TMP/symlink-rollback-data"
assert_unsafe_archive_rejected hardlink "$TMP/hardlink-rollback-data"
assert_unsafe_archive_rejected traversal "$TMP/traversal-rollback-data"

# A failed rename must leave the original data and container untouched.
mkdir -p "$TMP/rename-failure-data"
printf 'preserve-before-rename\n' > "$TMP/rename-failure-data/identity"
cat > "$TMP/rename-failure.conf" <<EOF
DATA_DIR="$TMP/rename-failure-data"
EOF
printf 's5m-agent|running\n' > "$TMP/state"
: > "$TMP/docker.log"
if run_deploy CONFIG_FILE="$TMP/rename-failure.conf" FAIL_RENAME=true FULL_RESET=true \
  WIPE_DATA=true ALLOW_DATA_WIPE=true CONFIRM_DATA_WIPE="DELETE:$TMP/rename-failure-data"; then
  echo "full reset unexpectedly succeeded after old-container rename failure" >&2
  exit 1
fi
[[ "$(cat "$TMP/rename-failure-data/identity")" == "preserve-before-rename" ]]
[[ "$(cat "$TMP/state")" == "s5m-agent|running" ]]

# Exercise the explicit ingress gate independently from Docker and prove the
# old-container deletion is ordered after routed network provisioning.
ingress_fn="$(mktemp)"
trap 'sudo rm -rf "$TMP"; rm -f "$ingress_fn"' EXIT
awk '/^provision_per_client_ingress\(\)/ { copy=1 } copy { print } copy && /^}/ { exit }' "$DEPLOY_SCRIPT" >"$ingress_fn"
log() { :; }
err() { :; }
source "$ingress_fn"
ENABLE_PER_CLIENT_INGRESS=0
provision_per_client_ingress "$TMP/missing-helper" "$TMP/missing-network" "$TMP/missing-firewall"
ENABLE_PER_CLIENT_INGRESS=1
if provision_per_client_ingress "$TMP/missing-helper" "$TMP/missing-network" "$TMP/missing-firewall"; then
  echo "enabled per-client ingress unexpectedly accepted missing host controller/config" >&2
  exit 1
fi
cat >"$TMP/helper" <<'HELPER'
#!/usr/bin/env bash
printf '%s\n' "$*" >"$INGRESS_HELPER_LOG"
exit "${INGRESS_HELPER_EXIT:-0}"
HELPER
chmod +x "$TMP/helper"
: >"$TMP/network.json"
: >"$TMP/firewall.json"
export INGRESS_HELPER_LOG="$TMP/helper.log" INGRESS_HELPER_EXIT=0
provision_per_client_ingress "$TMP/helper" "$TMP/network.json" "$TMP/firewall.json" "s5m-agent.rollback.test"
grep -Fxq "provision --config $TMP/network.json --firewall-config $TMP/firewall.json --previous-container s5m-agent.rollback.test" "$INGRESS_HELPER_LOG"
export INGRESS_HELPER_EXIT=1
if provision_per_client_ingress "$TMP/helper" "$TMP/network.json" "$TMP/firewall.json"; then
  echo "enabled per-client ingress unexpectedly accepted a failed routed network provision" >&2
  exit 1
fi
provision_call_line="$(grep -n '^  if ! provision_per_client_ingress "" "" "" "$backup_container"; then' "$DEPLOY_SCRIPT" | cut -d: -f1)"
backup_delete_line="$(grep -n 'docker rm "${backup_container}"' "$DEPLOY_SCRIPT" | head -n1 | cut -d: -f1)"
rollback_apply_line="$(grep -n 'controller.py apply' "$DEPLOY_SCRIPT" | head -n1 | cut -d: -f1)"
rollback_reprovision_line="$(grep -n 'network-lifecycle.py provision' "$DEPLOY_SCRIPT" | head -n1 | cut -d: -f1)"
[[ -n "$provision_call_line" && -n "$backup_delete_line" && -n "$rollback_apply_line" && -n "$rollback_reprovision_line" ]]
(( provision_call_line < backup_delete_line && rollback_apply_line < rollback_reprovision_line )) || {
  echo "legacy deployer must provision ingress before deleting its rollback container" >&2
  exit 1
}

echo "Agent full-reset data and container rollback paths verified."
 "$TMP/docker.log"
[[ "$(cat "$TMP/state")" == "s5m-agent|running" ]]

# If archive extraction fails, never start the old container against an empty
# or partial data directory. Keep its stopped rollback copy and archive.
mkdir -p "$TMP/restore-failure-data"
printf 'must-not-start-with-empty-data\n' > "$TMP/restore-failure-data/identity"
cat > "$TMP/restore-failure.conf" <<EOF
DATA_DIR="$TMP/restore-failure-data"
EOF
printf 's5m-agent|running\n' > "$TMP/state"
: > "$TMP/docker.log"
if run_deploy CONFIG_FILE="$TMP/restore-failure.conf" FAIL_RUN=true FAIL_TAR_EXTRACT=true FULL_RESET=true \
  WIPE_DATA=true ALLOW_DATA_WIPE=true CONFIRM_DATA_WIPE="DELETE:$TMP/restore-failure-data"; then
  echo "deploy unexpectedly succeeded after rollback archive extraction failed" >&2
  exit 1
fi
if grep -Eq '^s5m-agent\|running$' "$TMP/state"; then
  echo "old container must remain stopped when its data restore fails" >&2
  exit 1
fi
grep -Eq '^s5m-agent-rollback-[^|]+\|exited$' "$TMP/state"
[[ ! -e "$TMP/restore-failure-data" ]]
compgen -G "$TMP/restore-failure-data.backup.*.tar.gz" >/dev/null
if grep -Fq 'start s5m-agent' "$TMP/docker.log"; then
  echo "old container was started despite failed data restoration" >&2
  exit 1
fi

# Archives containing links or traversal paths must be rejected before extraction.
assert_unsafe_archive_rejected() {
  local kind="$1" data_dir="$2" config_file
  config_file="$TMP/${kind}-archive.conf"
  mkdir -p "$data_dir"
  printf 'preserve-before-unsafe-restore\n' > "$data_dir/identity"
  cat > "$config_file" <<EOF
DATA_DIR="$data_dir"
EOF
  printf 's5m-agent|running\n' > "$TMP/state"
  : > "$TMP/docker.log"
  if run_deploy CONFIG_FILE="$config_file" FAIL_RUN=true FULL_RESET=true \
      WIPE_DATA=true ALLOW_DATA_WIPE=true CONFIRM_DATA_WIPE="DELETE:$data_dir" \
      TAMPER_ARCHIVE_TYPE="$kind" TAMPER_DATA_DIR="$data_dir" \
      TAMPER_ESCAPE_TARGET="$TMP/${kind}-escape"; then
    echo "full reset unexpectedly accepted unsafe $kind archive" >&2
    exit 1
  fi
  grep -Eq "^s5m-agent-rollback-[^|]+[|]exited$" "$TMP/state"
  if grep -Eq "^s5m-agent[|]running$" "$TMP/state"; then
    echo "old Agent must remain stopped after unsafe archive rejection" >&2
    exit 1
  fi
  [[ -d "$data_dir" ]]
  [[ -z "$(sudo find "$data_dir" -mindepth 1 -print -quit)" ]]
  [[ ! -e "$TMP/${kind}-escape" ]]
  compgen -G "$data_dir.backup.*.tar.gz" >/dev/null
  if grep -Fq "start s5m-agent" "$TMP/docker.log"; then
    echo "old Agent was started after unsafe archive rejection" >&2
    exit 1
  fi
}

assert_unsafe_archive_rejected symlink "$TMP/symlink-rollback-data"
assert_unsafe_archive_rejected hardlink "$TMP/hardlink-rollback-data"
assert_unsafe_archive_rejected traversal "$TMP/traversal-rollback-data"

# A failed rename must leave the original data and container untouched.
mkdir -p "$TMP/rename-failure-data"
printf 'preserve-before-rename\n' > "$TMP/rename-failure-data/identity"
cat > "$TMP/rename-failure.conf" <<EOF
DATA_DIR="$TMP/rename-failure-data"
EOF
printf 's5m-agent|running\n' > "$TMP/state"
: > "$TMP/docker.log"
if run_deploy CONFIG_FILE="$TMP/rename-failure.conf" FAIL_RENAME=true FULL_RESET=true \
  WIPE_DATA=true ALLOW_DATA_WIPE=true CONFIRM_DATA_WIPE="DELETE:$TMP/rename-failure-data"; then
  echo "full reset unexpectedly succeeded after old-container rename failure" >&2
  exit 1
fi
[[ "$(cat "$TMP/rename-failure-data/identity")" == "preserve-before-rename" ]]
[[ "$(cat "$TMP/state")" == "s5m-agent|running" ]]

# Exercise the explicit ingress gate independently from Docker and prove the
# old-container deletion is ordered after routed network provisioning.
ingress_fn="$(mktemp)"
trap 'sudo rm -rf "$TMP"; rm -f "$ingress_fn"' EXIT
awk '/^provision_per_client_ingress\(\)/ { copy=1 } copy { print } copy && /^}/ { exit }' "$DEPLOY_SCRIPT" >"$ingress_fn"
log() { :; }
err() { :; }
source "$ingress_fn"
ENABLE_PER_CLIENT_INGRESS=0
provision_per_client_ingress "$TMP/missing-helper" "$TMP/missing-network" "$TMP/missing-firewall"
ENABLE_PER_CLIENT_INGRESS=1
if provision_per_client_ingress "$TMP/missing-helper" "$TMP/missing-network" "$TMP/missing-firewall"; then
  echo "enabled per-client ingress unexpectedly accepted missing host controller/config" >&2
  exit 1
fi
cat >"$TMP/helper" <<'HELPER'
#!/usr/bin/env bash
printf '%s\n' "$*" >"$INGRESS_HELPER_LOG"
exit "${INGRESS_HELPER_EXIT:-0}"
HELPER
chmod +x "$TMP/helper"
: >"$TMP/network.json"
: >"$TMP/firewall.json"
export INGRESS_HELPER_LOG="$TMP/helper.log" INGRESS_HELPER_EXIT=0
provision_per_client_ingress "$TMP/helper" "$TMP/network.json" "$TMP/firewall.json" "s5m-agent.rollback.test"
grep -Fxq "provision --config $TMP/network.json --firewall-config $TMP/firewall.json --previous-container s5m-agent.rollback.test" "$INGRESS_HELPER_LOG"
export INGRESS_HELPER_EXIT=1
if provision_per_client_ingress "$TMP/helper" "$TMP/network.json" "$TMP/firewall.json"; then
  echo "enabled per-client ingress unexpectedly accepted a failed routed network provision" >&2
  exit 1
fi
provision_call_line="$(grep -n '^  if ! provision_per_client_ingress "" "" "" "$backup_container"; then' "$DEPLOY_SCRIPT" | cut -d: -f1)"
backup_delete_line="$(grep -n 'docker rm "${backup_container}"' "$DEPLOY_SCRIPT" | head -n1 | cut -d: -f1)"
rollback_apply_line="$(grep -n 'controller.py apply' "$DEPLOY_SCRIPT" | head -n1 | cut -d: -f1)"
rollback_reprovision_line="$(grep -n 'network-lifecycle.py provision' "$DEPLOY_SCRIPT" | head -n1 | cut -d: -f1)"
[[ -n "$provision_call_line" && -n "$backup_delete_line" && -n "$rollback_apply_line" && -n "$rollback_reprovision_line" ]]
(( provision_call_line < backup_delete_line && rollback_apply_line < rollback_reprovision_line )) || {
  echo "legacy deployer must provision ingress before deleting its rollback container" >&2
  exit 1
}

echo "Agent full-reset data and container rollback paths verified."
 "$TMP/docker.log"
[[ "$(cat "$TMP/state")" == "s5m-agent|running" ]]

# If archive extraction fails, never start the old container against an empty
# or partial data directory. Keep its stopped rollback copy and archive.
mkdir -p "$TMP/restore-failure-data"
printf 'must-not-start-with-empty-data\n' > "$TMP/restore-failure-data/identity"
cat > "$TMP/restore-failure.conf" <<EOF
DATA_DIR="$TMP/restore-failure-data"
EOF
printf 's5m-agent|running\n' > "$TMP/state"
: > "$TMP/docker.log"
if run_deploy CONFIG_FILE="$TMP/restore-failure.conf" FAIL_RUN=true FAIL_TAR_EXTRACT=true FULL_RESET=true \
  WIPE_DATA=true ALLOW_DATA_WIPE=true CONFIRM_DATA_WIPE="DELETE:$TMP/restore-failure-data"; then
  echo "deploy unexpectedly succeeded after rollback archive extraction failed" >&2
  exit 1
fi
if grep -Eq '^s5m-agent\|running$' "$TMP/state"; then
  echo "old container must remain stopped when its data restore fails" >&2
  exit 1
fi
grep -Eq '^s5m-agent-rollback-[^|]+\|exited$' "$TMP/state"
[[ ! -e "$TMP/restore-failure-data" ]]
compgen -G "$TMP/restore-failure-data.backup.*.tar.gz" >/dev/null
if grep -Fq 'start s5m-agent' "$TMP/docker.log"; then
  echo "old container was started despite failed data restoration" >&2
  exit 1
fi

# Archives containing links or traversal paths must be rejected before extraction.
assert_unsafe_archive_rejected() {
  local kind="$1" data_dir="$2" config_file
  config_file="$TMP/${kind}-archive.conf"
  mkdir -p "$data_dir"
  printf 'preserve-before-unsafe-restore\n' > "$data_dir/identity"
  cat > "$config_file" <<EOF
DATA_DIR="$data_dir"
EOF
  printf 's5m-agent|running\n' > "$TMP/state"
  : > "$TMP/docker.log"
  if run_deploy CONFIG_FILE="$config_file" FAIL_RUN=true FULL_RESET=true \
      WIPE_DATA=true ALLOW_DATA_WIPE=true CONFIRM_DATA_WIPE="DELETE:$data_dir" \
      TAMPER_ARCHIVE_TYPE="$kind" TAMPER_DATA_DIR="$data_dir" \
      TAMPER_ESCAPE_TARGET="$TMP/${kind}-escape"; then
    echo "full reset unexpectedly accepted unsafe $kind archive" >&2
    exit 1
  fi
  grep -Eq "^s5m-agent-rollback-[^|]+[|]exited$" "$TMP/state"
  if grep -Eq "^s5m-agent[|]running$" "$TMP/state"; then
    echo "old Agent must remain stopped after unsafe archive rejection" >&2
    exit 1
  fi
  [[ -d "$data_dir" ]]
  [[ -z "$(sudo find "$data_dir" -mindepth 1 -print -quit)" ]]
  [[ ! -e "$TMP/${kind}-escape" ]]
  compgen -G "$data_dir.backup.*.tar.gz" >/dev/null
  if grep -Fq "start s5m-agent" "$TMP/docker.log"; then
    echo "old Agent was started after unsafe archive rejection" >&2
    exit 1
  fi
}

assert_unsafe_archive_rejected symlink "$TMP/symlink-rollback-data"
assert_unsafe_archive_rejected hardlink "$TMP/hardlink-rollback-data"
assert_unsafe_archive_rejected traversal "$TMP/traversal-rollback-data"

# A failed rename must leave the original data and container untouched.
mkdir -p "$TMP/rename-failure-data"
printf 'preserve-before-rename\n' > "$TMP/rename-failure-data/identity"
cat > "$TMP/rename-failure.conf" <<EOF
DATA_DIR="$TMP/rename-failure-data"
EOF
printf 's5m-agent|running\n' > "$TMP/state"
: > "$TMP/docker.log"
if run_deploy CONFIG_FILE="$TMP/rename-failure.conf" FAIL_RENAME=true FULL_RESET=true \
  WIPE_DATA=true ALLOW_DATA_WIPE=true CONFIRM_DATA_WIPE="DELETE:$TMP/rename-failure-data"; then
  echo "full reset unexpectedly succeeded after old-container rename failure" >&2
  exit 1
fi
[[ "$(cat "$TMP/rename-failure-data/identity")" == "preserve-before-rename" ]]
[[ "$(cat "$TMP/state")" == "s5m-agent|running" ]]

# Exercise the explicit ingress gate independently from Docker and prove the
# old-container deletion is ordered after routed network provisioning.
ingress_fn="$(mktemp)"
trap 'sudo rm -rf "$TMP"; rm -f "$ingress_fn"' EXIT
awk '/^provision_per_client_ingress\(\)/ { copy=1 } copy { print } copy && /^}/ { exit }' "$DEPLOY_SCRIPT" >"$ingress_fn"
log() { :; }
err() { :; }
source "$ingress_fn"
ENABLE_PER_CLIENT_INGRESS=0
provision_per_client_ingress "$TMP/missing-helper" "$TMP/missing-network" "$TMP/missing-firewall"
ENABLE_PER_CLIENT_INGRESS=1
if provision_per_client_ingress "$TMP/missing-helper" "$TMP/missing-network" "$TMP/missing-firewall"; then
  echo "enabled per-client ingress unexpectedly accepted missing host controller/config" >&2
  exit 1
fi
cat >"$TMP/helper" <<'HELPER'
#!/usr/bin/env bash
printf '%s\n' "$*" >"$INGRESS_HELPER_LOG"
exit "${INGRESS_HELPER_EXIT:-0}"
HELPER
chmod +x "$TMP/helper"
: >"$TMP/network.json"
: >"$TMP/firewall.json"
export INGRESS_HELPER_LOG="$TMP/helper.log" INGRESS_HELPER_EXIT=0
provision_per_client_ingress "$TMP/helper" "$TMP/network.json" "$TMP/firewall.json" "s5m-agent.rollback.test"
grep -Fxq "provision --config $TMP/network.json --firewall-config $TMP/firewall.json --previous-container s5m-agent.rollback.test" "$INGRESS_HELPER_LOG"
export INGRESS_HELPER_EXIT=1
if provision_per_client_ingress "$TMP/helper" "$TMP/network.json" "$TMP/firewall.json"; then
  echo "enabled per-client ingress unexpectedly accepted a failed routed network provision" >&2
  exit 1
fi
provision_call_line="$(grep -n '^  if ! provision_per_client_ingress "" "" "" "$backup_container"; then' "$DEPLOY_SCRIPT" | cut -d: -f1)"
backup_delete_line="$(grep -n 'docker rm "${backup_container}"' "$DEPLOY_SCRIPT" | head -n1 | cut -d: -f1)"
rollback_apply_line="$(grep -n 'controller.py apply' "$DEPLOY_SCRIPT" | head -n1 | cut -d: -f1)"
rollback_reprovision_line="$(grep -n 'network-lifecycle.py provision' "$DEPLOY_SCRIPT" | head -n1 | cut -d: -f1)"
[[ -n "$provision_call_line" && -n "$backup_delete_line" && -n "$rollback_apply_line" && -n "$rollback_reprovision_line" ]]
(( provision_call_line < backup_delete_line && rollback_apply_line < rollback_reprovision_line )) || {
  echo "legacy deployer must provision ingress before deleting its rollback container" >&2
  exit 1
}

echo "Agent full-reset data and container rollback paths verified."
 "$TMP/docker.log"
[[ "$(cat "$TMP/state")" == "s5m-agent|running" ]]

# If archive extraction fails, never start the old container against an empty
# or partial data directory. Keep its stopped rollback copy and archive.
mkdir -p "$TMP/restore-failure-data"
printf 'must-not-start-with-empty-data\n' > "$TMP/restore-failure-data/identity"
cat > "$TMP/restore-failure.conf" <<EOF
DATA_DIR="$TMP/restore-failure-data"
EOF
printf 's5m-agent|running\n' > "$TMP/state"
: > "$TMP/docker.log"
if run_deploy CONFIG_FILE="$TMP/restore-failure.conf" FAIL_RUN=true FAIL_TAR_EXTRACT=true FULL_RESET=true \
  WIPE_DATA=true ALLOW_DATA_WIPE=true CONFIRM_DATA_WIPE="DELETE:$TMP/restore-failure-data"; then
  echo "deploy unexpectedly succeeded after rollback archive extraction failed" >&2
  exit 1
fi
if grep -Eq '^s5m-agent\|running$' "$TMP/state"; then
  echo "old container must remain stopped when its data restore fails" >&2
  exit 1
fi
grep -Eq '^s5m-agent-rollback-[^|]+\|exited$' "$TMP/state"
[[ ! -e "$TMP/restore-failure-data" ]]
compgen -G "$TMP/restore-failure-data.backup.*.tar.gz" >/dev/null
if grep -Fq 'start s5m-agent' "$TMP/docker.log"; then
  echo "old container was started despite failed data restoration" >&2
  exit 1
fi

# Archives containing links or traversal paths must be rejected before extraction.
assert_unsafe_archive_rejected() {
  local kind="$1" data_dir="$2" config_file
  config_file="$TMP/${kind}-archive.conf"
  mkdir -p "$data_dir"
  printf 'preserve-before-unsafe-restore\n' > "$data_dir/identity"
  cat > "$config_file" <<EOF
DATA_DIR="$data_dir"
EOF
  printf 's5m-agent|running\n' > "$TMP/state"
  : > "$TMP/docker.log"
  if run_deploy CONFIG_FILE="$config_file" FAIL_RUN=true FULL_RESET=true \
      WIPE_DATA=true ALLOW_DATA_WIPE=true CONFIRM_DATA_WIPE="DELETE:$data_dir" \
      TAMPER_ARCHIVE_TYPE="$kind" TAMPER_DATA_DIR="$data_dir" \
      TAMPER_ESCAPE_TARGET="$TMP/${kind}-escape"; then
    echo "full reset unexpectedly accepted unsafe $kind archive" >&2
    exit 1
  fi
  grep -Eq "^s5m-agent-rollback-[^|]+[|]exited$" "$TMP/state"
  if grep -Eq "^s5m-agent[|]running$" "$TMP/state"; then
    echo "old Agent must remain stopped after unsafe archive rejection" >&2
    exit 1
  fi
  [[ -d "$data_dir" ]]
  [[ -z "$(sudo find "$data_dir" -mindepth 1 -print -quit)" ]]
  [[ ! -e "$TMP/${kind}-escape" ]]
  compgen -G "$data_dir.backup.*.tar.gz" >/dev/null
  if grep -Fq "start s5m-agent" "$TMP/docker.log"; then
    echo "old Agent was started after unsafe archive rejection" >&2
    exit 1
  fi
}

assert_unsafe_archive_rejected symlink "$TMP/symlink-rollback-data"
assert_unsafe_archive_rejected hardlink "$TMP/hardlink-rollback-data"
assert_unsafe_archive_rejected traversal "$TMP/traversal-rollback-data"

# A failed rename must leave the original data and container untouched.
mkdir -p "$TMP/rename-failure-data"
printf 'preserve-before-rename\n' > "$TMP/rename-failure-data/identity"
cat > "$TMP/rename-failure.conf" <<EOF
DATA_DIR="$TMP/rename-failure-data"
EOF
printf 's5m-agent|running\n' > "$TMP/state"
: > "$TMP/docker.log"
if run_deploy CONFIG_FILE="$TMP/rename-failure.conf" FAIL_RENAME=true FULL_RESET=true \
  WIPE_DATA=true ALLOW_DATA_WIPE=true CONFIRM_DATA_WIPE="DELETE:$TMP/rename-failure-data"; then
  echo "full reset unexpectedly succeeded after old-container rename failure" >&2
  exit 1
fi
[[ "$(cat "$TMP/rename-failure-data/identity")" == "preserve-before-rename" ]]
[[ "$(cat "$TMP/state")" == "s5m-agent|running" ]]

# Exercise the explicit ingress gate independently from Docker and prove the
# old-container deletion is ordered after routed network provisioning.
ingress_fn="$(mktemp)"
trap 'sudo rm -rf "$TMP"; rm -f "$ingress_fn"' EXIT
awk '/^provision_per_client_ingress\(\)/ { copy=1 } copy { print } copy && /^}/ { exit }' "$DEPLOY_SCRIPT" >"$ingress_fn"
log() { :; }
err() { :; }
source "$ingress_fn"
ENABLE_PER_CLIENT_INGRESS=0
provision_per_client_ingress "$TMP/missing-helper" "$TMP/missing-network" "$TMP/missing-firewall"
ENABLE_PER_CLIENT_INGRESS=1
if provision_per_client_ingress "$TMP/missing-helper" "$TMP/missing-network" "$TMP/missing-firewall"; then
  echo "enabled per-client ingress unexpectedly accepted missing host controller/config" >&2
  exit 1
fi
cat >"$TMP/helper" <<'HELPER'
#!/usr/bin/env bash
printf '%s\n' "$*" >"$INGRESS_HELPER_LOG"
exit "${INGRESS_HELPER_EXIT:-0}"
HELPER
chmod +x "$TMP/helper"
: >"$TMP/network.json"
: >"$TMP/firewall.json"
export INGRESS_HELPER_LOG="$TMP/helper.log" INGRESS_HELPER_EXIT=0
provision_per_client_ingress "$TMP/helper" "$TMP/network.json" "$TMP/firewall.json" "s5m-agent.rollback.test"
grep -Fxq "provision --config $TMP/network.json --firewall-config $TMP/firewall.json --previous-container s5m-agent.rollback.test" "$INGRESS_HELPER_LOG"
export INGRESS_HELPER_EXIT=1
if provision_per_client_ingress "$TMP/helper" "$TMP/network.json" "$TMP/firewall.json"; then
  echo "enabled per-client ingress unexpectedly accepted a failed routed network provision" >&2
  exit 1
fi
provision_call_line="$(grep -n '^  if ! provision_per_client_ingress "" "" "" "$backup_container"; then' "$DEPLOY_SCRIPT" | cut -d: -f1)"
backup_delete_line="$(grep -n 'docker rm "${backup_container}"' "$DEPLOY_SCRIPT" | head -n1 | cut -d: -f1)"
rollback_apply_line="$(grep -n 'controller.py apply' "$DEPLOY_SCRIPT" | head -n1 | cut -d: -f1)"
rollback_reprovision_line="$(grep -n 'network-lifecycle.py provision' "$DEPLOY_SCRIPT" | head -n1 | cut -d: -f1)"
[[ -n "$provision_call_line" && -n "$backup_delete_line" && -n "$rollback_apply_line" && -n "$rollback_reprovision_line" ]]
(( provision_call_line < backup_delete_line && rollback_apply_line < rollback_reprovision_line )) || {
  echo "legacy deployer must provision ingress before deleting its rollback container" >&2
  exit 1
}

echo "Agent full-reset data and container rollback paths verified."
