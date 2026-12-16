#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "$ROOT/scripts/lib/image-identity.sh"

docker() {
  [[ "$1" == image && "$2" == inspect && "$3" == --format ]] || {
    echo "unexpected docker invocation: $*" >&2
    return 90
  }
  case "${MOCK_IDENTITY:-valid}" in
    valid) printf '%s|%s\n' "$S5M_OFFICIAL_IMAGE_SOURCE" "0123456789abcdef0123456789abcdef01234567" ;;
    wrong-source) printf '%s|%s\n' "https://github.com/Tony855/S5M-Master" "0123456789abcdef0123456789abcdef01234567" ;;
    missing-revision) printf '%s|%s\n' "$S5M_OFFICIAL_IMAGE_SOURCE" "" ;;
    malformed-revision) printf '%s|%s\n' "$S5M_OFFICIAL_IMAGE_SOURCE" "sha-0123456789" ;;
  esac
}

s5m_validate_image_identity ghcr.io/tony855/s5m-agent-smartdns:latest smartdns
s5m_validate_image_identity ghcr.io/tony855/s5m-agent-no-smartdns:v1.4.1 no-smartdns
if s5m_validate_image_identity ghcr.io/tony855/s5m-agent:latest >/dev/null 2>&1; then
  echo "Legacy ambiguous GHCR package was accepted" >&2; exit 1
fi
if s5m_validate_image_identity ghcr.io/tony855/s5m-agent-smartdns:latest no-smartdns >/dev/null 2>&1; then
  echo "Wrong image variant was accepted" >&2; exit 1
fi
for mode in wrong-source missing-revision malformed-revision; do
  if MOCK_IDENTITY="$mode" s5m_validate_image_identity ghcr.io/tony855/s5m-agent-smartdns:latest >/dev/null 2>&1; then
    echo "Invalid OCI identity was accepted: $mode" >&2; exit 1
  fi
done
for script in "$ROOT/scripts/deploy-agent.sh" "$ROOT/scripts/deploy-s5m-agent.sh"; do
  ! grep -Fq 's5m_validate_image_identity()' "$script"
  grep -Fq 'source "${IDENTITY_HELPER_FILE}"' "$script"
  grep -Fq 'scripts/lib/image-identity.sh' "$script"
done
grep -Fq 's5m_resolve_image_id()' "$ROOT/scripts/lib/image-identity.sh"
grep -Fq 's5m_validate_image_identity()' "$ROOT/scripts/lib/image-identity.sh"
grep -Fq 'https://github.com/Tony855/S5M-Server' "$ROOT/scripts/lib/image-identity.sh"
# The menu deploy entry point must refresh stale preinstalled helpers and pin
# both the resolver and identity validator to the reviewed Git blob.
grep -Fq 'if [[ ! -f "${IDENTITY_HELPER_FILE}" ]] || ! s5m_verify_git_blob_sha' "$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq "grep -Fq 's5m_resolve_image_id()'" "$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq 's5m_verify_git_blob_sha "${IDENTITY_HELPER_FILE}" "$IDENTITY_HELPER_BLOB_SHA"' "$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq 'IMAGE="ghcr.io/tony855/s5m-agent-smartdns:latest"' "$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq 'NO_SMARTDNS_IMAGE="ghcr.io/tony855/s5m-agent-no-smartdns:latest"' "$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq 'IMAGE="ghcr.io/tony855/s5m-agent-smartdns:latest"' "$ROOT/scripts/deploy-agent.sh"
grep -Fq 's5m-agent-no-smartdns:* && "$ENABLE_PER_CLIENT_INGRESS" == "1"' "$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq 's5m-agent-no-smartdns:* && "$ENABLE_PER_CLIENT_INGRESS" == "1"' "$ROOT/scripts/deploy-agent.sh"
# Exercise the standalone helper bootstrap used by both downloaded entry points.
bootstrap_tmp="$(mktemp -d)"
trap 'rm -rf "$bootstrap_tmp"' EXIT
for script in "$ROOT/scripts/deploy-agent.sh" "$ROOT/scripts/deploy-s5m-agent.sh"; do
  work="$bootstrap_tmp/$(basename "$script")"
  mkdir -p "$work"
  # The standalone identity loader is extracted from the deployment entry point.
  # Include its integrity-verifier dependency when that entry point pins downloads.
  if grep -Fq 's5m_verify_git_blob_sha()' "$script"; then
    identity_sha="$(grep -m1 '^IDENTITY_HELPER_BLOB_SHA=' "$script" | cut -d '"' -f2)"
    [[ "$identity_sha" =~ ^[0-9a-f]{40}$ ]] || { echo "missing identity helper blob pin in $script" >&2; exit 1; }
    printf 'IDENTITY_HELPER_BLOB_SHA="%s"\n' "$identity_sha" >"$work/loader.sh"
    awk '
      /^s5m_verify_git_blob_sha\(\)/ { capture=1 }
      capture { print }
      capture && /^}/ { exit }
    ' "$script" >>"$work/loader.sh"
  else
    : >"$work/loader.sh"
  fi
  awk '
    /^# Load the shared OCI identity policy/ { capture=1 }
    capture && /^IMAGE=/ { exit }
    capture && /^# 自动部署行为/ { exit }
    capture { print }
  ' "$script" >>"$work/loader.sh"
  [[ -s "$work/loader.sh" ]] || { echo "missing identity loader in $script" >&2; exit 1; }
  (
    curl() {
      local output=""
      while (($#)); do
        if [[ "$1" == "-o" ]]; then output="$2"; shift 2; else shift; fi
      done
      [[ -n "$output" ]] || return 2
      cp "$ROOT/scripts/lib/image-identity.sh" "$output"
    }
    # deploy-s5m-agent.sh shares this downloader with its earlier helper
    # bootstrap; the extracted identity-only loader supplies the same contract.
    s5m_download_helper() {
      curl --fail --location --silent --show-error "$1" -o "$2"
    }
    # shellcheck disable=SC1090
    source "$work/loader.sh"
    declare -F s5m_validate_image_identity >/dev/null
  )
  [[ -s "$work/lib/image-identity.sh" ]] || { echo "helper bootstrap did not install for $script" >&2; exit 1; }
done

# A preinstalled helper must be loaded without invoking curl.
existing="$bootstrap_tmp/preinstalled"
mkdir -p "$existing/lib"
cp "$ROOT/scripts/lib/image-identity.sh" "$existing/lib/image-identity.sh"
awk '
  /^# Load the shared OCI identity policy/ { capture=1 }
  capture && /^IMAGE=/ { exit }
  capture && /^# 自动部署行为/ { exit }
  capture { print }
' "$ROOT/scripts/deploy-agent.sh" >"$existing/loader.sh"
(
  curl() { echo "curl must not run when helper exists" >&2; return 90; }
  # shellcheck disable=SC1090
  source "$existing/loader.sh"
  declare -F s5m_validate_image_identity >/dev/null
)
echo "Official GHCR image source, revision and variant validation tests passed."
