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
grep -Fq 's5m_validate_image_identity()' "$ROOT/scripts/lib/image-identity.sh"
grep -Fq 'https://github.com/Tony855/S5M-Server' "$ROOT/scripts/lib/image-identity.sh"
grep -Fq 'IMAGE="ghcr.io/tony855/s5m-agent-smartdns:latest"' "$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq 'NO_SMARTDNS_IMAGE="ghcr.io/tony855/s5m-agent-no-smartdns:latest"' "$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq 'IMAGE="ghcr.io/tony855/s5m-agent-smartdns:latest"' "$ROOT/scripts/deploy-agent.sh"
grep -Fq 's5m-agent-no-smartdns:* && "$ENABLE_PER_CLIENT_INGRESS" == "1"' "$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq 's5m-agent-no-smartdns:* && "$ENABLE_PER_CLIENT_INGRESS" == "1"' "$ROOT/scripts/deploy-agent.sh"
echo "Official GHCR image source, revision and variant validation tests passed."
