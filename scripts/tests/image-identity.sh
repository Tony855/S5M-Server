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
  if [[ -n "${MOCK_EXPECT_INSPECT_REF:-}" && "$5" != "$MOCK_EXPECT_INSPECT_REF" ]]; then
    echo "OCI metadata was not inspected on the pinned image ID: $5" >&2
    return 91
  fi
  case "${MOCK_IDENTITY:-valid}" in
    legacy-source) printf '%s|%s\n' "$S5M_LEGACY_IMAGE_SOURCE" "0123456789abcdef0123456789abcdef01234567" ;;
    valid) printf '%s|%s\n' "$S5M_OFFICIAL_IMAGE_SOURCE" "0123456789abcdef0123456789abcdef01234567" ;;
    wrong-source) printf '%s|%s\n' "https://github.com/Tony855/S5M-Agent-SmartDNS" "0123456789abcdef0123456789abcdef01234567" ;;
    missing-revision) printf '%s|%s\n' "$S5M_OFFICIAL_IMAGE_SOURCE" "" ;;
    malformed-revision) printf '%s|%s\n' "$S5M_OFFICIAL_IMAGE_SOURCE" "sha-0123456789" ;;
  esac
}

MOCK_IDENTITY=legacy-source s5m_validate_image_identity ghcr.io/tony855/s5m-master-agent-smartdns:latest smartdns
s5m_validate_image_identity ghcr.io/tony855/s5m-master-agent-smartdns:latest smartdns
s5m_validate_image_identity ghcr.io/tony855/s5m-master-agent-no-smartdns:v1.4.1 no-smartdns
MOCK_EXPECT_INSPECT_REF="sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" \
  s5m_validate_image_identity ghcr.io/tony855/s5m-master-agent-smartdns:latest smartdns \
  sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
if s5m_validate_image_identity ghcr.io/tony855/s5m-agent-smartdns:latest >/dev/null 2>&1; then
  echo "Legacy colliding GHCR package was accepted" >&2; exit 1
fi
if s5m_validate_image_identity ghcr.io/tony855/s5m-master-agent-smartdns:latest no-smartdns >/dev/null 2>&1; then
  echo "Wrong image variant was accepted" >&2; exit 1
fi
for mode in wrong-source missing-revision malformed-revision; do
  if MOCK_IDENTITY="$mode" s5m_validate_image_identity ghcr.io/tony855/s5m-master-agent-smartdns:latest >/dev/null 2>&1; then
    echo "Invalid OCI identity was accepted: $mode" >&2; exit 1
  fi
done
for script in "$ROOT/scripts/deploy-agent.sh" "$ROOT/scripts/deploy-s5m-agent.sh"; do
  grep -Fq 's5m_validate_image_identity()' "$script"
  grep -Fq 's5m_validate_image_identity "$IMAGE" any "$IMAGE_ID"' "$script" ||
    grep -Fq 's5m_validate_image_identity "${IMAGE}" any "${image_id}"' "$script"
  grep -Fq 'https://github.com/Tony855/S5M-Server' "$script"
done
grep -Fq 'REPO_URL="https://github.com/Tony855/S5M-Server.git"' "$ROOT/scripts/install.sh"
grep -Fq 'REPO_DIR="/root/S5M-Server"' "$ROOT/scripts/install.sh"
grep -Fq 'org.opencontainers.image.source=https://github.com/Tony855/S5M-Server' "$ROOT/.github/workflows/release.yml"
! grep -Fq 'org.opencontainers.image.source=https://github.com/Tony855/S5M-Master' "$ROOT/.github/workflows/release.yml"
grep -Fq 'IMAGE="ghcr.io/tony855/s5m-master-agent-smartdns:latest"' "$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq 'NO_SMARTDNS_IMAGE="ghcr.io/tony855/s5m-master-agent-no-smartdns:latest"' "$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq 'IMAGE="ghcr.io/tony855/s5m-master-agent-smartdns:latest"' "$ROOT/scripts/deploy-agent.sh"
grep -Fq 's5m-master-agent-no-smartdns:* && "$ENABLE_PER_CLIENT_INGRESS" == "1"' "$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq 's5m-master-agent-no-smartdns:* && "$ENABLE_PER_CLIENT_INGRESS" == "1"' "$ROOT/scripts/deploy-agent.sh"
echo "S5M-Server-isolated GHCR image source, revision and variant validation tests passed."
