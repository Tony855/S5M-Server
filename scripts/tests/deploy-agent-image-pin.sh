#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IMAGE_ID_OK="sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

mock_docker() {
  [[ "$1" == image && "$2" == inspect && "$3" == --format && "$4" == '{{.Id}}' ]] || {
    echo "unexpected docker invocation: $*" >&2
    return 90
  }
  [[ "${MOCK_INSPECT_FAIL:-0}" != 1 ]] || return 1
  printf '%s\\n' "${MOCK_IMAGE_ID:-$IMAGE_ID_OK}"
}
docker() { mock_docker "$@"; }

# Both deployment entry points source the same tested immutable image-ID helper.
# shellcheck disable=SC1091
source "$ROOT/scripts/lib/image-identity.sh"

resolved="$(s5m_resolve_image_id ghcr.io/tony855/s5m-agent-smartdns:dev)"
[[ "$resolved" == "$IMAGE_ID_OK" ]]

if MOCK_IMAGE_ID="not-an-image-id" s5m_resolve_image_id test:tag >/dev/null 2>&1; then
  echo "invalid image ID was accepted" >&2
  exit 1
fi
if MOCK_INSPECT_FAIL=1 s5m_resolve_image_id test:tag >/dev/null 2>&1; then
  echo "failed image inspect was accepted" >&2
  exit 1
fi
if s5m_resolve_image_id "" >/dev/null 2>&1; then
  echo "empty image reference was accepted" >&2
  exit 1
fi

for deploy_script in "$ROOT/scripts/deploy-agent.sh" "$ROOT/scripts/deploy-s5m-agent.sh"; do
  if grep -Fq 'resolve_image_id() {' "$deploy_script"; then
    echo "$deploy_script still contains a duplicate image-ID resolver" >&2
    exit 1
  fi
  grep -Fq 'source "${IDENTITY_HELPER_FILE}"' "$deploy_script"
  grep -Fq 's5m_resolve_image_id' "$deploy_script"
  bash -n "$deploy_script"
done

agent="$ROOT/scripts/deploy-agent.sh"
legacy="$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq 'IMAGE_ID="$(s5m_resolve_image_id "$IMAGE")" || die' "$agent"
grep -Fq 'args+=("$IMAGE_ID")' "$agent"
if grep -Fq 'args+=("$IMAGE")' "$agent"; then
  echo "deploy-agent.sh still launches mutable image reference" >&2
  exit 1
fi
grep -Fq 'image_id="$(s5m_resolve_image_id "${IMAGE}")"' "$legacy"
grep -Fq '"${image_id}" >/dev/null; then' "$legacy"
if grep -Fq '"${IMAGE}" >/dev/null; then' "$legacy"; then
  echo "deploy-s5m-agent.sh still launches mutable image reference" >&2
  exit 1
fi

echo "Shared Agent immutable local image-ID pinning tests passed."
