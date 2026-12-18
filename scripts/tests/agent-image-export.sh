#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "$ROOT/scripts/lib/agent-image-export.sh"

S5M_OFFICIAL_IMAGE_SOURCE="$(sed -n 's/^S5M_OFFICIAL_IMAGE_SOURCE="\(.*\)"/\1/p' "$ROOT/scripts/lib/image-identity.sh" | head -n1)"
[[ -n "$S5M_OFFICIAL_IMAGE_SOURCE" ]] || { echo "missing official image source in manager" >&2; exit 1; }
export S5M_OFFICIAL_IMAGE_SOURCE
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export MOCK_IMAGE_ID="sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
if grep -Fq 'SMARTDNS_IMAGE="ghcr.io/tony855/s5m-agent-smartdns:latest"' "$ROOT/scripts/deploy-s5m-agent.sh"; then
  export MOCK_TAG="ghcr.io/tony855/s5m-agent-smartdns:v1.0.0"
else
  export MOCK_TAG="ghcr.io/tony855/s5m-master-agent-smartdns:v1.0.0"
fi
export MOCK_ARCH="amd64"
export MOCK_SIZE="1024"
export MOCK_SOURCE="$S5M_OFFICIAL_IMAGE_SOURCE"
export MOCK_DISK_AVAILABLE="900000000"
export MOCK_CONTAINER_PRESENT="1"
export MOCK_SAVE_FAIL="0"

docker() {
  case "$1 $2" in
    "container inspect")
      if [[ "${3:-}" == "--format" ]]; then
        [[ "${5:-}" == "s5m-agent" && "$MOCK_CONTAINER_PRESENT" == "1" ]] || return 1
        printf '%s\n' "$MOCK_IMAGE_ID"
      else
        [[ "${3:-}" != "missing" && "$MOCK_CONTAINER_PRESENT" == "1" ]]
      fi
      ;;
    "image inspect")
      case "${3:-}" in
        --format)
          case "$4" in
            *Architecture*) printf '%s|linux|%s\n' "$MOCK_ARCH" "$MOCK_SIZE" ;;
            *RepoTags*) printf '%s\n' "$MOCK_TAG" ;;
            *Config.Labels*) printf '%s|%s\n' "$MOCK_SOURCE" "0123456789abcdef0123456789abcdef01234567" ;;
            *'{{.Id}}'*) printf '%s\n' "$MOCK_IMAGE_ID" ;;
            *) return 2 ;;
          esac
          ;;
        *) return 2 ;;
      esac
      ;;
    "image save")
      [[ "$MOCK_SAVE_FAIL" == "0" && "$3" == --output && "$5" == "$MOCK_IMAGE_ID" ]] || return 3
      printf 'mock image payload\n' > "$4"
      tar -cf "$4" -C "$tmp" --files-from /dev/null
      printf 'manifest.json\n' > "$tmp/manifest.json"
      tar -rf "$4" -C "$tmp" manifest.json
      ;;
    *) printf 'unexpected docker call: %s\n' "$*" >&2; return 90 ;;
  esac
}

df() { printf 'Filesystem 1B-blocks Used Available Use%% Mounted on\nmock 1000000000 1 %s 1%% %s\n' "$MOCK_DISK_AVAILABLE" "$1"; }

export_dir="$tmp/export"
mkdir -p "$export_dir"
chmod 0711 "$export_dir"
test_path="$export_dir/agent.tar"
export_output="$(s5m_export_agent_image s5m-agent "$test_path")"
[[ -s "$test_path" ]]
grep -Fq "导入命令：docker load -i " <<<"$export_output"
! grep -Fq '\n' <<<"$export_output"
[[ "$(stat -c %a "$export_dir")" == "711" ]]

# The shared helper must default to this unified repository even when callers
# do not export S5M_OFFICIAL_IMAGE_SOURCE (for example, a standalone helper use).
official_image_source="$S5M_OFFICIAL_IMAGE_SOURCE"
unset S5M_OFFICIAL_IMAGE_SOURCE
MOCK_SOURCE="https://github.com/Tony855/S5M-Server"
s5m_export_agent_image s5m-agent "$tmp/default-source.tar"
[[ -s "$tmp/default-source.tar" ]]
S5M_OFFICIAL_IMAGE_SOURCE="$official_image_source"
export S5M_OFFICIAL_IMAGE_SOURCE

tar -tf "$test_path" | grep -Fx manifest.json >/dev/null

if s5m_export_agent_image missing "$tmp/missing.tar"; then
  echo "missing container unexpectedly exported" >&2
  exit 1
fi

MOCK_DISK_AVAILABLE=1024
if s5m_export_agent_image s5m-agent "$tmp/insufficient.tar"; then
  echo "insufficient disk space unexpectedly accepted" >&2
  exit 1
fi
[[ ! -e "$tmp/insufficient.tar" ]]
mkdir -p "$tmp/destination-directory"
if s5m_export_agent_image s5m-agent "$tmp/destination-directory"; then
  echo "directory export destination unexpectedly accepted" >&2
  exit 1
fi

MOCK_DISK_AVAILABLE=900000000
MOCK_SOURCE="https://example.invalid/untrusted"
if s5m_export_agent_image s5m-agent "$tmp/untrusted.tar"; then
  echo "untrusted OCI source unexpectedly exported" >&2
  exit 1
fi
[[ ! -e "$tmp/untrusted.tar" ]]

MOCK_SOURCE="$S5M_OFFICIAL_IMAGE_SOURCE"
MOCK_SAVE_FAIL=1
if s5m_export_agent_image s5m-agent "$tmp/save-failed.tar"; then
  echo "failed docker save unexpectedly accepted" >&2
  exit 1
fi
[[ ! -e "$tmp/save-failed.tar" ]]
! compgen -G "$tmp/.s5m-agent-image-export.*" >/dev/null

grep -Fq '2) do_recreate false false' "$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq 'do_recreate false true' "$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq '5) s5m_export_agent_image "${CONTAINER_NAME}"' "$ROOT/scripts/deploy-s5m-agent.sh"
! grep -Fq 'docker image prune' "$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq 'do_recreate false "${wipe}"' "$ROOT/scripts/deploy-s5m-agent.sh"

echo "Agent image export and slim menu tests passed"
