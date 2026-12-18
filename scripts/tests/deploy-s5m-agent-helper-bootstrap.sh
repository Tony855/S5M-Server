#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
export TEST_REPO_ROOT="$ROOT"

make_mock() {
  local bin="$1" client="$2"
  mkdir -p "$bin"
  if [[ "$client" == curl ]]; then
    cat >"$bin/curl" <<'MOCK'
#!/usr/bin/env bash
set -Eeuo pipefail
out="" url=""
while (($#)); do
  case "$1" in --fail|--location|--silent|--show-error) shift ;; -o) out="$2"; shift 2 ;; https://*) url="$1"; shift ;; *) shift ;; esac
done
[[ -n "$out" && -n "$url" ]]
case "$url" in */agent-image-export.sh) helper=agent-image-export.sh ;; */image-identity.sh) helper=image-identity.sh ;; *) exit 1 ;; esac
[[ "${MOCK_FAIL_HELPER:-}" != "$helper" ]] || exit 22
cp "$TEST_REPO_ROOT/scripts/lib/$helper" "$out"
MOCK
    chmod +x "$bin/curl"
  else
    cat >"$bin/wget" <<'MOCK'
#!/usr/bin/env bash
set -Eeuo pipefail
out="" url=""
while (($#)); do
  case "$1" in --quiet) shift ;; --output-document=*) out="${1#*=}"; shift ;; https://*) url="$1"; shift ;; *) shift ;; esac
done
[[ -n "$out" && -n "$url" ]]
case "$url" in */agent-image-export.sh) helper=agent-image-export.sh ;; */image-identity.sh) helper=image-identity.sh ;; *) exit 1 ;; esac
[[ "${MOCK_FAIL_HELPER:-}" != "$helper" ]] || exit 22
cp "$TEST_REPO_ROOT/scripts/lib/$helper" "$out"
MOCK
    chmod +x "$bin/wget"
  fi
}
assert_helpers() {
  local dir="$1"
  [[ -s "$dir/lib/agent-image-export.sh" && -s "$dir/lib/image-identity.sh" ]]
  grep -Fq 's5m_export_agent_image()' "$dir/lib/agent-image-export.sh"
  grep -Fq 's5m_resolve_image_id()' "$dir/lib/image-identity.sh"
  [[ "$(stat -c '%a' "$dir/lib/agent-image-export.sh")" == 644 ]]
  [[ "$(stat -c '%a' "$dir/lib/image-identity.sh")" == 644 ]]
}

# curl-only standalone download: both pinned helpers are fetched and sourced.
CURL_BIN="$TMP/curl-bin"; make_mock "$CURL_BIN" curl
mkdir -p "$TMP/curl-single"; cp "$ROOT/scripts/deploy-s5m-agent.sh" "$TMP/curl-single/"
PATH="$CURL_BIN:$PATH" CONFIG_FILE="$TMP/no-config-curl" S5M_DEPLOY_LIB_ONLY=1 bash "$TMP/curl-single/deploy-s5m-agent.sh"
assert_helpers "$TMP/curl-single"

# wget-only standalone download: both pinned helpers are fetched and sourced.
WGET_BIN="$TMP/wget-bin"; make_mock "$WGET_BIN" wget
# Hide any system curl so this path genuinely exercises the wget fallback.
for tool in bash dirname install mktemp python3 grep chmod mv rm cp stat hostname; do
  command -v "$tool" >/dev/null 2>&1 && ln -sf "$(command -v "$tool")" "$WGET_BIN/$tool"
done
mkdir -p "$TMP/wget-single"; cp "$ROOT/scripts/deploy-s5m-agent.sh" "$TMP/wget-single/"
PATH="$WGET_BIN" CONFIG_FILE="$TMP/no-config-wget" S5M_DEPLOY_LIB_ONLY=1 /bin/bash "$TMP/wget-single/deploy-s5m-agent.sh"
assert_helpers "$TMP/wget-single"

# Failure of the first or second helper must stop before deployment.
mkdir -p "$TMP/fail-first"; cp "$ROOT/scripts/deploy-s5m-agent.sh" "$TMP/fail-first/"
if PATH="$CURL_BIN:$PATH" MOCK_FAIL_HELPER=agent-image-export.sh CONFIG_FILE="$TMP/no-config-f1" S5M_DEPLOY_LIB_ONLY=1 bash "$TMP/fail-first/deploy-s5m-agent.sh" >/dev/null 2>&1; then exit 1; fi
[[ ! -e "$TMP/fail-first/lib/agent-image-export.sh" ]]

mkdir -p "$TMP/fail-second/lib"; cp "$ROOT/scripts/deploy-s5m-agent.sh" "$TMP/fail-second/"
cp "$ROOT/scripts/lib/agent-image-export.sh" "$TMP/fail-second/lib/"
if PATH="$CURL_BIN:$PATH" MOCK_FAIL_HELPER=image-identity.sh CONFIG_FILE="$TMP/no-config-f2" S5M_DEPLOY_LIB_ONLY=1 bash "$TMP/fail-second/deploy-s5m-agent.sh" >/dev/null 2>&1; then exit 1; fi
[[ ! -e "$TMP/fail-second/lib/image-identity.sh" ]]

# Full checkout loads both bundled helpers without network access.
mkdir -p "$TMP/checkout/scripts/lib"; cp "$ROOT/scripts/deploy-s5m-agent.sh" "$TMP/checkout/scripts/"
cp "$ROOT/scripts/lib/agent-image-export.sh" "$ROOT/scripts/lib/image-identity.sh" "$TMP/checkout/scripts/lib/"
CONFIG_FILE="$TMP/no-config-checkout" S5M_DEPLOY_LIB_ONLY=1 bash "$TMP/checkout/scripts/deploy-s5m-agent.sh"

# Symlinked helper directories remain rejected.
mkdir -p "$TMP/real-lib" "$TMP/symlink-case"; ln -s "$TMP/real-lib" "$TMP/symlink-case/lib"
cp "$ROOT/scripts/deploy-s5m-agent.sh" "$TMP/symlink-case/"
if CONFIG_FILE="$TMP/no-config-symlink" S5M_DEPLOY_LIB_ONLY=1 bash "$TMP/symlink-case/deploy-s5m-agent.sh" >/dev/null 2>&1; then exit 1; fi

echo "deploy-s5m-agent complete helper bootstrap tests passed"
