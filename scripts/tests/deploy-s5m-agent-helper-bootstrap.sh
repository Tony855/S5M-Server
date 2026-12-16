#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
MOCK_BIN="$TMP/bin"
mkdir -p "$MOCK_BIN"
cat >"$MOCK_BIN/curl" <<'MOCK'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ "${MOCK_CURL_MODE:-ok}" == "ok" ]] || exit 22
out="" url=""
while (($#)); do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    https://*) url="$1"; shift ;;
    *) shift ;;
  esac
done
[[ -n "$out" && -n "$url" ]]
case "$url" in
  */agent-image-export.sh) cp "$TEST_REPO_ROOT/scripts/lib/agent-image-export.sh" "$out" ;;
  */image-identity.sh) cp "$TEST_REPO_ROOT/scripts/lib/image-identity.sh" "$out" ;;
  *) exit 1 ;;
esac
MOCK
chmod +x "$MOCK_BIN/curl"
export TEST_REPO_ROOT="$ROOT"

# Single-file download bootstraps the helper beside the script.
mkdir -p "$TMP/single"
cp "$ROOT/scripts/deploy-s5m-agent.sh" "$TMP/single/deploy-s5m-agent.sh"
(cd "$TMP" && PATH="$MOCK_BIN:$PATH" S5M_DEPLOY_LIB_ONLY=1 bash "$TMP/single/deploy-s5m-agent.sh")
[[ -f "$TMP/single/lib/agent-image-export.sh" ]]
grep -Fq 's5m_export_agent_image()' "$TMP/single/lib/agent-image-export.sh"
[[ "$(stat -c '%a' "$TMP/single/lib/agent-image-export.sh")" == "644" ]]

# Full checkout uses its bundled helper without network access.
mkdir -p "$TMP/checkout/scripts/lib"
cp "$ROOT/scripts/deploy-s5m-agent.sh" "$TMP/checkout/scripts/deploy-s5m-agent.sh"
printf '%s\n' 's5m_export_agent_image() { :; }' >"$TMP/checkout/scripts/lib/agent-image-export.sh"
PATH="$TMP:$PATH" S5M_DEPLOY_LIB_ONLY=1 bash "$TMP/checkout/scripts/deploy-s5m-agent.sh"

# Failed download stops before deployment and leaves no partial helper.
mkdir -p "$TMP/failure"
cp "$ROOT/scripts/deploy-s5m-agent.sh" "$TMP/failure/deploy-s5m-agent.sh"
if PATH="$MOCK_BIN:$PATH" MOCK_CURL_MODE=fail S5M_DEPLOY_LIB_ONLY=1 bash "$TMP/failure/deploy-s5m-agent.sh" >/dev/null 2>&1; then
  echo "expected helper download failure" >&2
  exit 1
fi
[[ ! -e "$TMP/failure/lib/agent-image-export.sh" ]]

# Symlinked helper directories are rejected.
mkdir -p "$TMP/real-lib" "$TMP/symlink-case"
ln -s "$TMP/real-lib" "$TMP/symlink-case/lib"
cp "$ROOT/scripts/deploy-s5m-agent.sh" "$TMP/symlink-case/deploy-s5m-agent.sh"
if S5M_DEPLOY_LIB_ONLY=1 bash "$TMP/symlink-case/deploy-s5m-agent.sh" >/dev/null 2>&1; then
  echo "expected symlink helper directory rejection" >&2
  exit 1
fi
# wget-only hosts must also be able to bootstrap the standalone helper.
WGET_BIN="$TMP/wget-bin"
mkdir -p "$WGET_BIN" "$TMP/wget-single"
for tool in bash dirname install mktemp chmod mv rm grep cp python3; do
  ln -s "$(command -v "$tool")" "$WGET_BIN/$tool"
done
cat >"$WGET_BIN/wget" <<'MOCK'
#!/usr/bin/env bash
set -Eeuo pipefail
out="" url=""
while (($#)); do
  case "$1" in
    --output-document=*) out="${1#*=}"; shift ;;
    https://*) url="$1"; shift ;;
    *) shift ;;
  esac
done
[[ -n "$out" && -n "$url" ]]
case "$url" in
  */agent-image-export.sh) cp "$TEST_REPO_ROOT/scripts/lib/agent-image-export.sh" "$out" ;;
  */image-identity.sh) cp "$TEST_REPO_ROOT/scripts/lib/image-identity.sh" "$out" ;;
  *) exit 1 ;;
esac
MOCK
chmod +x "$WGET_BIN/wget"
cp "$ROOT/scripts/deploy-s5m-agent.sh" "$TMP/wget-single/deploy-s5m-agent.sh"
PATH="$WGET_BIN" S5M_DEPLOY_LIB_ONLY=1 /bin/bash "$TMP/wget-single/deploy-s5m-agent.sh"
[[ -f "$TMP/wget-single/lib/agent-image-export.sh" ]]
echo "deploy-s5m-agent helper bootstrap tests passed"
