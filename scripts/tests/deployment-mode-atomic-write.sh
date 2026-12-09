#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "\${BASH_SOURCE[0]}")/../.." && pwd -P)"
source "$ROOT/scripts/lib/deployment-mode.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
marker="$tmp/deployment-mode"
printf 'native-initializing\n' >"$marker"
s5m_write_deployment_mode "$marker" docker
[[ "$(cat "$marker")" == docker ]]
[[ "$(stat -c '%a' "$marker")" == 644 ]]
s5m_write_deployment_mode "$marker" native
[[ "$(cat "$marker")" == native ]]
if s5m_write_deployment_mode "$marker" invalid >/dev/null 2>&1; then
  echo "invalid deployment mode accepted" >&2
  exit 1
fi
[[ "$(cat "$marker")" == native ]]
ln -s "$tmp/target" "$tmp/symlink"
if s5m_write_deployment_mode "$tmp/symlink" docker >/dev/null 2>&1; then
  echo "symlink deployment marker accepted" >&2
  exit 1
fi
[[ -L "$tmp/symlink" ]]
[[ ! -e "$tmp/target" ]]
[[ -z "$(find "$tmp" -maxdepth 1 -name '.deployment-mode.*' -print -quit)" ]]
echo "Deployment mode atomic-write tests passed."
