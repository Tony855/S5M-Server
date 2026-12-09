#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/scripts"
cp "$ROOT/scripts/install-server.sh" "$TMP/scripts/install-server.sh"
cat >"$TMP/scripts/install-server-native.sh" <<'EOF'
#!/usr/bin/env bash
printf 'stub native installer ran\n'
exit "${STUB_EXIT_CODE:-0}"
EOF
cat >"$TMP/scripts/install-server-compose.sh" <<'EOF'
#!/usr/bin/env bash
printf 'stub compose installer ran\n'
exit "${STUB_EXIT_CODE:-0}"
EOF
chmod +x "$TMP/scripts/"*.sh

success_output="$(env -u STUB_EXIT_CODE bash "$TMP/scripts/install-server.sh" 2>&1)"
grep -Fq '[S5M-Server][RESULT] 安装成功' <<<"$success_output"
grep -Fq '[S5M-Server][RESULT] 部署模式：native' <<<"$success_output"
grep -Fq '[S5M-Server][RESULT] 退出代码：0' <<<"$success_output"

set +e
failure_output="$(STUB_EXIT_CODE=23 bash "$TMP/scripts/install-server.sh" --mode=docker 2>&1)"
failure_status=$?
set -e
[[ "$failure_status" -eq 23 ]]
grep -Fq '[S5M-Server][RESULT] 安装失败' <<<"$failure_output"
grep -Fq '[S5M-Server][RESULT] 部署模式：docker' <<<"$failure_output"
grep -Fq '[S5M-Server][RESULT] 退出代码：23' <<<"$failure_output"

printf 'Installer final result summary and exit-code propagation tests passed.\n'
