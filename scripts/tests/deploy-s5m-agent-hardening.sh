#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="$ROOT/scripts/deploy-s5m-agent.sh"
bash -n "$SCRIPT"
python3 - "$SCRIPT" <<'PY'
from pathlib import Path
import subprocess, sys
source = Path(sys.argv[1]).read_text(encoding='utf-8')
assert 's5m_require_trusted_path "$HELPER_FILE" file' in source
assert 'healthy|n/a' not in source
assert 'n/a) err "官方 Agent 容器未配置 Docker HEALTHCHECK' in source
assert 'save_config || {' in source and '配置保存失败' in source
assert '19) 保存配置' not in source
assert 'change_data_dir()' not in source and 'change_ports()' not in source
assert 'AGENT_EXPORT_HELPER_BLOB_SHA=' in source and 'IDENTITY_HELPER_BLOB_SHA=' in source
assert 'S5M_WIPE_BACKUP_KEEP:-3' in source and 'prune_wipe_backups' in source
lines = source.splitlines()
start = lines.index('    if ! python3 - "$spec" <<\'PYPORT\'') + 1
end = lines.index('PYPORT', start)
validator = '\n'.join(lines[start:end])
def check(value, expected):
    result = subprocess.run(['python3', '-', value], input=validator, text=True, capture_output=True)
    assert (result.returncode == 0) == expected, (value, result.stderr)
for value in ('127.0.0.1:7890:7890/tcp', '[::1]:7890:7890/udp', '0.0.0.0:80:80/tcp', '443:443/tcp'): check(value, True)
for value in ('0.0.0.0:7890:7890/tcp', '7890:7890/tcp', '127.0.0.1:7890:99999/tcp', '127.0.0.1:6053:6053/tcp', '127.0.0.1:6054:6054/tcp', '127.0.0.1:6055:6055/tcp', 'bad:80:80/tcp'): check(value, False)
print('deploy-s5m-agent hardening tests passed')
PY
