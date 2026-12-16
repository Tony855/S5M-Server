#!/usr/bin/env bash
set -euo pipefail

python3 - <<'PY'
from pathlib import Path


# Validate the canonical categorized deployment manuals, not legacy-path compatibility pointers.
entry = Path("docs/deployment/DEPLOYMENT_GUIDE_CN.md").read_text(encoding="utf-8")
runbook = Path("docs/deployment/INSTALL_DEPLOY_RUNBOOK_CN.md").read_text(encoding="utf-8")
installer = Path("scripts/deploy-agent.sh").read_text(encoding="utf-8")
image_identity = Path("scripts/lib/image-identity.sh").read_text(encoding="utf-8")
legacy_entry = Path("scripts/install.sh").read_text(encoding="utf-8")
legacy_server_entry = Path("scripts/install-server.sh").read_text(encoding="utf-8")
compose_server_entry = Path("scripts/install-server-compose.sh").read_text(encoding="utf-8")
native_server_entry = Path("scripts/install-server-native.sh").read_text(encoding="utf-8")
readme = Path("README.md").read_text(encoding="utf-8")

assert "INSTALL_DEPLOY_RUNBOOK_CN.md" in entry, "deployment entry page must link to the canonical runbook"
assert "scripts/deploy-agent.sh" in runbook, "canonical runbook must identify the deployment script"
assert "unified source of truth" in readme and "not split into separate source repositories" in readme
assert "install-server.sh" in legacy_entry, "install.sh must delegate to the in-repository Server installer"
assert "MODE=\"native\"" in legacy_server_entry and "install-server-native.sh" in legacy_server_entry, "Server installer must default to native deployment"
assert "docker compose" in compose_server_entry, "optional Docker installer must deploy the in-repository Server Compose project"
assert "POSTGRES_VERSION=17" in native_server_entry and "postgresql-${POSTGRES_VERSION} postgresql-client-${POSTGRES_VERSION}" in native_server_entry, "native Server installer must provision PostgreSQL 17"
assert "S5M-Server 主控" in runbook and "scripts/install-server.sh" in runbook
assert "不在本仓库执行" not in runbook
section = runbook.split("## 5. 升级、备份与回滚", 1)[1].split("## 6. 发布与镜像来源", 1)[0]
required_docs = [
    "/usr/local/sbin/s5m-agent-deploy",
    "不要先删除现有容器",
    "启动/健康检查失败",
    "/opt/s5m-agent/data",
    "默认升级保留现有 `DATA_DIR`",
    "WIPE_DATA=1",
    "容器回滚不等于回滚共享",
    "记录镜像 tag、Image ID 和数据备份",
]
for value in required_docs:
    assert value in section, f"missing safe-upgrade documentation: {value}"

required_impl = [
    "s5m_resolve_image_id",
    "s5m_validate_image_identity",
    "BACKUP_NAME=",
    "restore_previous()",
    "rollback_on_exit()",
    'docker rename "$CONTAINER_NAME" "$BACKUP_NAME"',
    'docker rename "$BACKUP_NAME" "$CONTAINER_NAME"',
    'docker start "$CONTAINER_NAME"',
    "healthy",
    "docker rm",
]
for value in required_impl:
    source = image_identity if value in ("s5m_resolve_image_id", "s5m_validate_image_identity") else installer
    assert value in source, f"deployment script/helper is missing documented safeguard: {value}"
assert "s5m_resolve_image_id" in installer, "deployment entry point must use the shared immutable image-ID resolver"

print("Canonical Agent upgrade/rollback documentation matches deployment script safeguards.")
PY
