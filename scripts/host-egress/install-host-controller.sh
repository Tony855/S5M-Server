#!/usr/bin/env bash
set -Eeuo pipefail
[[ ${EUID} -eq 0 ]] || { echo '请使用 root 运行' >&2; exit 1; }

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CONFIG=/etc/s5m-agent-egress/config.json
DEST=/usr/local/libexec/s5m-agent-egress

for cmd in python3 docker nft systemctl install openssl; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "缺少宿主机依赖：$cmd" >&2; exit 1; }
done
systemctl is-active --quiet docker.service || {
  echo "Docker 服务必须先处于 active 状态" >&2
  exit 1
}
[[ -f "$CONFIG" && ! -L "$CONFIG" ]] || {
  echo "缺少安全配置文件：$CONFIG（请先按 README 创建 root:root 0600 配置）" >&2
  exit 1
}

# Validate the protected config and the live container before installing units.
python3 "$ROOT/controller.py" check --config "$CONFIG"

install -d -o root -g root -m 0755 "$DEST" /etc/s5m-agent-egress
install -d -o root -g root -m 0700 /etc/s5m-agent-quarantine /var/lib/s5m-agent-quarantine
for module in controller.py event_monitor.py container_identity.py nft_transaction.py active_runtime_config.py active_runtime_lifecycle.py attestation.py host_attestation_pipeline.py quarantine_policy.py quarantine_identity_binding.py quarantine_nft_transaction.py quarantine_attestation.py quarantine_runtime_controller.py; do
  install -o root -g root -m 0755 "$ROOT/$module" "$DEST/$module"
done
install -o root -g root -m 0755 "$ROOT/provision_attestation_keys.py" "$DEST/provision_attestation_keys.py"
install -d -o root -g root -m 0700 /var/lib/s5m-agent-egress
python3 "$DEST/provision_attestation_keys.py"
python3 -m py_compile "$DEST"/*.py
rm -rf "$DEST/__pycache__"
install -o root -g root -m 0644 "$ROOT/s5m-agent-egress.service" /etc/systemd/system/s5m-agent-egress.service
install -o root -g root -m 0644 "$ROOT/s5m-agent-egress.timer" /etc/systemd/system/s5m-agent-egress.timer
install -o root -g root -m 0644 "$ROOT/s5m-agent-egress-events.service" /etc/systemd/system/s5m-agent-egress-events.service

systemctl daemon-reload
systemctl enable --now s5m-agent-egress.timer
# Event-driven reconciliation handles lifecycle changes; the timer is the
# fallback for lost events and Docker daemon restarts.
systemctl enable --now s5m-agent-egress-events.service
systemctl start s5m-agent-egress.service
systemctl --no-pager --full status s5m-agent-egress.timer s5m-agent-egress-events.service
