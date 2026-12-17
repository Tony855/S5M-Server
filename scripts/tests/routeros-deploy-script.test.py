#!/usr/bin/env python3
"""Static safety contract for the RouterOS one-click installer.

This does not emulate RouterOS or replace importing the script on a test router.
"""
from pathlib import Path

script = Path("scripts/routeros/s5m-agent-routeros-install.rsc").read_text(encoding="utf-8")

required = (
    'architecture-name',
    '$architecture != "arm64"',
    '$architecture != "x86_64"',
    'imageSHA256Verified != "yes"',
    's5m-agent-no-smartdns-linux-',
    'sha256sum -c',
    '/system/device-mode get container',
    '/system/package find where name="container" and disabled=no',
    'routerLanIPFound',
    'MOUNT_S5M_AGENT_DATA',
    '/export file=$backupName',
    'pre-s5m-agent',
    'dst=/data',
    'start-on-boot=yes',
    'logging=yes',
    'dns=223.5.5.5,223.6.6.6',
    'connection-nat-state=dstnat',
    'in-interface-list=$lanInterfaceList',
    'src-address=$managementCIDR',
    'dst-port=$managementPort',
    'to-ports=80',
    '172.31.255.0/30',
    'TUN: disabled',
)
for item in required:
    assert item in script, f"Missing RouterOS installer safeguard: {item}"

# The installer must fail closed on an existing container and must not remove
# existing RouterOS configuration or enable privileged transparent proxying.
assert 'find where name=$containerName' in script
assert ':error "已存在同名容器' in script
for forbidden in (
    '/container/remove',
    '/ip/firewall/nat/remove',
    '/ip/firewall/filter/remove',
    '/interface/veth/remove',
    'tun.enable: true',
    'devices=',
    'remote-image=',
    'dst-port=8088',
    'dst-port=7890',
):
    assert forbidden not in script, f"Unsafe or unintended command found: {forbidden}"

# Verify that all paths used for persistent state are on the configurable disk.
assert '($diskName . "/s5m-agent")' in script
assert '($baseDir . "/root")' in script
assert '($baseDir . "/data")' in script
assert '($diskName . "/tmp")' in script

print("RouterOS one-click installer static safety contract verified.")
