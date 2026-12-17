#!/usr/bin/env python3
"""Guard the RouterOS egress contract against accidental scope weakening.

This is a documentation contract test only. It does not claim that RouterOS
firewall enforcement or command semantics have been implemented.
"""
from pathlib import Path

doc = Path("docs/dns/egress/ROUTEROS-AGENT-EGRESS-ALLOWLIST-CN.md").read_text(encoding="utf-8")
required = (
    "phase 1 contract; enforcement is not yet implemented",
    "`veth-s5m-agent`",
    "IPv4 and IPv6",
    "controller",
    "proxy",
    "data-source",
    "bootstrap-dot",
    "exact destination IP + protocol + port",
    "Drop every other new outbound packet",
    "MUST NOT be converted into direct allowlist entries",
    "MUST NOT receive RouterOS API credentials",
    "previous known-good generation",
    "authenticated",
    "RB5009 real-device acceptance remains a separate gate",
    "Linux host-veth/nftables implementation remains independent",
)
for item in required:
    assert item in doc, f"Missing RouterOS egress security contract: {item}"

for forbidden in (
    "production synchronization.",
    "RouterOS production firewall is changed by this contract-only stage.",
):
    assert forbidden not in doc, f"Contract overstates current implementation: {forbidden}"

print("RouterOS dual-stack egress allowlist design contract verified (not runtime enforcement).")
