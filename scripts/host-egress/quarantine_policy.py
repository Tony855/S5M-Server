#!/usr/bin/env python3
"""Pure compiler for the S5M Agent host-side egress quarantine policy.

The policy is bound to the exact host veth ingress interfaces. Source-IP-only
filters are insufficient because a container with packet capabilities can
spoof a different source address. This module only validates and renders
nftables text; it does not install rules or prove lifecycle readiness.
"""
from __future__ import annotations

import ipaddress
import re

TABLE = "s5m_agent_quarantine"
TABLE_RE = re.compile(r"^s5m_agent_quarantine(?:_lab_[A-Za-z0-9_-]{1,64})?$")
OWNER = 'comment "managed-by:s5m-agent-quarantine-v1"'
POLICY_KEYS = {
    "schema_version", "generation", "container_id", "container_addresses",
    "host_veth_interfaces", "controller_endpoints", "bootstrap_dot_addresses",
}
ENDPOINT_KEYS = {"address", "protocol", "port"}
_VETH = re.compile(r"^veth[A-Za-z0-9_.-]{0,10}$")


class QuarantinePolicyError(ValueError):
    """The quarantine policy is incomplete, ambiguous, or unsafe."""


def _ip(value: object, field: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if not isinstance(value, str):
        raise QuarantinePolicyError(f"{field} must be an IP literal")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise QuarantinePolicyError(f"{field} must be an IP literal") from exc
    if (address.is_unspecified or address.is_loopback or address.is_link_local
            or address.is_multicast or address.is_reserved):
        raise QuarantinePolicyError(f"{field} must be a unicast, non-reserved address")
    if str(address) != value:
        raise QuarantinePolicyError(f"{field} must use canonical IP notation")
    return address


def _address_list(value: object, field: str) -> list:
    if not isinstance(value, list) or not value:
        raise QuarantinePolicyError(f"{field} must be a non-empty list")
    result = []
    for raw in value:
        address = _ip(raw, field)
        if address in result:
            raise QuarantinePolicyError(f"{field} contains a duplicate address")
        result.append(address)
    return sorted(result, key=lambda item: (item.version, int(item)))


def validate_policy(value: object) -> dict:
    if not isinstance(value, dict) or set(value) != POLICY_KEYS:
        raise QuarantinePolicyError("policy must contain exactly the required schema-v1 fields")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise QuarantinePolicyError("schema_version 1 is required")
    if type(value["generation"]) is not int or value["generation"] <= 0:
        raise QuarantinePolicyError("generation must be a positive integer")
    container_id = value["container_id"]
    if not isinstance(container_id, str) or not re.fullmatch(r"[0-9a-f]{64}", container_id):
        raise QuarantinePolicyError("container_id must be the full lowercase 64-character Docker ID")

    addresses = _address_list(value["container_addresses"], "container_addresses")
    if {address.version for address in addresses} != {4, 6}:
        raise QuarantinePolicyError("container_addresses must include both IPv4 and IPv6")

    interfaces = value["host_veth_interfaces"]
    if not isinstance(interfaces, list) or not interfaces:
        raise QuarantinePolicyError("host_veth_interfaces must be a non-empty list")
    normalized_interfaces = []
    for name in interfaces:
        if not isinstance(name, str) or not _VETH.fullmatch(name):
            raise QuarantinePolicyError("host_veth_interfaces must contain exact Linux veth interface names")
        if name in normalized_interfaces:
            raise QuarantinePolicyError("host_veth_interfaces contains a duplicate interface")
        normalized_interfaces.append(name)

    endpoints = value["controller_endpoints"]
    if not isinstance(endpoints, list) or not endpoints:
        raise QuarantinePolicyError("controller_endpoints must be a non-empty list")
    controller = []
    seen = set()
    for item in endpoints:
        if not isinstance(item, dict) or set(item) != ENDPOINT_KEYS:
            raise QuarantinePolicyError("each controller endpoint must contain exactly address/protocol/port")
        address = _ip(item["address"], "controller endpoint address")
        protocol = item["protocol"]
        port = item["port"]
        if protocol not in ("tcp", "udp"):
            raise QuarantinePolicyError("controller endpoint protocol must be tcp or udp")
        if type(port) is not int or not 1 <= port <= 65535:
            raise QuarantinePolicyError("controller endpoint port must be between 1 and 65535")
        key = (address, protocol, port)
        if key in seen:
            raise QuarantinePolicyError("controller_endpoints contains a duplicate socket")
        seen.add(key)
        controller.append(key)

    bootstrap = _address_list(value["bootstrap_dot_addresses"], "bootstrap_dot_addresses")
    return {
        "generation": value["generation"],
        "container_id": container_id,
        "container_addresses": addresses,
        "host_veth_interfaces": sorted(normalized_interfaces),
        "controller_endpoints": sorted(
            controller, key=lambda item: (item[0].version, int(item[0]), item[1], item[2])
        ),
        "bootstrap_dot_addresses": bootstrap,
    }


def compile_quarantine_policy(value: object, *, table: str = TABLE) -> str:
    """Render interface-bound input/forward default-deny chains.

    Exact Master endpoint tuples and TCP/853 Bootstrap DoT are the only
    exceptions. Every other packet entering the host from an Agent veth is
    dropped regardless of its source address, covering source spoofing,
    userspace TUN egress and direct bypass on the same interface.
    """
    if not isinstance(table, str) or not TABLE_RE.fullmatch(table):
        raise QuarantinePolicyError("invalid or unsupported quarantine table name")
    policy = validate_policy(value)
    lines = [f"table inet {table} {{", f"  {OWNER};"]
    for chain_name, hook in (("input_quarantine", "input"), ("forward_quarantine", "forward")):
        lines.extend([
            f"  chain {chain_name} {{",
            f"    type filter hook {hook} priority -5; policy accept;",
        ])
        for interface in policy["host_veth_interfaces"]:
            for destination, protocol, port in policy["controller_endpoints"]:
                dst_family = "ip" if destination.version == 4 else "ip6"
                lines.append(
                    f'    iifname "{interface}" {dst_family} daddr {destination} '
                    f"{protocol} dport {port} accept"
                )
            for destination in policy["bootstrap_dot_addresses"]:
                dst_family = "ip" if destination.version == 4 else "ip6"
                lines.append(
                    f'    iifname "{interface}" {dst_family} daddr {destination} '
                    "tcp dport 853 accept"
                )
            lines.append(f'iifname "{interface}" drop')
        lines.append("  }")
    lines.append("}")
    return "\n".join(lines) + "\n"
