#!/usr/bin/env python3
"""Pure Plan v2 DNS endpoint policy compiler.

This module only renders a candidate nftables table. It never invokes nft,
Docker, systemd, or changes host state. The initial compiler deliberately
blocks direct access to DNS endpoints explicitly present in Plan v2; it does
not claim to block arbitrary, unlisted DoH over TCP/443.
"""
from __future__ import annotations

import ipaddress
import re

import plan


TABLE = "s5m_agent_dns_egress"
TABLE_RE = re.compile(r"^s5m_agent_dns_egress(?:_lab_[A-Za-z0-9_-]{1,64})?$")
OWNER = 'comment "managed-by:s5m-agent-dns-egress-v1"'


class CompileError(ValueError):
    pass


def _addresses(values):
    if not isinstance(values, (list, tuple)) or not values:
        raise CompileError("container addresses must be a non-empty list")
    parsed = []
    for raw in values:
        try:
            address = ipaddress.ip_address(raw)
        except (TypeError, ValueError) as exc:
            raise CompileError("container addresses must be IP literals") from exc
        if (address.is_unspecified or address.is_loopback or address.is_link_local
                or address.is_multicast or address.is_reserved):
            raise CompileError("container addresses must be unicast and non-reserved")
        if address not in parsed:
            parsed.append(address)
    return sorted(parsed, key=lambda item: (item.version, int(item)))


def _transport(endpoint):
    transport = endpoint["transport"]
    if transport in {"udp", "quic"}:
        return "udp"
    return "tcp"


def _endpoint_socket(endpoint):
    """Return exact (IP, L4 protocol, port) tuples for non-DNS plan endpoints."""
    protocol = _transport(endpoint)
    return {
        (ipaddress.ip_address(address), protocol, endpoint["port"])
        for address in endpoint["resolved_addresses"]
    }


def compile_plan_v2(plan_value, container_addresses, *, table=TABLE):
    """Validate Plan v2 and render a non-mutating DNS endpoint guard candidate.

    Routed upstreams are never allowlisted as direct destinations. Their
    literal resolver addresses are denied on their DNS transport/port. The
    only TCP/853 exception is an exact Plan bootstrap address. Any collision
    with a controller, proxy-node, or data-source socket is rejected rather
    than silently breaking the control/proxy path.
    """
    if not isinstance(table, str) or not TABLE_RE.fullmatch(table):
        raise CompileError("invalid or unsupported nftables table name")
    try:
        validated = plan.validate_plan(plan_value)
    except plan.PlanError as exc:
        raise CompileError(f"invalid Plan v2: {exc}") from exc
    if validated["schema_version"] != 2:
        raise CompileError("Plan v2 is required by the DNS endpoint compiler")

    sources = _addresses(container_addresses)
    bootstrap = {
        4: [ipaddress.ip_address(value) for value in validated["bootstrap"]["dot_ipv4"]],
        6: [ipaddress.ip_address(value) for value in validated["bootstrap"]["dot_ipv6"]],
    }
    dns_endpoints = validated["dns_upstreams"]
    if not dns_endpoints:
        raise CompileError("Plan v2 must contain at least one DNS upstream")

    # Never compile a DNS destination that aliases a separately permitted
    # control-plane, proxy-node or pinned data-source socket.
    permitted_sockets = _endpoint_socket(validated["controller"])
    for endpoint in validated["proxy_endpoints"] + validated["data_sources"]:
        permitted_sockets.update(_endpoint_socket(endpoint))

    bootstrap_sockets = {
        (address, "tcp", 853)
        for family_addresses in bootstrap.values()
        for address in family_addresses
    }
    dns_drops = set()
    for endpoint in dns_endpoints:
        role = endpoint["endpoint_role"]
        protocol = endpoint["protocol"]
        if role == "direct-upstream":
            raise CompileError("direct-upstream DNS is not supported")
        if role == "bootstrap":
            if protocol != "dot" or endpoint["port"] != 853 or endpoint["routing_intent"] != "direct":
                raise CompileError("bootstrap DNS must be direct DoT on TCP/853")
            for raw in endpoint["resolved_addresses"]:
                address = ipaddress.ip_address(raw)
                if address not in bootstrap[address.version]:
                    raise CompileError("bootstrap DNS endpoint is not present in the exact bootstrap allowlist")
            continue
        if role != "routed-upstream" or endpoint["routing_intent"] not in {"proxy", "rules"}:
            raise CompileError("routed DNS endpoint has an unsupported routing intent")

        if protocol in {"udp", "tcp"}:
            l4 = protocol
        elif protocol == "dot" or protocol == "doh":
            l4 = "tcp"
        else:
            l4 = "udp"
        socket_set = {
            (ipaddress.ip_address(raw), l4, endpoint["port"])
            for raw in endpoint["resolved_addresses"]
        }
        collision = socket_set & permitted_sockets
        if collision:
            raise CompileError("DNS endpoint socket conflicts with a controller, proxy-node or data-source socket")
        if socket_set & bootstrap_sockets:
            raise CompileError("routed DNS endpoint conflicts with an explicitly allowed bootstrap socket")
        dns_drops.update(socket_set)

    lines = [f"table inet {table} {{", f"  {OWNER};"]
    for chain_name, hook in (("input_guard", "input"), ("forward_guard", "forward")):
        lines += [
            f"  chain {chain_name} {{",
            f"    type filter hook {hook} priority -5; policy accept;",
        ]
        for source in sources:
            family = "ip" if source.version == 4 else "ip6"
            lines.append(f"    {family} saddr {source} udp dport {{ 53, 853 }} drop")
            lines.append(f"    {family} saddr {source} tcp dport 53 drop")
            allowed = bootstrap[source.version]
            if allowed:
                members = ", ".join(str(value) for value in sorted(allowed, key=int))
                lines.append(
                    f"    {family} saddr {source} tcp dport 853 {family} daddr {{ {members} }} accept"
                )
            lines.append(f"    {family} saddr {source} tcp dport 853 drop")
            for destination, l4, port in sorted(
                dns_drops, key=lambda item: (item[0].version, int(item[0]), item[1], item[2])
            ):
                dst_family = "ip" if destination.version == 4 else "ip6"
                lines.append(
                    f"    {family} saddr {source} {dst_family} daddr {destination} "
                    f"{l4} dport {port} drop"
                )
        lines.append("  }")
    lines.append("}")
    return {
        "table": table,
        "generation": validated["generation"],
        "config_sha256": validated["config_sha256"],
        "dns_endpoint_count": len(dns_endpoints),
        "direct_dns_drop_socket_count": len(dns_drops),
        "bootstrap_ipv4": [str(value) for value in bootstrap[4]],
        "bootstrap_ipv6": [str(value) for value in bootstrap[6]],
        "scope_warning": (
            "This candidate blocks direct access to DNS endpoints explicitly present in Plan v2. "
            "It does not block arbitrary unlisted DoH/HTTPS or prove zero DNS leakage."
        ),
        "nft_script": "\\n".join(lines) + "\\n",
    }
