#!/usr/bin/env python3
"""Pure Plan v2 DNS endpoint egress policy compiler.

The compiler creates an exact outbound allowlist for a bridge-networked Agent:
Master control-plane, configured proxy nodes, configured data sources and the
explicit Bootstrap DoT resolvers. All other packets entering from the Agent's
host veth are dropped. It does not install rules or prove Docker embedded-DNS
coverage; that still requires disposable-host packet-capture acceptance.
"""
from __future__ import annotations

import ipaddress
import re

import plan


TABLE = "s5m_agent_dns_egress"
TABLE_RE = re.compile(r"^s5m_agent_dns_egress(?:_lab_[A-Za-z0-9_-]{1,64})?$")
OWNER = 'comment "managed-by:s5m-agent-dns-egress-v1"'
_VETH = re.compile(r"^veth[A-Za-z0-9_.-]{0,11}$")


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


def _interfaces(values):
    if not isinstance(values, (list, tuple)) or not values:
        raise CompileError("exact host veth interfaces are required")
    result = []
    for value in values:
        if not isinstance(value, str) or not _VETH.fullmatch(value):
            raise CompileError("host veth interfaces must be exact Linux veth names")
        if value in result:
            raise CompileError("host veth interfaces contain a duplicate")
        result.append(value)
    return sorted(result)


def _transport(endpoint):
    transport = endpoint["transport"]
    if transport in {"udp", "quic"}:
        return "udp"
    return "tcp"


def _endpoint_sockets(endpoint):
    """Return exact (IP, L4 protocol, port) tuples for a permitted endpoint."""
    protocol = _transport(endpoint)
    return {
        (ipaddress.ip_address(address), protocol, endpoint["port"])
        for address in endpoint["resolved_addresses"]
    }


def compile_plan_v2(plan_value, container_addresses, *, host_veth_interfaces, table=TABLE):
    """Render a non-mutating, interface-bound default-deny egress candidate."""
    if not isinstance(table, str) or not TABLE_RE.fullmatch(table):
        raise CompileError("invalid or unsupported nftables table name")
    try:
        validated = plan.validate_plan(plan_value)
    except plan.PlanError as exc:
        raise CompileError(f"invalid Plan v2: {exc}") from exc
    if validated["schema_version"] != 2:
        raise CompileError("Plan v2 is required by the DNS endpoint compiler")

    # Keep the address snapshot in the compilation contract: it is included in
    # the caller's identity binding and must be revalidated around nft apply.
    sources = _addresses(container_addresses)
    interfaces = _interfaces(host_veth_interfaces)
    bootstrap = {
        4: [ipaddress.ip_address(value) for value in validated["bootstrap"]["dot_ipv4"]],
        6: [ipaddress.ip_address(value) for value in validated["bootstrap"]["dot_ipv6"]],
    }
    dns_endpoints = validated["dns_upstreams"]
    if not dns_endpoints:
        raise CompileError("Plan v2 must contain at least one DNS upstream")

    # Only these explicitly extracted sockets may leave the Agent directly.
    permitted_sockets = _endpoint_sockets(validated["controller"])
    for endpoint in validated["proxy_endpoints"] + validated["data_sources"]:
        permitted_sockets.update(_endpoint_sockets(endpoint))

    bootstrap_sockets = {(address, "tcp", 853)
                         for family_addresses in bootstrap.values()
                         for address in family_addresses}
    permitted_sockets.update(bootstrap_sockets)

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
        elif protocol in {"dot", "doh"}:
            l4 = "tcp"
        else:
            l4 = "udp"
        socket_set = {
            (ipaddress.ip_address(raw), l4, endpoint["port"])
            for raw in endpoint["resolved_addresses"]
        }
        if socket_set & permitted_sockets:
            raise CompileError("DNS endpoint socket conflicts with an explicitly permitted control, proxy, data or bootstrap socket")
        dns_drops.update(socket_set)

    # Reject ambiguous bootstrap overlaps with non-bootstrap destinations.
    non_bootstrap_permitted = permitted_sockets - bootstrap_sockets
    if bootstrap_sockets & non_bootstrap_permitted:
        raise CompileError("Bootstrap socket conflicts with a controller, proxy-node or data-source socket")

    lines = [f"table inet {table} {{", f"  {OWNER};"]
    for chain_name, hook in (("input_guard", "input"), ("forward_guard", "forward")):
        lines += [
            f"  chain {chain_name} {{",
            f"    type filter hook {hook} priority -5; policy accept;",
        ]
        for interface in interfaces:
            # Exact Master WSS/control-plane and configured proxy/data sockets.
            for destination, l4, port in sorted(
                permitted_sockets,
                key=lambda item: (item[0].version, int(item[0]), item[1], item[2]),
            ):
                family = "ip" if destination.version == 4 else "ip6"
                lines.append(
                    f'    iifname "{interface}" {family} daddr {destination} '
                    f"{l4} dport {port} accept"
                )
            # Routed DNS upstreams are intentionally not direct allowlist entries.
            for destination, l4, port in sorted(
                dns_drops,
                key=lambda item: (item[0].version, int(item[0]), item[1], item[2]),
            ):
                family = "ip" if destination.version == 4 else "ip6"
                lines.append(
                    f'    iifname "{interface}" {family} daddr {destination} '
                    f"{l4} dport {port} drop"
                )
            # This catches unlisted DoH over TCP/443, DoH3 over UDP/443,
            # direct DNS/DoT/DoQ and every other unauthorized direct egress.
            lines.append(f'    iifname "{interface}" drop')
        lines.append("  }")
    lines.append("}")
    return {
        "table": table,
        "generation": validated["generation"],
        "config_sha256": validated["config_sha256"],
        "container_addresses": [str(value) for value in sources],
        "host_veth_interfaces": interfaces,
        "dns_endpoint_count": len(dns_endpoints),
        "direct_dns_drop_socket_count": len(dns_drops),
        "permitted_socket_count": len(permitted_sockets),
        "bootstrap_ipv4": [str(value) for value in bootstrap[4]],
        "bootstrap_ipv6": [str(value) for value in bootstrap[6]],
        "scope_warning": (
            "This candidate applies an exact direct-egress allowlist to the Agent veth. "
            "Docker embedded-DNS upstream forwarding and the full host lifecycle still require "
            "disposable-host packet-capture acceptance; this is not yet a production zero-leak guarantee."
        ),
        "nft_script": "\n".join(lines) + "\n",
    }
