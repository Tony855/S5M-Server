#!/usr/bin/env python3
"""Strict, side-effect-free validator for versioned S5M Agent egress plans.

This module deliberately does not resolve names, install firewall rules, or
infer destinations. It validates an explicit plan emitted from a separately
verified runtime configuration. A valid plan is not proof of network isolation.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))+$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
PLAN_KEYS = {"schema_version", "generation", "generated_at", "expires_at", "config_sha256",
             "controller", "bootstrap", "proxy_endpoints", "data_sources"}
ENDPOINT_KEYS = {"host", "port", "transport", "purpose", "source", "resolved_addresses", "resolution_ttl_seconds"}
DATA_SOURCE_KEYS = ENDPOINT_KEYS | {"sha256"}


class PlanError(ValueError):
    pass


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise PlanError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def _exact_keys(value: dict, expected: set[str], label: str) -> None:
    if not isinstance(value, dict) or set(value) != expected:
        raise PlanError(f"{label} must contain exactly: {', '.join(sorted(expected))}")


def _timestamp(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise PlanError(f"{label} must be an RFC3339 UTC timestamp ending in Z")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise PlanError(f"{label} is not a valid RFC3339 timestamp") from exc
    if parsed.tzinfo != timezone.utc:
        raise PlanError(f"{label} must use UTC")
    return parsed


def _host(value: Any, label: str) -> str:
    if not isinstance(value, str) or value != value.strip() or not value or value.endswith("."):
        raise PlanError(f"{label} must be one exact canonical hostname or literal IP")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        host = value.lower()
        if value != host or not HOST_RE.fullmatch(host):
            raise PlanError(f"{label} must be a lowercase exact hostname; wildcards, suffixes and URLs are forbidden")
        return host
    if str(ip) != value or not ip.is_global or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        raise PlanError(f"{label} must be a canonical public global-unicast IP literal")
    return str(ip)


def _port(value: Any, label: str) -> int:
    if type(value) is not int or not 1 <= value <= 65535:
        raise PlanError(f"{label} must be an integer TCP/UDP port from 1 to 65535")
    return value


def _endpoint(value: Any, label: str, *, transports: set[str], purposes: set[str]) -> dict:
    _exact_keys(value, ENDPOINT_KEYS, label)
    host = _host(value["host"], f"{label}.host")
    port = _port(value["port"], f"{label}.port")
    transport = value["transport"]
    purpose = value["purpose"]
    source = value["source"]
    addresses = value["resolved_addresses"]
    ttl = value["resolution_ttl_seconds"]
    if not isinstance(transport, str) or transport not in transports:
        raise PlanError(f"{label}.transport is not allowed")
    if not isinstance(purpose, str) or purpose not in purposes:
        raise PlanError(f"{label}.purpose is not allowed")
    if not isinstance(source, str) or not source or len(source) > 160 or source.strip() != source:
        raise PlanError(f"{label}.source must identify a bounded provenance")
    if type(ttl) is not int or not 1 <= ttl <= 86400:
        raise PlanError(f"{label}.resolution_ttl_seconds must be an integer from 1 to 86400")
    if not isinstance(addresses, list) or not 1 <= len(addresses) <= 32:
        raise PlanError(f"{label}.resolved_addresses must contain 1 to 32 literal IPs")
    parsed_addresses = []
    for raw in addresses:
        if not isinstance(raw, str):
            raise PlanError(f"{label}.resolved_addresses entries must be strings")
        try:
            address = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise PlanError(f"{label}.resolved_addresses entries must be IP literals") from exc
        if str(address) != raw or not address.is_global or address.is_unspecified or address.is_loopback or address.is_link_local or address.is_multicast or address.is_reserved:
            raise PlanError(f"{label}.resolved_addresses contains a non-canonical, non-public or non-unicast address")
        if raw in parsed_addresses:
            raise PlanError(f"{label}.resolved_addresses contains a duplicate address")
        parsed_addresses.append(raw)
    try:
        literal_host = ipaddress.ip_address(host)
    except ValueError:
        literal_host = None
    if literal_host is not None and parsed_addresses != [str(literal_host)]:
        raise PlanError(f"{label}.resolved_addresses must exactly match its literal IP host")
    return {"host": host, "port": port, "transport": transport, "purpose": purpose,
            "source": source, "resolved_addresses": parsed_addresses,
            "resolution_ttl_seconds": ttl}


def _dns_upstream(value: Any, label: str) -> dict:
    """Validate a v2 DNS endpoint without conflating DNS protocol and proxy transport."""
    keys = {"host", "port", "endpoint_role", "protocol", "routing_intent",
            "proxy_group", "source_path", "resolved_addresses",
            "resolution_ttl_seconds", "evidence_sha256"}
    _exact_keys(value, keys, label)
    host = _host(value["host"], f"{label}.host")
    try:
        literal_host = ipaddress.ip_address(host)
    except ValueError:
        literal_host = None
    port = _port(value["port"], f"{label}.port")
    role, protocol, intent = value["endpoint_role"], value["protocol"], value["routing_intent"]
    if not isinstance(role, str) or role not in {"bootstrap", "routed-upstream", "direct-upstream"}:
        raise PlanError(f"{label}.endpoint_role is not allowed")
    if not isinstance(protocol, str) or protocol not in {"udp", "tcp", "dot", "doh", "doq", "doh3"}:
        raise PlanError(f"{label}.protocol is not allowed")
    if not isinstance(intent, str) or intent not in {"rules", "proxy", "direct"}:
        raise PlanError(f"{label}.routing_intent is not allowed")
    if not isinstance(value["source_path"], str) or not re.fullmatch(r"^(?:dns\.(?:nameserver-policy|proxy-server-nameserver-policy)\[[0-9]+\]\[[0-9]+\](?:\[[0-9]+\])*|dns\.(?!(?:nameserver-policy|proxy-server-nameserver-policy)\[)[a-z0-9-]+(?:\[[0-9]+\])+)", value["source_path"]):
        raise PlanError(f"{label}.source_path must identify an exact DNS configuration path")
    proxy_group = value["proxy_group"]
    if intent == "proxy":
        if not isinstance(proxy_group, str) or not proxy_group or len(proxy_group) > 128 or proxy_group.strip() != proxy_group:
            raise PlanError(f"{label}.proxy_group is required for proxy routing")
    elif proxy_group is not None:
        raise PlanError(f"{label}.proxy_group is only valid for proxy routing")
    if role == "bootstrap" and intent != "direct":
        raise PlanError(f"{label} bootstrap endpoints must use direct routing")
    if role == "direct-upstream" and intent != "direct":
        raise PlanError(f"{label} direct-upstream endpoints must use direct routing")
    if role == "direct-upstream":
        # Schema v2 has no independently validated authorization object. A
        # routing label alone is not permission to bypass the proxy path.
        # Keep direct-nameserver fail-closed until a versioned, exact-endpoint
        # authorization contract is implemented and consumed by the controller.
        raise PlanError(
            f"{label} direct-upstream is not authorized: schema v2 has no explicit direct-DNS authorization contract"
        )
    if role == "routed-upstream" and intent == "direct":
        raise PlanError(f"{label} routed-upstream endpoints cannot silently become direct")
    allowed_ports = {
        "udp": {53}, "tcp": {53}, "dot": {853},
        "doh": {443, 8443}, "doq": {853, 784, 8853},
        "doh3": {443, 8443},
    }
    if port not in allowed_ports[protocol]:
        raise PlanError(f"{label}.port is incompatible with DNS protocol {protocol}")
    addresses = value["resolved_addresses"]
    if not isinstance(addresses, list) or not 1 <= len(addresses) <= 32:
        raise PlanError(f"{label}.resolved_addresses must contain 1 to 32 literal IPs")
    parsed = []
    for raw in addresses:
        if not isinstance(raw, str):
            raise PlanError(f"{label}.resolved_addresses entries must be strings")
        try:
            address = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise PlanError(f"{label}.resolved_addresses entries must be IP literals") from exc
        if str(address) != raw or not address.is_global or address.is_unspecified or address.is_loopback or address.is_link_local or address.is_multicast or address.is_reserved:
            raise PlanError(f"{label}.resolved_addresses contains a non-public or non-canonical address")
        if raw in parsed:
            raise PlanError(f"{label}.resolved_addresses contains a duplicate")
        parsed.append(raw)
    ttl = value["resolution_ttl_seconds"]
    if type(ttl) is not int or not 1 <= ttl <= 86400:
        raise PlanError(f"{label}.resolution_ttl_seconds must be from 1 to 86400")
    evidence_digest = value["evidence_sha256"]
    if literal_host is not None:
        # A literal endpoint needs no DNS lookup evidence. Pin it exactly and
        # use null rather than a fabricated digest; _host already rejects
        # private, special-use and non-canonical addresses.
        if parsed != [str(literal_host)] or evidence_digest is not None:
            raise PlanError(f"{label} literal host must be the sole resolved address and have null evidence_sha256")
    elif not isinstance(evidence_digest, str) or not SHA256_RE.fullmatch(evidence_digest):
        raise PlanError(f"{label}.evidence_sha256 must bind the signed DNS evidence artifact")
    return {"host": host, "port": port, "endpoint_role": role, "protocol": protocol,
            "routing_intent": intent, "proxy_group": proxy_group,
            "source_path": value["source_path"], "resolved_addresses": parsed,
            "resolution_ttl_seconds": ttl, "evidence_sha256": evidence_digest}


def validate_plan(plan: Any, *, now: datetime | None = None,
                  expected_config_sha256: str | None = None) -> dict:
    if not isinstance(plan, dict) or type(plan.get("schema_version")) is not int:
        raise PlanError("plan schema_version must be an integer")
    schema_version = plan["schema_version"]
    expected_plan_keys = PLAN_KEYS if schema_version == 1 else PLAN_KEYS | {"dns_upstreams"} if schema_version == 2 else set()
    if not expected_plan_keys:
        raise PlanError("unsupported egress plan schema_version")
    _exact_keys(plan, expected_plan_keys, "plan")
    if type(plan["generation"]) is not int or plan["generation"] < 1:
        raise PlanError("generation must be a positive integer")
    generated = _timestamp(plan["generated_at"], "generated_at")
    expires = _timestamp(plan["expires_at"], "expires_at")
    current = now or datetime.now(timezone.utc)
    if generated > current.replace(microsecond=0):
        raise PlanError("generated_at cannot be in the future")
    if expires <= generated or (expires - generated).total_seconds() > 86400:
        raise PlanError("plan validity must be positive and no longer than 24 hours")
    if expires <= current:
        raise PlanError("egress plan is expired")
    digest = plan["config_sha256"]
    if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
        raise PlanError("config_sha256 must be a lowercase SHA-256 digest")
    if expected_config_sha256 is not None:
        if not isinstance(expected_config_sha256, str) or not SHA256_RE.fullmatch(expected_config_sha256):
            raise PlanError("expected active config digest must be a lowercase SHA-256 digest")
        if digest != expected_config_sha256:
            raise PlanError("egress plan config_sha256 does not match the active config artifact")

    controller = _endpoint(plan["controller"], "controller",
        transports={"https", "wss"}, purposes={"control-plane"})
    if controller["port"] not in (443, 8443):
        raise PlanError("controller port must be an explicitly supported TLS port (443 or 8443)")
    endpoints_for_ttl = [controller]

    bootstrap = plan["bootstrap"]
    _exact_keys(bootstrap, {"dot_ipv4", "dot_ipv6"}, "bootstrap")
    parsed_bootstrap = {"dot_ipv4": [], "dot_ipv6": []}
    for key, version in (("dot_ipv4", 4), ("dot_ipv6", 6)):
        values = bootstrap[key]
        if not isinstance(values, list) or len(values) > 16:
            raise PlanError(f"bootstrap.{key} must be a list of at most 16 IP literals")
        for raw in values:
            host = _host(raw, f"bootstrap.{key} entry")
            try:
                address = ipaddress.ip_address(host)
            except ValueError as exc:
                raise PlanError("bootstrap resolvers must be literal IP addresses, never hostnames") from exc
            if address.version != version or not address.is_global or str(address) != raw:
                raise PlanError(f"bootstrap.{key} entries must be canonical global IPv{version} addresses")
            if raw in parsed_bootstrap[key]:
                raise PlanError(f"bootstrap.{key} contains a duplicate address")
            parsed_bootstrap[key].append(raw)

    proxies = plan["proxy_endpoints"]
    if not isinstance(proxies, list) or len(proxies) > 256:
        raise PlanError("proxy_endpoints must be a list of at most 256 explicit endpoints")
    parsed_proxies = []
    seen = set()
    for index, item in enumerate(proxies):
        endpoint = _endpoint(item, f"proxy_endpoints[{index}]",
            transports={"tcp", "udp", "quic", "ws", "wss", "tls"},
            purposes={"proxy-node"})
        key = (endpoint["host"], endpoint["port"], endpoint["transport"])
        if key in seen:
            raise PlanError("proxy_endpoints contains a duplicate endpoint")
        seen.add(key)
        parsed_proxies.append(endpoint)
        endpoints_for_ttl.append(endpoint)

    dns_upstreams = []
    if schema_version == 2:
        raw_dns = plan["dns_upstreams"]
        if not isinstance(raw_dns, list) or len(raw_dns) > 128:
            raise PlanError("dns_upstreams must be a list of at most 128 explicitly modeled DNS endpoints")
        seen_dns = set()
        for index, item in enumerate(raw_dns):
            endpoint = _dns_upstream(item, f"dns_upstreams[{index}]")
            identity = (endpoint["source_path"], endpoint["host"], endpoint["port"], endpoint["protocol"])
            if identity in seen_dns:
                raise PlanError("dns_upstreams contains a duplicate endpoint")
            seen_dns.add(identity)
            dns_upstreams.append(endpoint)
            endpoints_for_ttl.append(endpoint)

    sources = plan["data_sources"]
    if not isinstance(sources, list) or len(sources) > 64:
        raise PlanError("data_sources must be a list of at most 64 explicitly pinned sources")
    parsed_sources = []
    for index, item in enumerate(sources):
        _exact_keys(item, DATA_SOURCE_KEYS, f"data_sources[{index}]")
        endpoint = _endpoint({k: item[k] for k in ENDPOINT_KEYS},
            f"data_sources[{index}]", transports={"https"},
            purposes={"mihomo-release", "geoip-mmdb", "geoip-asn", "geosite", "rule-provider", "external-ui"})
        checksum = item["sha256"]
        if not isinstance(checksum, str) or not SHA256_RE.fullmatch(checksum):
            raise PlanError(f"data_sources[{index}].sha256 must be a pinned SHA-256 digest")
        parsed_sources.append({**endpoint, "sha256": checksum})
        endpoints_for_ttl.append(endpoint)

    plan_lifetime = (expires - generated).total_seconds()
    if any(plan_lifetime > endpoint["resolution_ttl_seconds"] for endpoint in endpoints_for_ttl):
        raise PlanError("plan expiry exceeds an endpoint DNS resolution TTL")

    return {
        "schema_version": schema_version,
        "generation": plan["generation"],
        "generated_at": generated.isoformat().replace("+00:00", "Z"),
        "expires_at": expires.isoformat().replace("+00:00", "Z"),
        "config_sha256": digest,
        "controller": controller,
        "bootstrap": parsed_bootstrap,
        "proxy_endpoints": parsed_proxies,
        "data_sources": parsed_sources,
        **({"dns_upstreams": dns_upstreams} if schema_version == 2 else {}),
    }


def _read_bounded_regular_file(path: Path, limit: int, label: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise PlanError(f"{label} must be a regular file")
        if metadata.st_size > limit:
            raise PlanError(f"{label} exceeds {limit} bytes")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise PlanError(f"{label} exceeds {limit} bytes")
        return b"".join(chunks)
    finally:
        os.close(fd)


def load_plan(path: Path, *, now: datetime | None = None,
              expected_config_sha256: str | None = None) -> dict:
    raw = _read_bounded_regular_file(path, 256 * 1024, "egress plan")
    try:
        value = json.loads(raw, object_pairs_hook=_unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PlanError(f"invalid egress plan JSON: {exc}") from exc
    return validate_plan(value, now=now, expected_config_sha256=expected_config_sha256)


def canonical_plan_hash(plan: dict, *, now: datetime | None = None,
                         expected_config_sha256: str | None = None) -> str:
    validated = validate_plan(plan, now=now, expected_config_sha256=expected_config_sha256)
    payload = json.dumps(validated, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(payload).hexdigest()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("--config-file", type=Path, required=True,
                        help="exact active merged Mihomo config artifact bound to this plan")
    args = parser.parse_args(argv)
    try:
        config_raw = _read_bounded_regular_file(args.config_file, 16 * 1024 * 1024,
                                                "active config artifact")
        config_digest = hashlib.sha256(config_raw).hexdigest()
        validated = load_plan(args.plan, expected_config_sha256=config_digest)
        print(json.dumps({"valid": True, "generation": validated["generation"],
                          "plan_sha256": canonical_plan_hash(validated)}, sort_keys=True))
        return 0
    except (OSError, PlanError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
