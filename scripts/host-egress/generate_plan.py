#!/usr/bin/env python3
"""Generate a bounded egress plan only from explicitly declared, signed DNS evidence.

This tool never performs DNS lookups. Each hostname endpoint must reference one
or more signed evidence documents that are verified against the root trust
store and the exact active merged-config digest.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import evidence
import generation
import plan

MANIFEST_KEYS_V1 = {"schema_version", "controller", "bootstrap", "proxy_endpoints", "data_sources"}
MANIFEST_KEYS_V2 = MANIFEST_KEYS_V1 | {"dns_upstreams"}
DNS_MANIFEST_KEYS = {"host", "port", "endpoint_role", "protocol", "routing_intent", "proxy_group", "source_path", "evidence"}
ENDPOINT_KEYS = {"host", "port", "transport", "purpose", "source", "evidence"}
DATA_SOURCE_KEYS = ENDPOINT_KEYS | {"sha256"}


class GeneratorError(ValueError):
    pass


def _exact(value, keys, label):
    if not isinstance(value, dict) or set(value) != keys:
        raise GeneratorError(f"{label} must contain exactly: {', '.join(sorted(keys))}")


def _load_manifest(path: Path):
    raw = evidence._read_regular(path, 256 * 1024, "egress manifest", require_root=True)
    try:
        return json.loads(raw, object_pairs_hook=evidence._unique)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GeneratorError(f"manifest contains invalid strict JSON: {exc}") from exc


def _evidence_paths(raw_paths, base: Path):
    if not isinstance(raw_paths, list) or not 1 <= len(raw_paths) <= 2:
        raise GeneratorError("each hostname endpoint requires one or two signed evidence paths (A and/or AAAA)")
    loaded = []
    seen_types = set()
    for raw_path in raw_paths:
        if not isinstance(raw_path, str) or not raw_path or Path(raw_path).is_absolute():
            raise GeneratorError("evidence paths must be non-empty relative paths")
        relative = Path(raw_path)
        if any(part in ("..", "") for part in relative.parts):
            raise GeneratorError("evidence paths must not traverse outside the manifest directory")
        path = base / relative
        item = evidence._strict_file(path, 128 * 1024, "DNS evidence", require_root=True)
        qtype = item.get("qtype") if isinstance(item, dict) else None
        if qtype not in ("A", "AAAA") or qtype in seen_types:
            raise GeneratorError("evidence must contain at most one A and one AAAA document")
        seen_types.add(qtype)
        loaded.append(item)
    return loaded


def _resolved_endpoint(item, label, *, base, trust, config_digest, generation, now):
    host = item["host"]
    try:
        import ipaddress
        ipaddress.ip_address(host)
        is_literal = True
    except (ValueError, TypeError):
        is_literal = False
    if is_literal:
        raise GeneratorError(f"{label}.host is a literal IP; hostname evidence is not applicable")
    if not isinstance(host, str) or host != host.lower():
        raise GeneratorError(f"{label}.host must be a canonical lowercase hostname")
    try:
        hostname = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise GeneratorError(f"{label}.host is not a valid IDNA hostname") from exc
    if hostname != host:
        raise GeneratorError(f"{label}.host must already be in canonical ASCII IDNA form")
    verified, addresses, ttls, expiries = [], [], [], []
    for doc in _evidence_paths(item["evidence"], base):
        result = evidence.verify_evidence(
            doc, trust, expected_qname=host, expected_qtype=doc["qtype"],
            expected_config_sha256=config_digest, expected_generation=generation, now=now)
        verified.append(result)
        for answer in result["answers"]:
            if answer["address"] not in addresses:
                addresses.append(answer["address"])
            ttls.append(answer["ttl_seconds"])
        expiries.append(datetime.fromisoformat(result["expires_at"].replace("Z", "+00:00")))
    if not addresses:
        raise GeneratorError(f"{label} has no verified DNS answers")
    return {
        "host": host, "port": item["port"], "transport": item["transport"],
        "purpose": item["purpose"], "source": item["source"],
        "resolved_addresses": addresses, "resolution_ttl_seconds": min(ttls),
    }, min(expiries)


def _resolved_dns_upstream(item, label, *, base, trust, config_digest, generation, now):
    _exact(item, DNS_MANIFEST_KEYS, label)
    host = item["host"]
    if not isinstance(host, str):
        raise GeneratorError(f"{label}.host must be a string")
    try:
        import ipaddress
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if item["evidence"] != []:
            raise GeneratorError(f"{label} literal IP must not carry fabricated DNS evidence")
        endpoint = {
            "host": host, "port": item["port"], "endpoint_role": item["endpoint_role"],
            "protocol": item["protocol"], "routing_intent": item["routing_intent"],
            "proxy_group": item["proxy_group"], "source_path": item["source_path"],
            "resolved_addresses": [str(literal)], "resolution_ttl_seconds": 86400,
            "evidence_sha256": None,
        }
        plan._dns_upstream(endpoint, label)
        return endpoint, None
    if host != host.lower():
        raise GeneratorError(f"{label}.host must be a canonical lowercase hostname")
    try:
        if host.encode("idna").decode("ascii") != host:
            raise GeneratorError(f"{label}.host must already be canonical ASCII IDNA")
    except UnicodeError as exc:
        raise GeneratorError(f"{label}.host is not valid IDNA") from exc
    addresses, ttls, expiries, digests = [], [], [], []
    for doc in _evidence_paths(item["evidence"], base):
        verified = evidence.verify_evidence(
            doc, trust, expected_qname=host, expected_qtype=doc["qtype"],
            expected_config_sha256=config_digest, expected_generation=generation,
            expected_source_path=item["source_path"], expected_port=item["port"],
            expected_protocol=item["protocol"], expected_endpoint_role=item["endpoint_role"],
            now=now)
        for answer in verified["answers"]:
            if answer["address"] not in addresses:
                addresses.append(answer["address"])
            ttls.append(answer["ttl_seconds"])
        expiries.append(datetime.fromisoformat(verified["expires_at"].replace("Z", "+00:00")))
        digests.append((verified["qtype"], verified["document_sha256"]))
    if not addresses:
        raise GeneratorError(f"{label} has no verified DNS answers")
    digest_payload = "S5M-DNS-EVIDENCE-SET-v1\\n" + "".join(
        f"{qtype}:{digest}\\n" for qtype, digest in sorted(digests))
    endpoint = {
        "host": host, "port": item["port"], "endpoint_role": item["endpoint_role"],
        "protocol": item["protocol"], "routing_intent": item["routing_intent"],
        "proxy_group": item["proxy_group"], "source_path": item["source_path"],
        "resolved_addresses": addresses, "resolution_ttl_seconds": min(ttls),
        "evidence_sha256": hashlib.sha256(digest_payload.encode("ascii")).hexdigest(),
    }
    plan._dns_upstream(endpoint, label)
    return endpoint, min(expiries)


def build_plan(manifest, trust, *, config_digest: str, generation: int,
               evidence_base: Path, now: datetime | None = None):
    if not isinstance(manifest, dict) or type(manifest.get("schema_version")) is not int:
        raise GeneratorError("manifest schema_version must be an integer")
    manifest_version = manifest["schema_version"]
    expected_keys = MANIFEST_KEYS_V1 if manifest_version == 1 else MANIFEST_KEYS_V2 if manifest_version == 2 else set()
    if not expected_keys:
        raise GeneratorError("unsupported manifest schema_version")
    _exact(manifest, expected_keys, "manifest")
    if type(generation) is not int or generation < 1:
        raise GeneratorError("generation must be a positive integer")
    if not isinstance(config_digest, str) or len(config_digest) != 64 or any(c not in "0123456789abcdef" for c in config_digest):
        raise GeneratorError("active config digest must be a lowercase SHA-256 digest")
    current = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    if current.tzinfo != timezone.utc:
        raise GeneratorError("generator clock must be UTC")
    controller, bootstrap = manifest["controller"], manifest["bootstrap"]
    _exact(controller, ENDPOINT_KEYS, "controller")
    if controller["purpose"] != "control-plane" or controller["transport"] not in ("https", "wss") or controller["port"] not in (443, 8443):
        raise GeneratorError("controller must be an explicit HTTPS/WSS control-plane endpoint on port 443 or 8443")
    _exact(bootstrap, {"dot_ipv4", "dot_ipv6"}, "bootstrap")
    parsed_bootstrap = {"dot_ipv4": list(bootstrap["dot_ipv4"]), "dot_ipv6": list(bootstrap["dot_ipv6"])}
    endpoints, expiries = [], []
    controller_plan, expiry = _resolved_endpoint(controller, "controller", base=evidence_base,
        trust=trust, config_digest=config_digest, generation=generation, now=current)
    endpoints.append(controller_plan); expiries.append(expiry)

    proxies = manifest["proxy_endpoints"]
    sources = manifest["data_sources"]
    if not isinstance(proxies, list) or len(proxies) > 256:
        raise GeneratorError("proxy_endpoints must be a list of at most 256")
    if not isinstance(sources, list) or len(sources) > 64:
        raise GeneratorError("data_sources must be a list of at most 64")
    parsed_proxies, parsed_sources = [], []
    for index, item in enumerate(proxies):
        _exact(item, ENDPOINT_KEYS, f"proxy_endpoints[{index}]")
        if item["purpose"] != "proxy-node":
            raise GeneratorError("proxy endpoint purpose must be proxy-node")
        endpoint, expiry = _resolved_endpoint(item, f"proxy_endpoints[{index}]", base=evidence_base,
            trust=trust, config_digest=config_digest, generation=generation, now=current)
        parsed_proxies.append(endpoint); endpoints.append(endpoint); expiries.append(expiry)
    for index, item in enumerate(sources):
        _exact(item, DATA_SOURCE_KEYS, f"data_sources[{index}]")
        if item["purpose"] not in ("mihomo-release", "geoip-mmdb", "geoip-asn", "geosite", "rule-provider", "external-ui") or item["transport"] != "https":
            raise GeneratorError("data source must use an explicitly supported HTTPS purpose")
        checksum = item["sha256"]
        if not isinstance(checksum, str) or len(checksum) != 64 or any(c not in "0123456789abcdef" for c in checksum):
            raise GeneratorError("data source sha256 must be a lowercase SHA-256 digest")
        endpoint, expiry = _resolved_endpoint(item, f"data_sources[{index}]", base=evidence_base,
            trust=trust, config_digest=config_digest, generation=generation, now=current)
        parsed_sources.append({**endpoint, "sha256": checksum}); endpoints.append(endpoint); expiries.append(expiry)

    parsed_dns = []
    if manifest_version == 2:
        raw_dns = manifest["dns_upstreams"]
        if not isinstance(raw_dns, list) or not 1 <= len(raw_dns) <= 128:
            raise GeneratorError("dns_upstreams must contain 1 to 128 explicitly declared DNS endpoints")
        seen_dns = set()
        for index, item in enumerate(raw_dns):
            endpoint, expiry = _resolved_dns_upstream(
                item, f"dns_upstreams[{index}]", base=evidence_base, trust=trust,
                config_digest=config_digest, generation=generation, now=current)
            identity = (endpoint["source_path"], endpoint["host"], endpoint["port"], endpoint["protocol"])
            if identity in seen_dns:
                raise GeneratorError("dns_upstreams contains a duplicate endpoint")
            seen_dns.add(identity)
            parsed_dns.append(endpoint)
            endpoints.append(endpoint)
            if expiry is not None:
                expiries.append(expiry)

    generated = current
    # Keep a safety margin and never outlive any signed evidence or DNS TTL.
    max_ttl_expiry = min(generated + timedelta(seconds=e["resolution_ttl_seconds"]) for e in endpoints)
    expires = min(expiries + [max_ttl_expiry, generated + timedelta(hours=24)])
    if expires <= generated:
        raise GeneratorError("verified DNS evidence expires before the plan can be issued")
    result = {
        "schema_version": manifest_version, "generation": generation,
        "generated_at": generated.isoformat().replace("+00:00", "Z"),
        "expires_at": expires.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "config_sha256": config_digest, "controller": controller_plan,
        "bootstrap": parsed_bootstrap, "proxy_endpoints": parsed_proxies,
        "data_sources": parsed_sources,
        **({"dns_upstreams": parsed_dns} if manifest_version == 2 else {}),
    }
    return plan.validate_plan(result, now=current, expected_config_sha256=config_digest)


def _ensure_distinct_paths(args):
    roles = {
        "manifest": args.manifest,
        "trust store": args.trust_store,
        "active config": args.config_file,
        "generation state": args.generation_state,
        "generation lock": args.generation_state.with_name(args.generation_state.name + ".lock"),
        "plan output": args.output,
    }
    if getattr(args, "dns_extractor_json", None):
        roles["Go DNS extractor output"] = args.dns_extractor_json
    if getattr(args, "dns_evidence_map", None):
        roles["DNS evidence path map"] = args.dns_evidence_map
    resolved = {}
    for role, path in roles.items():
        canonical = Path(path).resolve()
        if canonical in resolved:
            raise GeneratorError(f"{role} path aliases {resolved[canonical]}; input, state and output paths must be distinct")
        resolved[canonical] = role


def _ensure_evidence_paths_distinct(manifest, args):
    """Prevent state/output writes from replacing signed evidence inputs."""
    protected = {
        Path(args.manifest).resolve(): "manifest",
        Path(args.trust_store).resolve(): "trust store",
        Path(args.config_file).resolve(): "active config",
        Path(args.generation_state).resolve(): "generation state",
        Path(args.generation_state).with_name(Path(args.generation_state).name + ".lock").resolve(): "generation lock",
        Path(args.output).resolve(): "plan output",
    }
    if getattr(args, "dns_extractor_json", None):
        protected[Path(args.dns_extractor_json).resolve()] = "Go DNS extractor output"
    if getattr(args, "dns_evidence_map", None):
        protected[Path(args.dns_evidence_map).resolve()] = "DNS evidence path map"
    for section in ("controller",):
        items = [manifest.get(section)] if isinstance(manifest, dict) else []
        for item in items:
            if not isinstance(item, dict):
                continue
            for raw_path in item.get("evidence", []) if isinstance(item.get("evidence", []), list) else []:
                if isinstance(raw_path, str) and raw_path and not Path(raw_path).is_absolute():
                    candidate = (Path(args.manifest).parent / raw_path).resolve()
                    if candidate in protected:
                        raise GeneratorError(f"DNS evidence path aliases {protected[candidate]}; evidence inputs must remain immutable")
    for section in ("proxy_endpoints", "data_sources", "dns_upstreams"):
        items = manifest.get(section, []) if isinstance(manifest, dict) else []
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            paths = item.get("evidence", [])
            if not isinstance(paths, list):
                continue
            for raw_path in paths:
                if isinstance(raw_path, str) and raw_path and not Path(raw_path).is_absolute():
                    candidate = (Path(args.manifest).parent / raw_path).resolve()
                    if candidate in protected:
                        raise GeneratorError(f"DNS evidence path aliases {protected[candidate]}; evidence inputs must remain immutable")

EXTRACTOR_DNS_KEYS = {"host", "port", "endpoint_role", "protocol", "routing_intent", "proxy_group", "source_path", "evidence"}
SOURCE_PATH_RE = re.compile(r"^(?:dns\.(?:nameserver-policy|proxy-server-nameserver-policy)\[[0-9]+\]\[[0-9]+\](?:\[[0-9]+\])*|dns\.(?!(?:nameserver-policy|proxy-server-nameserver-policy)\[)[a-z0-9-]+(?:\[[0-9]+\])+)")


def assemble_manifest_v2(base_manifest, extracted_upstreams, evidence_map):
    """Bind Go extractor output to explicit signed-evidence paths; never resolve names here."""
    _exact(base_manifest, MANIFEST_KEYS_V1, "base manifest")
    if base_manifest["schema_version"] != 1:
        raise GeneratorError("base manifest must use schema_version 1 before DNS v2 assembly")
    if not isinstance(extracted_upstreams, list) or not 1 <= len(extracted_upstreams) <= 128:
        raise GeneratorError("DNS extractor output must contain 1 to 128 upstreams")
    if not isinstance(evidence_map, dict):
        raise GeneratorError("DNS evidence map must be an object keyed by exact source_path")
    assembled, seen_paths = [], set()
    for index, item in enumerate(extracted_upstreams):
        _exact(item, EXTRACTOR_DNS_KEYS, f"dns extractor output[{index}]")
        host, port, role = item["host"], item["port"], item["endpoint_role"]
        protocol, intent, group = item["protocol"], item["routing_intent"], item["proxy_group"]
        source_path, embedded_evidence = item["source_path"], item["evidence"]
        if not isinstance(host, str) or not host or isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise GeneratorError(f"dns extractor output[{index}] has invalid host or port")
        if role not in ("bootstrap", "routed-upstream", "direct-upstream"):
            raise GeneratorError(f"dns extractor output[{index}] has unsupported endpoint_role")
        if protocol not in ("udp", "tcp", "dot", "doh", "doq", "doh3"):
            raise GeneratorError(f"dns extractor output[{index}] has unsupported protocol")
        if intent not in ("rules", "proxy", "direct"):
            raise GeneratorError(f"dns extractor output[{index}] has unsupported routing_intent")
        if not isinstance(source_path, str) or not SOURCE_PATH_RE.fullmatch(source_path) or source_path in seen_paths:
            raise GeneratorError(f"dns extractor output[{index}] has invalid or duplicate source_path")
        seen_paths.add(source_path)
        if embedded_evidence != []:
            raise GeneratorError("Go extractor evidence field must remain empty; supply paths through the explicit evidence map")
        if intent == "proxy":
            if not isinstance(group, str) or not group:
                raise GeneratorError(f"dns extractor output[{index}] proxy routing requires proxy_group")
        elif group is not None:
            raise GeneratorError(f"dns extractor output[{index}] non-proxy routing must not name proxy_group")
        paths = evidence_map.get(source_path)
        try:
            ipaddress.ip_address(host)
            is_literal = True
        except ValueError:
            is_literal = False
        if not isinstance(paths, list) or len(paths) > 2 or any(
            not isinstance(path, str) or not path or Path(path).is_absolute() or ".." in Path(path).parts
            for path in paths
        ):
            raise GeneratorError(f"DNS evidence map entry {source_path} must be a list of safe relative paths")
        if is_literal and paths:
            raise GeneratorError(f"literal DNS endpoint {source_path} must not have signed hostname evidence")
        if not is_literal and not 1 <= len(paths) <= 2:
            raise GeneratorError(f"hostname DNS endpoint {source_path} requires one or two signed evidence paths")
        assembled.append({key: item[key] for key in (
            "host", "port", "endpoint_role", "protocol", "routing_intent", "proxy_group", "source_path"
        )} | {"evidence": paths})
    if set(evidence_map) != seen_paths:
        raise GeneratorError("DNS evidence map contains missing or unused source_path entries")
    return {**base_manifest, "schema_version": 2, "dns_upstreams": assembled}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--trust-store", type=Path, required=True)
    parser.add_argument("--config-file", type=Path, required=True)
    parser.add_argument("--generation", type=int, required=True)
    parser.add_argument("--generation-state", type=Path, required=True, help="root-owned monotonic generation state file")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--dns-extractor-json", type=Path, help="root-owned JSON array emitted by the Go Mihomo DNS extractor")
    parser.add_argument("--dns-evidence-map", type=Path, help="root-owned JSON object mapping each source_path to signed evidence paths")
    args = parser.parse_args(argv)
    try:
        _ensure_distinct_paths(args)
        manifest = _load_manifest(args.manifest)
        if bool(args.dns_extractor_json) != bool(args.dns_evidence_map):
            raise GeneratorError("--dns-extractor-json and --dns-evidence-map must be supplied together")
        if args.dns_extractor_json:
            extracted = evidence._strict_file(args.dns_extractor_json, 256 * 1024, "Go DNS extractor output", require_root=True)
            evidence_map = evidence._strict_file(args.dns_evidence_map, 64 * 1024, "DNS evidence path map", require_root=True)
            manifest = assemble_manifest_v2(manifest, extracted, evidence_map)
        _ensure_evidence_paths_distinct(manifest, args)
        trust = evidence._strict_file(args.trust_store, 64 * 1024, "DNS trust store", require_root=True)
        config_raw = plan._read_bounded_regular_file(args.config_file, 16 * 1024 * 1024, "active config artifact")
        digest = hashlib.sha256(config_raw).hexdigest()
        generated = build_plan(manifest, trust, config_digest=digest, generation=args.generation,
                               evidence_base=args.manifest.parent)
        # Serialize the state transition and plan replacement: an older concurrent
        # invocation must never overwrite a newer generation's plan.
        with generation.generation_transaction(args.generation_state, args.generation):
            args.output.parent.mkdir(parents=True, exist_ok=True)
            temp = args.output.with_name(args.output.name + ".tmp")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(temp, flags, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as stream:
                    json.dump(generated, stream, sort_keys=True, separators=(",", ":"))
                    stream.write("\n")
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temp, args.output)
                dir_fd = os.open(args.output.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            finally:
                try:
                    temp.unlink()
                except FileNotFoundError:
                    pass
            print(json.dumps({"valid": True, "generation": generated["generation"],
                              "config_sha256": digest, "output": str(args.output)}, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
