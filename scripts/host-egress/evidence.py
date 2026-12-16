#!/usr/bin/env python3
"""Fail-closed verifier for signed DNS resolution evidence (Ed25519 via OpenSSL)."""
from __future__ import annotations

import argparse
import base64
import binascii
import ipaddress
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

EVIDENCE_KEYS = {"schema_version", "resolver_id", "qname", "qtype", "answers",
                 "observed_at", "expires_at", "config_sha256", "generation",
                 "key_id", "signature"}
EVIDENCE_KEYS_V2 = EVIDENCE_KEYS | {"source_path", "port", "protocol", "endpoint_role"}
DNS_PROTOCOL_PORTS = {
    "udp": {53}, "tcp": {53}, "dot": {853},
    "doh": {443, 8443}, "doq": {853, 784, 8853},
    "doh3": {443, 8443},
}
DNS_SOURCE_PATH_RE = re.compile(r"^(?:dns\.(?:nameserver-policy|proxy-server-nameserver-policy)\[[0-9]+\]\[[0-9]+\](?:\[[0-9]+\])*|dns\.(?!(?:nameserver-policy|proxy-server-nameserver-policy)\[)[a-z0-9-]+(?:\[[0-9]+\])+)")
ANSWER_KEYS = {"family", "address", "ttl_seconds"}
KEY_KEYS = {"key_id", "resolver_id", "public_key_pem", "not_before", "not_after", "revoked"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
QNAME_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))+$")


class EvidenceError(ValueError):
    pass


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def _exact(value, keys, label):
    if not isinstance(value, dict) or set(value) != keys:
        raise EvidenceError(f"{label} must contain exactly: {', '.join(sorted(keys))}")


def _time(value, label):
    if not isinstance(value, str) or not value.endswith("Z"):
        raise EvidenceError(f"{label} must be a UTC timestamp ending in Z")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise EvidenceError(f"{label} is invalid") from exc
    if parsed.tzinfo != timezone.utc or parsed.microsecond:
        raise EvidenceError(f"{label} must be whole-second UTC")
    return parsed


def _read_regular(path: Path, limit: int, label: str, *, require_root: bool):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    if require_root:
        current = Path("/")
        for part in path.absolute().parts[1:-1]:
            current = current / part
            parent_st = current.lstat()
            if not stat.S_ISDIR(parent_st.st_mode) or parent_st.st_uid != 0 or parent_st.st_mode & 0o022:
                raise EvidenceError(f"{label} parent directory must be root-owned and not group/world writable")
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise EvidenceError(f"{label} must be a bounded regular file")
        if require_root and (st.st_uid != 0 or st.st_mode & 0o077):
            raise EvidenceError(f"{label} must be root-owned and mode 0600 or stricter")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, min(65536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise EvidenceError(f"{label} exceeds {limit} bytes")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _strict_file(path: Path, limit: int, label: str, *, require_root: bool):
    raw = _read_regular(path, limit, label, require_root=require_root)
    try:
        return json.loads(raw, object_pairs_hook=_unique)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"{label} contains invalid strict JSON: {exc}") from exc


def _canonical_payload(evidence):
    unsigned = {key: value for key, value in evidence.items() if key != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _verify_ed25519(public_key_pem: str, payload: bytes, signature: bytes):
    with tempfile.TemporaryDirectory(prefix="s5m-dns-evidence-") as temp:
        os.chmod(temp, 0o700)
        root = Path(temp)
        key_path, payload_path, signature_path = root / "key.pem", root / "payload", root / "signature"
        key_path.write_text(public_key_pem, encoding="ascii")
        payload_path.write_bytes(payload)
        signature_path.write_bytes(signature)
        for path in (key_path, payload_path, signature_path):
            os.chmod(path, 0o600)
        try:
            proc = subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(key_path),
                 "-rawin", "-in", str(payload_path), "-sigfile", str(signature_path)],
                text=True, capture_output=True, timeout=5, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise EvidenceError(f"OpenSSL Ed25519 verifier unavailable or failed: {exc}") from exc
        if proc.returncode != 0:
            raise EvidenceError("DNS evidence Ed25519 signature verification failed")


def canonical_signed_document_sha256(evidence) -> str:
    """Hash the canonical complete signed evidence document, including signature."""
    if not isinstance(evidence, dict) or set(evidence) not in (EVIDENCE_KEYS, EVIDENCE_KEYS_V2):
        raise EvidenceError("DNS evidence must be a complete signed v1 or v2 document")
    payload = json.dumps(evidence, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True).encode("ascii")
    return hashlib.sha256(payload).hexdigest()

def verify_evidence(evidence, trust_store, *, expected_qname: str,
                    expected_qtype: str, expected_config_sha256: str,
                    expected_generation: int, expected_source_path: str | None = None,
                    expected_port: int | None = None, expected_protocol: str | None = None,
                    expected_endpoint_role: str | None = None,
                    now: datetime | None = None):
    if not isinstance(evidence, dict) or type(evidence.get("schema_version")) is not int:
        raise EvidenceError("DNS evidence schema_version must be an integer")
    schema_version = evidence["schema_version"]
    expected_keys = EVIDENCE_KEYS if schema_version == 1 else EVIDENCE_KEYS_V2 if schema_version == 2 else set()
    if not expected_keys:
        raise EvidenceError("unsupported DNS evidence schema_version")
    _exact(evidence, expected_keys, "DNS evidence")
    context_expected = (expected_source_path, expected_port, expected_protocol, expected_endpoint_role)
    if any(value is not None for value in context_expected):
        if schema_version != 2 or any(value is None for value in context_expected):
            raise EvidenceError("endpoint-bound DNS evidence v2 is required for this DNS upstream")
    if schema_version == 2:
        source_path, port, protocol, endpoint_role = (
            evidence["source_path"], evidence["port"], evidence["protocol"], evidence["endpoint_role"])
        if not isinstance(source_path, str) or not DNS_SOURCE_PATH_RE.fullmatch(source_path):
            raise EvidenceError("source_path is not a canonical DNS configuration path")
        if type(port) is not int or not 1 <= port <= 65535:
            raise EvidenceError("endpoint-bound DNS evidence port is invalid")
        if not isinstance(protocol, str) or protocol not in DNS_PROTOCOL_PORTS or port not in DNS_PROTOCOL_PORTS[protocol]:
            raise EvidenceError("endpoint-bound DNS evidence protocol and port are incompatible")
        if not isinstance(endpoint_role, str) or endpoint_role not in {"bootstrap", "routed-upstream", "direct-upstream"}:
            raise EvidenceError("endpoint-bound DNS evidence endpoint_role is invalid")
        if (source_path, port, protocol, endpoint_role) != context_expected and any(
            value is not None for value in context_expected
        ):
            raise EvidenceError("signed DNS evidence endpoint identity does not match source_path/port/protocol/role")
    resolver_id, key_id = evidence["resolver_id"], evidence["key_id"]
    if not isinstance(resolver_id, str) or not resolver_id or len(resolver_id) > 128:
        raise EvidenceError("resolver_id is invalid")
    if not isinstance(key_id, str) or not key_id or len(key_id) > 128:
        raise EvidenceError("key_id is invalid")
    qname, qtype = evidence["qname"], evidence["qtype"]
    if not isinstance(qname, str) or not QNAME_RE.fullmatch(qname) or qname != expected_qname:
        raise EvidenceError("qname is not canonical or does not match the requested name")
    if qtype not in ("A", "AAAA") or qtype != expected_qtype:
        raise EvidenceError("qtype must match the requested A or AAAA query")
    if not isinstance(evidence["config_sha256"], str) or not SHA256_RE.fullmatch(evidence["config_sha256"]):
        raise EvidenceError("config_sha256 is invalid")
    if evidence["config_sha256"] != expected_config_sha256:
        raise EvidenceError("DNS evidence does not match the active config digest")
    if type(evidence["generation"]) is not int or evidence["generation"] != expected_generation or expected_generation < 1:
        raise EvidenceError("DNS evidence generation mismatch or rollback")

    observed = _time(evidence["observed_at"], "observed_at")
    expires = _time(evidence["expires_at"], "expires_at")
    current = now or datetime.now(timezone.utc)
    if observed > current.replace(microsecond=0) or expires <= current or expires <= observed:
        raise EvidenceError("DNS evidence is future-dated or expired")

    answers = evidence["answers"]
    if not isinstance(answers, list) or not 1 <= len(answers) <= 32:
        raise EvidenceError("answers must contain 1 to 32 direct A/AAAA records")
    seen, ttls = set(), []
    for index, answer in enumerate(answers):
        _exact(answer, ANSWER_KEYS, f"answers[{index}]")
        family, raw, ttl = answer["family"], answer["address"], answer["ttl_seconds"]
        expected_family = 4 if qtype == "A" else 6
        if type(family) is not int or family != expected_family:
            raise EvidenceError("answer address family does not match qtype")
        if type(ttl) is not int or not 1 <= ttl <= 86400:
            raise EvidenceError("answer TTL must be an integer from 1 to 86400")
        try:
            address = ipaddress.ip_address(raw)
        except (ValueError, TypeError) as exc:
            raise EvidenceError("answer address must be an IP literal") from exc
        if address.version != family or str(address) != raw or not address.is_global or address.is_multicast or address.is_reserved:
            raise EvidenceError("answer contains a non-canonical or non-public unicast address")
        if raw in seen:
            raise EvidenceError("answers contain a duplicate address")
        seen.add(raw)
        ttls.append(ttl)
    if expires > observed.replace(microsecond=0) + __import__("datetime").timedelta(seconds=min(ttls)):
        raise EvidenceError("evidence expiry exceeds the shortest answer TTL")

    _exact(trust_store, {"schema_version", "keys"}, "trust store")
    if type(trust_store["schema_version"]) is not int or trust_store["schema_version"] != 1:
        raise EvidenceError("unsupported trust store schema_version")
    keys = trust_store["keys"]
    if not isinstance(keys, list) or len(keys) > 128:
        raise EvidenceError("trust store keys must be a list of at most 128 entries")
    matches = []
    for item in keys:
        _exact(item, KEY_KEYS, "trust key")
        if item["key_id"] == key_id:
            matches.append(item)
    if len(matches) != 1:
        raise EvidenceError("unknown or duplicate signing key_id")
    key = matches[0]
    if key["resolver_id"] != resolver_id or type(key["revoked"]) is not bool or key["revoked"]:
        raise EvidenceError("signing key is revoked or not bound to this resolver")
    not_before, not_after = _time(key["not_before"], "key.not_before"), _time(key["not_after"], "key.not_after")
    if not_before > observed or not_after <= current or not_after <= observed or not_after <= not_before:
        raise EvidenceError("signing key is outside its validity window")
    pem = key["public_key_pem"]
    if not isinstance(pem, str) or len(pem) > 2048 or "BEGIN PUBLIC KEY" not in pem:
        raise EvidenceError("trust key must contain a bounded PEM public key")
    try:
        signature = base64.b64decode(evidence["signature"], validate=True)
    except (binascii.Error, ValueError, TypeError) as exc:
        raise EvidenceError("signature must be valid base64") from exc
    if len(signature) != 64:
        raise EvidenceError("Ed25519 signature must be exactly 64 bytes")
    _verify_ed25519(pem, _canonical_payload(evidence), signature)
    result = {"valid": True, "resolver_id": resolver_id, "qname": qname, "qtype": qtype,
              "answers": answers, "generation": expected_generation,
              "config_sha256": expected_config_sha256, "expires_at": evidence["expires_at"],
              "document_sha256": canonical_signed_document_sha256(evidence)}
    if schema_version == 2:
        result.update({key: evidence[key] for key in ("source_path", "port", "protocol", "endpoint_role")})
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--trust-store", type=Path, required=True)
    parser.add_argument("--qname", required=True)
    parser.add_argument("--qtype", choices=("A", "AAAA"), required=True)
    parser.add_argument("--config-sha256", required=True)
    parser.add_argument("--generation", type=int, required=True)
    args = parser.parse_args(argv)
    try:
        evidence = _strict_file(args.evidence, 128 * 1024, "DNS evidence", require_root=True)
        trust = _strict_file(args.trust_store, 64 * 1024, "DNS trust store", require_root=True)
        result = verify_evidence(evidence, trust, expected_qname=args.qname,
                                 expected_qtype=args.qtype,
                                 expected_config_sha256=args.config_sha256,
                                 expected_generation=args.generation)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, EvidenceError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
