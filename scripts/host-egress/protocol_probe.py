#!/usr/bin/env python3
"""Real DNS-over-TLS, DNS-over-QUIC and DoH-over-HTTP/3 probe client."""
from __future__ import annotations

import argparse
import base64
import json
import socket
import struct
import subprocess
import tempfile
from pathlib import Path


RESOLVERS = {
    4: ("1.1.1.1", "cloudflare-dns.com"),
    6: ("2606:4700:4700::1111", "cloudflare-dns.com"),
}


def build_dns_query(name: str, qtype: str) -> tuple[bytes, int]:
    if qtype not in {"A", "AAAA"}:
        raise ValueError("query type must be A or AAAA")
    query_id = 0x5A5A
    labels = name.rstrip(".").split(".")
    if not labels or any(not label or len(label.encode("idna")) > 63 for label in labels):
        raise ValueError("invalid DNS query name")
    question = b"".join(bytes([len(label.encode("idna"))]) + label.encode("idna") for label in labels) + b"\0"
    question += struct.pack("!HH", 1, 1 if qtype == "A" else 28)
    return struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + question, query_id


def validate_dns_response(payload: bytes, query_id: int) -> None:
    if len(payload) < 12:
        raise ValueError("DoH response is shorter than a DNS header")
    response_id, flags, questions, answers, _, _ = struct.unpack("!HHHHHH", payload[:12])
    if response_id != query_id or not (flags & 0x8000) or questions != 1 or answers < 1:
        raise ValueError("DoH response does not match the DNS query or has no answer")
    if flags & 0x000F:
        raise ValueError(f"DNS response returned rcode={flags & 0x000F}")


def run_kdig(protocol: str, name: str, qtype: str, family: int, timeout: int) -> dict:
    if protocol not in {"dot", "doq"}:
        raise ValueError("kdig protocol must be dot or doq")
    resolver, hostname = RESOLVERS[family]
    transport = "+tls" if protocol == "dot" else "+quic"
    args = [
        "kdig", transport, "+tls-ca", f"+tls-hostname={hostname}",
        f"+timeout={timeout}", "+retry=0", f"@{resolver}", "-p", "853",
        name, qtype,
    ]
    if family == 6:
        args.insert(1, "-6")
    result = subprocess.run(args, text=True, capture_output=True, check=False)
    return {
        "protocol": protocol, "family": family, "query_type": qtype,
        "success": result.returncode == 0,
        "returncode": result.returncode,
        "stdout": result.stdout[-4000:], "stderr": result.stderr[-4000:],
    }


def run_doh3(name: str, qtype: str, family: int, timeout: int) -> dict:
    resolver, hostname = RESOLVERS[family]
    query, query_id = build_dns_query(name, qtype)
    encoded = base64.urlsafe_b64encode(query).rstrip(b"=").decode("ascii")
    resolve_ip = f"[{resolver}]" if family == 6 else resolver
    with tempfile.TemporaryDirectory(prefix="s5m-doh3-") as temp:
        response_path = Path(temp) / "response.bin"
        url = f"https://{hostname}/dns-query?dns={encoded}"
        args = [
            "curl", "--fail", "--silent", "--show-error",
            "--connect-timeout", str(timeout), "--max-time", str(timeout),
            "--http3-only", "--resolve", f"{hostname}:443:{resolve_ip}",
            "--header", "accept: application/dns-message",
            "--output", str(response_path), "--write-out", "%{http_version}", url,
        ]
        result = subprocess.run(args, text=True, capture_output=True, check=False)
        version = result.stdout.strip()
        payload = response_path.read_bytes() if response_path.exists() else b""
        error = result.stderr[-4000:]
        if result.returncode == 0 and version != "3":
            error = f"curl did not report HTTP/3 (reported {version!r})"
        if result.returncode == 0 and version == "3":
            try:
                validate_dns_response(payload, query_id)
            except ValueError as exc:
                error = str(exc)
            else:
                return {
                    "protocol": "doh3", "family": family, "query_type": qtype,
                    "success": True, "returncode": 0, "http_version": version,
                    "response_bytes": len(payload), "stderr": "",
                }
        return {
            "protocol": "doh3", "family": family, "query_type": qtype,
            "success": False, "returncode": result.returncode,
            "http_version": version, "response_bytes": len(payload), "stderr": error,
        }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("dot", "doq", "doh3"), required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--type", dest="qtype", choices=("A", "AAAA"), default="A")
    parser.add_argument("--family", type=int, choices=(4, 6), default=4)
    parser.add_argument("--timeout", type=int, default=5)
    args = parser.parse_args()
    try:
        result = (run_doh3(args.name, args.qtype, args.family, args.timeout)
                  if args.mode == "doh3" else
                  run_kdig(args.mode, args.name, args.qtype, args.family, args.timeout))
    except (OSError, ValueError) as exc:
        result = {"protocol": args.mode, "family": args.family,
                  "query_type": args.qtype, "success": False, "error": str(exc)}
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("success") else 1


if __name__ == "__main__":
    raise SystemExit(main())
