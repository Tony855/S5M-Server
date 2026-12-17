#!/usr/bin/env python3
"""Atomic host nftables installer for the S5M Agent quarantine policy.

The caller must hold the host controller lock and revalidate Docker identity
before and after this operation. This module never restores an older,
potentially permissive policy: if read-back fails after a candidate commit it
replaces the owned table with a deny-only quarantine for the same source IPs.
"""
from __future__ import annotations

import ipaddress
import re
import subprocess
from typing import Callable

from quarantine_policy import TABLE, compile_quarantine_policy, validate_policy

OWNER = 'comment "managed-by:s5m-agent-quarantine-v2"'
TABLE_RE = re.compile(r"^s5m_agent_quarantine(?:_lab_[A-Za-z0-9_-]{1,64})?$")


class QuarantineTransactionError(RuntimeError):
    pass


def _run(runner: Callable, args: list[str], script: str | None = None):
    result = runner(
        args,
        input=script,
        text=True,
        capture_output=True,
    )
    if result.returncode:
        detail = (result.stderr or result.stdout or "no diagnostic").strip()
        raise QuarantineTransactionError(f"{' '.join(args)} failed: {detail}")
    return result.stdout or ""


def _table_present(runner: Callable, table: str) -> bool:
    output = _run(runner, ["nft", "list", "tables"])
    expected = ["table", "inet", table]
    for line in output.splitlines():
        if line.strip().split()[:3] == expected:
            return True
    return False


def _require_owned(runner: Callable, table: str) -> str | None:
    if not _table_present(runner, table):
        return None
    snapshot = _run(runner, ["nft", "list", "table", "inet", table])
    lines = [line.strip() for line in snapshot.splitlines() if line.strip()]
    if not lines or lines[0] != f"table inet {table} {{":
        raise QuarantineTransactionError("existing quarantine table has an invalid boundary")
    if len(lines) < 2 or lines[1].rstrip(";") != OWNER:
        raise QuarantineTransactionError("refusing to replace an nftables table not owned by S5M quarantine")
    return snapshot


def _normalize_rule(line: str) -> str:
    line = re.sub(r"\s+# handle [0-9]+$", "", line.strip())
    return re.sub(r"\s+", " ", line)


def _verify_readback(table: str, expected: str, actual: str) -> None:
    if f"table inet {table} {{" not in actual or OWNER not in actual:
        raise QuarantineTransactionError("kernel read-back is missing the quarantine table ownership marker")
    expected_rules = [
        _normalize_rule(line)
        for line in expected.splitlines()
        if line.strip() and not line.strip().startswith(("table ", "comment ", "chain ", "type "))
        and line.strip() not in ("}",)
    ]
    actual_rules = [
        _normalize_rule(line)
        for line in actual.splitlines()
        if line.strip()
        and not line.strip().startswith(("table ", "comment ", "chain ", "type "))
        and line.strip() not in ("}",)
    ]
    if actual_rules != expected_rules:
        raise QuarantineTransactionError(
            "kernel read-back rule set differs from the exact candidate policy"
        )


def _deny_only_policy(addresses: list[str], interfaces: list[str], table: str) -> str:
    parsed = []
    for raw in addresses:
        try:
            address = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise QuarantineTransactionError("deny-only fallback received an invalid source address") from exc
        if str(address) != raw or address.is_unspecified or address.is_loopback or address.is_link_local or address.is_multicast or address.is_reserved:
            raise QuarantineTransactionError("deny-only fallback received a non-canonical or unsafe source address")
        if address not in parsed:
            parsed.append(address)
    if {item.version for item in parsed} != {4, 6}:
        raise QuarantineTransactionError("deny-only fallback requires both IPv4 and IPv6 source addresses")
    if not isinstance(interfaces, list) or not interfaces:
        raise QuarantineTransactionError("deny-only fallback requires exact host veth interfaces")
    if any(not isinstance(name, str) or not re.fullmatch(r"veth[A-Za-z0-9_.-]{0,10}", name) for name in interfaces):
        raise QuarantineTransactionError("deny-only fallback received an invalid host veth interface")
    if len(set(interfaces)) != len(interfaces):
        raise QuarantineTransactionError("deny-only fallback received duplicate host veth interfaces")
    lines = [f"table inet {table} {{", f"  {OWNER};"]
    for chain, hook in (("input_quarantine", "input"), ("forward_quarantine", "forward")):
        lines.extend([f"  chain {chain} {{", f"    type filter hook {hook} priority -5; policy accept;"])
        for interface in sorted(interfaces):
            lines.append(f'    iifname "{interface}" drop')
        for address in sorted(parsed, key=lambda item: (item.version, int(item))):
            family = "ip" if address.version == 4 else "ip6"
            lines.append(f"    {family} saddr {address} drop")
        lines.append("  }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _replace_owned_table(runner: Callable, table: str, candidate: str, existed: bool) -> None:
    transaction = (f"delete table inet {table}\n" if existed else "") + candidate
    _run(runner, ["nft", "-c", "-f", "-"], transaction)
    _run(runner, ["nft", "-f", "-"], transaction)


def apply_quarantine_policy(
    policy: object,
    *,
    table: str = TABLE,
    runner: Callable = subprocess.run,
) -> None:
    """Atomically install and read back one exact quarantine policy.

    Existing tables must carry the exact ownership marker. The candidate is
    syntax-checked and applied as one nft batch. A failed read-back triggers
    a second atomic transaction that drops every packet sourced by the Agent
    host-veth interfaces and observed addresses. The function never removes
    the table or restores old rules.
    """
    if not isinstance(table, str) or not TABLE_RE.fullmatch(table):
        raise QuarantineTransactionError("invalid or unsupported quarantine table name")
    normalized = validate_policy(policy)
    candidate = compile_quarantine_policy(policy, table=table)
    existed = _require_owned(runner, table) is not None
    _replace_owned_table(runner, table, candidate, existed)
    try:
        actual = _run(runner, ["nft", "list", "table", "inet", table])
        _verify_readback(table, candidate, actual)
    except Exception as readback_error:
        fallback = _deny_only_policy(
            [str(address) for address in normalized["container_addresses"]],
            normalized["host_veth_interfaces"],
            table,
        )
        try:
            _replace_owned_table(runner, table, fallback, True)
            actual_fallback = _run(runner, ["nft", "list", "table", "inet", table])
            _verify_readback(table, fallback, actual_fallback)
        except Exception as fallback_error:
            raise QuarantineTransactionError(
                "CRITICAL: candidate read-back failed and deny-only fallback could not be confirmed; "
                f"candidate error={readback_error}; fallback error={fallback_error}"
            ) from fallback_error
        raise QuarantineTransactionError(
            "candidate read-back failed; deny-only quarantine was installed and verified, "
            "controller must keep readiness blocked: " + str(readback_error)
        ) from readback_error



def readback_quarantine_policy(
    policy: object,
    *,
    table: str = TABLE,
    runner: Callable = subprocess.run,
) -> str:
    """Return the exact kernel table listing after verifying candidate rules."""
    if not isinstance(table, str) or not TABLE_RE.fullmatch(table):
        raise QuarantineTransactionError("invalid or unsupported quarantine table name")
    candidate = compile_quarantine_policy(policy, table=table)
    actual = _run(runner, ["nft", "list", "table", "inet", table])
    _verify_readback(table, candidate, actual)
    return actual


def apply_deny_only_quarantine(
    addresses: list[str],
    interfaces: list[str],
    *,
    table: str = TABLE,
    runner: Callable = subprocess.run,
) -> None:
    """Atomically replace the owned table with verified IPv4/IPv6 source drops.

    This emergency path deliberately contains no Master or Bootstrap allowlist.
    It is used when Docker identity changes during a transaction; callers must
    keep readiness blocked even after this deny-only table is confirmed.
    """
    if not isinstance(table, str) or not TABLE_RE.fullmatch(table):
        raise QuarantineTransactionError("invalid or unsupported quarantine table name")
    candidate = _deny_only_policy(addresses, interfaces, table)
    existed = _require_owned(runner, table) is not None
    _replace_owned_table(runner, table, candidate, existed)
    actual = _run(runner, ["nft", "list", "table", "inet", table])
    _verify_readback(table, candidate, actual)
