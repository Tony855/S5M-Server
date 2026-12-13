"""Pure helpers for safe, controller-owned nftables snapshot transactions.

This module does not execute nft or mutate host state. The caller must hold
controller_lock across snapshot, candidate apply, read-back and recovery.
"""
from __future__ import annotations

import re


class TransactionError(ValueError):
    pass


_TABLE_RE = re.compile(r"^s5m_agent_dns_egress(?:_lab_[A-Za-z0-9_-]{1,64})?$")
_OWNER = 'comment "managed-by:s5m-agent-dns-egress-v1"'


def validate_owned_snapshot(table: str, snapshot: str) -> str:
    """Validate a textual nft list-table snapshot before it can be restored."""
    if not isinstance(table, str) or not _TABLE_RE.fullmatch(table):
        raise TransactionError("invalid controller-owned table name")
    if not isinstance(snapshot, str) or not snapshot or len(snapshot.encode("utf-8")) > 256 * 1024:
        raise TransactionError("previous nft snapshot is empty or oversized")
    lines = [line.strip() for line in snapshot.splitlines() if line.strip()]
    if len(lines) < 3 or lines[0] != f"table inet {table} {{" or lines[-1] != "}":
        raise TransactionError("previous nft snapshot has an invalid table boundary")
    if lines[1].rstrip(";") != _OWNER:
        raise TransactionError("previous nft snapshot is not owned by this controller")
    if any(line.startswith(("add table ", "delete table ", "flush ruleset", "flush table ")) for line in lines):
        raise TransactionError("previous nft snapshot contains an out-of-scope mutation")
    return snapshot.rstrip() + "\n"


def restore_transaction(table: str, snapshot: str) -> str:
    """Build one atomic replacement batch from a validated owned snapshot."""
    safe = validate_owned_snapshot(table, snapshot)
    return f"delete table inet {table}\n" + safe


def normalize_nft_listing(table: str, listing: str) -> str:
    """Normalize harmless formatting/handle differences, retaining rule order."""
    if not isinstance(table, str) or not _TABLE_RE.fullmatch(table):
        raise TransactionError("invalid controller-owned table name")
    if not isinstance(listing, str) or len(listing.encode("utf-8")) > 256 * 1024:
        raise TransactionError("nft listing is invalid or oversized")
    lines = []
    for raw in listing.splitlines():
        line = raw.strip()
        if not line:
            continue
        line = re.sub(r"\\s+# handle [0-9]+$", "", line)
        line = re.sub(r"\\s+", " ", line)
        line = re.sub(r"\\s*([{};])\\s*", r"\\1", line)
        lines.append(line)
    if not lines or lines[0] != f"table inet {table}{{" or lines[-1] != "}":
        raise TransactionError("nft read-back returned an unexpected table")
    if len(lines) < 3 or lines[1].rstrip(";") != _OWNER:
        raise TransactionError("nft read-back table ownership marker is missing")
    return "\\n".join(lines) + "\\n"


def require_matching_readback(table: str, expected: str, actual: str) -> None:
    """Fail closed when normalized kernel read-back differs from candidate."""
    if normalize_nft_listing(table, expected) != normalize_nft_listing(table, actual):
        raise TransactionError("nft kernel read-back does not match the candidate policy")
