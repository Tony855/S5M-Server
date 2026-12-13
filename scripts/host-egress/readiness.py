#!/usr/bin/env python3
"""Pure fail-closed binding of host and Agent runtime evidence for readiness.

This evaluator does not collect Docker/nft/Agent evidence and never mutates
host state. Callers must supply independently verified snapshots from the
existing identity, active-runtime-config, Agent telemetry and nft readback
paths. A positive result is scoped evidence, not a DNS zero-leak claim.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

from active_runtime_config import ActiveRuntimeConfig
from container_identity import ContainerIdentity

_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class ReadinessError(ValueError):
    pass


def _digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ReadinessError(f"{label} must be a lowercase SHA-256 digest")
    return value


def _utc(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ReadinessError(f"{label} must be a UTC timestamp ending in Z")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ReadinessError(f"{label} is invalid") from exc
    if parsed.tzinfo != timezone.utc:
        raise ReadinessError(f"{label} must use UTC")
    return parsed


def evaluate_readiness(
    *,
    identity: ContainerIdentity,
    active_config: ActiveRuntimeConfig,
    agent_runtime: dict,
    nft_readback: dict,
    observed_at: str,
    expires_at: str,
    now: datetime | None = None,
) -> dict:
    """Return a canonical readiness record or raise on any unbound evidence."""
    if not isinstance(identity, ContainerIdentity):
        raise ReadinessError("container identity must be a validated immutable snapshot")
    if not isinstance(active_config, ActiveRuntimeConfig):
        raise ReadinessError("active config must be a validated provenance snapshot")
    if identity.running is not True or identity.privileged is not False:
        raise ReadinessError("Agent container must be running and unprivileged")
    if not identity.networks or any(network.driver != "bridge" for network in identity.networks):
        raise ReadinessError("all Agent networks must be validated Docker bridge networks")
    if active_config.container_id != identity.container_id or active_config.container_name != identity.name:
        raise ReadinessError("active config provenance belongs to a different Agent container")

    config_sha = _digest(active_config.sha256, "active config sha256")
    if not isinstance(agent_runtime, dict):
        raise ReadinessError("Agent runtime evidence must be an object")
    if agent_runtime.get("mihomo_runtime_rules_verified") is not True:
        raise ReadinessError("Agent Mihomo runtime rules have not been verified")
    if _digest(agent_runtime.get("runtime_config_sha256"), "Agent runtime config sha256") != config_sha:
        raise ReadinessError("Agent runtime config digest does not match the mounted active config")
    generation = agent_runtime.get("runtime_config_generation")
    if type(generation) is not int or generation <= 0:
        raise ReadinessError("Agent runtime generation must be a positive integer")

    if not isinstance(nft_readback, dict):
        raise ReadinessError("nft readback evidence must be an object")
    expected_nft = _digest(nft_readback.get("expected_sha256"), "expected nft sha256")
    actual_nft = _digest(nft_readback.get("readback_sha256"), "nft readback sha256")
    if expected_nft != actual_nft:
        raise ReadinessError("kernel nft readback does not match the expected owned table")
    if nft_readback.get("transaction_state") != "applied":
        raise ReadinessError("nft transaction is not in the applied state")

    observed = _utc(observed_at, "observed_at")
    expires = _utc(expires_at, "expires_at")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() != timezone.utc.utcoffset(current):
        raise ReadinessError("now must be timezone-aware UTC")
    if expires <= observed or current < observed or current >= expires:
        raise ReadinessError("readiness evidence is not currently fresh")

    identity_payload = identity.as_dict()
    identity_sha = hashlib.sha256(
        json.dumps(identity_payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    record = {
        "schema_version": 1,
        "identity_verified": True,
        "active_config_provenance_verified": True,
        "agent_runtime_verified": True,
        "nft_readback_verified": True,
        "host_egress_ready": True,
        "container_id": identity.container_id,
        "network_identity_sha256": identity_sha,
        "active_config_sha256": config_sha,
        "active_config_path": active_config.container_path,
        "active_config_mount_type": active_config.mount_type,
        "runtime_config_generation": generation,
        "nft_expected_sha256": expected_nft,
        "nft_readback_sha256": actual_nft,
        "observed_at": observed_at,
        "expires_at": expires_at,
    }
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    record["attestation_sha256"] = hashlib.sha256(canonical).hexdigest()
    return record
