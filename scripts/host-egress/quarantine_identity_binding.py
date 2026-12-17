#!/usr/bin/env python3
"""Bind a quarantine policy to one validated immutable Docker identity.

This module is a pure policy-construction boundary. It does not install
nftables, persist authorization state, or attest runtime readiness.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from container_identity import ContainerIdentity, IdentityError
from quarantine_policy import validate_policy, QuarantinePolicyError


class IdentityPolicyError(ValueError):
    pass


def build_identity_bound_policy(
    identity: ContainerIdentity,
    *,
    generation: int,
    controller_endpoints: list[dict[str, Any]],
    bootstrap_dot_addresses: list[str],
) -> dict[str, Any]:
    """Build the exact policy from one validated Docker inspect snapshot.

    Caller-supplied container IDs/IPs are deliberately not accepted. Both
    address families must be present across the inspected bridge attachments.
    The canonical identity digest can be persisted alongside the policy and
    compared with a fresh inspect snapshot immediately before/after apply.
    """
    if not isinstance(identity, ContainerIdentity):
        raise IdentityPolicyError("identity must be a validated ContainerIdentity snapshot")
    if identity.running is not True or identity.privileged is not False:
        raise IdentityPolicyError("Agent container must be running and explicitly unprivileged")
    if (not isinstance(identity.network_mode, str) or not identity.network_mode
            or identity.network_mode == "host" or identity.network_mode == "none"
            or identity.network_mode.startswith(("container:", "service:"))):
        raise IdentityPolicyError("host, none, container and service network modes are not supported")
    if not identity.networks:
        raise IdentityPolicyError("Agent container must have at least one attached Docker network")
    if any(network.driver != "bridge" for network in identity.networks):
        raise IdentityPolicyError("only Docker bridge networks are supported by the quarantine policy")
    if not isinstance(generation, int) or isinstance(generation, bool) or generation <= 0:
        raise IdentityPolicyError("authorization generation must be a positive integer")

    addresses = []
    for network in identity.networks:
        if not network.network_id or not network.name or network.driver != "bridge":
            raise IdentityPolicyError("Docker network identity is incomplete or unsupported")
        addresses.extend(network.addresses)
    addresses = sorted(set(addresses))
    if not addresses:
        raise IdentityPolicyError("Docker inspect snapshot contains no container addresses")

    policy = {
        "schema_version": 1,
        "generation": generation,
        "container_id": identity.container_id,
        "container_addresses": addresses,
        "controller_endpoints": controller_endpoints,
        "bootstrap_dot_addresses": bootstrap_dot_addresses,
    }
    try:
        validate_policy(policy)
    except QuarantinePolicyError as exc:
        raise IdentityPolicyError(f"identity-bound quarantine policy is invalid: {exc}") from exc

    identity_payload = identity.as_dict()
    canonical = json.dumps(identity_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "policy": policy,
        "identity_sha256": hashlib.sha256(canonical).hexdigest(),
        "container_id": identity.container_id,
        "generation": generation,
    }


def require_same_identity_binding(before: dict, after: dict) -> None:
    """Reject changed container ID, network ID, address, mode or privilege state."""
    if not isinstance(before, dict) or not isinstance(after, dict):
        raise IdentityPolicyError("identity bindings must be objects")
    expected = before.get("identity_sha256")
    observed = after.get("identity_sha256")
    if (not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected)
            or expected != observed):
        raise IdentityPolicyError("Docker identity binding changed during quarantine transaction")
    if before.get("container_id") != after.get("container_id"):
        raise IdentityPolicyError("Docker container ID changed during quarantine transaction")
