#!/usr/bin/env python3
"""Bind a quarantine policy to one validated Docker and host-veth identity.

This module is a pure policy-construction boundary. It does not install
nftables, persist authorization state, or attest runtime readiness.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from container_identity import ContainerIdentity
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
    """Build policy only from one complete Docker/network/veth snapshot."""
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
    if type(identity.netns_inode) is not int or identity.netns_inode <= 0:
        raise IdentityPolicyError("container network namespace inode is missing or invalid")
    if not isinstance(generation, int) or isinstance(generation, bool) or generation <= 0:
        raise IdentityPolicyError("authorization generation must be a positive integer")

    addresses = []
    interfaces = []
    seen_network_ids = set()
    seen_ifindices = set()
    for network in identity.networks:
        if network.driver != "bridge":
            raise IdentityPolicyError("only Docker bridge networks are supported by the quarantine policy")
        if not network.network_id or not network.name:
            raise IdentityPolicyError("Docker network identity is incomplete")
        if network.network_id in seen_network_ids:
            raise IdentityPolicyError("duplicate Docker network identity")
        seen_network_ids.add(network.network_id)
        if (not network.host_veth.startswith("veth") or len(network.host_veth) > 15
                or type(network.host_veth_ifindex) is not int or network.host_veth_ifindex <= 0
                or type(network.host_veth_iflink) is not int or network.host_veth_iflink <= 0
                or type(network.container_ifindex) is not int or network.container_ifindex <= 0
                or not network.container_ifname):
            raise IdentityPolicyError("exact host/container veth peer identity is required")
        if network.host_veth_iflink != network.container_ifindex:
            raise IdentityPolicyError("host veth peer index does not match the container interface")
        if network.host_veth in interfaces or network.host_veth_ifindex in seen_ifindices:
            raise IdentityPolicyError("duplicate host veth identity")
        interfaces.append(network.host_veth)
        seen_ifindices.add(network.host_veth_ifindex)
        addresses.extend(network.addresses)

    addresses = sorted(set(addresses), key=lambda raw: (
        __import__("ipaddress").ip_address(raw).version,
        int(__import__("ipaddress").ip_address(raw)),
    ))
    policy = {
        "schema_version": 1,
        "generation": generation,
        "container_id": identity.container_id,
        "container_addresses": addresses,
        "host_veth_interfaces": sorted(interfaces),
        "controller_endpoints": controller_endpoints,
        "bootstrap_dot_addresses": bootstrap_dot_addresses,
    }
    try:
        validate_policy(policy)
    except (QuarantinePolicyError, ValueError) as exc:
        raise IdentityPolicyError(f"identity-bound quarantine policy is invalid: {exc}") from exc

    identity_payload = identity.as_dict()
    canonical = json.dumps(identity_payload, sort_keys=True, separators=(",", ":")).encode()
    return {
        "generation": generation,
        "container_id": identity.container_id,
        "identity_sha256": hashlib.sha256(canonical).hexdigest(),
        "policy": policy,
    }


def require_same_identity_binding(before: dict[str, Any], after: dict[str, Any]) -> None:
    """Reject any Docker, namespace, network or host-veth identity change."""
    if not isinstance(before, dict) or not isinstance(after, dict):
        raise IdentityPolicyError("identity bindings must be validated policy objects")
    if before != after:
        raise IdentityPolicyError("Docker container, network, namespace or veth identity changed")
