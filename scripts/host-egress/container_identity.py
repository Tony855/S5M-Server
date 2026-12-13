#!/usr/bin/env python3
"""Capture a strict immutable Docker identity snapshot for host-egress plans.

This is an inventory primitive only. It never mutates Docker, nftables or
systemd state and does not claim that a config is loaded by the container.
"""
from __future__ import annotations

import ipaddress
import json
import re
import subprocess
from dataclasses import dataclass
from typing import Callable


class IdentityError(ValueError):
    pass


_ID_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class NetworkIdentity:
    name: str
    network_id: str
    driver: str
    addresses: tuple[str, ...]


@dataclass(frozen=True)
class ContainerIdentity:
    container_id: str
    name: str
    running: bool
    privileged: bool
    network_mode: str
    networks: tuple[NetworkIdentity, ...]

    def as_dict(self) -> dict:
        return {
            "container_id": self.container_id,
            "name": self.name,
            "running": self.running,
            "privileged": self.privileged,
            "network_mode": self.network_mode,
            "networks": [
                {
                    "name": item.name,
                    "network_id": item.network_id,
                    "driver": item.driver,
                    "addresses": list(item.addresses),
                }
                for item in self.networks
            ],
        }


def inspect_container_identity(
    name: str, runner: Callable = subprocess.run
) -> ContainerIdentity:
    """Inspect one running, unprivileged container on bridge networks only.

    IDs and addresses are captured together so callers can compare the whole
    identity before and after a future policy transaction. The returned
    snapshot is not a readiness attestation.
    """
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name):
        raise IdentityError("invalid container name")

    proc = runner(["docker", "inspect", name], text=True, capture_output=True)
    if proc.returncode:
        raise IdentityError(f"docker inspect failed: {proc.stderr.strip()}")
    try:
        records = json.loads(proc.stdout)
        if not isinstance(records, list) or len(records) != 1:
            raise ValueError("expected exactly one container")
        item = records[0]
        container_id = item["Id"]
        container_name = item["Name"]
        state = item["State"]
        host = item["HostConfig"]
        network_settings = item["NetworkSettings"]
        networks = network_settings["Networks"]
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        raise IdentityError("docker inspect returned an invalid container identity") from exc

    if not isinstance(container_id, str) or not _ID_RE.fullmatch(container_id):
        raise IdentityError("container ID must be a full 64-character lowercase hex ID")
    if not isinstance(container_name, str) or container_name.lstrip("/") != name:
        raise IdentityError("inspected container name does not match the requested identity")
    if not isinstance(state, dict) or state.get("Running") is not True:
        raise IdentityError("container must be running")
    if not isinstance(host, dict) or host.get("Privileged") is not False:
        raise IdentityError("container must be explicitly unprivileged")
    network_mode = host.get("NetworkMode")
    if not isinstance(network_mode, str) or network_mode == "host":
        raise IdentityError("host network mode is not supported")
    if not isinstance(networks, dict) or not networks:
        raise IdentityError("container must have at least one attached network")

    captured = []
    seen_network_ids = set()
    for network_name, network in networks.items():
        if not isinstance(network_name, str) or not network_name or not isinstance(network, dict):
            raise IdentityError("container network attachment is malformed")
        network_proc = runner(
            ["docker", "network", "inspect", network_name], text=True, capture_output=True
        )
        if network_proc.returncode:
            raise IdentityError(
                f"docker network inspect failed for {network_name}: {network_proc.stderr.strip()}"
            )
        try:
            network_records = json.loads(network_proc.stdout)
            if not isinstance(network_records, list) or len(network_records) != 1:
                raise ValueError("expected exactly one network")
            network_record = network_records[0]
            network_id = network_record["Id"]
            driver = network_record["Driver"]
        except (ValueError, KeyError, TypeError, IndexError) as exc:
            raise IdentityError(f"invalid Docker network identity for {network_name}") from exc
        if not isinstance(network_id, str) or not _ID_RE.fullmatch(network_id):
            raise IdentityError(f"network {network_name} ID must be a full 64-character lowercase hex ID")
        if network_id in seen_network_ids:
            raise IdentityError("duplicate Docker network ID")
        seen_network_ids.add(network_id)
        if driver != "bridge":
            raise IdentityError(
                f"container network {network_name} uses unsupported driver {driver!r}; only bridge is covered"
            )

        addresses = []
        for key in ("IPAddress", "GlobalIPv6Address"):
            raw = network.get(key, "")
            if raw:
                if not isinstance(raw, str):
                    raise IdentityError(f"container network {network_name} has a malformed address")
                try:
                    address = ipaddress.ip_address(raw)
                except ValueError as exc:
                    raise IdentityError(f"container network {network_name} has an invalid address") from exc
                if address.is_unspecified or address.is_loopback or address.is_link_local or address.is_multicast or address.is_reserved:
                    raise IdentityError(f"container network {network_name} has a non-unicast address")
                canonical = str(address)
                if canonical != raw:
                    raise IdentityError(f"container network {network_name} address is not canonical")
                addresses.append(canonical)
        if not addresses:
            raise IdentityError(f"container network {network_name} has no assigned IP address")
        captured.append(NetworkIdentity(
            name=network_name,
            network_id=network_id,
            driver=driver,
            addresses=tuple(sorted(set(addresses), key=lambda value: (ipaddress.ip_address(value).version, int(ipaddress.ip_address(value))))),
        ))

    captured.sort(key=lambda entry: (entry.name, entry.network_id))
    return ContainerIdentity(
        container_id=container_id,
        name=name,
        running=True,
        privileged=False,
        network_mode=network_mode,
        networks=tuple(captured),
    )


def require_same_container_identity(before: ContainerIdentity, after: ContainerIdentity) -> None:
    """Reject a stale Docker snapshot before a future host-policy commit.

    Compare the complete canonical identity, not only the container IP: Docker
    can recreate a container or network while reusing an address or name.
    Callers must take both snapshots while holding the controller lock and
    must still treat this comparison as an identity check, not config
    provenance or a firewall-readiness attestation.
    """
    if not isinstance(before, ContainerIdentity) or not isinstance(after, ContainerIdentity):
        raise IdentityError("container identity snapshots must use the validated identity type")
    if before != after:
        raise IdentityError("Docker container or network identity changed during the policy transaction")
