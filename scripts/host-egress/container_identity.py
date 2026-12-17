#!/usr/bin/env python3
"""Capture a strict immutable Docker identity, including host-side veth peers.

This is an inventory primitive only. It never mutates Docker, nftables or
systemd state and does not claim that a config is loaded by the container.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
from dataclasses import dataclass
from typing import Callable

class IdentityError(ValueError):
    pass

_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_LINK_RE = re.compile(r"^\s*(\d+):\s+([^:@]+)(?:@if(\d+))?:")

@dataclass(frozen=True)
class NetworkIdentity:
    name: str
    network_id: str
    driver: str
    addresses: tuple[str, ...]
    host_veth: str = ""
    host_veth_ifindex: int = 0
    host_veth_iflink: int = 0
    container_ifname: str = ""
    container_ifindex: int = 0

@dataclass(frozen=True)
class ContainerIdentity:
    container_id: str
    name: str
    running: bool
    privileged: bool
    network_mode: str
    networks: tuple[NetworkIdentity, ...]
    netns_inode: int = 0

    def as_dict(self) -> dict:
        return {
            "container_id": self.container_id,
            "name": self.name,
            "running": self.running,
            "privileged": self.privileged,
            "network_mode": self.network_mode,
            "netns_inode": self.netns_inode,
            "networks": [
                {
                    "name": item.name,
                    "network_id": item.network_id,
                    "driver": item.driver,
                    "addresses": list(item.addresses),
                    "host_veth": item.host_veth,
                    "host_veth_ifindex": item.host_veth_ifindex,
                    "host_veth_iflink": item.host_veth_iflink,
                    "container_ifname": item.container_ifname,
                    "container_ifindex": item.container_ifindex,
                }
                for item in self.networks
            ],
        }

def _run(runner: Callable, args: list[str], description: str) -> str:
    proc = runner(args, text=True, capture_output=True)
    if proc.returncode:
        raise IdentityError(f"{description} failed: {proc.stderr.strip()}")
    return proc.stdout

def _parse_links(raw: str, *, side: str) -> dict[str, tuple[int, int]]:
    result = {}
    for line in raw.splitlines():
        match = _LINK_RE.match(line)
        if not match:
            continue
        ifindex = int(match.group(1))
        ifname = match.group(2)
        peer_ifindex = int(match.group(3) or 0)
        if ifname in result or ifindex <= 0:
            raise IdentityError(f"{side} link inventory contains duplicate or invalid interfaces")
        result[ifname] = (ifindex, peer_ifindex)
    if not result:
        raise IdentityError(f"{side} link inventory is empty or malformed")
    return result

def _resolve_host_veth(
    container_ifname: str,
    container_ifindex: int,
    host_peer_ifindex: int,
    host_links: dict[str, tuple[int, int]],
) -> tuple[str, int, int]:
    matches = [
        (name, ifindex, peer)
        for name, (ifindex, peer) in host_links.items()
        if ifindex == host_peer_ifindex and peer == container_ifindex
    ]
    if len(matches) != 1:
        raise IdentityError(
            f"cannot resolve one exact host veth peer for container interface {container_ifname}"
        )
    name, ifindex, peer = matches[0]
    if not name.startswith("veth") or len(name) > 15:
        raise IdentityError("resolved host peer is not a supported Linux veth interface")
    return name, ifindex, peer

def inspect_container_identity(
    name: str,
    runner: Callable = subprocess.run,
    *,
    netns_stat: Callable = os.stat,
) -> ContainerIdentity:
    """Inspect Docker identity and map every bridge attachment to its host veth.

    A source-IP-only nftables policy is insufficient when a container can
    create packets with a spoofed source address. The host veth is therefore
    captured as part of the identity so quarantine can filter by ingress
    interface as well as exact destination allowlists.
    """
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name):
        raise IdentityError("invalid container name")

    raw = _run(runner, ["docker", "inspect", name], "docker inspect")
    try:
        records = json.loads(raw)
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
    pid = state.get("Pid")
    if type(pid) is not int or pid <= 0:
        raise IdentityError("running container has no valid host PID")
    try:
        netns_inode = netns_stat(f"/proc/{pid}/ns/net").st_ino
    except OSError as exc:
        raise IdentityError("cannot inspect the container network namespace identity") from exc
    if type(netns_inode) is not int or netns_inode <= 0:
        raise IdentityError("container network namespace inode is invalid")

    guest_addr_raw = _run(
        runner, ["nsenter", "-t", str(pid), "-n", "ip", "-j", "address", "show"],
        "container network address inventory",
    )
    guest_link_raw = _run(
        runner, ["nsenter", "-t", str(pid), "-n", "ip", "-o", "link", "show"],
        "container link inventory",
    )
    host_link_raw = _run(runner, ["ip", "-o", "link", "show"], "host link inventory")
    try:
        guest_addresses_json = json.loads(guest_addr_raw)
        if not isinstance(guest_addresses_json, list):
            raise ValueError("expected interface array")
    except (ValueError, TypeError) as exc:
        raise IdentityError("container address inventory is malformed") from exc
    guest_links = _parse_links(guest_link_raw, side="container")
    host_links = _parse_links(host_link_raw, side="host")
    addresses_by_ifname = {}
    for interface in guest_addresses_json:
        if not isinstance(interface, dict) or not isinstance(interface.get("ifname"), str):
            raise IdentityError("container address inventory contains a malformed interface")
        values = set()
        for address_info in interface.get("addr_info", []):
            if isinstance(address_info, dict) and isinstance(address_info.get("local"), str):
                values.add(address_info["local"])
        addresses_by_ifname[interface["ifname"]] = values

    captured = []
    seen_network_ids = set()
    seen_veths = set()
    for network_name, network in networks.items():
        if not isinstance(network_name, str) or not network_name or not isinstance(network, dict):
            raise IdentityError("container network attachment is malformed")
        network_raw = _run(
            runner, ["docker", "network", "inspect", network_name],
            f"docker network inspect for {network_name}",
        )
        try:
            network_records = json.loads(network_raw)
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
            raw_address = network.get(key, "")
            if raw_address:
                if not isinstance(raw_address, str):
                    raise IdentityError(f"container network {network_name} has a malformed address")
                try:
                    address = ipaddress.ip_address(raw_address)
                except ValueError as exc:
                    raise IdentityError(f"container network {network_name} has an invalid address") from exc
                if address.is_unspecified or address.is_loopback or address.is_link_local or address.is_multicast or address.is_reserved:
                    raise IdentityError(f"container network {network_name} has a non-unicast address")
                canonical = str(address)
                if canonical != raw_address:
                    raise IdentityError(f"container network {network_name} address is not canonical")
                addresses.append(canonical)
        if not addresses:
            raise IdentityError(f"container network {network_name} has no assigned IP address")

        address_set = set(addresses)
        candidates = [
            ifname for ifname, observed in addresses_by_ifname.items()
            if address_set.issubset(observed)
        ]
        if len(candidates) != 1:
            raise IdentityError(f"cannot map Docker network {network_name} addresses to one container interface")
        container_ifname = candidates[0]
        if container_ifname not in guest_links:
            raise IdentityError(f"container link inventory is missing {container_ifname}")
        container_ifindex, host_peer_ifindex = guest_links[container_ifname]
        if host_peer_ifindex <= 0:
            raise IdentityError(f"container interface {container_ifname} has no veth peer index")
        host_veth, host_veth_ifindex, host_veth_iflink = _resolve_host_veth(
            container_ifname, container_ifindex, host_peer_ifindex, host_links
        )
        if host_veth in seen_veths:
            raise IdentityError("multiple Docker networks resolved to the same host veth")
        seen_veths.add(host_veth)

        captured.append(NetworkIdentity(
            name=network_name,
            network_id=network_id,
            driver=driver,
            addresses=tuple(sorted(set(addresses), key=lambda value: (ipaddress.ip_address(value).version, int(ipaddress.ip_address(value))))),
            host_veth=host_veth,
            host_veth_ifindex=host_veth_ifindex,
            host_veth_iflink=host_veth_iflink,
            container_ifname=container_ifname,
            container_ifindex=container_ifindex,
        ))

    captured.sort(key=lambda entry: (entry.name, entry.network_id))
    return ContainerIdentity(
        container_id=container_id,
        name=name,
        running=True,
        privileged=False,
        network_mode=network_mode,
        networks=tuple(captured),
        netns_inode=netns_inode,
    )

def require_same_container_identity(before: ContainerIdentity, after: ContainerIdentity) -> None:
    """Reject a stale Docker/network-namespace/veth snapshot before policy commit."""
    if not isinstance(before, ContainerIdentity) or not isinstance(after, ContainerIdentity):
        raise IdentityError("container identity snapshots must use the validated identity type")
    if before != after:
        raise IdentityError("Docker container, network, namespace or veth identity changed during the policy transaction")
