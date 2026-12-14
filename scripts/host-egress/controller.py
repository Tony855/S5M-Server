#!/usr/bin/env python3
"""Narrow host-side DNS egress guard for a bridge-networked S5M Agent.

This guard blocks direct UDP/TCP 53 and UDP 853 from the selected container.
TCP 853 is allowed only to explicitly configured literal-IP bootstrap
resolvers. It does NOT block arbitrary DoH/HTTPS on TCP 443 and therefore is
not, by itself, a complete DNS leak-prevention or readiness attestation.
"""
from __future__ import annotations

import argparse
import fcntl
import ipaddress
import json
import os
import re
import subprocess
import sys
import stat
from contextlib import contextmanager
from pathlib import Path

from container_identity import (
    IdentityError,
    inspect_container_identity,
    require_same_container_identity,
)
from active_runtime_config import inspect_active_runtime_config
from active_runtime_lifecycle import read_active_runtime_lifecycle
from host_attestation_pipeline import issue_after_verified_apply, reuse_current_attestation
from nft_transaction import (
    TransactionError,
    require_matching_readback,
    restore_transaction,
    validate_owned_snapshot,
)

TABLE = "s5m_agent_dns_egress"
TABLE_RE = re.compile(r"^s5m_agent_dns_egress(?:_lab_[A-Za-z0-9_-]{1,64})?$")
LOCK = Path("/run/s5m-agent-egress/controller.lock")
OWNER = 'comment "managed-by:s5m-agent-dns-egress-v1"'
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class GuardError(ValueError):
    pass


def strict_json(data: bytes) -> dict:
    def unique(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise ValueError(f"duplicate JSON member: {key}")
            out[key] = value
        return out
    value = json.loads(data, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise GuardError("configuration must be a JSON object")
    return value


def load_config(path: Path, *, require_root: bool = True) -> dict:
    if require_root:
        current = Path("/")
        for part in path.absolute().parts[1:-1]:
            current = current / part
            parent_st = current.lstat()
            if not stat.S_ISDIR(parent_st.st_mode) or parent_st.st_uid != 0 or parent_st.st_mode & 0o022:
                raise GuardError(f"config parent {current} must be root-owned and not group/world writable")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (require_root and st.st_uid != 0) or st.st_mode & 0o077 or st.st_size > 8192:
            raise GuardError("config must be an appropriately owned regular file, mode 0600 or stricter, <= 8192 bytes")
        raw = os.read(fd, 8193)
        if len(raw) > 8192:
            raise GuardError("config exceeds 8192 bytes")
    finally:
        os.close(fd)
    cfg = strict_json(raw)
    required = {"version", "container", "bootstrap_ipv4", "bootstrap_ipv6"}
    if not required.issubset(cfg) or set(cfg) - (required | {"table", "attestation_enabled"}) or type(cfg["version"]) is not int or cfg["version"] != 1:
        raise GuardError("unsupported config schema/version")
    attestation_enabled = cfg.get("attestation_enabled", False)
    if type(attestation_enabled) is not bool:
        raise GuardError("attestation_enabled must be a boolean")
    if not isinstance(cfg["container"], str) or not NAME_RE.fullmatch(cfg["container"]):
        raise GuardError("invalid container name")
    table = cfg.get("table", TABLE)
    if not isinstance(table, str) or not TABLE_RE.fullmatch(table):
        raise GuardError("invalid or unsupported nftables table name")
    result = {"container": cfg["container"], "table": table, "bootstrap": {4: [], 6: []}, "attestation_enabled": attestation_enabled}
    for key, family in (("bootstrap_ipv4", 4), ("bootstrap_ipv6", 6)):
        values = cfg[key]
        if not isinstance(values, list) or len(values) > 16:
            raise GuardError(f"{key} must be a list of at most 16 literal IPs")
        for value in values:
            if not isinstance(value, str):
                raise GuardError(f"{key} entries must be strings")
            try:
                address = ipaddress.ip_address(value)
            except ValueError as exc:
                raise GuardError(f"invalid bootstrap IP in {key}") from exc
            if address.version != family or not address.is_global or str(address) != value:
                raise GuardError(f"{key} entries must be canonical global IPv{family} addresses")
            if address in result["bootstrap"][family]:
                raise GuardError(f"duplicate bootstrap address in {key}")
            result["bootstrap"][family].append(address)
    return result


def inspect_container(name: str, runner=subprocess.run) -> list:
    proc = runner(["docker", "inspect", name], text=True, capture_output=True)
    if proc.returncode:
        raise GuardError(f"docker inspect failed: {proc.stderr.strip()}")
    try:
        data = json.loads(proc.stdout)
        item = data[0]
        state = item["State"]
        host = item["HostConfig"]
        networks = item["NetworkSettings"]["Networks"]
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        raise GuardError("docker inspect returned an invalid container record") from exc
    if not state.get("Running") or host.get("Privileged") or host.get("NetworkMode") == "host":
        raise GuardError("container must be running, unprivileged and not use host networking")
    addresses = []
    for network_name, network in networks.items():
        if not isinstance(network_name, str) or not network_name:
            raise GuardError("container network has an invalid name")
        network_proc = runner(["docker", "network", "inspect", network_name], text=True, capture_output=True)
        if network_proc.returncode:
            raise GuardError(f"docker network inspect failed for {network_name}: {network_proc.stderr.strip()}")
        try:
            network_data = json.loads(network_proc.stdout)
            driver = network_data[0]["Driver"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise GuardError(f"docker network inspect returned an invalid record for {network_name}") from exc
        if driver != "bridge":
            raise GuardError(f"container network {network_name} uses unsupported Docker driver {driver!r}; only bridge networks are covered")
        for key in ("IPAddress", "GlobalIPv6Address"):
            value = network.get(key, "")
            if value:
                try:
                    address = ipaddress.ip_address(value)
                except ValueError as exc:
                    raise GuardError("container has an invalid network address") from exc
                if address.is_unspecified or address.is_loopback or address.is_link_local or address.is_multicast or address.is_reserved:
                    raise GuardError("container network address must be unicast and non-reserved")
                if address not in addresses:
                    addresses.append(address)
    if not addresses:
        raise GuardError("container has no bridge-network address; refusing to install a forward-chain guard")
    return addresses


def render_nft(addresses: list, bootstrap: dict, table: str = TABLE) -> str:
    if not isinstance(table, str) or not TABLE_RE.fullmatch(table):
        raise GuardError("invalid or unsupported nftables table name")
    lines = [f"table inet {table} {{", f"  {OWNER};"]
    # Container-originated DNS must be blocked both when routed out through
    # the host (forward) and when addressed to a host-local resolver (input).
    for chain_name, hook in (("input_guard", "input"), ("forward_guard", "forward")):
        lines += [f"  chain {chain_name} {{",
                  f"    type filter hook {hook} priority -5; policy accept;"]
        for address in sorted(addresses, key=lambda x: (x.version, int(x))):
            family = "ip" if address.version == 4 else "ip6"
            lines.append(f"    {family} saddr {address} udp dport {{ 53, 853 }} drop")
            lines.append(f"    {family} saddr {address} tcp dport 53 drop")
            allowed = bootstrap[address.version]
            if allowed:
                members = ", ".join(str(x) for x in sorted(allowed, key=int))
                lines.append(f"    {family} saddr {address} tcp dport 853 {family} daddr {{ {members} }} accept")
            lines.append(f"    {family} saddr {address} tcp dport 853 drop")
        lines.append("  }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def run_nft(script: str, *, check_only: bool = False) -> None:
    args = ["nft"] + (["-c", "-f"] if check_only else ["-f"]) + ["-"]
    proc = subprocess.run(args, input=script, text=True, capture_output=True)
    if proc.returncode:
        raise GuardError(f"nft {'check' if check_only else 'apply'} failed: {proc.stderr.strip()}")


def owned_table_exists(table: str = TABLE) -> bool:
    if not isinstance(table, str) or not TABLE_RE.fullmatch(table):
        raise GuardError("invalid or unsupported nftables table name")
    # Distinguish an absent table from an inability to inspect nftables.
    # Treating every non-zero exit as "not found" can hide permission and
    # subsystem failures and lead apply() down an unsafe create path.
    inventory = subprocess.run(["nft", "list", "tables"], text=True, capture_output=True)
    if inventory.returncode:
        raise GuardError(f"nft table inventory failed: {inventory.stderr.strip()}")
    expected = f"table inet {table}"
    present = any(line.strip().split()[:3] == expected.split() for line in inventory.stdout.splitlines())
    if not present:
        return False

    proc = subprocess.run(["nft", "list", "table", "inet", table], text=True, capture_output=True)
    if proc.returncode:
        raise GuardError(f"nft table inspection failed: {proc.stderr.strip()}")
    lines = [re.sub(r"\s+# handle [0-9]+$", "", x.strip()) for x in proc.stdout.splitlines() if x.strip()]
    if not lines or lines[0] != f"table inet {table} {{":
        raise GuardError("refusing to replace a table without the expected table header")
    if len(lines) < 2 or lines[1].rstrip(";") != OWNER:
        raise GuardError("refusing to replace a table not owned by this controller")
    return True


@contextmanager
def controller_lock():
    LOCK.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    parent_st = LOCK.parent.lstat()
    if not stat.S_ISDIR(parent_st.st_mode) or parent_st.st_uid != 0 or parent_st.st_mode & 0o022:
        raise GuardError("egress controller lock directory must be root-owned and not group/world writable")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(LOCK, flags, 0o600)
    try:
        lock_st = os.fstat(fd)
        if not stat.S_ISREG(lock_st.st_mode) or lock_st.st_uid != 0 or lock_st.st_mode & 0o022:
            raise GuardError("egress controller lock must be a root-owned regular file and not group/world writable")
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "r+") as lock_file:
            fd = -1
            fcntl.flock(lock_file, fcntl.LOCK_EX)
            yield
    finally:
        if fd >= 0:
            os.close(fd)


def identity_addresses(identity) -> list:
    """Return the canonical IP set from a validated immutable Docker snapshot."""
    addresses = []
    for network in identity.networks:
        for raw in network.addresses:
            address = ipaddress.ip_address(raw)
            if address not in addresses:
                addresses.append(address)
    if not addresses:
        raise GuardError("container identity has no bridge-network addresses")
    return sorted(addresses, key=lambda value: (value.version, int(value)))


def read_owned_table_snapshot(table: str) -> str:
    """Read and validate the exact controller-owned table before replacement."""
    proc = subprocess.run(
        ["nft", "list", "table", "inet", table],
        text=True,
        capture_output=True,
    )
    if proc.returncode:
        raise GuardError(f"nft table snapshot failed: {proc.stderr.strip()}")
    try:
        return validate_owned_snapshot(table, proc.stdout)
    except TransactionError as exc:
        raise GuardError(f"refusing to snapshot an invalid owned table: {exc}") from exc


ATTESTATION_KEY_DIRECTORY = Path("/etc/s5m-agent-egress/attestation-keys")
ATTESTATION_DIRECTORY = Path("/etc/s5m-agent-egress/attestation-public")
ATTESTATION_OUTPUT = ATTESTATION_DIRECTORY / "current-attestation.json"
IDENTITY_OUTPUT = ATTESTATION_DIRECTORY / "current-identity.json"
ATTESTATION_PRIVATE_KEY = ATTESTATION_KEY_DIRECTORY / "ed25519-private.pem"
HOST_GENERATION_PATH = Path("/var/lib/s5m-agent-egress/attestation-generation")


def invalidate_current_attestation(path: Path = ATTESTATION_OUTPUT) -> None:
    """Remove stale proof before any new policy reconciliation; never follow symlinks."""
    try:
        parent = path.parent.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(parent.st_mode) or stat.S_ISLNK(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022:
        raise GuardError("attestation directory must be a root-owned private real directory")
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0:
        raise GuardError("existing host attestation must be a root-owned regular file")
    path.unlink()


def apply(config_path: Path) -> None:
    with controller_lock():
        cfg = load_config(config_path)
        # Bind candidate rules to a full immutable Docker identity, not merely
        # an IP list that can survive container/network recreation.
        try:
            before = inspect_container_identity(cfg["container"])
        except IdentityError as exc:
            raise GuardError(str(exc)) from exc
        addresses = identity_addresses(before)
        rules = render_nft(addresses, cfg["bootstrap"], cfg["table"])
        exists = owned_table_exists(cfg["table"])
        # Preserve the exact previous owned table while holding controller_lock.
        previous = read_owned_table_snapshot(cfg["table"]) if exists else None

        # Reuse a still-fresh proof only after re-reading every live binding.
        # This avoids minting a new host generation on every 15-second timer tick.
        if cfg.get("attestation_enabled", False) and previous is not None:
            try:
                cache_identity = inspect_container_identity(cfg["container"])
                require_same_container_identity(before, cache_identity)
                cache_config = inspect_active_runtime_config(cfg["container"])
                cache_lifecycle = read_active_runtime_lifecycle(cache_config)
                cached = reuse_current_attestation(
                    before_identity=before, after_identity=cache_identity,
                    active_config=cache_config, lifecycle=cache_lifecycle,
                    table=cfg["table"], expected_nft_listing=rules,
                    readback_nft_listing=previous,
                    public_key_path=ATTESTATION_KEY_DIRECTORY / "ed25519-public.pem",
                    output_path=ATTESTATION_OUTPUT,
                    identity_output_path=IDENTITY_OUTPUT,
                )
                if cached is not None:
                    return
            except Exception:
                # Missing, stale or mismatched evidence is never reused.
                pass

        # Revoke old proof before policy mutation; signing failure afterwards
        # blocks readiness but never rolls back a successfully applied policy.
        invalidate_current_attestation()
        invalidate_current_attestation(IDENTITY_OUTPUT)
        transaction = (f"delete table inet {cfg['table']}\n" if exists else "") + rules
        run_nft(transaction, check_only=True)
        # Docker may replace the container/network while nft check is running.
        # Revalidate immediately before the single mutation transaction.
        try:
            after = inspect_container_identity(cfg["container"])
            require_same_container_identity(before, after)
        except ValueError as exc:
            raise GuardError(f"container identity changed before policy apply: {exc}") from exc

        try:
            run_nft(transaction)
            actual = read_owned_table_snapshot(cfg["table"])
            require_matching_readback(cfg["table"], rules, actual)
        except (GuardError, TransactionError, OSError, subprocess.SubprocessError) as apply_error:
            try:
                if previous is not None:
                    # Restore only the exact snapshot captured under this lock.
                    run_nft(restore_transaction(cfg["table"], previous))
                    restored = read_owned_table_snapshot(cfg["table"])
                    require_matching_readback(cfg["table"], previous, restored)
                else:
                    # A newly-created table has no prior policy to restore.
                    # Remove only this controller-owned table and verify absence.
                    if owned_table_exists(cfg["table"]):
                        proc = subprocess.run(
                            ["nft", "delete", "table", "inet", cfg["table"]],
                            text=True,
                            capture_output=True,
                        )
                        if proc.returncode and owned_table_exists(cfg["table"]):
                            raise GuardError(f"new-table cleanup failed: {proc.stderr.strip()}")
                    if owned_table_exists(cfg["table"]):
                        raise GuardError("new table remains after cleanup")
            except Exception as recovery_error:
                raise GuardError(
                    f"nft apply/read-back failed ({apply_error}); recovery failed: {recovery_error}"
                ) from recovery_error
            raise GuardError(
                f"nft apply/read-back failed; previous policy restored: {apply_error}"
            ) from apply_error

        if cfg.get("attestation_enabled", False):
            try:
                # Re-inspect after the kernel readback, not merely before mutation.
                after = inspect_container_identity(cfg["container"])
                require_same_container_identity(before, after)
                active_config = inspect_active_runtime_config(cfg["container"])
                lifecycle = read_active_runtime_lifecycle(active_config)
                issue_after_verified_apply(
                    before_identity=before,
                    after_identity=after,
                    active_config=active_config,
                    lifecycle=lifecycle,
                    table=cfg["table"],
                    expected_nft_listing=rules,
                    readback_nft_listing=actual,
                    private_key_path=ATTESTATION_PRIVATE_KEY,
                    generation_path=HOST_GENERATION_PATH,
                    output_path=ATTESTATION_OUTPUT,
                    identity_output_path=IDENTITY_OUTPUT,
                    transaction_state="applied",
                )
            except Exception as attestation_error:
                raise GuardError(
                    "nft policy is applied and kernel readback matched, but signed host attestation "
                    f"failed; policy remains applied and readiness must stay blocked: {attestation_error}"
                ) from attestation_error


def remove(config_path: Path) -> None:
    with controller_lock():
        cfg = load_config(config_path)
        table = cfg["table"]
        if owned_table_exists(table):
            proc = subprocess.run(["nft", "delete", "table", "inet", table], text=True, capture_output=True)
            if proc.returncode:
                raise GuardError(f"nft table removal failed: {proc.stderr.strip()}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "render", "apply", "remove"))
    parser.add_argument("--config", type=Path, default=Path("/etc/s5m-agent-egress/config.json"))
    args = parser.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise GuardError("must run as root")
        if args.command in ("check", "render"):
            cfg = load_config(args.config)
            addresses = inspect_container(cfg["container"])
            rules = render_nft(addresses, cfg["bootstrap"], cfg["table"])
            if args.command == "render":
                sys.stdout.write(rules)
            else:
                print("configuration and live bridge-container identity valid; no host state changed")
        elif args.command == "apply":
            apply(args.config)
            print("direct DNS 53 and UDP/853 egress blocked; TCP/853 limited to configured bootstrap IPs")
            print("WARNING: TCP/443 DoH and other HTTPS egress are not blocked by this narrow guard")
        else:
            remove(args.config)
            print("owned DNS egress guard removed")
        return 0
    except (GuardError, OSError, subprocess.SubprocessError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
