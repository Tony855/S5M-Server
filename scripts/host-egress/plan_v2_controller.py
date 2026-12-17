#!/usr/bin/env python3
"""Opt-in Plan v2 controller path with checked, transactional nftables apply.

This command is deliberately separate from the legacy v1 timer/controller path.
It does not enable deployment or readiness integration. The caller must
explicitly select a root-owned Plan v2 artifact and invoke apply.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import controller
import plan
import plan_v2_compiler
import plan_v2_attestation
from nft_transaction import (
    TransactionError,
    require_matching_readback,
    restore_transaction,
)


class PlanV2ApplyError(ValueError):
    pass


def load_plan(path: Path) -> dict:
    current = Path("/")
    for part in path.absolute().parts[1:-1]:
        current = current / part
        info = current.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise PlanV2ApplyError(f"plan parent {current} must be root-owned and not group/world writable")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o077 or info.st_size > 1024 * 1024):
            raise PlanV2ApplyError("Plan v2 must be a root-owned regular file, mode 0600 or stricter, <= 1 MiB")
        raw = os.read(fd, 1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise PlanV2ApplyError("Plan v2 exceeds 1 MiB")
    finally:
        os.close(fd)
    try:
        value = controller.strict_json(raw)
        validated = plan.validate_plan(value)
    except (ValueError, json.JSONDecodeError) as exc:
        raise PlanV2ApplyError(f"invalid Plan v2 artifact: {exc}") from exc
    if validated["schema_version"] != 2:
        raise PlanV2ApplyError("schema_version 2 is required")
    validated["_artifact_sha256"] = hashlib.sha256(raw).hexdigest()
    return validated


def compile_candidate(config_path: Path, plan_path: Path):
    cfg = controller.load_config(config_path)
    value = load_plan(plan_path)
    try:
        active_config = controller.inspect_active_runtime_config(cfg["container"])
    except ValueError as exc:
        raise PlanV2ApplyError(f"cannot verify the active Mihomo config: {exc}") from exc
    if active_config.sha256 != value["config_sha256"]:
        raise PlanV2ApplyError("Plan v2 config_sha256 does not match the active Mihomo config")
    expected = {
        4: sorted(str(x) for x in cfg["bootstrap"][4]),
        6: sorted(str(x) for x in cfg["bootstrap"][6]),
    }
    actual = {
        4: sorted(value["bootstrap"]["dot_ipv4"]),
        6: sorted(value["bootstrap"]["dot_ipv6"]),
    }
    if actual != expected:
        raise PlanV2ApplyError("Plan v2 bootstrap IPs do not exactly match controller bootstrap configuration")
    try:
        identity = controller.inspect_container_identity(cfg["container"])
    except controller.IdentityError as exc:
        raise PlanV2ApplyError(str(exc)) from exc
    addresses = controller.identity_addresses(identity)
    try:
        candidate = plan_v2_compiler.compile_plan_v2(
            value,
            [str(address) for address in addresses],
            host_veth_interfaces=sorted({
                network.host_veth for network in identity.networks if network.host_veth
            }),
            table=cfg["table"],
        )
    except plan_v2_compiler.CompileError as exc:
        raise PlanV2ApplyError(str(exc)) from exc
    candidate["plan_sha256"] = value.get("_artifact_sha256") or hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    candidate["policy_sha256"] = hashlib.sha256(candidate["nft_script"].encode("utf-8")).hexdigest()
    return cfg, value, identity, candidate


def ensure_legacy_reconciler_stopped() -> None:
    """Refuse a manual v2 apply while the v1 timer/event reconciler can overwrite it."""
    for unit in ("s5m-agent-egress.timer", "s5m-agent-egress-events.service"):
        result = subprocess.run(
            ["systemctl", "show", unit, "--property=LoadState", "--property=ActiveState", "--property=UnitFileState"],
            text=True, capture_output=True,
        )
        if result.returncode:
            raise PlanV2ApplyError(f"cannot inspect legacy reconciler state for {unit}: {result.stderr.strip()}")
        state = {}
        for line in result.stdout.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                state[key] = value
        if state.get("LoadState") not in ("loaded", "not-found"):
            raise PlanV2ApplyError(f"unexpected systemd load state for {unit}")
        if state.get("LoadState") == "loaded" and (
            state.get("ActiveState") not in ("inactive", "failed")
            or state.get("UnitFileState") in ("enabled", "enabled-runtime", "linked", "linked-runtime")
        ):
            raise PlanV2ApplyError(
                f"{unit} must be stopped and disabled before the standalone Plan v2 apply path"
            )


def apply(config_path: Path, plan_path: Path) -> None:
    ensure_legacy_reconciler_stopped()
    with controller.controller_lock():
        cfg, value, before, candidate = compile_candidate(config_path, plan_path)
        table = cfg["table"]
        exists = controller.owned_table_exists(table)
        previous = controller.read_owned_table_snapshot(table) if exists else None
        rules = candidate["nft_script"]
        transaction = (f"delete table inet {table}\n" if exists else "") + rules

        # Existing v1 proof cannot attest a Plan v2 policy. Revoke it before
        # mutation; readiness remains blocked until the later v2 attestation phase.
        controller.invalidate_current_attestation()
        controller.invalidate_current_attestation(controller.IDENTITY_OUTPUT)
        controller.run_nft(transaction, check_only=True)

        try:
            after = controller.inspect_container_identity(cfg["container"])
            controller.require_same_container_identity(before, after)
            active_config = controller.inspect_active_runtime_config(cfg["container"])
        except ValueError as exc:
            raise PlanV2ApplyError(f"runtime identity/config changed before Plan v2 apply: {exc}") from exc
        if active_config.sha256 != value["config_sha256"]:
            raise PlanV2ApplyError("active Mihomo config changed after nft preflight; refusing Plan v2 apply")

        try:
            controller.run_nft(transaction)
            actual = controller.read_owned_table_snapshot(table)
            require_matching_readback(table, rules, actual)
            after_readback = controller.inspect_container_identity(cfg["container"])
            controller.require_same_container_identity(before, after_readback)
            active_readback = controller.inspect_active_runtime_config(cfg["container"])
            if active_readback.sha256 != value["config_sha256"]:
                raise PlanV2ApplyError("active Mihomo config changed during Plan v2 apply")
        except (ValueError, controller.GuardError, TransactionError, OSError, subprocess.SubprocessError) as apply_error:
            try:
                if previous is not None:
                    controller.run_nft(restore_transaction(table, previous))
                    restored = controller.read_owned_table_snapshot(table)
                    require_matching_readback(table, previous, restored)
                else:
                    if controller.owned_table_exists(table):
                        result = subprocess.run(
                            ["nft", "delete", "table", "inet", table],
                            text=True, capture_output=True,
                        )
                        if result.returncode and controller.owned_table_exists(table):
                            raise PlanV2ApplyError(f"new-table cleanup failed: {result.stderr.strip()}")
                    if controller.owned_table_exists(table):
                        raise PlanV2ApplyError("new Plan v2 table remains after cleanup")
            except Exception as recovery_error:
                raise PlanV2ApplyError(
                    f"Plan v2 apply/read-back failed ({apply_error}); recovery failed: {recovery_error}"
                ) from recovery_error
            raise PlanV2ApplyError(
                f"Plan v2 apply/read-back failed; previous policy restored: {apply_error}"
            ) from apply_error

        # Publish a v2 proof only after independent nft readback and final
        # Docker identity + active config rechecks have all succeeded.
        try:
            active_config = controller.inspect_active_runtime_config(cfg["container"])
            lifecycle = controller.read_active_runtime_lifecycle(active_config)
            plan_v2_attestation.issue_plan_v2_attestation(
                before_identity=before, after_identity=after_readback,
                active_config=active_config, lifecycle=lifecycle,
                plan_generation=value["generation"],
                plan_sha256=candidate["plan_sha256"],
                policy_sha256=candidate["policy_sha256"],
                table=table, expected_nft_listing=rules, readback_nft_listing=actual,
                private_key_path=controller.ATTESTATION_PRIVATE_KEY,
                generation_path=controller.HOST_GENERATION_PATH,
                output_path=controller.ATTESTATION_OUTPUT,
                identity_output_path=controller.IDENTITY_OUTPUT,
                transaction_state="applied",
            )
        except Exception as attestation_error:
            controller.invalidate_current_attestation()
            controller.invalidate_current_attestation(controller.IDENTITY_OUTPUT)
            raise PlanV2ApplyError(
                "Plan v2 policy is applied and kernel readback matched, but v2 proof issuance failed; readiness remains blocked: "
                f"{attestation_error}"
            ) from attestation_error


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "render", "apply"))
    parser.add_argument("--config", type=Path, default=Path("/etc/s5m-agent-egress/config.json"))
    parser.add_argument("--plan", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if os.geteuid() != 0:
            raise PlanV2ApplyError("must run as root")
        if args.command in ("check", "render"):
            _, value, _, candidate = compile_candidate(args.config, args.plan)
            if args.command == "render":
                sys.stdout.write(candidate["nft_script"])
            else:
                print(
                    f"Plan v2 valid: generation={value['generation']} "
                    f"dns_endpoints={candidate['dns_endpoint_count']}; no host state changed"
                )
                print(candidate["scope_warning"])
        else:
            apply(args.config, args.plan)
            print("Plan v2 nftables policy applied, kernel readback matched, and signed v2 proof published")
            print("WARNING: Agent v2 verification/ACK and Server readiness integration are not enabled; readiness must remain blocked")
        return 0
    except (PlanV2ApplyError, controller.GuardError, OSError, subprocess.SubprocessError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
