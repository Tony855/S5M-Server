"""Fail-closed staged rollout gate for host DNS egress capabilities.

This module is a pure policy evaluator. It never mutates firewall state,
changes DNS routing, or upgrades an observe/prepared request into enforcement.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


CORE_REQUIREMENTS = (
    "host_egress_controller_installed",
    "nftables_supported",
    "owned_table_readback_supported",
    "docker_bridge_identity_supported",
    "active_mihomo_config_provenance_supported",
    "agent_runtime_rules_readback_supported",
    "runtime_generation_binding_supported",
    "signed_host_attestation_valid",
    "agent_host_attestation_verifier_supported",
    "agent_host_egress_ack_sender_supported",
    "signed_dns_evidence_valid",
    "ack_recovery_persistence_supported",
    "host_attestation_fresh",
    "agent_acknowledged",
    "recovery_clear",
)

REQUESTED_LEVELS = {"disabled", "observe", "prepared", "enforced_limited"}


@dataclass(frozen=True)
class CapabilityGateResult:
    requested_level: str
    effective_level: str
    allowed: bool
    missing_requirements: tuple[str, ...]
    enforcement_scope: tuple[str, ...]
    excluded_paths: tuple[str, ...]
    ipv6_status: str
    reason: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "requested_level": self.requested_level,
            "effective_level": self.effective_level,
            "allowed": self.allowed,
            "missing_requirements": list(self.missing_requirements),
            "enforcement_scope": list(self.enforcement_scope),
            "excluded_paths": list(self.excluded_paths),
            "ipv6_status": self.ipv6_status,
            "reason": self.reason,
        }


def evaluate_capability_gate(
    requested_level: str,
    capabilities: dict[str, Any],
) -> CapabilityGateResult:
    """Evaluate a requested rollout level without side effects.

    Missing, malformed, or non-boolean capability values are never treated as
    true. Limited enforcement explicitly excludes unverified paths rather
    than implying comprehensive DNS egress isolation.
    """
    if requested_level not in REQUESTED_LEVELS:
        raise ValueError("unsupported requested rollout level")
    if not isinstance(capabilities, dict):
        raise ValueError("capabilities must be an object")

    if requested_level == "disabled":
        return CapabilityGateResult(
            requested_level, "disabled", True, (), (), (),
            "skipped", "operator requested disabled mode",
        )
    if requested_level == "observe":
        return CapabilityGateResult(
            requested_level, "observe", True, (), (), (),
            "skipped", "observe mode does not enforce or alter traffic",
        )

    missing = tuple(
        key for key in CORE_REQUIREMENTS
        if type(capabilities.get(key)) is not bool or capabilities.get(key) is not True
    )
    if missing:
        return CapabilityGateResult(
            requested_level, "blocked", False, missing, (), (),
            "skipped", "required evidence/capabilities are missing or false",
        )

    if requested_level == "prepared":
        return CapabilityGateResult(
            requested_level, "prepared", True, (), (), (),
            "skipped", "evidence chain is complete; enforcement remains disabled",
        )

    if capabilities.get("ipv4_supported") is not True:
        return CapabilityGateResult(
            requested_level, "blocked", False, ("ipv4_supported",), (), (),
            "skipped", "IPv4 host enforcement capability is not verified",
        )

    scope = ["container_dns_udp_tcp_53_guard", "container_dot_udp_853_guard", "bootstrap_tcp_853_allowlist"]
    excluded = []
    if capabilities.get("doh_egress_policy_covered") is not True:
        excluded.append("arbitrary_tcp_443_doh")
    else:
        scope.append("explicitly_covered_doh_endpoints")
    if capabilities.get("docker_embedded_dns_path_verified") is not True:
        excluded.append("docker_embedded_dns_upstream")
    else:
        scope.append("verified_docker_embedded_dns_path")

    # IPv6 and RouterOS physical acceptance were explicitly skipped. Even if a
    # generic capability flag says IPv6 is supported, this evaluator will not
    # claim IPv6 enforcement until a separate accepted verification exists.
    ipv6_status = "skipped_not_verified"
    if capabilities.get("ipv6_physical_acceptance_verified") is True:
        scope.append("verified_ipv6_dns_paths")
        ipv6_status = "verified"
    else:
        excluded.append("ipv6_dns_paths")

    return CapabilityGateResult(
        requested_level, "enforced_limited", True, tuple(), tuple(scope),
        tuple(excluded), ipv6_status,
        "limited enforcement only; excluded paths are not covered and no zero-leak claim is made",
    )
