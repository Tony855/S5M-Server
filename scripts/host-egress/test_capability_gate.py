import unittest

from capability_gate import CORE_REQUIREMENTS, evaluate_capability_gate


def complete_capabilities():
    values = {key: True for key in CORE_REQUIREMENTS}
    values.update({
        "ipv4_supported": True,
        "ipv6_supported": True,
        "ipv6_physical_acceptance_verified": False,
        "doh_egress_policy_covered": False,
        "docker_embedded_dns_path_verified": False,
    })
    return values


class CapabilityGateTests(unittest.TestCase):
    def test_disabled_and_observe_never_enable_enforcement(self):
        for level in ("disabled", "observe"):
            result = evaluate_capability_gate(level, {})
            self.assertEqual(result.effective_level, level)
            self.assertTrue(result.allowed)
            self.assertEqual(result.enforcement_scope, ())

    def test_missing_or_non_boolean_core_capability_blocks(self):
        for missing in (
            "signed_dns_evidence_valid",
            "signed_host_attestation_valid",
            "agent_host_attestation_verifier_supported",
            "agent_host_egress_ack_sender_supported",
            "agent_acknowledged",
            "recovery_clear",
        ):
            with self.subTest(missing=missing):
                values = complete_capabilities()
                values.pop(missing)
                result = evaluate_capability_gate("enforced_limited", values)
                self.assertEqual(result.effective_level, "blocked")
                self.assertFalse(result.allowed)
                self.assertIn(missing, result.missing_requirements)
        values = complete_capabilities()
        values["agent_acknowledged"] = "true"
        self.assertEqual(
            evaluate_capability_gate("prepared", values).effective_level,
            "blocked",
        )

    def test_prepared_never_enables_enforcement(self):
        result = evaluate_capability_gate("prepared", complete_capabilities())
        self.assertEqual(result.effective_level, "prepared")
        self.assertEqual(result.enforcement_scope, ())

    def test_limited_enforcement_exposes_uncovered_paths(self):
        result = evaluate_capability_gate("enforced_limited", complete_capabilities())
        self.assertEqual(result.effective_level, "enforced_limited")
        self.assertIn("container_dns_udp_tcp_53_guard", result.enforcement_scope)
        self.assertIn("container_dot_udp_853_guard", result.enforcement_scope)
        self.assertIn("arbitrary_tcp_443_doh", result.excluded_paths)
        self.assertIn("docker_embedded_dns_upstream", result.excluded_paths)
        self.assertEqual(result.ipv6_status, "skipped_not_verified")
        self.assertIn("ipv6_dns_paths", result.excluded_paths)
        self.assertIn("bootstrap_tcp_853_allowlist", result.enforcement_scope)
        self.assertIn("no zero-leak claim", result.reason)

    def test_ipv4_missing_blocks_limited_enforcement(self):
        values = complete_capabilities()
        values["ipv4_supported"] = False
        result = evaluate_capability_gate("enforced_limited", values)
        self.assertEqual(result.effective_level, "blocked")
        self.assertIn("ipv4_supported", result.missing_requirements)

    def test_ipv6_is_not_claimed_from_generic_capability_flag(self):
        values = complete_capabilities()
        values["ipv6_physical_acceptance_verified"] = False
        result = evaluate_capability_gate("enforced_limited", values)
        self.assertEqual(result.ipv6_status, "skipped_not_verified")
        self.assertNotIn("verified_ipv6_dns_paths", result.enforcement_scope)
        self.assertIn("ipv6_dns_paths", result.excluded_paths)

    def test_explicit_verified_paths_can_be_added_without_broadening_others(self):
        values = complete_capabilities()
        values["doh_egress_policy_covered"] = True
        values["docker_embedded_dns_path_verified"] = True
        values["ipv6_physical_acceptance_verified"] = True
        result = evaluate_capability_gate("enforced_limited", values)
        self.assertIn("explicitly_covered_doh_endpoints", result.enforcement_scope)
        self.assertIn("verified_docker_embedded_dns_path", result.enforcement_scope)
        self.assertIn("verified_ipv6_dns_paths", result.enforcement_scope)
        self.assertEqual(result.excluded_paths, ())

    def test_invalid_level_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_capability_gate("automatic", complete_capabilities())


if __name__ == "__main__":
    unittest.main()
