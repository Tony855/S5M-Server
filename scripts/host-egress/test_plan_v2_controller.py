#!/usr/bin/env python3
from __future__ import annotations

import copy
import ipaddress
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import controller
import plan_v2_controller as v2
from nft_transaction import TransactionError
from test_plan_v2_compiler import make_plan


class PlanV2ControllerTests(unittest.TestCase):
    def setUp(self):
        self.value = make_plan()
        self.config = {
            "container": "s5m-agent",
            "table": controller.TABLE,
            "bootstrap": {4: [ipaddress.ip_address("4.2.2.1")], 6: [ipaddress.ip_address("2001:4860:4860::8888")]},
        }
        self.identity = type("Identity", (), {
            "networks": [type("Network", (), {"host_veth": "vethabc123"})()]
        })()

    def patches_for_candidate(self):
        return (
            patch.object(controller, "load_config", return_value=self.config),
            patch.object(v2, "load_plan", return_value=self.value),
            patch.object(controller, "inspect_container_identity", return_value=self.identity),
            patch.object(controller, "identity_addresses", return_value=[
                ipaddress.ip_address("172.19.0.9"),
                ipaddress.ip_address("fd00:1234::9"),
            ]),
            patch.object(controller, "inspect_active_runtime_config", return_value=type("RuntimeConfig", (), {"sha256": "a" * 64})()),
        )

    def test_compile_candidate_renders_real_multiline_nft_script(self):
        patches = self.patches_for_candidate()
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            cfg, value, identity, candidate = v2.compile_candidate(
                Path("/unused/config"), Path("/unused/plan")
            )
        self.assertEqual(value["schema_version"], 2)
        self.assertEqual(candidate["dns_endpoint_count"], 3)
        self.assertIn("\n  chain input_guard {\n", candidate["nft_script"])
        self.assertNotIn("\\n", candidate["nft_script"])

    def test_compile_candidate_rejects_bootstrap_mismatch(self):
        self.value["bootstrap"]["dot_ipv4"] = ["1.1.1.1"]
        patches = self.patches_for_candidate()
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            with self.assertRaisesRegex(v2.PlanV2ApplyError, "do not exactly match"):
                v2.compile_candidate(Path("/unused/config"), Path("/unused/plan"))

    def test_apply_checks_then_applies_and_verifies_readback(self):
        patches = self.patches_for_candidate()
        calls = []
        def run(script, *, check_only=False):
            calls.append((script, check_only))
        with (
            patches[0], patches[1], patches[2], patches[3], patches[4],
            patch.object(v2, "ensure_legacy_reconciler_stopped"),
            patch.object(controller, "controller_lock"),
            patch.object(controller, "owned_table_exists", return_value=False),
            patch.object(controller, "invalidate_current_attestation"),
            patch.object(controller, "run_nft", side_effect=run),
            patch.object(controller, "require_same_container_identity"),
            patch.object(controller, "read_owned_table_snapshot", return_value="unused"),
            patch.object(v2, "require_matching_readback") as readback,
            patch.object(controller, "read_active_runtime_lifecycle", return_value=object()),
            patch.object(v2.plan_v2_attestation, "issue_plan_v2_attestation") as issue,
        ):
            v2.apply(Path("/unused/config"), Path("/unused/plan"))
        self.assertEqual([flag for _, flag in calls], [True, False])
        self.assertEqual(calls[0][0], calls[1][0])
        readback.assert_called_once()
        issue.assert_called_once()
        self.assertEqual(issue.call_args.kwargs["plan_generation"], self.value["generation"])
        self.assertEqual(len(issue.call_args.kwargs["plan_sha256"]), 64)
        self.assertEqual(len(issue.call_args.kwargs["policy_sha256"]), 64)
    def test_readback_failure_restores_previous_snapshot(self):
        patches = self.patches_for_candidate()
        previous = (
            f"table inet {controller.TABLE} {{\n"
            '  comment "managed-by:s5m-agent-dns-egress-v1";\n'
            "  chain input_guard {\n"
            "    type filter hook input priority -5; policy accept;\n"
            "  }\n"
            "}\n"
        )
        snapshots = [previous, previous, previous]
        calls = []
        def run(script, *, check_only=False):
            calls.append((script, check_only))
        with patches[0], patches[1], patches[2], patches[3], patches[4], \
             patch.object(v2, "ensure_legacy_reconciler_stopped"), \
             patch.object(controller, "controller_lock"), \
             patch.object(controller, "owned_table_exists", return_value=True), \
             patch.object(controller, "read_owned_table_snapshot", side_effect=snapshots), \
             patch.object(controller, "invalidate_current_attestation"), \
             patch.object(controller, "run_nft", side_effect=run), \
             patch.object(controller, "require_same_container_identity"), \
             patch.object(v2, "require_matching_readback", side_effect=[
                 TransactionError("simulated readback mismatch"), None
             ]):
            with self.assertRaisesRegex(v2.PlanV2ApplyError, "previous policy restored"):
                v2.apply(Path("/unused/config"), Path("/unused/plan"))
        self.assertEqual([flag for _, flag in calls], [True, False, False])
        self.assertTrue(calls[2][0].startswith(f"delete table inet {controller.TABLE}\n"))
        self.assertIn(previous, calls[2][0])

    def test_container_identity_change_after_check_prevents_mutation(self):
        patches = self.patches_for_candidate()
        with patches[0], patches[1], patches[3], patches[4], \
             patch.object(v2, "ensure_legacy_reconciler_stopped"), \
             patch.object(controller, "controller_lock"), \
             patch.object(controller, "owned_table_exists", return_value=False), \
             patch.object(controller, "invalidate_current_attestation"), \
             patch.object(controller, "run_nft") as run, \
             patch.object(controller, "inspect_container_identity", side_effect=[self.identity, object()]), \
             patch.object(controller, "require_same_container_identity", side_effect=ValueError("container changed")):
            with self.assertRaisesRegex(v2.PlanV2ApplyError, "runtime identity/config changed"):
                v2.apply(Path("/unused/config"), Path("/unused/plan"))
        self.assertEqual(run.call_count, 1)
        self.assertTrue(run.call_args.kwargs["check_only"])


if __name__ == "__main__":
    unittest.main()
