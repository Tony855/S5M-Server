import importlib.util
import ipaddress
import json
import os
import stat
import tempfile
from contextlib import nullcontext
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

MODULE = Path(__file__).with_name("controller.py")
spec = importlib.util.spec_from_file_location("s5m_agent_egress", MODULE)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)



def _identity(identity_char, addresses):
    from container_identity import ContainerIdentity, NetworkIdentity
    return ContainerIdentity(
        container_id=identity_char * 64,
        name="s5m-agent",
        running=True,
        privileged=False,
        network_mode="bridge",
        networks=(NetworkIdentity(
            name="s5m-network",
            network_id="a" * 64,
            driver="bridge",
            addresses=tuple(addresses),
        ),),
    )


class NftInvocationTests(unittest.TestCase):
    def test_check_only_uses_nft_check_and_file_flags(self):
        with patch.object(guard.subprocess, "run") as run:
            run.return_value.returncode = 0
            guard.run_nft("table inet test {}\n", check_only=True)
        self.assertEqual(run.call_args.args[0], ["nft", "-c", "-f", "-"])
        self.assertEqual(run.call_args.kwargs["input"], "table inet test {}\n")

    def test_apply_uses_nft_file_flag_without_check_mode(self):
        with patch.object(guard.subprocess, "run") as run:
            run.return_value.returncode = 0
            guard.run_nft("table inet test {}\n", check_only=False)
        self.assertEqual(run.call_args.args[0], ["nft", "-f", "-"])

class ConfigTests(unittest.TestCase):
    def write(self, raw):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        path = Path(td.name) / "config.json"
        path.write_bytes(raw if isinstance(raw, bytes) else json.dumps(raw).encode())
        path.chmod(0o600)
        return path

    def valid(self):
        return {
            "version": 1,
            "container": "s5m-agent",
            "bootstrap_ipv4": ["223.5.5.5", "223.6.6.6"],
            "bootstrap_ipv6": [],
        }

    def test_valid_config(self):
        cfg = guard.load_config(self.write(self.valid()), require_root=False)
        self.assertEqual(cfg["container"], "s5m-agent")
        self.assertFalse(cfg["attestation_enabled"])
        self.assertEqual([str(x) for x in cfg["bootstrap"][4]], ["223.5.5.5", "223.6.6.6"])

    def test_attestation_flag_requires_explicit_boolean(self):
        cfg = self.valid()
        cfg["attestation_enabled"] = True
        parsed = guard.load_config(self.write(cfg), require_root=False)
        self.assertTrue(parsed["attestation_enabled"])
        cfg["attestation_enabled"] = "true"
        with self.assertRaises(guard.GuardError):
            guard.load_config(self.write(cfg), require_root=False)

    def test_scoped_lab_table_is_validated_and_used(self):
        cfg = self.valid()
        cfg["table"] = "s5m_agent_dns_egress_lab_20261203T010203Z_123"
        parsed = guard.load_config(self.write(cfg), require_root=False)
        self.assertEqual(parsed["table"], cfg["table"])
        rules = guard.render_nft(
            [ipaddress.ip_address("172.18.0.2")],
            {4: [], 6: []},
            parsed["table"],
        )
        self.assertTrue(rules.startswith(f"table inet {cfg['table']} {{"))
        cfg["table"] = "production_table"
        with self.assertRaises(guard.GuardError):
            guard.load_config(self.write(cfg), require_root=False)

    def test_rejects_duplicate_json_members(self):
        with self.assertRaises(ValueError):
            guard.load_config(self.write(b'{"version":1,"version":1,"container":"s5m-agent","bootstrap_ipv4":[],"bootstrap_ipv6":[]}'))

    def test_rejects_hostname_and_wrong_family_bootstrap(self):
        cfg = self.valid()
        cfg["bootstrap_ipv4"] = ["dns.example.test"]
        with self.assertRaises(guard.GuardError):
            guard.load_config(self.write(cfg), require_root=False)
        cfg = self.valid()
        cfg["bootstrap_ipv4"] = ["2001:4860:4860::8888"]
        with self.assertRaises(guard.GuardError):
            guard.load_config(self.write(cfg), require_root=False)

    def test_rejects_extra_keys_and_duplicate_addresses(self):
        cfg = self.valid()
        cfg["allow_doh"] = True
        with self.assertRaises(guard.GuardError):
            guard.load_config(self.write(cfg), require_root=False)
        cfg = self.valid()
        cfg["bootstrap_ipv4"] = ["223.5.5.5", "223.5.5.5"]
        with self.assertRaises(guard.GuardError):
            guard.load_config(self.write(cfg), require_root=False)

    def test_rejects_world_readable_config_and_symlink(self):
        path = self.write(self.valid())
        path.chmod(0o644)
        with self.assertRaises(guard.GuardError):
            guard.load_config(path, require_root=False)
        target = self.write(self.valid())
        link = target.with_name("config-link.json")
        link.symlink_to(target)
        with self.assertRaises(OSError):
            guard.load_config(link, require_root=False)


class FirewallPolicyTests(unittest.TestCase):
    def test_dual_stack_blocks_direct_dns_and_only_allows_tcp_dot_to_bootstrap(self):
        addresses = [ipaddress.ip_address("172.18.0.2"), ipaddress.ip_address("fd00:1::2")]
        bootstrap = {
            4: [ipaddress.ip_address("223.5.5.5"), ipaddress.ip_address("223.6.6.6")],
            6: [ipaddress.ip_address("2400:3200::1")],
        }
        rules = guard.render_nft(addresses, bootstrap)
        self.assertIn("chain input_guard", rules)
        self.assertIn("type filter hook input priority -5; policy accept;", rules)
        self.assertIn("chain forward_guard", rules)
        self.assertIn("type filter hook forward priority -5; policy accept;", rules)
        self.assertEqual(rules.count("ip saddr 172.18.0.2 udp dport { 53, 853 } drop"), 2)
        self.assertIn("ip saddr 172.18.0.2 tcp dport 53 drop", rules)
        self.assertIn("ip saddr 172.18.0.2 tcp dport 853 ip daddr { 223.5.5.5, 223.6.6.6 } accept", rules)
        self.assertIn("ip saddr 172.18.0.2 tcp dport 853 drop", rules)
        self.assertEqual(rules.count("ip6 saddr fd00:1::2 udp dport { 53, 853 } drop"), 2)
        self.assertIn("ip6 saddr fd00:1::2 tcp dport 53 drop", rules)
        self.assertIn("ip6 saddr fd00:1::2 tcp dport 853 ip6 daddr { 2400:3200::1 } accept", rules)
        self.assertEqual(rules.count("ip6 saddr fd00:1::2 tcp dport 853 drop"), 2)
        self.assertNotIn("dport 443", rules)

    def test_without_bootstrap_no_direct_dot_exception(self):
        rules = guard.render_nft([ipaddress.ip_address("172.18.0.2")], {4: [], 6: []})
        self.assertNotIn("dport 853 accept", rules)
        self.assertIn("tcp dport 853 drop", rules)

    def test_container_inspection_rejects_host_or_privileged_mode(self):
        base = {
            "State": {"Running": True},
            "HostConfig": {"Privileged": False, "NetworkMode": "bridge"},
            "NetworkSettings": {"Networks": {"bridge": {"IPAddress": "172.18.0.2", "GlobalIPv6Address": ""}}},
        }
        def runner(args, **_kwargs):
            if args[:3] == ["docker", "network", "inspect"]:
                return type("Result", (), {"returncode": 0, "stdout": json.dumps([{"Driver": "bridge"}]), "stderr": ""})()
            return type("Result", (), {"returncode": 0, "stdout": json.dumps([base]), "stderr": ""})()
        self.assertEqual(guard.inspect_container("s5m-agent", runner)[0], ipaddress.ip_address("172.18.0.2"))
        def macvlan_runner(args, **_kwargs):
            if args[:3] == ["docker", "network", "inspect"]:
                return type("Result", (), {"returncode": 0, "stdout": json.dumps([{"Driver": "macvlan"}]), "stderr": ""})()
            return type("Result", (), {"returncode": 0, "stdout": json.dumps([base]), "stderr": ""})()
        with self.assertRaisesRegex(guard.GuardError, "only bridge networks are covered"):
            guard.inspect_container("s5m-agent", macvlan_runner)
        for mutation in (
            lambda item: item["HostConfig"].update(NetworkMode="host"),
            lambda item: item["HostConfig"].update(Privileged=True),
            lambda item: item["State"].update(Running=False),
            lambda item: item["NetworkSettings"].update(Networks={}),
        ):
            import copy
            item = copy.deepcopy(base)
            mutation(item)
            def bad_runner(args, **_kwargs):
                if args[:3] == ["docker", "network", "inspect"]:
                    return type("Result", (), {"returncode": 0, "stdout": json.dumps([{"Driver": "bridge"}]), "stderr": ""})()
                return type("Result", (), {"returncode": 0, "stdout": json.dumps([item]), "stderr": ""})()
            with self.assertRaises(guard.GuardError):
                guard.inspect_container("s5m-agent", bad_runner)



class ReconciliationTests(unittest.TestCase):
    def test_apply_atomically_replaces_owned_rules_for_changed_container_ip(self):
        cfg = {"container": "s5m-agent", "table": guard.TABLE, "bootstrap": {4: [], 6: []}}
        new_address = ipaddress.ip_address("172.19.0.9")
        calls = []
        def capture(script, *, check_only=False):
            calls.append((script, check_only))
        previous = (
            f'table inet {guard.TABLE} {{\n'
            '  comment "managed-by:s5m-agent-dns-egress-v1";\n'
            '  chain input_guard {\n'
            '    type filter hook input priority -5; policy accept;\n'
            '  }\n'
            '}\n'
        )
        with patch.object(guard, "controller_lock", return_value=nullcontext()), \
             patch.object(guard, "load_config", return_value=cfg), \
             patch.object(guard, "inspect_container_identity", side_effect=[_identity("b", [str(new_address)]), _identity("b", [str(new_address)])]), \
             patch.object(guard, "require_same_container_identity"), \
             patch.object(guard, "owned_table_exists", return_value=True), \
             patch.object(guard, "read_owned_table_snapshot", return_value=previous), \
             patch.object(guard, "require_matching_readback"), \
             patch.object(guard, "run_nft", side_effect=capture):
            guard.apply(Path("/unused/config.json"))
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[0][1], "the full replacement must be syntax-checked first")
        self.assertFalse(calls[1][1], "the validated replacement must then be applied")
        self.assertEqual(calls[0][0], calls[1][0])
        self.assertTrue(calls[1][0].startswith(f"delete table inet {guard.TABLE}\n"))
        self.assertIn(f"ip saddr {new_address}", calls[1][0])
        self.assertNotIn("ip saddr 172.18.0.2", calls[1][0])
        self.assertNotIn("ip saddr 172.19.0.8", calls[1][0])

    def test_readback_mismatch_restores_exact_previous_owned_snapshot(self):
        cfg = {"container": "s5m-agent", "table": guard.TABLE, "bootstrap": {4: [], 6: []}}
        previous = (
            f'table inet {guard.TABLE} {{\n'
            '  comment "managed-by:s5m-agent-dns-egress-v1";\n'
            '  chain input_guard {\n'
            '    type filter hook input priority -5; policy accept;\n'
            '  }\n'
            '}\n'
        )
        calls = []
        def capture(script, *, check_only=False):
            calls.append((script, check_only))
        with patch.object(guard, "controller_lock", return_value=nullcontext()), \
             patch.object(guard, "load_config", return_value=cfg), \
             patch.object(guard, "inspect_container_identity", side_effect=[_identity("b", ["172.19.0.9"]), _identity("b", ["172.19.0.9"])]), \
             patch.object(guard, "require_same_container_identity"), \
             patch.object(guard, "owned_table_exists", return_value=True), \
             patch.object(guard, "read_owned_table_snapshot", side_effect=[previous, previous, previous]), \
             patch.object(guard, "require_matching_readback", side_effect=[guard.TransactionError("read-back mismatch"), None]), \
             patch.object(guard, "run_nft", side_effect=capture):
            with self.assertRaisesRegex(guard.GuardError, "previous policy restored"):
                guard.apply(Path("/unused/config.json"))
        self.assertEqual(len(calls), 3)
        self.assertTrue(calls[0][1], "candidate must pass nft check first")
        self.assertFalse(calls[1][1], "candidate apply must be one transaction")
        self.assertFalse(calls[2][1], "rollback must be one transaction")
        self.assertTrue(calls[2][0].startswith(f"delete table inet {guard.TABLE}\n"))
        self.assertIn(previous, calls[2][0])

    def test_rollback_failure_is_reported_as_hard_unhealthy(self):
        cfg = {"container": "s5m-agent", "table": guard.TABLE, "bootstrap": {4: [], 6: []}}
        previous = (
            f'table inet {guard.TABLE} {{\n'
            '  comment "managed-by:s5m-agent-dns-egress-v1";\n'
            '  chain input_guard {\n'
            '    type filter hook input priority -5; policy accept;\n'
            '  }\n'
            '}\n'
        )
        with patch.object(guard, "controller_lock", return_value=nullcontext()), \
             patch.object(guard, "load_config", return_value=cfg), \
             patch.object(guard, "inspect_container_identity", side_effect=[_identity("b", ["172.19.0.9"]), _identity("b", ["172.19.0.9"])]), \
             patch.object(guard, "require_same_container_identity"), \
             patch.object(guard, "owned_table_exists", return_value=True), \
             patch.object(guard, "read_owned_table_snapshot", side_effect=[previous, previous]), \
             patch.object(guard, "require_matching_readback", side_effect=guard.TransactionError("read-back mismatch")), \
             patch.object(guard, "run_nft", side_effect=[None, None, guard.GuardError("rollback apply failed")]):
            with self.assertRaisesRegex(guard.GuardError, "recovery failed"):
                guard.apply(Path("/unused/config.json"))

    def test_apply_never_mutates_firewall_when_container_inspection_fails(self):
        cfg = {"container": "s5m-agent", "table": guard.TABLE, "bootstrap": {4: [], 6: []}}
        with patch.object(guard, "controller_lock", return_value=nullcontext()), \
             patch.object(guard, "load_config", return_value=cfg), \
             patch.object(guard, "inspect_container_identity", side_effect=guard.IdentityError("docker inspect failed")), \
             patch.object(guard, "owned_table_exists") as owned, \
             patch.object(guard, "run_nft") as run:
            with self.assertRaisesRegex(guard.GuardError, "docker inspect failed"):
                guard.apply(Path("/unused/config.json"))
        owned.assert_not_called()
        run.assert_not_called()

    def test_apply_never_mutates_unowned_table_when_ownership_check_fails(self):
        cfg = {"container": "s5m-agent", "table": guard.TABLE, "bootstrap": {4: [], 6: []}}
        with patch.object(guard, "controller_lock", return_value=nullcontext()), \
             patch.object(guard, "load_config", return_value=cfg), \
             patch.object(guard, "inspect_container_identity", side_effect=[_identity("b", ["172.19.0.9"]), _identity("b", ["172.19.0.9"])]), \
             patch.object(guard, "require_same_container_identity"), \
             patch.object(guard, "owned_table_exists", side_effect=guard.GuardError("table not owned")) as owned, \
             patch.object(guard, "run_nft") as run:
            with self.assertRaisesRegex(guard.GuardError, "table not owned"):
                guard.apply(Path("/unused/config.json"))
        owned.assert_called_once_with(guard.TABLE)
        run.assert_not_called()


    def test_apply_rejects_container_recreation_after_nft_preflight(self):
        cfg = {"container": "s5m-agent", "table": guard.TABLE, "bootstrap": {4: [], 6: []}}
        before = _identity("b", ["172.19.0.9"])
        after = _identity("c", ["172.19.0.9"])
        with patch.object(guard, "controller_lock", return_value=nullcontext()), \
             patch.object(guard, "load_config", return_value=cfg), \
             patch.object(guard, "inspect_container_identity", side_effect=[before, after]), \
             patch.object(guard, "owned_table_exists", return_value=True), \
             patch.object(guard, "read_owned_table_snapshot", return_value=f'table inet {guard.TABLE} {{\n'
            '  comment "managed-by:s5m-agent-dns-egress-v1";\n'
            '}\n'), \
             patch.object(guard, "run_nft") as run:
            with self.assertRaisesRegex(guard.GuardError, "identity changed before policy apply"):
                guard.apply(Path("/unused/config.json"))
        self.assertEqual(run.call_count, 1)
        self.assertTrue(run.call_args.kwargs["check_only"])

    def test_apply_never_mutates_firewall_when_nft_preflight_fails(self):
        cfg = {"container": "s5m-agent", "table": guard.TABLE, "bootstrap": {4: [], 6: []}}
        with patch.object(guard, "controller_lock", return_value=nullcontext()), \
             patch.object(guard, "load_config", return_value=cfg), \
             patch.object(guard, "inspect_container_identity", return_value=_identity("b", ["172.19.0.9"])), \
             patch.object(guard, "owned_table_exists", return_value=True), \
             patch.object(guard, "read_owned_table_snapshot", return_value=f'table inet {guard.TABLE} {{\n'
            '  comment "managed-by:s5m-agent-dns-egress-v1";\n'
            '}\n'), \
             patch.object(guard, "run_nft", side_effect=guard.GuardError("nft check failed")) as run:
            with self.assertRaises(guard.GuardError):
                guard.apply(Path("/unused/config.json"))
        run.assert_called_once()
        self.assertTrue(run.call_args.kwargs["check_only"])


class ControllerLockConcurrencyTests(unittest.TestCase):
    def test_independent_reconciliations_serialize_on_the_same_lock_file(self):
        import threading

        with tempfile.TemporaryDirectory() as temp:
            lock_path = Path(temp) / "run" / "controller.lock"
            first_entered = threading.Event()
            release_first = threading.Event()
            second_entered = threading.Event()
            errors = []
            # The production lock deliberately requires root ownership. The
            # CI runner is unprivileged, so fake only the ownership metadata;
            # the actual open() and flock() still operate on the temp file.
            directory_stat = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)
            file_stat = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0)

            def first_worker():
                try:
                    with guard.controller_lock():
                        first_entered.set()
                        if not release_first.wait(timeout=10):
                            raise AssertionError("timed out waiting to release first controller")
                except Exception as exc:
                    errors.append(exc)

            def second_worker():
                try:
                    if not first_entered.wait(timeout=5):
                        raise AssertionError("first controller never acquired the lock")
                    with guard.controller_lock():
                        second_entered.set()
                except Exception as exc:
                    errors.append(exc)

            with (patch.object(guard, "LOCK", lock_path),
                  patch.object(Path, "lstat", return_value=directory_stat),
                  patch.object(guard.os, "fstat", return_value=file_stat)):
                first = threading.Thread(target=first_worker)
                second = threading.Thread(target=second_worker)
                first.start()
                try:
                    self.assertTrue(first_entered.wait(timeout=5))
                    second.start()
                    # The second open() must block on flock until the first
                    # reconciliation exits its critical section.
                    self.assertFalse(second_entered.wait(timeout=0.2))
                finally:
                    release_first.set()
                first.join(timeout=5)
                if second.ident is not None:
                    second.join(timeout=5)

            self.assertFalse(first.is_alive(), "first controller thread did not exit")
            self.assertFalse(second.is_alive(), "second controller thread did not exit")
            self.assertFalse(errors, errors)
            self.assertTrue(second_entered.is_set())



    def test_apply_issues_attestation_only_after_successful_kernel_readback(self):
        cfg = {"container": "s5m-agent", "table": guard.TABLE, "bootstrap": {4: [], 6: []}, "attestation_enabled": True}
        identity = _identity("b", ["172.19.0.9"])
        previous = f'table inet {guard.TABLE} {{\n  comment "managed-by:s5m-agent-dns-egress-v1";\n}}\n'
        actual = previous
        calls = []
        def capture(script, *, check_only=False):
            calls.append((script, check_only))
        with patch.object(guard, "controller_lock", return_value=nullcontext()), \
             patch.object(guard, "load_config", return_value=cfg), \
             patch.object(guard, "invalidate_current_attestation") as invalidate, \
             patch.object(guard, "reuse_current_attestation", return_value=None), \
             patch.object(guard, "inspect_container_identity", side_effect=[identity, identity, identity, identity]), \
             patch.object(guard, "require_same_container_identity"), \
             patch.object(guard, "owned_table_exists", return_value=True), \
             patch.object(guard, "read_owned_table_snapshot", side_effect=[previous, actual]), \
             patch.object(guard, "require_matching_readback"), \
             patch.object(guard, "run_nft", side_effect=capture), \
             patch.object(guard, "inspect_active_runtime_config", return_value=object()), \
             patch.object(guard, "read_active_runtime_lifecycle", return_value=object()), \
             patch.object(guard, "issue_after_verified_apply") as issue:
            guard.apply(Path("/unused/config.json"))
        self.assertEqual(invalidate.call_count, 2)
        self.assertEqual(invalidate.call_args_list[0].args, ())
        self.assertEqual(invalidate.call_args_list[1].args, (guard.IDENTITY_OUTPUT,))
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[0][1])
        self.assertFalse(calls[1][1])
        issue.assert_called_once()
        self.assertEqual(issue.call_args.kwargs["transaction_state"], "applied")

    def test_attestation_failure_does_not_restore_successfully_applied_policy(self):
        cfg = {"container": "s5m-agent", "table": guard.TABLE, "bootstrap": {4: [], 6: []}, "attestation_enabled": True}
        identity = _identity("b", ["172.19.0.9"])
        previous = f'table inet {guard.TABLE} {{\n  comment "managed-by:s5m-agent-dns-egress-v1";\n}}\n'
        calls = []
        def capture(script, *, check_only=False):
            calls.append((script, check_only))
        with patch.object(guard, "controller_lock", return_value=nullcontext()), \
             patch.object(guard, "load_config", return_value=cfg), \
             patch.object(guard, "invalidate_current_attestation"), \
             patch.object(guard, "reuse_current_attestation", return_value=None), \
             patch.object(guard, "inspect_container_identity", side_effect=[identity, identity, identity, identity]), \
             patch.object(guard, "require_same_container_identity"), \
             patch.object(guard, "owned_table_exists", return_value=True), \
             patch.object(guard, "read_owned_table_snapshot", side_effect=[previous, previous]), \
             patch.object(guard, "require_matching_readback"), \
             patch.object(guard, "run_nft", side_effect=capture), \
             patch.object(guard, "inspect_active_runtime_config", return_value=object()), \
             patch.object(guard, "read_active_runtime_lifecycle", return_value=object()), \
             patch.object(guard, "issue_after_verified_apply", side_effect=RuntimeError("signer unavailable")):
            with self.assertRaisesRegex(guard.GuardError, "policy remains applied"):
                guard.apply(Path("/unused/config.json"))
        self.assertEqual(len(calls), 2, "attestation failure must not invoke a third rollback transaction")
        self.assertTrue(calls[0][1])
        self.assertFalse(calls[1][1])

if __name__ == "__main__":
    unittest.main()
