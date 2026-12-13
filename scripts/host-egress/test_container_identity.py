import importlib.util
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace


MODULE = Path(__file__).with_name("container_identity.py")
spec = importlib.util.spec_from_file_location("s5m_host_egress_container_identity", MODULE)
identity = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = identity
spec.loader.exec_module(identity)


CONTAINER_ID = "a" * 64
NETWORK_ID = "b" * 64


def record(*, driver="bridge", running=True, privileged=False, mode="bridge",
           ipv4="172.18.0.2", ipv6="fd00:1::2", container_id=CONTAINER_ID,
           network_id=NETWORK_ID, name="/s5m-agent"):
    container = {
        "Id": container_id,
        "Name": name,
        "State": {"Running": running},
        "HostConfig": {"Privileged": privileged, "NetworkMode": mode},
        "NetworkSettings": {"Networks": {
            "agent-net": {"IPAddress": ipv4, "GlobalIPv6Address": ipv6}
        }},
    }
    network = [{"Id": network_id, "Driver": driver}]
    def runner(args, **_kwargs):
        if args[:3] == ["docker", "inspect", "s5m-agent"]:
            return SimpleNamespace(returncode=0, stdout=json.dumps([container]), stderr="")
        if args[:3] == ["docker", "network", "inspect"]:
            return SimpleNamespace(returncode=0, stdout=json.dumps(network), stderr="")
        raise AssertionError(args)
    return runner


class ContainerIdentityTests(unittest.TestCase):
    def test_captures_stable_container_network_and_dual_stack_identity(self):
        got = identity.inspect_container_identity("s5m-agent", record())
        value = got.as_dict()
        self.assertEqual(value["container_id"], CONTAINER_ID)
        self.assertEqual(value["name"], "s5m-agent")
        self.assertTrue(value["running"])
        self.assertFalse(value["privileged"])
        self.assertEqual(value["network_mode"], "bridge")
        self.assertEqual(value["networks"], [{
            "name": "agent-net",
            "network_id": NETWORK_ID,
            "driver": "bridge",
            "addresses": ["172.18.0.2", "fd00:1::2"],
        }])

    def test_rejects_missing_or_partial_container_identity(self):
        for kwargs in ({"container_id": "abc"}, {"network_id": "xyz"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(identity.IdentityError):
                identity.inspect_container_identity("s5m-agent", record(**kwargs))

    def test_rejects_unhealthy_or_unsafe_container_modes(self):
        for kwargs in (
            {"running": False},
            {"privileged": True},
            {"mode": "host"},
            {"name": "/another-container"},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(identity.IdentityError):
                identity.inspect_container_identity("s5m-agent", record(**kwargs))

    def test_rejects_non_bridge_network_and_missing_addresses(self):
        for kwargs in ({"driver": "macvlan"}, {"ipv4": "", "ipv6": ""}):
            with self.subTest(kwargs=kwargs), self.assertRaises(identity.IdentityError):
                identity.inspect_container_identity("s5m-agent", record(**kwargs))

    def test_rejects_noncanonical_or_non_unicast_addresses(self):
        for address in ("127.0.0.1", "169.254.1.1", "224.0.0.1", "172.018.0.2"):
            with self.subTest(address=address), self.assertRaises(identity.IdentityError):
                identity.inspect_container_identity(
                    "s5m-agent", record(ipv4=address, ipv6="")
                )

    def test_rejects_duplicate_network_identity(self):
        container = {
            "Id": CONTAINER_ID,
            "Name": "/s5m-agent",
            "State": {"Running": True},
            "HostConfig": {"Privileged": False, "NetworkMode": "bridge"},
            "NetworkSettings": {"Networks": {
                "net-a": {"IPAddress": "172.18.0.2", "GlobalIPv6Address": ""},
                "net-b": {"IPAddress": "172.19.0.2", "GlobalIPv6Address": ""},
            }},
        }
        network = [{"Id": NETWORK_ID, "Driver": "bridge"}]
        def runner(args, **_kwargs):
            payload = [container] if args[:2] == ["docker", "inspect"] else network
            return SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")
        with self.assertRaisesRegex(identity.IdentityError, "duplicate Docker network ID"):
            identity.inspect_container_identity("s5m-agent", runner)

    def test_accepts_identical_snapshot_for_precommit_revalidation(self):
        before = identity.inspect_container_identity("s5m-agent", record())
        after = identity.inspect_container_identity("s5m-agent", record())
        self.assertIsNone(identity.require_same_container_identity(before, after))

    def test_rejects_recreated_container_even_when_addresses_are_reused(self):
        before = identity.inspect_container_identity("s5m-agent", record())
        after = identity.inspect_container_identity(
            "s5m-agent", record(container_id="c" * 64)
        )
        with self.assertRaisesRegex(identity.IdentityError, "identity changed"):
            identity.require_same_container_identity(before, after)

    def test_rejects_recreated_network_even_when_name_and_addresses_are_reused(self):
        before = identity.inspect_container_identity("s5m-agent", record())
        after = identity.inspect_container_identity(
            "s5m-agent", record(network_id="d" * 64)
        )
        with self.assertRaisesRegex(identity.IdentityError, "identity changed"):
            identity.require_same_container_identity(before, after)

    def test_rejects_changed_network_address_before_commit(self):
        before = identity.inspect_container_identity("s5m-agent", record())
        after = identity.inspect_container_identity(
            "s5m-agent", record(ipv4="172.18.0.9")
        )
        with self.assertRaisesRegex(identity.IdentityError, "identity changed"):
            identity.require_same_container_identity(before, after)

    def test_rejects_unvalidated_snapshot_types(self):
        with self.assertRaisesRegex(identity.IdentityError, "validated identity type"):
            identity.require_same_container_identity({}, {})

    def test_rejects_invalid_inspect_result_and_docker_errors(self):
        def malformed(_args, **_kwargs):
            return SimpleNamespace(returncode=0, stdout="{}", stderr="")
        with self.assertRaises(identity.IdentityError):
            identity.inspect_container_identity("s5m-agent", malformed)
        def failed(_args, **_kwargs):
            return SimpleNamespace(returncode=1, stdout="", stderr="daemon unavailable")
        with self.assertRaisesRegex(identity.IdentityError, "daemon unavailable"):
            identity.inspect_container_identity("s5m-agent", failed)

    def test_rejects_invalid_container_name_before_docker_call(self):
        def unexpected(*_args, **_kwargs):
            raise AssertionError("Docker must not be called for invalid names")
        with self.assertRaises(identity.IdentityError):
            identity.inspect_container_identity("../s5m-agent", unexpected)


if __name__ == "__main__":
    unittest.main()
