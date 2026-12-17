import importlib.util
import json
import sys
import unittest
from types import SimpleNamespace


MODULE = __import__("pathlib").Path(__file__).with_name("container_identity.py")
spec = importlib.util.spec_from_file_location("s5m_host_egress_container_identity", MODULE)
identity = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = identity
spec.loader.exec_module(identity)


CONTAINER_ID = "a" * 64
NETWORK_ID = "b" * 64
GUEST_ADDRS = [{
    "ifindex": 2,
    "ifname": "eth0",
    "addr_info": [
        {"family": "inet", "local": "172.18.0.2"},
        {"family": "inet6", "local": "fd00:1::2"},
    ],
}]
GUEST_LINKS = "1: lo: <LOOPBACK> mtu 65536 state UNKNOWN\\n2: eth0@if123: <BROADCAST,MULTICAST,UP> mtu 1500 state UP\\n"
HOST_LINKS = "1: lo: <LOOPBACK> mtu 65536 state UNKNOWN\\n123: vethabc123@if2: <BROADCAST,MULTICAST,UP> mtu 1500 state UP\\n"


def record(*, driver="bridge", running=True, privileged=False, mode="bridge",
           ipv4="172.18.0.2", ipv6="fd00:1::2", container_id=CONTAINER_ID,
           network_id=NETWORK_ID, name="/s5m-agent"):
    container = {
        "Id": container_id,
        "Name": name,
        "State": {"Running": running, "Pid": 1234 if running else 0},
        "HostConfig": {"Privileged": privileged, "NetworkMode": mode},
        "NetworkSettings": {"Networks": {
            "agent-net": {"IPAddress": ipv4, "GlobalIPv6Address": ipv6}
        }},
    }
    addresses = [{
        "ifindex": 2, "ifname": "eth0",
        "addr_info": [
            *([{"family": "inet", "local": ipv4}] if ipv4 else []),
            *([{"family": "inet6", "local": ipv6}] if ipv6 else []),
        ],
    }]
    network = [{"Id": network_id, "Driver": driver}]
    def runner(args, **_kwargs):
        if args[:3] == ["docker", "inspect", "s5m-agent"]:
            return SimpleNamespace(returncode=0, stdout=json.dumps([container]), stderr="")
        if args[:3] == ["docker", "network", "inspect"]:
            return SimpleNamespace(returncode=0, stdout=json.dumps(network), stderr="")
        if args[:5] == ["nsenter", "-t", "1234", "-n", "ip"] and args[5:] == ["-j", "address", "show"]:
            return SimpleNamespace(returncode=0, stdout=json.dumps(addresses), stderr="")
        if args[:5] == ["nsenter", "-t", "1234", "-n", "ip"] and args[5:] == ["-o", "link", "show"]:
            return SimpleNamespace(returncode=0, stdout=GUEST_LINKS, stderr="")
        if args == ["ip", "-o", "link", "show"]:
            return SimpleNamespace(returncode=0, stdout=HOST_LINKS, stderr="")
        raise AssertionError(args)
    return runner


def inspect(**kwargs):
    return identity.inspect_container_identity(
        "s5m-agent", record(**kwargs),
        netns_stat=lambda _path: SimpleNamespace(st_ino=777),
    )


class ContainerIdentityTests(unittest.TestCase):
    def test_captures_stable_container_network_namespace_and_host_veth_identity(self):
        got = inspect()
        value = got.as_dict()
        self.assertEqual(value["container_id"], CONTAINER_ID)
        self.assertEqual(value["name"], "s5m-agent")
        self.assertTrue(value["running"])
        self.assertFalse(value["privileged"])
        self.assertEqual(value["network_mode"], "bridge")
        self.assertEqual(value["netns_inode"], 777)
        self.assertEqual(value["networks"], [{
            "name": "agent-net",
            "network_id": NETWORK_ID,
            "driver": "bridge",
            "addresses": ["172.18.0.2", "fd00:1::2"],
            "host_veth": "vethabc123",
            "host_veth_ifindex": 123,
            "host_veth_iflink": 2,
            "container_ifname": "eth0",
            "container_ifindex": 2,
        }])

    def test_rejects_missing_or_partial_container_identity(self):
        for kwargs in ({"container_id": "abc"}, {"network_id": "xyz"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(identity.IdentityError):
                inspect(**kwargs)

    def test_rejects_unhealthy_or_unsafe_container_modes(self):
        for kwargs in (
            {"running": False},
            {"privileged": True},
            {"mode": "host"},
            {"name": "/another-container"},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(identity.IdentityError):
                inspect(**kwargs)

    def test_rejects_non_bridge_network_and_missing_addresses(self):
        for kwargs in ({"driver": "macvlan"}, {"ipv4": "", "ipv6": ""}):
            with self.subTest(kwargs=kwargs), self.assertRaises(identity.IdentityError):
                inspect(**kwargs)

    def test_rejects_noncanonical_or_non_unicast_addresses(self):
        for address in ("127.0.0.1", "169.254.1.1", "224.0.0.1", "172.018.0.2"):
            with self.subTest(address=address), self.assertRaises(identity.IdentityError):
                inspect(ipv4=address, ipv6="")

    def test_rejects_duplicate_network_identity(self):
        container = {
            "Id": CONTAINER_ID, "Name": "/s5m-agent",
            "State": {"Running": True, "Pid": 1234},
            "HostConfig": {"Privileged": False, "NetworkMode": "bridge"},
            "NetworkSettings": {"Networks": {
                "net-a": {"IPAddress": "172.18.0.2", "GlobalIPv6Address": ""},
                "net-b": {"IPAddress": "172.19.0.2", "GlobalIPv6Address": ""},
            }},
        }
        network = [{"Id": NETWORK_ID, "Driver": "bridge"}]
        def runner(args, **_kwargs):
            if args[:2] == ["docker", "inspect"]:
                payload = [container]
            elif args[:3] == ["nsenter", "-t", "1234"]:
                if args[-3:] == ["-j", "address", "show"]:
                    payload = GUEST_ADDRS
                    return SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")
                return SimpleNamespace(returncode=0, stdout=GUEST_LINKS, stderr="")
            elif args == ["ip", "-o", "link", "show"]:
                return SimpleNamespace(returncode=0, stdout=HOST_LINKS, stderr="")
            else:
                payload = network
            return SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")
        with self.assertRaisesRegex(identity.IdentityError, "duplicate Docker network ID"):
            identity.inspect_container_identity(
                "s5m-agent", runner, netns_stat=lambda _path: SimpleNamespace(st_ino=777)
            )

    def test_accepts_identical_snapshot_for_precommit_revalidation(self):
        before = inspect()
        after = inspect()
        self.assertIsNone(identity.require_same_container_identity(before, after))

    def test_rejects_recreated_container_even_when_addresses_are_reused(self):
        before = inspect()
        after = inspect(container_id="c" * 64)
        with self.assertRaisesRegex(identity.IdentityError, "identity changed"):
            identity.require_same_container_identity(before, after)

    def test_rejects_recreated_network_even_when_name_and_addresses_are_reused(self):
        before = inspect()
        after = inspect(network_id="d" * 64)
        with self.assertRaisesRegex(identity.IdentityError, "identity changed"):
            identity.require_same_container_identity(before, after)

    def test_rejects_changed_network_address_before_commit(self):
        before = inspect()
        after = inspect(ipv4="172.18.0.9")
        with self.assertRaisesRegex(identity.IdentityError, "identity changed"):
            identity.require_same_container_identity(before, after)

    def test_rejects_missing_exact_host_veth_peer(self):
        def runner(args, **_kwargs):
            if args[:3] == ["docker", "inspect", "s5m-agent"]:
                container = {
                    "Id": CONTAINER_ID, "Name": "/s5m-agent",
                    "State": {"Running": True, "Pid": 1234},
                    "HostConfig": {"Privileged": False, "NetworkMode": "bridge"},
                    "NetworkSettings": {"Networks": {"agent-net": {
                        "IPAddress": "172.18.0.2", "GlobalIPv6Address": "fd00:1::2"
                    }}},
                }
                return SimpleNamespace(returncode=0, stdout=json.dumps([container]), stderr="")
            if args[:5] == ["nsenter", "-t", "1234", "-n", "ip"]:
                if args[-3:] == ["-j", "address", "show"]:
                    return SimpleNamespace(returncode=0, stdout=json.dumps(GUEST_ADDRS), stderr="")
                return SimpleNamespace(returncode=0, stdout=GUEST_LINKS, stderr="")
            if args == ["ip", "-o", "link", "show"]:
                return SimpleNamespace(returncode=0, stdout="1: lo: <LOOPBACK>\\n", stderr="")
            if args[:3] == ["docker", "network", "inspect"]:
                return SimpleNamespace(returncode=0, stdout=json.dumps([{"Id": NETWORK_ID, "Driver": "bridge"}]), stderr="")
            raise AssertionError(args)
        with self.assertRaisesRegex(identity.IdentityError, "cannot resolve one exact host veth peer"):
            identity.inspect_container_identity(
                "s5m-agent", runner, netns_stat=lambda _path: SimpleNamespace(st_ino=777)
            )

    def test_rejects_unvalidated_snapshot_types(self):
        with self.assertRaisesRegex(identity.IdentityError, "validated identity type"):
            identity.require_same_container_identity({}, {})

    def test_rejects_invalid_inspect_result_and_docker_errors(self):
        def malformed(_args, **_kwargs):
            return SimpleNamespace(returncode=0, stdout="{}", stderr="")
        with self.assertRaises(identity.IdentityError):
            identity.inspect_container_identity(
                "s5m-agent", malformed, netns_stat=lambda _path: SimpleNamespace(st_ino=777)
            )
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
