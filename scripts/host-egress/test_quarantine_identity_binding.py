import unittest
from dataclasses import dataclass

from quarantine_identity_binding import (
    IdentityPolicyError,
    build_identity_bound_policy,
    require_same_identity_binding,
)


@dataclass(frozen=True)
class Network:
    name: str
    network_id: str
    driver: str
    addresses: tuple[str, ...]


@dataclass(frozen=True)
class Identity:
    container_id: str
    name: str
    running: bool
    privileged: bool
    network_mode: str
    networks: tuple[Network, ...]

    def as_dict(self):
        return {
            "container_id": self.container_id,
            "name": self.name,
            "running": self.running,
            "privileged": self.privileged,
            "network_mode": self.network_mode,
            "networks": [
                {"name": n.name, "network_id": n.network_id, "driver": n.driver,
                 "addresses": list(n.addresses)}
                for n in self.networks
            ],
        }


def identity(**overrides):
    value = Identity(
        container_id="a" * 64,
        name="s5m-agent",
        running=True,
        privileged=False,
        network_mode="bridge",
        networks=(
            Network("s5m-net", "b" * 64, "bridge", ("172.20.0.2", "fd00:1234::2")),
        ),
    )
    return Identity(**{**value.__dict__, **overrides})


ENDPOINTS = [
    {"address": "203.0.113.10", "protocol": "tcp", "port": 443},
    {"address": "2001:db8::10", "protocol": "tcp", "port": 443},
]
BOOTSTRAP = ["198.51.100.53", "2001:db8::53"]


class IdentityBoundPolicyTests(unittest.TestCase):
    def test_policy_addresses_and_container_id_come_only_from_identity(self):
        result = build_identity_bound_policy(
            identity(), generation=9, controller_endpoints=ENDPOINTS,
            bootstrap_dot_addresses=BOOTSTRAP,
        )
        policy = result["policy"]
        self.assertEqual(policy["container_id"], "a" * 64)
        self.assertEqual(policy["container_addresses"], ["172.20.0.2", "fd00:1234::2"])
        self.assertEqual(result["generation"], 9)
        self.assertEqual(len(result["identity_sha256"]), 64)

    def test_aggregates_addresses_across_bridge_networks(self):
        original = identity()
        second = Network("s5m-extra", "c" * 64, "bridge", ("172.21.0.2",))
        updated = Identity(**{**original.__dict__, "networks": original.networks + (second,)})
        result = build_identity_bound_policy(
            updated, generation=9, controller_endpoints=ENDPOINTS,
            bootstrap_dot_addresses=BOOTSTRAP,
        )
        self.assertEqual(result["policy"]["container_addresses"],
                         ["172.20.0.2", "172.21.0.2", "fd00:1234::2"])

    def test_rejects_missing_ipv6_even_when_ipv4_is_present(self):
        original = identity()
        only_v4 = Network("s5m-net", "b" * 64, "bridge", ("172.20.0.2",))
        updated = Identity(**{**original.__dict__, "networks": (only_v4,)})
        with self.assertRaises(IdentityPolicyError):
            build_identity_bound_policy(
                updated, generation=9, controller_endpoints=ENDPOINTS,
                bootstrap_dot_addresses=BOOTSTRAP,
            )

    def test_rejects_host_or_non_bridge_network(self):
        original = identity()
        with self.assertRaises(IdentityPolicyError):
            build_identity_bound_policy(
                Identity(**{**original.__dict__, "network_mode": "host"}),
                generation=9, controller_endpoints=ENDPOINTS,
                bootstrap_dot_addresses=BOOTSTRAP,
            )
        unsupported = Network("macvlan", "d" * 64, "macvlan", ("172.20.0.2", "fd00:1234::2"))
        with self.assertRaises(IdentityPolicyError):
            build_identity_bound_policy(
                Identity(**{**original.__dict__, "networks": (unsupported,)}),
                generation=9, controller_endpoints=ENDPOINTS,
                bootstrap_dot_addresses=BOOTSTRAP,
            )

    def test_rejects_unhealthy_or_privileged_container(self):
        original = identity()
        for overrides in ({"running": False}, {"privileged": True}):
            with self.assertRaises(IdentityPolicyError):
                build_identity_bound_policy(
                    Identity(**{**original.__dict__, **overrides}),
                    generation=9, controller_endpoints=ENDPOINTS,
                    bootstrap_dot_addresses=BOOTSTRAP,
                )

    def test_rejects_invalid_generation_and_allowlist(self):
        for generation in (0, -1, True, 1.5):
            with self.assertRaises(IdentityPolicyError):
                build_identity_bound_policy(
                    identity(), generation=generation, controller_endpoints=ENDPOINTS,
                    bootstrap_dot_addresses=BOOTSTRAP,
                )
        with self.assertRaises(IdentityPolicyError):
            build_identity_bound_policy(
                identity(), generation=9, controller_endpoints=[],
                bootstrap_dot_addresses=BOOTSTRAP,
            )

    def test_identity_binding_detects_recreate_even_if_ip_is_reused(self):
        before = build_identity_bound_policy(
            identity(), generation=9, controller_endpoints=ENDPOINTS,
            bootstrap_dot_addresses=BOOTSTRAP,
        )
        recreated = identity(container_id="e" * 64)
        after = build_identity_bound_policy(
            recreated, generation=9, controller_endpoints=ENDPOINTS,
            bootstrap_dot_addresses=BOOTSTRAP,
        )
        with self.assertRaises(IdentityPolicyError):
            require_same_identity_binding(before, after)

    def test_identity_binding_detects_network_recreate_even_if_addresses_match(self):
        before = build_identity_bound_policy(
            identity(), generation=9, controller_endpoints=ENDPOINTS,
            bootstrap_dot_addresses=BOOTSTRAP,
        )
        recreated_network = Network("s5m-net", "f" * 64, "bridge", ("172.20.0.2", "fd00:1234::2"))
        after = build_identity_bound_policy(
            identity(networks=(recreated_network,)), generation=9,
            controller_endpoints=ENDPOINTS, bootstrap_dot_addresses=BOOTSTRAP,
        )
        with self.assertRaises(IdentityPolicyError):
            require_same_identity_binding(before, after)


if __name__ == "__main__":
    unittest.main()
