import unittest
from container_identity import ContainerIdentity, NetworkIdentity
from quarantine_identity_binding import (
    IdentityPolicyError,
    build_identity_bound_policy,
    require_same_identity_binding,
)


def network(name="s5m-net", network_id="b" * 64, ipv4="172.20.0.2",
            ipv6="fd00:1234::2", host_veth="vethabc123",
            host_ifindex=123, host_iflink=2, container_ifname="eth0",
            container_ifindex=2):
    addresses = tuple(item for item in (ipv4, ipv6) if item)
    return NetworkIdentity(
        name, network_id, "bridge", addresses, host_veth, host_ifindex,
        host_iflink, container_ifname, container_ifindex,
    )


def identity(**overrides):
    value = ContainerIdentity(
        container_id="a" * 64,
        name="s5m-agent",
        running=True,
        privileged=False,
        network_mode="bridge",
        networks=(network(),),
        netns_inode=777,
    )
    return ContainerIdentity(**{**value.__dict__, **overrides})


ENDPOINTS = [
    {"address": "203.0.113.10", "protocol": "tcp", "port": 443},
    {"address": "2001:db8::10", "protocol": "tcp", "port": 443},
]
BOOTSTRAP = ["198.51.100.53", "2001:db8::53"]


class IdentityBoundPolicyTests(unittest.TestCase):
    def test_policy_addresses_interfaces_and_container_id_come_only_from_identity(self):
        result = build_identity_bound_policy(
            identity(), generation=9, controller_endpoints=ENDPOINTS,
            bootstrap_dot_addresses=BOOTSTRAP,
        )
        policy = result["policy"]
        self.assertEqual(policy["container_id"], "a" * 64)
        self.assertEqual(policy["container_addresses"], ["172.20.0.2", "fd00:1234::2"])
        self.assertEqual(policy["host_veth_interfaces"], ["vethabc123"])
        self.assertEqual(result["generation"], 9)
        self.assertEqual(len(result["identity_sha256"]), 64)

    def test_aggregates_addresses_and_veths_across_bridge_networks(self):
        original = identity()
        second = network(
            name="s5m-extra", network_id="c" * 64, ipv4="172.21.0.2", ipv6="",
            host_veth="vethdef456", host_ifindex=124, host_iflink=3,
            container_ifname="eth1", container_ifindex=3,
        )
        updated = ContainerIdentity(**{**original.__dict__, "networks": original.networks + (second,)})
        result = build_identity_bound_policy(
            updated, generation=9, controller_endpoints=ENDPOINTS,
            bootstrap_dot_addresses=BOOTSTRAP,
        )
        self.assertEqual(result["policy"]["container_addresses"],
                         ["172.20.0.2", "172.21.0.2", "fd00:1234::2"])
        self.assertEqual(result["policy"]["host_veth_interfaces"], ["vethabc123", "vethdef456"])

    def test_rejects_missing_ipv6_even_when_ipv4_is_present(self):
        original = identity()
        only_v4 = network(ipv6="")
        updated = ContainerIdentity(**{**original.__dict__, "networks": (only_v4,)})
        with self.assertRaises(IdentityPolicyError):
            build_identity_bound_policy(
                updated, generation=9, controller_endpoints=ENDPOINTS,
                bootstrap_dot_addresses=BOOTSTRAP,
            )

    def test_rejects_host_or_non_bridge_network(self):
        original = identity()
        with self.assertRaises(IdentityPolicyError):
            build_identity_bound_policy(
                ContainerIdentity(**{**original.__dict__, "network_mode": "host"}),
                generation=9, controller_endpoints=ENDPOINTS,
                bootstrap_dot_addresses=BOOTSTRAP,
            )
        unsupported = NetworkIdentity(
            "macvlan", "d" * 64, "macvlan", ("172.20.0.2", "fd00:1234::2"),
            "vethabc123", 123, 2, "eth0", 2,
        )
        with self.assertRaises(IdentityPolicyError):
            build_identity_bound_policy(
                ContainerIdentity(**{**original.__dict__, "networks": (unsupported,)}),
                generation=9, controller_endpoints=ENDPOINTS,
                bootstrap_dot_addresses=BOOTSTRAP,
            )

    def test_rejects_missing_netns_or_veth_identity(self):
        original = identity()
        for updated in (
            ContainerIdentity(**{**original.__dict__, "netns_inode": 0}),
            ContainerIdentity(**{**original.__dict__, "networks": (network(host_veth=""),)}),
            ContainerIdentity(**{**original.__dict__, "networks": (network(host_iflink=9),)}),
        ):
            with self.assertRaises(IdentityPolicyError):
                build_identity_bound_policy(
                    updated, generation=9, controller_endpoints=ENDPOINTS,
                    bootstrap_dot_addresses=BOOTSTRAP,
                )

    def test_rejects_unhealthy_or_privileged_container(self):
        original = identity()
        for overrides in ({"running": False}, {"privileged": True}):
            with self.assertRaises(IdentityPolicyError):
                build_identity_bound_policy(
                    ContainerIdentity(**{**original.__dict__, **overrides}),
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

    def test_identity_binding_detects_network_or_veth_recreate_even_if_addresses_match(self):
        before = build_identity_bound_policy(
            identity(), generation=9, controller_endpoints=ENDPOINTS,
            bootstrap_dot_addresses=BOOTSTRAP,
        )
        after = build_identity_bound_policy(
            identity(networks=(network(network_id="f" * 64, host_veth="vethxyz789",
                                       host_ifindex=124),)),
            generation=9, controller_endpoints=ENDPOINTS,
            bootstrap_dot_addresses=BOOTSTRAP,
        )
        with self.assertRaises(IdentityPolicyError):
            require_same_identity_binding(before, after)

    def test_identity_binding_detects_network_namespace_replacement(self):
        before = build_identity_bound_policy(
            identity(), generation=9, controller_endpoints=ENDPOINTS,
            bootstrap_dot_addresses=BOOTSTRAP,
        )
        after = build_identity_bound_policy(
            identity(netns_inode=778), generation=9,
            controller_endpoints=ENDPOINTS, bootstrap_dot_addresses=BOOTSTRAP,
        )
        with self.assertRaises(IdentityPolicyError):
            require_same_identity_binding(before, after)


if __name__ == "__main__":
    unittest.main()
