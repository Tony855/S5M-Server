from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]


class DocumentationContractTests(unittest.TestCase):
    def test_ipv6_docs_match_the_opt_in_runtime_contract(self):
        readme = (ROOT / "scripts/host-ingress/README.md").read_text(encoding="utf-8")
        lifecycle = (ROOT / "scripts/host-ingress/network-lifecycle.py").read_text(encoding="utf-8")
        deploy_agent = (ROOT / "scripts/deploy-agent.sh").read_text(encoding="utf-8")
        deploy_menu = (ROOT / "scripts/deploy-s5m-agent.sh").read_text(encoding="utf-8")

        self.assertIn("IPv6 per-client ingress is opt-in", readme)
        self.assertIn("Keep IPv6 disabled in production", readme)
        self.assertNotIn("IPv6 provisioning is currently rejected before any Docker mutation", readme)

        self.assertIn("dual-stack provisioning is opt-in", readme)
        self.assertIn("Keep IPv6 disabled in production", readme)
        self.assertIn("Mihomo DNS rule selection", readme)

        self.assertIn('if 6 in cfg["_networks"]', lifecycle)
        self.assertIn("gateway_mode_ipv6", lifecycle)
        self.assertIn("ENABLE_PER_CLIENT_INGRESS_IPV6", deploy_agent)
        self.assertIn("ENABLE_PER_CLIENT_INGRESS_IPV6", deploy_menu)


if __name__ == "__main__":
    unittest.main()
