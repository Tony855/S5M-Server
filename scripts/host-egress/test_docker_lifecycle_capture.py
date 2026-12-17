import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent


class DockerLifecycleCaptureContractTests(unittest.TestCase):
    def test_lab_recreates_container_and_reconciles_exact_new_ip_before_capture(self):
        lab = (ROOT / "docker-dns-capture-lab.sh").read_text()
        self.assertIn("OLD_CONTAINER_IP=", lab)
        self.assertIn("NEW_CONTAINER_IP=", lab)
        self.assertIn('"$OLD_CONTAINER_IP" != "$NEW_CONTAINER_IP"', lab)
        self.assertIn('docker rm -f "$CONTAINER"', lab)
        self.assertIn('--ip "$NEW_CONTAINER_IP"', lab)
        self.assertIn('python3 "$CONTROLLER" apply --config "$CONFIG"', lab)
        self.assertIn("installed-rules-after-recreate.nft", lab)
        self.assertIn('grep -Fq "$NEW_CONTAINER_IP"', lab)
        self.assertIn('grep -Fq "$OLD_CONTAINER_IP"', lab)
        self.assertIn("lifecycle-bridge.pcap", lab)
        self.assertIn("lifecycle-external.pcap", lab)
        self.assertIn('"$LIFECYCLE_BRIDGE_FRAMES" -gt 0', lab)
        self.assertIn('"$LIFECYCLE_EXTERNAL_FRAMES" -eq 0', lab)


if __name__ == "__main__":
    unittest.main()
