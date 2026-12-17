import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent


class DockerEventLifecycleCaptureTests(unittest.TestCase):
    def test_container_ip_recreation_is_reconciled_by_live_docker_event_monitor(self):
        lab = (ROOT / "docker-dns-capture-lab.sh").read_text()
        lifecycle = lab.split("# Recreate the same named container", 1)[1]
        self.assertIn('event_monitor.py" monitor --config "$CONFIG"', lab)
        self.assertIn('EVENT_MONITOR_PID="$!"', lab)
        self.assertIn('/proc/$EVENT_MONITOR_PID/task/$EVENT_MONITOR_PID/children', lab)
        self.assertIn("stop_event_monitor", lab)
        self.assertIn('grep -q "egress rules reconciled"', lab)
        self.assertIn('docker rm -f "$CONTAINER"', lifecycle)
        self.assertIn('--ip "$NEW_CONTAINER_IP"', lifecycle)
        self.assertIn('Docker container/(create|start) event', lifecycle)
        self.assertIn("installed-rules-after-recreate.nft", lifecycle)
        self.assertIn('grep -Fq "$NEW_CONTAINER_IP"', lifecycle)
        self.assertIn('grep -Fq "$OLD_CONTAINER_IP"', lifecycle)
        self.assertNotIn('python3 "$CONTROLLER" apply --config "$CONFIG"', lifecycle)
        self.assertIn("lifecycle-bridge.pcap", lifecycle)
        self.assertIn("lifecycle-external.pcap", lifecycle)
        self.assertIn('"$LIFECYCLE_BRIDGE_FRAMES" -gt 0', lifecycle)
        self.assertIn('"$LIFECYCLE_EXTERNAL_FRAMES" -eq 0', lifecycle)


if __name__ == "__main__":
    unittest.main()
