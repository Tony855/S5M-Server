import importlib.util
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).parent
for name, filename in (
    ("active_runtime_config", "active_runtime_config.py"),
    ("active_runtime_lifecycle", "active_runtime_lifecycle.py"),
):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    import sys
    sys.modules[name] = module
    spec.loader.exec_module(module)

config_mod = sys.modules["active_runtime_config"]
lifecycle_mod = sys.modules["active_runtime_lifecycle"]
DIGEST = "a" * 64


def valid_state():
    return {
        "schema_version": 2, "mode": "managed", "policy_activated": True,
        "generation": 12, "applied_generation": 12,
        "acknowledged_generation": 12, "activated_generation": 12,
        "last_known_good_generation": 12, "policy_sha256": DIGEST,
        "last_known_good_sha256": DIGEST,
        "last_activated_request_id": "cfg-1730000000000",
    }


class ActiveRuntimeLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.home = Path(self.temp.name)
        os.chmod(self.home, 0o700)
        self.config = self.home / "config.yaml"
        self.config.write_text("mixed-port: 7890\n")
        os.chmod(self.config, 0o600)
        self.active = config_mod.ActiveRuntimeConfig(
            container_id="c" * 64, container_name="s5m-agent",
            container_path="/data/config.yaml", host_path=str(self.config),
            mount_type="bind", size_bytes=self.config.stat().st_size,
            sha256=DIGEST,
        )
        self.state_path = self.home / ".s5m-runtime-state.json"
        self.write_state(valid_state())

    def tearDown(self):
        self.temp.cleanup()

    def write_state(self, state):
        self.state_path.write_text(json.dumps(state, separators=(",", ":")))
        os.chmod(self.state_path, 0o600)

    def test_accepts_exact_active_managed_generation(self):
        result = lifecycle_mod.read_active_runtime_lifecycle(self.active, require_root=False)
        self.assertEqual(result.request_id, "cfg-1730000000000")
        self.assertEqual(result.generation, 12)
        self.assertEqual(result.runtime_config_sha256, DIGEST)
        self.assertEqual(result.container_id, "c" * 64)

    def test_rejects_bootstrap_pending_locked_or_unactivated_state(self):
        for mode, activated in (("bootstrap_direct", False), ("managed_pending", True), ("locked", True)):
            state = valid_state()
            state["mode"] = mode
            state["policy_activated"] = activated
            self.write_state(state)
            with self.subTest(mode=mode), self.assertRaises(lifecycle_mod.ActiveLifecycleError):
                lifecycle_mod.read_active_runtime_lifecycle(self.active, require_root=False)

    def test_rejects_generation_counter_mismatch(self):
        state = valid_state()
        state["activated_generation"] = 11
        self.write_state(state)
        with self.assertRaisesRegex(lifecycle_mod.ActiveLifecycleError, "counters do not agree"):
            lifecycle_mod.read_active_runtime_lifecycle(self.active, require_root=False)

    def test_rejects_request_id_missing_or_malformed(self):
        for request_id in ("", "../cfg", "x" * 129):
            state = valid_state()
            state["last_activated_request_id"] = request_id
            self.write_state(state)
            with self.subTest(request_id=request_id), self.assertRaises(lifecycle_mod.ActiveLifecycleError):
                lifecycle_mod.read_active_runtime_lifecycle(self.active, require_root=False)

    def test_rejects_config_digest_mismatch(self):
        state = valid_state()
        state["policy_sha256"] = "b" * 64
        self.write_state(state)
        with self.assertRaisesRegex(lifecycle_mod.ActiveLifecycleError, "does not match"):
            lifecycle_mod.read_active_runtime_lifecycle(self.active, require_root=False)

    def test_rejects_duplicate_json_members(self):
        self.state_path.write_text('{"schema_version":2,"schema_version":2}')
        os.chmod(self.state_path, 0o600)
        with self.assertRaises(lifecycle_mod.ActiveLifecycleError):
            lifecycle_mod.read_active_runtime_lifecycle(self.active, require_root=False)

    def test_rejects_symlink_and_unsafe_permissions(self):
        self.state_path.unlink()
        target = self.home / "state-target"
        target.write_text(json.dumps(valid_state()))
        os.chmod(target, 0o600)
        self.state_path.symlink_to(target)
        with self.assertRaises(lifecycle_mod.ActiveLifecycleError):
            lifecycle_mod.read_active_runtime_lifecycle(self.active, require_root=False)
        self.state_path.unlink()
        self.write_state(valid_state())
        os.chmod(self.state_path, 0o644)
        with self.assertRaises(lifecycle_mod.ActiveLifecycleError):
            lifecycle_mod.read_active_runtime_lifecycle(self.active, require_root=False)


if __name__ == "__main__":
    unittest.main()
