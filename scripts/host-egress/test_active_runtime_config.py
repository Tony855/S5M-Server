import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace


MODULE = Path(__file__).with_name("active_runtime_config.py")
spec = importlib.util.spec_from_file_location("s5m_active_runtime_config", MODULE)
runtime = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = runtime
spec.loader.exec_module(runtime)

CONTAINER_ID = "a" * 64


class ActiveRuntimeConfigTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.home = self.root / "volume"
        self.home.mkdir(mode=0o700)
        self.config = self.home / "config.yaml"
        self.config.write_bytes(b"dns:\\n  enable: true\\n")
        self.config.chmod(0o600)

    def inspect(self, *, env=None, mounts=None, name="/s5m-agent", container_id=CONTAINER_ID):
        record = {
            "Id": container_id,
            "Name": name,
            "Config": {"Env": env if env is not None else ["MIHOMO_HOME=/data"]},
            "State": {"Running": True},
            "Mounts": mounts if mounts is not None else [{
                "Type": "volume", "Source": str(self.home),
                "Destination": "/data", "RW": True,
            }],
        }
        def runner(args, **_kwargs):
            self.assertEqual(args, ["docker", "inspect", "s5m-agent"])
            return SimpleNamespace(returncode=0, stdout=json.dumps([record]), stderr="")
        return runner

    def test_hashes_exact_active_config_from_mounted_mihomo_home(self):
        result = runtime.inspect_active_runtime_config("s5m-agent", self.inspect(), require_root=False)
        self.assertEqual(result.container_path, "/data/config.yaml")
        self.assertEqual(result.host_path, str(self.config))
        self.assertEqual(result.sha256, hashlib.sha256(self.config.read_bytes()).hexdigest())
        self.assertEqual(result.mount_type, "volume")

    def test_uses_explicit_mihomo_home_and_bind_mount(self):
        result = runtime.inspect_active_runtime_config(
            "s5m-agent",
            self.inspect(env=["MIHOMO_HOME=/srv/mihomo"], mounts=[{
                "Type": "bind", "Source": str(self.home),
                "Destination": "/srv/mihomo", "RW": True,
            }]),
            require_root=False,
        )
        self.assertEqual(result.container_path, "/srv/mihomo/config.yaml")

    def test_rejects_missing_duplicate_or_readonly_mount(self):
        cases = [
            [],
            [{"Type": "volume", "Source": str(self.home), "Destination": "/data", "RW": False}],
            [
                {"Type": "volume", "Source": str(self.home), "Destination": "/data", "RW": True},
                {"Type": "bind", "Source": str(self.home), "Destination": "/data", "RW": True},
            ],
        ]
        for mounts in cases:
            with self.subTest(mounts=mounts), self.assertRaises(runtime.RuntimeConfigError):
                runtime.inspect_active_runtime_config("s5m-agent", self.inspect(mounts=mounts), require_root=False)

    def test_rejects_overlapping_mounts(self):
        mounts = [
            {"Type": "volume", "Source": str(self.home), "Destination": "/data", "RW": True},
            {"Type": "bind", "Source": str(self.home), "Destination": "/data/config.yaml", "RW": True},
        ]
        with self.assertRaisesRegex(runtime.RuntimeConfigError, "overlapping"):
            runtime.inspect_active_runtime_config("s5m-agent", self.inspect(mounts=mounts), require_root=False)

    def test_rejects_duplicate_or_noncanonical_mihomo_home(self):
        for env in (
            ["MIHOMO_HOME=/data", "MIHOMO_HOME=/other"],
            ["MIHOMO_HOME=/data/../other"],
            ["MIHOMO_HOME=/"],
        ):
            with self.subTest(env=env), self.assertRaises(runtime.RuntimeConfigError):
                runtime.inspect_active_runtime_config("s5m-agent", self.inspect(env=env), require_root=False)

    def test_rejects_symlinked_config_and_wrong_file_type(self):
        self.config.unlink()
        target = self.home / "real.yaml"
        target.write_text("dns: {}")
        self.config.symlink_to(target)
        with self.assertRaises(runtime.RuntimeConfigError):
            runtime.inspect_active_runtime_config("s5m-agent", self.inspect(), require_root=False)
        self.config.unlink()
        os.mkfifo(self.config)
        with self.assertRaises(runtime.RuntimeConfigError):
            runtime.inspect_active_runtime_config("s5m-agent", self.inspect(), require_root=False)

    def test_rejects_empty_oversized_or_group_world_writable_config(self):
        for content, mode in ((b"", 0o600), (b"x" * 32, 0o666)):
            self.config.write_bytes(content)
            self.config.chmod(mode)
            with self.subTest(mode=oct(mode)), self.assertRaises(runtime.RuntimeConfigError):
                runtime.inspect_active_runtime_config("s5m-agent", self.inspect(), require_root=False)
        self.config.write_bytes(b"x" * 32)
        self.config.chmod(0o600)
        with self.assertRaises(runtime.RuntimeConfigError):
            runtime.inspect_active_runtime_config("s5m-agent", self.inspect(), max_bytes=8, require_root=False)

    def test_rejects_stopped_container_before_reading_config(self):
        runner = self.inspect()
        original = runner
        def stopped(args, **kwargs):
            result = original(args, **kwargs)
            return SimpleNamespace(returncode=result.returncode, stdout=json.dumps([{**json.loads(result.stdout)[0], "State": {"Running": False}}]), stderr=result.stderr)
        with self.assertRaisesRegex(runtime.RuntimeConfigError, "not running"):
            runtime.inspect_active_runtime_config("s5m-agent", stopped, require_root=False)

    def test_rejects_invalid_docker_identity_and_inspect_errors(self):
        with self.assertRaises(runtime.RuntimeConfigError):
            runtime.inspect_active_runtime_config("s5m-agent", self.inspect(container_id="short"), require_root=False)
        def failed(*_args, **_kwargs):
            return SimpleNamespace(returncode=1, stdout="", stderr="daemon down")
        with self.assertRaisesRegex(runtime.RuntimeConfigError, "daemon down"):
            runtime.inspect_active_runtime_config("s5m-agent", failed)


if __name__ == "__main__":
    unittest.main()
