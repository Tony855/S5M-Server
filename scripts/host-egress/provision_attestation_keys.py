#!/usr/bin/env python3
"""Provision a host-only Ed25519 trust anchor for Host Egress Attestation v1.

The private key remains under a root-only host directory. This tool never
mounts, copies, prints, or exports private-key material.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


class ProvisionError(ValueError):
    pass


def _check_directory(path: Path, *, require_root: bool) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise ProvisionError("key parent must be a real directory, not a symlink")
    if require_root and info.st_uid != 0:
        raise ProvisionError("key parent directory must be root-owned")
    if info.st_mode & 0o022:
        raise ProvisionError("key parent directory must not be group/world writable")


def _run(args: list[str]) -> bytes:
    try:
        result = subprocess.run(args, check=True, capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ProvisionError(f"OpenSSL key operation failed: {exc}") from exc
    return result.stdout


def _fingerprint(public_key: Path) -> str:
    der = _run(["openssl", "pkey", "-pubin", "-in", str(public_key), "-outform", "DER"])
    return hashlib.sha256(der).hexdigest()


def _validate_existing(target: Path, *, require_root: bool) -> str:
    info = target.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
        raise ProvisionError("existing attestation key directory must be a real 0700 directory")
    if require_root and info.st_uid != 0:
        raise ProvisionError("existing attestation key directory must be root-owned")
    private = target / "ed25519-private.pem"
    public = target / "ed25519-public.pem"
    fingerprint_file = target / "ed25519-public-fingerprint.sha256"
    for path, mode in ((private, 0o600), (public, 0o644), (fingerprint_file, 0o644)):
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
            raise ProvisionError(f"{path.name} must be a regular non-symlink file")
        if stat.S_IMODE(st.st_mode) != mode:
            raise ProvisionError(f"{path.name} must have mode {mode:04o}")
        if require_root and st.st_uid != 0:
            raise ProvisionError(f"{path.name} must be root-owned")
    _run(["openssl", "pkey", "-in", str(private), "-check", "-noout"])
    derived = _run(["openssl", "pkey", "-in", str(private), "-pubout"])
    if derived != public.read_bytes():
        raise ProvisionError("public key does not match the private key")
    fingerprint = _fingerprint(public)
    if fingerprint_file.read_text(encoding="ascii") != fingerprint + "\n":
        raise ProvisionError("public-key fingerprint file does not match the public key")
    return fingerprint


def _publish_public_anchor(parent: Path, public_bytes: bytes, fingerprint: str, *, require_root: bool) -> None:
    target = parent / "attestation-public"
    expected = {
        "ed25519-public.pem": public_bytes,
        "ed25519-public-fingerprint.sha256": (fingerprint + "\\n").encode("ascii"),
    }
    if target.exists() or target.is_symlink():
        info = target.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o755:
            raise ProvisionError("public attestation directory must be a real 0755 directory")
        if require_root and info.st_uid != 0:
            raise ProvisionError("public attestation directory must be root-owned")
        for name, content in expected.items():
            path = target / name
            st = path.lstat()
            if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o644:
                raise ProvisionError(f"published {name} must be a regular 0644 file")
            if require_root and st.st_uid != 0:
                raise ProvisionError(f"published {name} must be root-owned")
            if path.read_bytes() != content:
                raise ProvisionError(f"published {name} does not match the host trust anchor")
        return
    stage = Path(tempfile.mkdtemp(prefix=".attestation-public.", dir=str(parent)))
    try:
        os.chmod(stage, 0o755)
        for name, content in expected.items():
            path = stage / name
            path.write_bytes(content)
            os.chmod(path, 0o644)
            with path.open("rb") as stream:
                os.fsync(stream.fileno())
        dir_fd = os.open(stage, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        if target.exists() or target.is_symlink():
            raise ProvisionError("public attestation directory appeared during provisioning; refusing overwrite")
        os.rename(stage, target)
        parent_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    finally:
        if stage.exists():
            for child in stage.iterdir():
                child.unlink()
            stage.rmdir()


def provision(directory: Path, *, require_root: bool = True) -> str:
    if require_root and os.geteuid() != 0:
        raise ProvisionError("must run as root")
    parent = Path(directory)
    if not parent.exists():
        raise ProvisionError(f"parent directory does not exist: {parent}")
    _check_directory(parent, require_root=require_root)
    target = parent / "attestation-keys"
    if target.exists() or target.is_symlink():
        fingerprint = _validate_existing(target, require_root=require_root)
        _publish_public_anchor(parent, (target / "ed25519-public.pem").read_bytes(), fingerprint, require_root=require_root)
        return fingerprint

    stage = Path(tempfile.mkdtemp(prefix=".attestation-keys.", dir=str(parent)))
    try:
        os.chmod(stage, 0o700)
        private = stage / "ed25519-private.pem"
        public = stage / "ed25519-public.pem"
        fingerprint_file = stage / "ed25519-public-fingerprint.sha256"
        _run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(private)])
        os.chmod(private, 0o600)
        _run(["openssl", "pkey", "-in", str(private), "-pubout", "-out", str(public)])
        os.chmod(public, 0o644)
        fingerprint = _fingerprint(public)
        fingerprint_file.write_text(fingerprint + "\n", encoding="ascii")
        os.chmod(fingerprint_file, 0o644)
        for path in (private, public, fingerprint_file):
            with path.open("rb") as stream:
                os.fsync(stream.fileno())
        dir_fd = os.open(stage, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        if target.exists() or target.is_symlink():
            raise ProvisionError("attestation key directory appeared during provisioning; refusing overwrite")
        os.rename(stage, target)
        parent_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
        _publish_public_anchor(parent, (target / "ed25519-public.pem").read_bytes(), fingerprint, require_root=require_root)
        return fingerprint
    finally:
        if stage.exists():
            for child in stage.iterdir():
                child.unlink()
            stage.rmdir()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path("/etc/s5m-agent-egress"))
    args = parser.parse_args(argv)
    try:
        fingerprint = provision(args.directory)
    except (ProvisionError, OSError) as exc:
        print(f"attestation key provisioning failed: {exc}", file=sys.stderr)
        return 1
    print(f"Ed25519 public-key SHA-256 fingerprint: {fingerprint}")
    print("Private key remains host-only; do not mount it into the Agent container.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
