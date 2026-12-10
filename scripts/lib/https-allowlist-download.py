#!/usr/bin/env python3
"""Download a SHA-256-pinned HTTPS artifact with a strict redirect host allowlist."""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse


class DownloadError(ValueError):
    pass


class AllowlistedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed_hosts: set[str], max_redirects: int = 5):
        super().__init__()
        self.allowed_hosts = allowed_hosts
        self.max_redirects = max_redirects

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_url(newurl, self.allowed_hosts)
        if len(getattr(req, "_redirect_chain", ())) >= self.max_redirects:
            raise DownloadError("artifact redirect chain exceeds configured limit")
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None:
            redirected._redirect_chain = (*getattr(req, "_redirect_chain", ()), req.full_url)
        return redirected


def _validate_url(url: str, allowed_hosts: set[str]):
    try:
        parsed = urlparse(url)
        allowed = (
            parsed.scheme == "https"
            and parsed.hostname is not None
            and parsed.hostname.lower() in allowed_hosts
            and parsed.username is None
            and parsed.password is None
            and parsed.port in (None, 443)
            and not parsed.fragment
        )
    except ValueError:
        allowed = False
    if not allowed:
        raise DownloadError("artifact URL is outside the HTTPS host allowlist")


def _open_with_retry(opener, request, timeout: int = 60, attempts: int = 3):
    """Retry only transient transport and HTTP server failures."""
    transient_statuses = {408, 425, 429, 500, 502, 503, 504}
    for attempt in range(attempts):
        try:
            return opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as exc:
            if exc.code not in transient_statuses or attempt + 1 == attempts:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
            if attempt + 1 == attempts:
                raise
        time.sleep(2 ** attempt)
    raise DownloadError("artifact download retry limit exceeded")

def download(url: str, output: Path, digest: str, allowed_hosts: set[str], max_bytes: int, accept: str | None = None):
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise DownloadError("expected SHA-256 must be 64 lowercase hexadecimal characters")
    if not allowed_hosts or any(not re.fullmatch(r"[a-z0-9.-]+", host) for host in allowed_hosts):
        raise DownloadError("invalid or empty redirect host allowlist")
    _validate_url(url, allowed_hosts)
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    opener = urllib.request.build_opener(AllowlistedRedirectHandler(allowed_hosts))
    headers = {"User-Agent": "S5M-pinned-artifact-fetch/1"}
    if accept:
        headers["Accept"] = accept
    request = urllib.request.Request(url, headers=headers)
    fd, temp_name = tempfile.mkstemp(prefix="." + output.name + ".", dir=output.parent)
    hasher = hashlib.sha256()
    total = 0
    try:
        with os.fdopen(fd, "wb") as target, _open_with_retry(opener, request) as response:
            _validate_url(response.geturl(), allowed_hosts)
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise DownloadError("artifact exceeds configured size limit")
                hasher.update(chunk)
                target.write(chunk)
            target.flush()
            os.fsync(target.fileno())
        if total == 0 or hasher.hexdigest() != digest:
            raise DownloadError("artifact is empty or SHA-256 does not match the pinned digest")
        os.replace(temp_name, output)
        dir_fd = os.open(output.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--allowed-host", action="append", required=True)
    parser.add_argument("--max-bytes", type=int, default=128 * 1024 * 1024)
    parser.add_argument("--accept", help="optional HTTP Accept header for API-hosted release assets")
    args = parser.parse_args(argv)
    try:
        download(args.url, args.output, args.sha256, {h.lower() for h in args.allowed_host}, args.max_bytes, args.accept)
        return 0
    except (OSError, ValueError, urllib.error.URLError) as exc:
        parser.exit(1, f"ERROR: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
