#!/usr/bin/env python3
"""Prove Mihomo DoH upstream traffic traverses SOCKS using isolated Docker networks.

The DoH server is reachable only from the proxy-side network. Mihomo is attached
only to the client-side network, so a successful query plus a SOCKS CONNECT log
proves that Mihomo used the configured proxy rather than a direct route.
"""
from __future__ import annotations

import ipaddress
import os
import pathlib
import socket
import sys
import subprocess
import tempfile
import time
import uuid

HELPER = r'''
import base64, os, select, socket, ssl, struct, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MODE = sys.argv[1]
LOG = os.environ.get("LOG_FILE", "/tmp/helper.log")

def log(message):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(message + "\n")
        f.flush()

def exact(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise OSError("peer closed")
        data += part
    return data

class DNSHandler(BaseHTTPRequestHandler):
    def send_dns_message(self, query):
        if len(query) < 17:
            self.send_error(400)
            return
        question_end = 12
        while question_end < len(query) and query[question_end] != 0:
            label_len = query[question_end]
            question_end += 1 + label_len
        question_end += 5
        if question_end > len(query):
            self.send_error(400)
            return
        question = query[12:question_end]
        qtype = struct.unpack("!H", query[question_end - 4:question_end - 2])[0]
        answer = b""
        if qtype == 1:
            rdata = socket.inet_aton("198.51.100.42")
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, len(rdata)) + rdata
            kind = "A"
        elif qtype == 28:
            rdata = socket.inet_pton(socket.AF_INET6, "2001:db8::42")
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, len(rdata)) + rdata
            kind = "AAAA"
        else:
            kind = str(qtype)
        response = query[:2] + struct.pack("!HHHHH", 0x8180, 1, 1 if answer else 0, 0, 0) + question + answer
        log("QUERY " + kind)
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def do_GET(self):
        # RFC 8484 carries DNS wire messages in the base64url "dns" query
        # parameter. Mihomo can use GET, so the harness must support it.
        parsed = urlsplit(self.path)
        if parsed.path != "/dns-query":
            self.send_error(404)
            return
        encoded = parse_qs(parsed.query).get("dns", [""])[0]
        if not encoded:
            self.send_error(400)
            return
        try:
            query = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        except (ValueError, base64.binascii.Error):
            self.send_error(400)
            return
        self.send_dns_message(query)

    def do_POST(self):
        if self.path != "/dns-query":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400)
            return
        if length <= 0 or length > 65535:
            self.send_error(400)
            return
        self.send_dns_message(self.rfile.read(length))

    def log_message(self, *_args):
        pass

def run_doh():
    server = ThreadingHTTPServer(("0.0.0.0", 443), DNSHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/certs/server.crt", "/certs/server.key")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    log("DOH_READY")
    server.serve_forever()

def run_proxy():
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", 1080))
    listener.listen(64)
    log("SOCKS_READY")
    while True:
        client, _ = listener.accept()
        threading.Thread(target=handle, args=(client,), daemon=True).start()

def handle(client):
    remote = None
    try:
        client.settimeout(8)
        greeting = exact(client, 2)
        methods = exact(client, greeting[1])
        if greeting[0] != 5 or 0 not in methods:
            client.sendall(b"\x05\xff")
            return
        client.sendall(b"\x05\x00")
        header = exact(client, 4)
        if header[0] != 5 or header[1] != 1:
            return
        atyp = header[3]
        if atyp == 1:
            target = socket.inet_ntop(socket.AF_INET, exact(client, 4))
        elif atyp == 4:
            target = socket.inet_ntop(socket.AF_INET6, exact(client, 16))
        elif atyp == 3:
            target = exact(client, exact(client, 1)[0]).decode("ascii")
        else:
            return
        port = struct.unpack("!H", exact(client, 2))[0]
        log("CONNECT " + target + ":" + str(port))
        remote = socket.create_connection((target, port), timeout=5)
        client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        client.settimeout(None)
        remote.settimeout(None)
        while True:
            readable, _, _ = select.select([client, remote], [], [], 20)
            if not readable:
                continue
            for source in readable:
                data = source.recv(65536)
                if not data:
                    return
                (remote if source is client else client).sendall(data)
    except (OSError, ValueError, IndexError):
        pass
    finally:
        try: client.close()
        except OSError: pass
        if remote:
            try: remote.close()
            except OSError: pass

(run_doh if MODE == "doh" else run_proxy)()
'''

def run(args: list[str], *, check: bool = True, capture: bool = True) -> str:
    result = subprocess.run(
        args, check=check, text=True,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.STDOUT if capture else subprocess.DEVNULL,
    )
    return result.stdout.strip() if capture else ""

def wait_log(path: pathlib.Path, needle: str, timeout: float = 20) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and needle in path.read_text(errors="replace"):
            return
        time.sleep(0.2)
    raise RuntimeError(f"timed out waiting for {needle} in {path}")

def wait_count(path: pathlib.Path, needle: str, count: int, timeout: float = 20) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        current = path.read_text(errors="replace").count(needle) if path.exists() else 0
        if current >= count:
            return
        time.sleep(0.2)
    raise RuntimeError(f"timed out waiting for {count} occurrences of {needle} in {path}")

def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: mihomo-doh-proxy-egress.py <agent-image>")
    image = sys.argv[1]
    suffix = uuid.uuid4().hex[:8]
    client_net, doh_net = f"dns-client-{suffix}", f"dns-doh-{suffix}"
    doh_name, proxy_name, mihomo_name = (f"dns-{x}-{suffix}" for x in ("server", "proxy", "mihomo"))
    python_image = "python:3.12-alpine"
    created_containers: list[str] = []
    created_networks: list[str] = []

    with tempfile.TemporaryDirectory(prefix="mihomo-doh-egress-") as tmp:
        root = pathlib.Path(tmp)
        helper = root / "harness.py"
        helper.write_text(HELPER, encoding="utf-8")
        certdir = root / "certs"
        certdir.mkdir()
        cert = certdir / "server.crt"
        key = certdir / "server.key"
        logs = root / "logs"
        logs.mkdir()
        doh_log, proxy_log = logs / "doh.log", logs / "proxy.log"

        try:
            run(["docker", "pull", python_image])
            run(["docker", "network", "create", "--internal", client_net])
            created_networks.append(client_net)
            run(["docker", "network", "create", "--internal", doh_net])
            created_networks.append(doh_net)

            run(["docker", "run", "-d", "--name", doh_name, "--network", doh_net,
                 "--mount", f"type=bind,src={helper},dst=/harness.py,readonly",
                 "--mount", f"type=bind,src={certdir},dst=/certs,readonly",
                 "--mount", f"type=bind,src={logs},dst=/logs",
                 "-e", "LOG_FILE=/logs/doh.log", python_image, "python", "/harness.py", "doh"])
            created_containers.append(doh_name)
            doh_ip = run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", doh_name])
            ipaddress.ip_address(doh_ip)
            run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", str(key), "-out", str(cert), "-days", "1",
                 "-subj", "/CN=Mihomo isolated DoH test",
                 "-addext", f"subjectAltName=IP:{doh_ip}"])
            # The DoH process may have started before the certificate was generated;
            # restart it now that the mounted certificate/key exist.
            run(["docker", "restart", doh_name])
            wait_log(doh_log, "DOH_READY")

            run(["docker", "run", "-d", "--name", proxy_name, "--network", client_net,
                 "--mount", f"type=bind,src={helper},dst=/harness.py,readonly",
                 "--mount", f"type=bind,src={logs},dst=/logs",
                 "-e", "LOG_FILE=/logs/proxy.log", python_image, "python", "/harness.py", "proxy"])
            created_containers.append(proxy_name)
            run(["docker", "network", "connect", doh_net, proxy_name])
            proxy_ip = run(["docker", "inspect", "-f",
                            f'{{{{(index .NetworkSettings.Networks "{client_net}").IPAddress}}}}', proxy_name])
            ipaddress.ip_address(proxy_ip)
            wait_log(proxy_log, "SOCKS_READY")

            config = root / "config.yaml"
            config.write_text(f"""\
mixed-port: 7890
allow-lan: false
mode: rule
log-level: debug
ipv6: true
external-controller: 127.0.0.1:9090
proxies:
  - name: SOCKS
    type: socks5
    server: {proxy_ip}
    port: 1080
proxy-groups:
  - name: PROXY
    type: select
    proxies: [SOCKS]
rules:
  - MATCH,PROXY
dns:
  enable: true
  ipv6: true
  listen: 127.0.0.1:1053
  enhanced-mode: redir-host
  respect-rules: true
  # Required by Mihomo when respect-rules is enabled. The test DoH endpoint
  # and SOCKS proxy both use literal IPs, so these encrypted bootstrap
  # resolvers are not involved in resolving either test endpoint.
  default-nameserver:
    - tls://223.5.5.5
  proxy-server-nameserver:
    - tls://223.5.5.5
  nameserver:
    - https://{doh_ip}/dns-query#PROXY
""", encoding="utf-8")
            run(["docker", "run", "-d", "--name", mihomo_name, "--network", client_net,
                 "--mount", f"type=bind,src={config},dst=/tmp/config.yaml,readonly",
                 "--mount", f"type=bind,src={cert},dst=/tmp/test-ca.crt,readonly",
                 "-e", "SSL_CERT_FILE=/tmp/test-ca.crt",
                 "--entrypoint", "/usr/local/bin/mihomo", image, "-d", "/tmp", "-f", "/tmp/config.yaml"])
            created_containers.append(mihomo_name)
            # Fail with the actual Mihomo startup diagnostics instead of a later
            # opaque docker-exec error if the daemon rejects the test config.
            for _ in range(25):
                state = run(["docker", "inspect", "-f", "{{.State.Status}}", mihomo_name], check=False)
                if state == "running":
                    break
                if state == "exited" or state == "dead":
                    logs_out = run(["docker", "logs", mihomo_name], check=False)
                    raise RuntimeError(f"Mihomo test process exited during startup (state={state}):\\n{logs_out}")
                time.sleep(0.2)
            else:
                logs_out = run(["docker", "logs", mihomo_name], check=False)
                raise RuntimeError(f"Mihomo test process did not become ready: {logs_out}")

            def query(name: str, record: str, expect: str | None) -> str:
                result = run(["docker", "exec", mihomo_name, "dig", "+time=2", "+tries=1",
                              "+short", "@127.0.0.1", "-p", "1053", name, record], check=False)
                if expect is None:
                    if any(token in result.split() for token in ("198.51.100.42", "2001:db8::42")):
                        raise RuntimeError(f"{name} unexpectedly resolved while proxy was stopped: {result}")
                elif expect not in result.split():
                    raise RuntimeError(f"{name} {record} expected {expect}, got {result!r}")
                return result

            time.sleep(2)
            query("first.test", "A", "198.51.100.42")
            query("first.test", "AAAA", "2001:db8::42")
            wait_log(proxy_log, f"CONNECT {doh_ip}:443")
            doh_records = doh_log.read_text(errors="replace")
            if "QUERY A" not in doh_records or "QUERY AAAA" not in doh_records:
                raise RuntimeError(f"DoH server did not receive both A and AAAA queries: {doh_records}")
            print("PASS: Mihomo A/AAAA DoH queries reached the isolated server through SOCKS")

            previous_queries = doh_log.read_text(errors="replace").count("QUERY A")
            run(["docker", "stop", proxy_name])
            time.sleep(1)
            query("proxy-down.test", "A", None)
            print("PASS: DNS fails closed while the only permitted proxy path is down")

            proxy_log.write_text("", encoding="utf-8")
            run(["docker", "start", proxy_name])
            wait_log(proxy_log, "SOCKS_READY")
            query("proxy-recovered.test", "A", "198.51.100.42")
            wait_count(doh_log, "QUERY A", previous_queries + 1)
            print("PASS: DNS recovers after the SOCKS proxy returns")
        except Exception:
            # Preserve the evidence before the finally block removes the
            # containers and TemporaryDirectory. A failed DNS query alone is
            # not enough to distinguish Mihomo routing, TLS, SOCKS, or DoH
            # server failures on either architecture.
            import traceback
            print("FAIL: isolated Mihomo DoH proxy egress harness", file=sys.stderr)
            traceback.print_exc()
            for label, path in (("DoH helper log", doh_log), ("SOCKS helper log", proxy_log)):
                try:
                    print(f"--- {label}: {path} ---", file=sys.stderr)
                    print(path.read_text(errors="replace"), file=sys.stderr)
                except OSError as exc:
                    print(f"unable to read {label}: {exc}", file=sys.stderr)
            for name in created_containers:
                print(f"--- docker inspect/logs: {name} ---", file=sys.stderr)
                inspected = subprocess.run(
                    ["docker", "inspect", name], text=True,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
                )
                print(inspected.stdout[-12000:], file=sys.stderr)
                logged = subprocess.run(
                    ["docker", "logs", name], text=True,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
                )
                print(logged.stdout[-20000:], file=sys.stderr)
            raise
        finally:
            for name in reversed(created_containers):
                subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, check=False)
            for network in reversed(created_networks):
                subprocess.run(["docker", "network", "rm", network], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, check=False)

if __name__ == "__main__":
    main()
