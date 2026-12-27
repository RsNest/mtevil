#!/usr/bin/env python3
"""Offline HTTP-01 renewal check for both generated HTTPS panel configurations.

Run python3 -I -B scripts/check_panel_renewal.py /path/to/caddy /path/to/pebble
on Linux amd64 with rootless user/network namespaces, iproute2 and OpenSSL.
Use the official Caddy v2.11.9 and Pebble v2.10.3 binaries. No downloads,
Docker, system trust changes, real certs, host DNS or privileged ports.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time


IP = "127.0.0.1"
DOMAIN = "panel.example.org"
ACME = f"https://{IP}:14000/dir"
HEALTH_ID = "ab" * 16
# Extracted binaries from the official release tarballs, Linux amd64.
CADDY_SHA256 = "a563843e11cbce39c557bd429ebb787d56f49d51d9bbb3292cd9b36b37a60cdf"
PEBBLE_SHA256 = "8578a9b335afb8ead81b2b536116010b65f27fee2fb32dbf5288aa7e91e2d203"


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def run(*argv):
    return subprocess.check_output(argv, stderr=subprocess.PIPE, text=True, timeout=10)


def verified_binary(path, digest):
    path = path.resolve(strict=True)
    with path.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == digest,
                f"Unexpected binary SHA-256 for {path.name}")
    return path


class LoopbackDNS(socketserver.StreamRequestHandler):
    """Answer only the two DNS questions Pebble asks for the fixture host."""

    def handle(self):
        # Pebble uses DNS over TCP, with a two-byte length prefix.
        self.request.settimeout(2)
        size, = struct.unpack("!H", self.rfile.read(2))
        message = self.rfile.read(size)
        name = b"\x05panel\x07example\x03org\x00"
        question = message[12:12 + len(name) + 4]
        if question not in (name + b"\x00\x01\x00\x01", name + b"\x00\x1c\x00\x01"):
            return
        ipv4 = question[-3] == 1
        if ipv4:
            self.server.lookups = getattr(self.server, "lookups", 0) + 1
        response = message[:2] + struct.pack("!5H", 0x8500, 1, int(ipv4), 0, 0) + question
        if ipv4:
            response += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 1, 4) + socket.inet_aton(IP)
        self.wfile.write(struct.pack("!H", len(response)) + response)


class PanelFixture(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.headers["Host"].encode("ascii")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@contextlib.contextmanager
def serving(server):
    with server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=3)


@contextlib.contextmanager
def child(binary, log_name, *args, **extra):
    with open(log_name, "xb") as log:
        process = subprocess.Popen([binary, *args], env=dict(os.environ, **extra),
                                   stdout=log, stderr=log, stdin=subprocess.DEVNULL)
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=4)


def get(ctx, host, port, path):
    # Connect to the literal loopback address even for the DNS/SNI test.
    with socket.create_connection((IP, port), timeout=3) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            cert = tls.getpeercert()
            tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode())
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                require(response.status == 200, f"HTTP {response.status} on {port}")
                return cert, response.read()


def prepare_pebble(kind):
    run("openssl", "req", "-x509", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
        "-keyout", "acme.key", "-out", "acme.pem", "-subj", f"/CN={IP}",
        "-addext", f"subjectAltName=IP:{IP}")
    # Pebble v2.10.3 randomly chooses among enabled profiles when an ACME
    # order omits the profile, as our normal domain configuration does.
    profile, lifetime = {"domain": ("default", 51), "ip": ("shortlived", 45)}[kind]
    config = {
        "listenAddress": f"{IP}:14000", "managementListenAddress": f"{IP}:15000",
        "certificate": "acme.pem", "privateKey": "acme.key",
        "httpPort": 8080, "tlsPort": 8443, "keyAlgorithm": "ecdsa",
        "retryAfter": {"authz": 1, "order": 1},
        "profiles": {profile: {"description": f"local {kind}", "validityPeriod": lifetime}},
    }
    Path("pebble.json").write_text(json.dumps({"pebble": config}))


def prepare_gateway(gateway, binary, kind):
    # Use the normal public IP validator, then substitute loopback in the text
    # before Caddy sees it. The domain resolves only via the private DNS stub.
    host = IP if kind == "ip" else DOMAIN
    cfg = {"kind": kind, "host": "1.1.1.1" if kind == "ip" else DOMAIN,
           "port": 8443, "id": HEALTH_ID}
    authority = gateway.authority(cfg)
    template = gateway.caddyfile(cfg)
    replacements = [
        ("http_port 8080", "http_port 8080\n    renew_interval 1s"),
        ("dir https://acme-v02.api.letsencrypt.org/directory",
         f"dir {ACME}\n            test_dir {ACME}\n            trusted_roots acme.pem"),
        ("unix//run/mtevil/panel.sock", "unix/panel.sock"),
        (f"https://{authority} {{", f"https://{host}:8443 {{\n    bind {IP}"),
    ]
    if kind == "ip":
        replacements.append((f"default_sni {cfg['host']}", f"default_sni {IP}"))
    for source, replacement in replacements:
        require(template.count(source) == 1, "Unexpected panel template")
        template = template.replace(source, replacement)
    require("letsencrypt.org" not in template and "1.1.1.1" not in template, "Non-local target")
    Path("Caddyfile").write_text(template)
    site = json.loads(run(binary, "adapt", "--config", "Caddyfile"))
    server, = site["apps"]["http"]["servers"].values()
    policy, = site["apps"]["tls"]["automation"]["policies"]
    issuer, = policy["issuers"]
    challenges = issuer["challenges"]
    require(server["listen"] == [f"{IP}:8443"] and policy["subjects"] == [host]
            and issuer["ca"] == issuer["test_ca"] == ACME and issuer["module"] == "acme"
            and issuer.get("profile") == ("shortlived" if kind == "ip" else None)
            and challenges["bind_host"] == IP and site["apps"]["http"]["http_port"] == 8080
            and challenges["tls-alpn"]["disabled"] and site["admin"]["disabled"],
            "Unexpected listener, issuer or HTTP-01 challenge settings")
    run(binary, "validate", "--config", "Caddyfile")
    return host


def pebble_root(pebble):
    ctx = ssl.create_default_context(cafile="acme.pem")
    deadline = time.monotonic() + 10
    while True:
        require(pebble.poll() is None, "Pebble exited")
        try:
            _, root = get(ctx, IP, 15000, "/roots/0")
            return ssl.create_default_context(cadata=root.decode("ascii"))
        except ConnectionRefusedError:
            require(time.monotonic() < deadline, "Pebble startup timeout")
            time.sleep(0.15)


def observe(caddy, pebble, ctx, host):
    start = time.monotonic()
    samples = []
    probes = 0
    lifetime = 45 if host == IP else 51
    san = ("IP Address" if host == IP else "DNS", host)
    while time.monotonic() - start < 170:
        require(caddy.poll() is None and pebble.poll() is None, "Child exited")
        try:
            cert, body = get(ctx, host, 8443, "/panel")
        except (ConnectionRefusedError, ssl.SSLError):
            if samples or time.monotonic() - start > 20:
                raise
            time.sleep(0.25)
            continue
        require(cert["subjectAltName"] == (san,) and body == f"{host}:8443".encode(),
                "Unexpected certificate SAN or proxied Host")
        probes += 1
        if not samples or cert["serialNumber"] != samples[-1]["serialNumber"]:
            _, health = get(ctx, host, 8443, "/_panel_health")
            require(health == HEALTH_ID.encode(), "Unexpected gateway health response")
            sample = {key: cert[key] for key in ("serialNumber", "notBefore", "notAfter")}
            sample["elapsed"] = round(time.monotonic() - start, 2)
            expires = ssl.cert_time_to_seconds(sample["notAfter"])
            duration = expires - ssl.cert_time_to_seconds(sample["notBefore"])
            require(lifetime - 1 <= duration <= lifetime,
                    f"Unexpected certificate profile duration for {host}: "
                    f"{duration}s, expected {lifetime - 1}–{lifetime}s")
            samples.append(sample)
            if len(samples) >= 2:
                require(time.time() < ssl.cert_time_to_seconds(samples[-2]["notAfter"]) < expires,
                        "Late renewal")
                # Count distinct challenge paths. Never emit raw ACME URLs or logs.
                pattern = rf"Attempting to validate w/ HTTP: http://{re.escape(host)}:8080/\.well-known/acme-challenge/[\w-]+"
                requests = re.findall(pattern, Path("pebble.log").read_text())
                # Pebble v2.10.3 wfe.go:1448 can reuse a valid authorization
                # even at 0% (rand.Intn(100) > 0). Keep checking continuity
                # and the expiry of every replacement until two fresh proofs.
                if len(set(requests)) < 2:
                    require(len(samples) < 5, "Missing fresh HTTP-01 validations")
                    continue
                require(caddy.poll() is None, "Caddy exited")
                return {"host": host, "samples": samples, "verified_https_200": probes,
                        "http01_requests": len(requests), "http01_challenges": len(set(requests)),
                        "same_caddy_pid": caddy.pid}
        time.sleep(0.5)
    raise TimeoutError("No renewal with two fresh HTTP-01 validations")


def check(gateway, caddy_bin, pebble_bin, kind):
    with tempfile.TemporaryDirectory() as folder, contextlib.chdir(folder):
        for key in ("HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "TMPDIR"):
            os.environ[key] = folder
        prepare_pebble(kind)
        host = prepare_gateway(gateway, caddy_bin, kind)
        with (
            serving(socketserver.UnixStreamServer("panel.sock", PanelFixture)),
            (serving(socketserver.TCPServer((IP, 19053), LoopbackDNS))
             if kind == "domain" else contextlib.nullcontext()) as dns,
            child(pebble_bin, "pebble.log", "-config", "pebble.json", "-dnsserver", f"{IP}:19053",
                  PEBBLE_VA_NOSLEEP="1", PEBBLE_WFE_NONCEREJECT="0", PEBBLE_AUTHZREUSE="0") as pebble,
        ):
            ctx = pebble_root(pebble)
            with child(caddy_bin, "caddy.log", "run", "--config", "Caddyfile") as caddy:
                result = observe(caddy, pebble, ctx, host)
                result["dns_a_queries"] = getattr(dns, "lookups", 0)
                require(kind == "ip" or result["dns_a_queries"] >= 2, "Missing local DNS lookups")
                return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("caddy", type=Path)
    parser.add_argument("pebble", type=Path)
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--outer-netns", help=argparse.SUPPRESS)
    args = parser.parse_args()
    current = str(os.stat("/proc/self/ns/net").st_ino)
    if args.outer_netns is None:
        os.execve("/usr/bin/unshare", ["unshare", "--user", "--map-root-user", "--net",
                  sys.executable, "-I", "-B", str(Path(__file__).resolve()), *sys.argv[1:],
                  "--outer-netns", current], {"PATH": "/usr/sbin:/usr/bin:/bin", "LANG": "C.UTF-8"})
    require(args.outer_netns != current and socket.if_nameindex() == [(1, "lo")]
            and os.geteuid() == 0 and Path("/proc/self/uid_map").read_text().split()[-1] == "1",
            "A fresh rootless user and loopback-only network namespace is required")
    os.umask(0o077)
    run("ip", "link", "set", "dev", "lo", "up")
    caddy = verified_binary(args.caddy, CADDY_SHA256)
    pebble = verified_binary(args.pebble, PEBBLE_SHA256)
    sys.path.insert(0, str(args.repo_root.resolve(strict=True) / "deploy"))
    import panel_gateway

    print(json.dumps({kind: check(panel_gateway, caddy, pebble, kind)
                      for kind in ("domain", "ip")}, indent=2))


if __name__ == "__main__":
    main()
