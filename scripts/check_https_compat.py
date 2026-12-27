"""Check ordinary HTTPS on localhost, directly and through the real mtevil.

See docs/fingerprint-audit.md. Uses only transient keys, trust stores, pages,
ports and processes. The optional Chromium test requires Playwright and certutil.
"""
import argparse
import contextlib
import http.client
import json
import math
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import statistics
import subprocess
import tempfile
import time


IP = "127.0.0.1"
PAGE = (b'<!doctype html><meta charset="utf-8"><title>Local test</title>'
        b'<link rel="icon" href="data:,"><h1>Local HTTPS</h1>\n')


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def executable(name):
    path = shutil.which(name)
    if not path:
        raise RuntimeError(f"Missing executable: {name}")
    return str(Path(path).resolve())


def certificates(root, env):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, env=env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=15)

    openssl("req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "2",
            "-subj", "/CN=Ephemeral loopback test CA", "-keyout", "ca.key", "-out", "ca.pem",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
            "-out", "server.csr", "-keyout", "server.key")
    (root / "extensions").write_text("subjectAltName=DNS:localhost\n"
                                     "basicConstraints=critical,CA:FALSE\n"
                                     "extendedKeyUsage=serverAuth\n")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-out", "server.pem", "-days", "1", "-extfile", "extensions")


@contextlib.contextmanager
def serve(command, root, env):
    log = root / (Path(command[0]).name + ".log")
    with log.open("wb") as stream, subprocess.Popen(
            command, cwd=root, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=stream) as child:
        try:
            yield child, log
            require(child.poll() is None, f"{command[0]} exited during check")
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                    raise


def ready(process, log, check):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline and process.poll() is None:
        if result := check(log):
            return result
        time.sleep(0.03)
    raise RuntimeError("Local service failed to start: " + log.read_text()[-800:])


def listen_port(log):
    for line in log.read_text().split("\n")[:-1]:
        if line.startswith("{"):
            row = json.loads(line)
            if row.get("event") == "startup":
                host, port = row["details"]["listen"].split(":")
                require(host == IP and int(port) > 1024, "Expected a high loopback port")
                return int(port)


def launch(stack, root, env, args):
    with socket.socket() as reservation:
        reservation.bind((IP, 0))
        port = reservation.getsockname()[1]
        require(port > 1024, "Expected a high loopback port")
        (root / "www").mkdir()
        (root / "www" / "index.html").write_bytes(PAGE)
        (root / "nginx.conf").write_text(f"""
daemon off;
master_process off;
pid nginx.pid;
lock_file nginx.lock;
error_log stderr;
events {{ worker_connections 64; }}
http {{
    access_log off;
    client_body_temp_path body;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    uwsgi_temp_path uwsgi;
    scgi_temp_path scgi;
    server {{
        listen {IP}:{port} ssl http2;
        ssl_certificate server.pem;
        ssl_certificate_key server.key;
        ssl_protocols TLSv1.2 TLSv1.3;
        root www;
        default_type text/html;
        location = /missing {{ return 404 "not found"; }}
    }}
}}
""")
    nginx = stack.enter_context(serve(
        [executable(args.nginx), "-p", str(root) + "/", "-e", "stderr", "-c", "nginx.conf"], root, env))
    ready(*nginx, lambda _: (root / "nginx.pid").is_file())
    (root / "secret").write_text(secrets.token_hex(16))
    # No public DC, DNS resolver, webhook, or auto calibration is needed.
    config = dict(role="direct", listen=f"{IP}:0", cover=f"{IP}:{port}", sni="localhost",
                  dc=[f"2={IP}:{port}"], dc_probe_interval_secs=0, fake_tls_cert_bytes=4096,
                  secret_file=str(root / "secret"))
    (root / "config.json").write_text(json.dumps(config))
    proxy = stack.enter_context(serve(
        [executable(args.binary), "--config", "config.json"], root,
        dict(env, SSL_CERT_FILE=str(root / "ca.pem"), TOKIO_WORKER_THREADS="2",
             MTEVIL_STATS_FILE=str(root / "stats"))))
    return port, ready(*proxy, listen_port)


def client(root, version):
    context = ssl.create_default_context(cafile=str(root / "ca.pem"))
    context.minimum_version = context.maximum_version = version
    context.set_alpn_protocols(["http/1.1"])
    return context


def request(port, context, certificate, method="GET", path="/"):
    payload = (f"{method} {path} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n").encode()
    start = time.perf_counter_ns()
    with socket.create_connection((IP, port), timeout=5) as conn, context.wrap_socket(
            conn, server_hostname="localhost", suppress_ragged_eofs=False) as tls:
        connected = time.perf_counter_ns()
        tls.sendall(payload)
        with http.client.HTTPResponse(tls, method=method) as response:
            response.begin()
            body = response.read()
            # With suppress_ragged_eofs=False a truncated TLS close raises SSLEOFError.
            require(tls.recv(1) == b"", "Trailing data after the HTTP response")
            end = time.perf_counter_ns()
            require(tls.getpeercert(binary_form=True) == certificate, "Unexpected certificate")
            require(not tls.session_reused, "Expected a fresh TLS connection")
            require(tls.selected_alpn_protocol() == "http/1.1", "Unexpected ALPN")
            require(response.version == 11 and response.will_close, "Expected HTTP/1.1 close")
            status, expected = (404, b"not found") if path == "/missing" else (200, PAGE)
            require(response.status == status, "Unexpected HTTP status")
            require(response.getheader("Content-Length") == str(len(expected)), "Incorrect length")
            require(body == (b"" if method == "HEAD" else expected), "Incorrect response body")
        # Acknowledge the peer's TLS close before releasing the TCP socket.
        tls.unwrap().close()
        return (connected - start) / 1e6, (end - start) / 1e6


def curl_h2(port, root, env):
    reply = subprocess.run(
        ["curl", "-q", "--silent", "--show-error", "--noproxy", "*", "--http2",
         "--cacert", "ca.pem", "--resolve", f"localhost:{port}:{IP}", "--ipv4",
         "--max-time", "5", "--output", "result", "--write-out",
         "%{http_code} %{http_version} %{ssl_verify_result}", f"https://localhost:{port}/"],
        cwd=root, env=env, stdout=subprocess.PIPE, timeout=8, check=True)
    require(reply.stdout == b"200 2 0", "Expected verified HTTP/2 from curl")
    require((root / "result").read_bytes() == PAGE, "Unexpected HTTP/2 body")


BROWSER = """
const {chromium} = require('playwright');
const fs = require('node:fs');
(async () => {
    const [executablePath, blocked, ...ports] = process.argv.slice(2);
    const urls = ports.map(p => 'https://localhost:' + p + '/');
    const browser = await chromium.launch({executablePath, headless: true, args: [
        '--disable-background-networking', '--disable-quic',
        '--host-resolver-rules=MAP localhost 127.0.0.1, MAP * ~NOTFOUND',
        '--proxy-server=http://127.0.0.1:' + blocked
    ]});
    try {
        for (const url of urls) {
            const page = await browser.newPage({ serviceWorkers: 'block' });
            await page.route('**/*', route =>
                route.request().url() === url ? route.continue() : route.abort());
            const response = await page.goto(url, {timeout: 10000});
            const protocol = await page.evaluate(() =>
                performance.getEntriesByType('navigation')[0].nextHopProtocol);
            const tls = (await response.securityDetails()).protocol;
            if (response.status() !== 200 || protocol !== 'h2' || tls !== 'TLS 1.3'
                || !(await response.body()).equals(fs.readFileSync('www/index.html'))
                || await page.locator('h1').innerText() !== 'Local HTTPS') {
                throw new Error('Unexpected browser response: ' + protocol + ' / ' + tls);
            }
            await page.close();
        }
        console.log('Chromium', browser.version(), 'TLS 1.3, h2, body and DOM OK on both routes');
    } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
"""


def browser(ports, root, env, args):
    # Both locations are inside the private HOME. Linux Chromium changed its NSS path.
    for location in (".pki/nssdb", ".local/share/pki/nssdb"):
        db = root / location
        db.mkdir(parents=True)
        for options in (["-N", "--empty-password"],
                        ["-A", "-n", "localhost-test", "-t", "C,,", "-i", "ca.pem"]):
            subprocess.run([executable(args.certutil), "-d", "sql:" + str(db), *options],
                           env=env, cwd=root, check=True, timeout=8)
    # Chromium bypasses proxies for loopback. Other traffic hits a non-listening socket.
    with socket.socket() as blocked:
        blocked.bind((IP, 0))
        subprocess.run(["node", "-", executable(args.chromium), str(blocked.getsockname()[1]), *map(str, ports)],
                       input=BROWSER, text=True, cwd=root, timeout=40, check=True,
                       env=dict(env, NODE_PATH=os.environ.get("NODE_PATH", "")))


def measure(ports, context, certificate, samples):
    direct, via = ports
    pairs = []
    for i in range(-4, samples):
        row = {port: request(port, context, certificate) for port in (ports if i % 2 else ports[::-1])}
        if i >= 0:
            pairs.append(row)
        time.sleep(0.02)
    print(f"TLS 1.3 + HTTP/1.1 GET, {samples} pairs, milliseconds (median / p95)")
    for index, name in enumerate(("TCP + TLS", "Total through TLS close")):
        a, b = ([row[port][index] for row in pairs] for port in (direct, via))
        difference = [y - x for x, y in zip(a, b)]
        for label, series in (("nginx", a), ("mtevil", b), ("paired difference", difference)):
            p95 = sorted(series)[math.ceil(samples * 0.95) - 1]
            print(f"{name}, {label}: {statistics.median(series):.3f} / {p95:.3f}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", help="Path to mtevil")
    parser.add_argument("--nginx", default="nginx")
    parser.add_argument("--chromium", default=os.environ.get("CHROMIUM_PATH"), help="Also test Chromium")
    parser.add_argument("--certutil", default="certutil")
    parser.add_argument("--samples", type=int, default=100)
    args = parser.parse_args()
    if not 20 <= args.samples <= 1000:
        parser.error("--samples must be between 20 and 1000")
    with tempfile.TemporaryDirectory(prefix="local-https-") as directory, contextlib.ExitStack() as stack:
        root = Path(directory).resolve()
        env = dict(PATH=os.environ["PATH"], HOME=str(root), TMPDIR=str(root))
        certificates(root, env)
        ports = launch(stack, root, env, args)
        certificate = ssl.PEM_cert_to_DER_cert((root / "server.pem").read_text())
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            context = client(root, version)
            for port in ports:
                request(port, context, certificate)
                request(port, context, certificate, "HEAD")
                request(port, context, certificate, "GET", "/missing")
            print(version.name, "HTTP/1.1, certificate, GET, HEAD, 404 and TLS close OK on both routes")
        for port in ports:
            curl_h2(port, root, env)
        print(f"curl HTTP/2, certificate and {len(PAGE)} byte body OK on both routes")
        if args.chromium:
            browser(ports, root, env, args)
        else:
            print("Chromium skipped (set CHROMIUM_PATH or --chromium)")
        measure(ports, client(root, ssl.TLSVersion.TLSv1_3), certificate, args.samples)


if __name__ == "__main__":
    main()
