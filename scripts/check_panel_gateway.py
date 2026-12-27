#!/usr/bin/env python3
"""Offline Chromium → Caddy → Unix socket → real panel with FakeInstallation.

Run with Python 3.11+, openssl, certutil, Node.js, Playwright and CHROMIUM_PATH.
Only private temporary NSS stores trust the ephemeral CA. No Docker or ACME.
"""
import argparse
import contextlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch


IP = "127.0.0.1"
DOMAIN = "panel.example.org"


class Terminal(io.StringIO):
    def __init__(self):
        super().__init__()
        self.ready = threading.Event()

    def isatty(self):
        return True

    def flush(self):
        self.ready.set()


def require(value, message):
    if not value:
        raise RuntimeError(message)


def trust(root, env, certutil):
    from check_https_compat import certificates

    certificates(root, env)
    (root / "extensions").write_text(f"subjectAltName=DNS:{DOMAIN},IP:{IP}\n"
                                     "basicConstraints=critical,CA:FALSE\n"
                                     "extendedKeyUsage=serverAuth\n")
    subprocess.run(["openssl", "x509", "-req", "-in", "server.csr", "-CA", "ca.pem",
                    "-CAkey", "ca.key", "-out", "server.pem", "-days", "1",
                    "-extfile", "extensions"], check=True, timeout=15, cwd=root,
                   env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for location in (".pki/nssdb", ".local/share/pki/nssdb"):
        db = root / location
        db.mkdir(parents=True)
        for args in (["-N", "--empty-password"],
                     ["-A", "-n", "panel-test", "-t", "C,,", "-i", "ca.pem"]):
            subprocess.run([certutil, "-d", "sql:" + str(db), *args],
                           env=env, cwd=root, check=True, timeout=8)


def config(gateway, cfg, root):
    # Keep production routing, timeouts, Host and forwarding rules intact.
    text = gateway.caddyfile(cfg)
    start = text.index("    tls {")
    end = text.index("    header -Server", start)
    text = text[:start] + "    tls server.pem server.key\n" + text[end:]
    text = text.replace("auto_https disable_redirects", "auto_https off\n    default_bind " + IP)
    text = text.replace(":8443 {", f":{cfg['port']} {{")
    text = text.replace("unix//run/mtevil/panel.sock", "unix/" + str(gateway.socket_path(root)))
    require("acme" not in text and "auto_https off" in text and "default_bind " + IP in text
            and f"https://{cfg['host']}:{cfg['port']} {{" in text
            and "unix/" + str(gateway.socket_path(root)) in text, "Unexpected gateway template")
    (root / "Caddyfile").write_text(text)


def status(cfg, host, origin, size=2):
    head = (f"POST /api/session HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n"
            "Forwarded: proto=http\r\nX-Forwarded-Host: other.example.org\r\n"
            "X-Forwarded-Proto: http\r\nX-Real-IP: 192.0.2.1\r\n"
            "Content-Type: application/json\r\nConnection: close\r\n"
            f"Content-Length: {size}\r\n\r\n")
    context = ssl.create_default_context()
    context.hostname_checks_common_name = False
    with socket.create_connection((IP, cfg["port"]), timeout=3) as raw:
        with context.wrap_socket(raw, server_hostname=cfg["host"]) as tls:
            tls.sendall(head.encode() + b"{}" + b" " * (size - 2))
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                response.read()
                return response.status


def default_port(gateway, panel, cfg, path, installation):
    # Model public :443 via Host and Origin only. TCP stays on our high port.
    host = gateway.authority(dict(cfg, port=443))
    require(host == cfg["host"], "Explicit default port in authority")
    with panel.PublicServer(installation, path, host) as backend:
        worker = threading.Thread(target=backend.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            require(status(cfg, host, "https://" + host) == 401, "Incorrect default port authority")
            require(status(cfg, host + ":443", "https://" + host) == 403, "Noncanonical Host accepted")
        finally:
            backend.shutdown()
            worker.join(3)
    path.unlink()


BROWSER = r"""
const {chromium} = require("playwright");
const assert = require("node:assert/strict");
const [executablePath, blocked, dns] = process.argv.slice(1);
const url = require("node:fs").readFileSync(0, "utf8").trim();
const {origin, hostname, hash} = new URL(url);
let stage = "launch";
(async () => {
    const browser = await chromium.launch({executablePath, headless: true, args: [
        "--disable-background-networking", "--disable-quic",
        "--host-resolver-rules=EXCLUDE 127.0.0.1, MAP " + dns + " 127.0.0.1, MAP * ~NOTFOUND",
        "--proxy-server=http://127.0.0.1:" + blocked, "--proxy-bypass-list=" + dns
    ]});
    try {
        const page = await browser.newPage({serviceWorkers: "block"});
        page.setDefaultTimeout(7500);
        let blockedRequests = 0, pageErrors = 0, logins = 0, polls = 0;
        page.on("pageerror", () => pageErrors++);
        await page.route("**/*", route => {
            const u = new URL(route.request().url());
            if (u.origin !== origin || u.search || u.hash) {
                stage = u.hash ? "unexpected hash" : "blocked request";
                blockedRequests++;
                return route.abort();
            }
            if(u.pathname === "/api/session") logins++;
            if(u.pathname === "/api/state") polls++;
            return route.continue();
        });
        const apiResponse = path => page.waitForResponse(r => r.url() === origin + "/api/" + path);
        const ownerCookie = async (res, logout=false) => {
            const values = await res.headerValues("set-cookie");
            assert(values.length === 1);
            const [cookie, ...flags] = values[0].split("; ");
            assert(cookie.startsWith("__Secure-mtevil_owner="));
            const expected = ["HttpOnly", "Secure", "SameSite=Strict", "Path=/api"];
            if (logout) expected.push("Max-Age=0");
            assert.deepEqual(flags.sort(), expected.sort());
        };
        stage = "navigation";
        const login = apiResponse("session");
        const pageResponse = await page.goto(url);
        stage = "site status";
        assert(pageResponse.status() === 200);
        stage = "certificate TLS version";
        assert((await pageResponse.securityDetails()).protocol === "TLS 1.3");
        stage = "ALPN h2";
        assert(await page.evaluate(() => performance.getEntriesByType("navigation")[0].nextHopProtocol === "h2"));
        const headers = pageResponse.headers();
        stage = "no server and CORS";
        assert(!headers.server && !headers["access-control-allow-origin"]);
        stage = "CSP";
        assert(headers["content-security-policy"].includes("frame-ancestors 'none'"));
        stage = "referrer policy and caching";
        assert(headers["referrer-policy"] === "no-referrer" && headers["cache-control"] === "no-store");
        stage = "one-time login and cookie";
        await page.locator("#dash:not([hidden])").waitFor();
        await ownerCookie(await login);
        assert(page.url() === origin + "/" && logins === 1);
        const cookies = await page.context().cookies();
        assert(cookies.length === 1);
        const c = cookies[0];
        assert(c.name === "__Secure-mtevil_owner" && c.domain === hostname && c.path === "/api");
        assert(c.httpOnly && c.secure && c.sameSite === "Strict" && c.expires === -1);
        assert(await page.evaluate(() => !!sessionStorage.getItem("mtevil-csrf")));
        stage = "rejected replay";
        const replay = await page.evaluate(async token => (await fetch("/api/session", {
            method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({token})
        })).status, hash.slice(1));
        assert(replay === 401);
        stage = "reload and polling";
        await page.reload();
        await page.locator("#dash:not([hidden])").waitFor();
        const count = polls;
        await page.waitForResponse(r => r.url() === origin + "/api/state" && r.status() === 200);
        assert(logins === 2 && polls > count);
        stage = "oversize body rejection";
        const large = await page.evaluate(async () => (await fetch("/api/session", {
            method:"POST", headers:{"Content-Type":"application/json"}, body:"{}".padEnd(4097)
        })).status);
        assert(large === 413);
        stage = "update and refreshed data";
        await page.locator('[data-action="flow"]').click();
        const dialog = page.locator("#modal");
        await dialog.locator("select").selectOption("fixed");
        await dialog.locator('input[type="number"]').fill("120");
        await dialog.getByRole("button", {name:"Применить ограничение"}).click();
        await dialog.waitFor({state:"hidden"});
        assert((await page.locator("#speed").innerText()).includes("120"));
        stage = "logout";
        const logout = apiResponse("logout");
        await page.locator('[data-action="logout"]').click();
        await page.locator("#dash").waitFor({state:"hidden"});
        await ownerCookie(await logout, true);
        assert(await page.evaluate(() => !sessionStorage.getItem("mtevil-csrf")));
        assert(!(await page.context().cookies()).length);
        stage = "inactive backend";
        await page.waitForFunction(async () => (await fetch("/api/state")).status === 502, null, {polling:100});
        assert(!blockedRequests && !pageErrors);
    } finally { await browser.close(); }
})().catch(error => {
    const code = error.message.match(/net::ERR_[A-Z_]+/);
    console.log(stage);
    if(code) console.log(code[0]);
    process.exitCode = 1;
});
"""


def browser(root, env, url, chromium):
    with socket.socket() as blocked:
        blocked.bind((IP, 0))
        # A private pipe keeps the synthetic credential out of argv and logs.
        completed = subprocess.run(
            ["node", "-e", BROWSER, chromium, str(blocked.getsockname()[1]), DOMAIN],
            input=url, text=True, cwd=root, timeout=35, capture_output=True,
            env=dict(env, NODE_PATH=os.environ.get("NODE_PATH", "")))
        if completed.returncode:
            stage, _, code = completed.stdout.strip().partition("\n")
            safe = code if re.fullmatch(r"net::ERR_[A-Z_]+", code) else ""
            raise RuntimeError("Browser failed at " + (stage if f'"{stage}"' in BROWSER else "startup") + " " + safe)


def check_accounts(root, env, cfg, chromium, panel, gateway):
    import panel_auth as auth
    directory = root / gateway.DIRECTORY
    gateway.private_folder(directory)
    password, initial, changed = (secrets.token_urlsafe(24) for _ in range(3))
    owner = auth._fresh("owner", password, "admin")
    owner.update(secret=auth.otp_module().random_base32(), counter=0)
    auth._save(directory, {owner["id"]: owner})
    args = dict(origin="https://" + gateway.authority(cfg), password=password, initial=initial,
                changed=changed, adminKey=owner["secret"])
    script = Path(__file__).with_name("panel_browser_accounts.cjs").resolve()
    # Caddy uses this test's private socket. Keep secrets in pipes, never argv.
    with panel.PublicServer(panel.Installation(root), gateway.socket_path(root), gateway.authority(cfg),
                            credentials=auth.Accounts(directory)) as backend:
        worker = threading.Thread(target=backend.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            with socket.socket() as blocked:
                blocked.bind((IP, 0))
                completed = subprocess.run(
                    ["node", str(script), chromium, str(blocked.getsockname()[1]), DOMAIN,
                     sys.executable, str(Path(auth.__file__).parent)],
                    input=json.dumps(args), text=True, cwd=root, timeout=60, capture_output=True,
                    env=dict(env, NODE_PATH=os.environ.get("NODE_PATH", "")))
            stage = completed.stdout.strip()
            require(completed.returncode == 0, "Accounts browser failed at " +
                    (stage if re.fullmatch(r"[a-z-]{1,20}", stage) else "startup"))
        finally:
            backend.shutdown()
            worker.join(3)
            gateway.socket_path(root).unlink(missing_ok=True)
    rows = auth._read(directory)
    require(len(rows) == 1 and rows[owner["id"]]["login"] == "owner-renamed"
            and auth._matches(rows[owner["id"]], changed), "Profile was not persisted")


def exercise(root, env, hostname, caddy, chromium, accounts=False):
    import panel
    import panel_gateway as gateway
    from check_https_compat import serve
    from panel_browser_server import FakeInstallation

    with socket.socket() as reservation:
        reservation.bind((IP, 0))
        port = reservation.getsockname()[1]
    cfg = dict(kind="ip" if hostname == IP else "domain", host=hostname, port=port, id="a" * 32)
    checked = gateway.target

    def local(value, kind):
        return IP if (value, kind) == (IP, "ip") else checked(value, kind)

    seen = []
    probes = []
    valid = panel.Handler.valid

    def observe(handler, write=False):
        fields = handler.headers
        if not tty.ready.is_set():
            owner = handler.server.owner
            probes.append(handler.path == "/" and handler.command == "GET" and not owner.active()
                          and not owner.token and "Cookie" not in fields and "Authorization" not in fields)
        seen.append((fields.get_all("Host") == [gateway.authority(cfg)],
                     not write or fields.get_all("Origin") == ["https://" + gateway.authority(cfg)],
                     not any(k.lower().startswith(("forwarded", "x-forwarded-", "x-real-ip")) for k in fields)))
        return valid(handler, write)

    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.object(gateway, "target", local))
        stack.enter_context(patch.object(gateway, "public_addresses", return_value=[IP]))
        stack.enter_context(patch.dict(os.environ, SSL_CERT_FILE=str(root / "ca.pem")))
        config(gateway, cfg, root)
        child, _ = stack.enter_context(serve([caddy, "run", "--adapter", "caddyfile", "--config",
                                              "Caddyfile"], root, env))
        deadline = time.monotonic() + 6
        while True:
            try:
                require(gateway.certificate(cfg) > time.time() + 300, "Expired test certificate")
                break
            except OSError:
                require(child.poll() is None and time.monotonic() < deadline, "Caddy TLS startup failed")
                time.sleep(0.05)
        installation = FakeInstallation()
        path = gateway.socket_path(root)
        gateway.private_folder(path.parent)
        default_port(gateway, panel, cfg, path, installation)
        stack.enter_context(patch.object(panel, "Installation", return_value=installation))
        stack.enter_context(patch.object(panel.Handler, "valid", observe))
        host = gateway.authority(cfg)
        origin = "https://" + host
        tty = stack.enter_context(contextlib.redirect_stdout(Terminal()))
        codes = []
        worker = threading.Thread(target=lambda: codes.append(gateway.open_session(root, cfg, root, panel)),
                                  daemon=True)
        worker.start()
        require(tty.ready.wait(5), "No private login URL")
        require(probes == [True, True] and all(all(row) for row in seen),
                "Expected both local and public readiness checks before token issuance")
        require(status(cfg, host, "http://" + host) == 403, "Untrusted origin")
        require(status(cfg, hostname, origin) == 403, "Unexpected Host")
        require(all(row[2] for row in seen), "Injected forwarding metadata reached backend")
        seen.clear()
        require(status(cfg, host, origin, 4096) == 401, "Unexpected body limit")
        over = status(cfg, host, origin, 4097)
        require(over == 413, f"Oversize response {over}")
        browser(root, env, tty.getvalue(), chromium)
        worker.join(3)
        require(codes == [0] and not path.exists(), "Backend did not close")
        require(installation.changes == 1 and installation.state["flow_mbps"] == 120, "Missing change")
        require(seen and all(row[0] for row in seen), "Host mismatch")
        require(all(row[1] for row in seen), "Origin mismatch")
        require(all(row[2] for row in seen), "Forwarded header reached backend")
        if accounts:
            check_accounts(root, env, cfg, chromium, panel, gateway)
    print(cfg["kind"], "TLS 1.3/h2, default port, readiness, headers, login, replay, polling, Flow, logout and 502 OK")
    if accounts:
        print(cfg["kind"], "scrypt, 2FA, replay, enrollment, concurrent roles, revoke, delete and profile change OK")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("caddy")
    parser.add_argument("--chromium", default=os.environ.get("CHROMIUM_PATH", "chromium"))
    parser.add_argument("--certutil", default="certutil")
    parser.add_argument("--accounts", action="store_true", help="Exercise real panel accounts with disposable data")
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    sys.path[:0] = [str(args.repo.resolve() / folder) for folder in ("scripts", "deploy")]
    from check_https_compat import executable

    with tempfile.TemporaryDirectory(prefix="panel-local-") as directory:
        root = Path(directory).resolve()
        env = dict(PATH=os.environ["PATH"], HOME=str(root), TMPDIR=str(root))
        trust(root, env, executable(args.certutil))
        for hostname in (IP, DOMAIN):
            exercise(root, env, hostname, executable(args.caddy), executable(args.chromium), args.accounts)


if __name__ == "__main__":
    main()
