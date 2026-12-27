#!/usr/bin/env python3
"""One optional HTTPS measurement for a public domain you own.

Run on the machine whose connection you want to check:
    python3 -I scripts/check_public_https.py owner.example.org

Only a domain checksum, completion time (Unix milliseconds) and status go to stdout. Exit 0
means a measurement was produced, including failures. Exit 2 means invalid
input. This does not test Telegram, verify location or send the result anywhere.
"""
import hashlib
import ipaddress
import json
import queue
import re
import socket
import ssl
import sys
import threading
import time


TIMEOUT = 8.0
MAX_HEADERS = 64 * 1024
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def valid_domain(host: str) -> bool:
    if not host.isascii() or not 1 <= len(host) <= 253:
        return False
    labels = host.lower().split(".")
    return (len(labels) >= 2 and all(LABEL.fullmatch(label) for label in labels)
            and bool(re.fullmatch(r"[a-z]{2,63}|xn--[a-z0-9-]+", labels[-1]))
            and labels[-1] not in {"localhost", "local", "internal", "invalid", "test",
                                   "example", "onion", "arpa"})


def public_address(raw: str) -> bool:
    address = ipaddress.ip_address(raw)
    if not address.is_global or address.is_reserved or address.is_multicast:
        return False
    if address.version == 6:
        # Require global unicast (leading bits 001) and reject tunnels and scopes.
        return (address.scope_id is None and address.packed[0] >> 5 == 1
                and address.sixtofour is None and address.teredo is None)
    return True


def read_status(stream) -> str:
    # A status line alone is not a response. Require complete, bounded HEAD
    # headers, even when the peer closes the connection after a partial 200.
    budget = MAX_HEADERS
    code = None
    while True:
        line = stream.readline(budget + 1)
        if len(line) > budget:
            return "http_error"
        if not line.endswith(b"\r\n"):
            return "network_error"
        budget -= len(line)
        if code is None:
            match = re.fullmatch(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?\r\n", line)
            if not match:
                return "http_error"
            code = int(match[1])
        elif line == b"\r\n":
            if code >= 200 or code == 101:
                break
            code = None  # An interim 1xx response precedes the final status.
        elif not re.fullmatch(rb"[!#$%&'*+.^_\x60|~0-9A-Za-z-]+:[^\r\n]*\r\n", line):
            return "http_error"
    if 200 <= code < 300:
        return "ok"
    return "redirect" if 300 <= code < 400 else "http_error"


def check(host: str, deadline: float) -> str:
    # Use an absolute DNS name. Validate the entire answer, then pin exactly
    # one numeric endpoint. There are no retries, proxy lookups or redirects.
    answers = socket.getaddrinfo(host + ".", 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    if not answers or not all(public_address(item[4][0]) for item in answers):
        return "dns_error"
    family, _, _, _, address = answers[0]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return "timeout"
    with socket.socket(family, socket.SOCK_STREAM) as tcp:
        tcp.settimeout(remaining)
        tcp.connect((address[0], 443))
        with context.wrap_socket(tcp, server_hostname=host) as tls:
            tls.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii"))
            with tls.makefile("rb") as stream:
                return read_status(stream)


def measure(host: str) -> str:
    # Socket timeouts alone do not bound DNS or a trickle of header bytes.
    # Only the main thread emits output, including when a worker times out.
    result = queue.SimpleQueue()
    deadline = time.monotonic() + TIMEOUT

    def worker():
        try:
            status = check(host, deadline)
        except TimeoutError:
            status = "timeout"
        except socket.gaierror:
            status = "dns_error"
        except ssl.SSLError:
            status = "tls_error"
        except Exception:
            # Never include peer-controlled text, certificate data or addresses.
            status = "network_error"
        result.put(status)

    try:
        threading.Thread(target=worker, daemon=True).start()
    except (OSError, RuntimeError):
        return "network_error"
    try:
        return result.get(timeout=max(0.0, deadline - time.monotonic()))
    except queue.Empty:
        return "timeout"


def main(args: list[str]) -> int:
    if len(args) != 1 or not valid_domain(args[0]):
        print("Укажите один публичный DNS-домен своего сайта без https://, порта и пути.", file=sys.stderr)
        return 2
    status = measure(args[0].lower())
    print(json.dumps({"checked_unix_ms": time.time_ns() // 1_000_000, "status": status,
                      "domain_sha256": hashlib.sha256(args[0].lower().encode("ascii")).hexdigest()},
                     separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
