"""Synthetic DNS, TLS and HTTP only. No listener or external requests."""
import contextlib
import io
import hashlib
import json
import socket
import ssl
import threading
import unittest
from unittest.mock import patch

import check_public_https as probe


HOST = "owner.example.org"
PUBLIC = "1.1.1.1"  # A fixture for is_global only. The socket constructor is mocked.


def answer(ip):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    address = (ip, 443, 0, 0) if family == socket.AF_INET6 else (ip, 443)
    return family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", address


class PublicHttpsTests(unittest.TestCase):
    def setUp(self):
        self.dns = self.enterContext(patch.object(socket, "getaddrinfo", return_value=[answer(PUBLIC)]))
        self.socket = self.enterContext(patch.object(socket, "socket"))
        self.tcp = self.socket.return_value.__enter__.return_value
        self.enterContext(patch.object(ssl.SSLContext, "load_default_certs", autospec=True))
        self.wrap = self.enterContext(patch.object(ssl.SSLContext, "wrap_socket", autospec=True))
        self.tls = self.wrap.return_value.__enter__.return_value
        self.enterContext(patch.object(probe.time, "time_ns", return_value=1760000000000999999))

    def measure(self, expected, reply=b"HTTP/1.1 204 No Content\r\n\r\n"):
        self.tls.makefile.return_value = io.BytesIO(reply)
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            code = probe.main([HOST.upper()])
        self.assertEqual(code, 0)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(out.getvalue().count("\n"), 1)
        self.assertEqual(json.loads(out.getvalue()), {"checked_unix_ms": 1760000000000, "status": expected,
                                                     "domain_sha256": hashlib.sha256(HOST.encode()).hexdigest()})

    def test_exactly_one_pinned_verified_head_without_credentials(self):
        self.dns.return_value.append(answer("8.8.8.8"))
        self.measure("ok", b"HTTP/1.1 200 Site\r\nSet-Cookie: private\r\n\r\nprivate")
        self.dns.assert_called_once_with(HOST + ".", 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
        self.socket.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.connect.assert_called_once_with((PUBLIC, 443))
        timeout = self.tcp.settimeout.call_args.args[0]
        self.assertTrue(0 < timeout <= 8)
        context = self.wrap.call_args.args[0]
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.wrap.assert_called_once_with(context, self.tcp, server_hostname=HOST)
        self.tls.sendall.assert_called_once_with(
            b"HEAD / HTTP/1.1\r\nHost: owner.example.org\r\nConnection: close\r\n\r\n")

    def test_rejects_urls_credentials_ips_and_multiple_destinations_before_dns(self):
        for args in ([], [HOST, HOST], ["--insecure"], ["localhost"], ["site.local"], ["site.arpa"],
                     ["https://" + HOST], ["id:pw@" + HOST], [HOST + ":443"], [HOST + "/"],
                     [HOST + "?key=private"], [HOST + "#fragment"], [HOST + "\r\nX: bad"],
                     ["127.0.0.1"], ["[::1]"], [PUBLIC], ["0x7f.0x01"], ["site..org"],
                     ["a" * 64 + ".example.org"], ["*.example.org"], ["-bad.example.org"],
                     ["\u212a.example.org"]):
            with self.subTest(args=args), contextlib.redirect_stdout(io.StringIO()) as out, \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(probe.main(args), 2)
                self.assertEqual(out.getvalue(), "")
                for arg in args:
                    self.assertNotIn(arg, err.getvalue())
        self.dns.assert_not_called()
        self.socket.assert_not_called()

    def test_mixed_answers_and_non_public_addresses_never_connect(self):
        for ip in ("127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.1.1", "192.0.2.1",
                   "224.0.0.1", "::", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1"):
            with self.subTest(ip=ip):
                self.dns.return_value = [answer(PUBLIC), answer(ip)]
                self.measure("dns_error")
        self.dns.return_value = []
        self.measure("dns_error")
        self.dns.side_effect = socket.gaierror(HOST)
        self.measure("dns_error")
        self.socket.assert_not_called()

    def test_redirect_is_never_followed_or_printed(self):
        self.measure("redirect", b"HTTP/1.1 302 Found\r\nLocation: https://other.example.org/key\r\n\r\n")
        self.dns.assert_called_once()
        self.tcp.connect.assert_called_once()
        self.tls.sendall.assert_called_once()

    def test_only_complete_successful_responses_pass(self):
        for reply, status in (
            (b"HTTP/1.0 200 OK\r\n\r\n", "ok"),
            (b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 204 Done\r\n\r\n", "ok"),
            (b"HTTP/1.1 403 Private\r\n\r\n", "http_error"),
            (b"HTTP/1.1 502 Bad Gateway\r\n\r\n", "http_error"),
            (b"HTTP/1.1 101 Switching Protocols\r\n\r\n", "http_error"),
            (b"not HTTP\r\n\r\n", "http_error"),
            (b"HTTP/1.1 200 OK\r\nInvalid\r\n\r\n", "http_error"),
            (b"HTTP/1.1 200 OK\r\nX: " + b"a" * probe.MAX_HEADERS + b"\r\n\r\n", "http_error"),
            (b"", "network_error"),
            (b"HTTP/1.1 200", "network_error"),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n", "network_error"),
        ):
            with self.subTest(status=status, prefix=reply[:25]):
                self.measure(status, reply)

    def test_certificate_failure_sends_no_http(self):
        self.wrap.side_effect = ssl.SSLCertVerificationError(HOST)
        self.measure("tls_error")
        self.tls.sendall.assert_not_called()

    def test_worker_unavailable_keeps_errors_private(self):
        with patch.object(threading.Thread, "start", side_effect=RuntimeError(HOST)):
            self.measure("network_error")
        self.dns.assert_not_called()
        self.socket.assert_not_called()

    def test_disconnects_and_timeout_do_not_disclose_the_error(self):
        for call, error, status in (
            (self.tcp.connect, ConnectionRefusedError(PUBLIC), "network_error"),
            (self.wrap, ssl.SSLError(HOST), "tls_error"),
            (self.tls.sendall, BrokenPipeError(HOST), "network_error"),
            (self.tls.makefile, ConnectionResetError(HOST), "network_error"),
            (self.tcp.connect, TimeoutError(PUBLIC), "timeout"),
        ):
            with self.subTest(status=status, error=type(error)):
                call.side_effect = error
                self.measure(status)
                call.side_effect = None

    def test_overall_timeout_covers_blocked_dns(self):
        release = threading.Event()
        finished = threading.Event()

        def delayed(*args, **kwargs):
            release.wait(2)
            finished.set()
            return []

        self.dns.side_effect = delayed
        with patch.object(probe, "TIMEOUT", 0.05):
            try:
                self.measure("timeout")
            finally:
                release.set()
        self.assertTrue(finished.wait(2))
        self.socket.assert_not_called()


if __name__ == "__main__":
    unittest.main()
