#!/usr/bin/env python3
"""Unit and container tests for deploy/setup.py DNS and HTTPS-cover checks."""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SETUP_PATH = Path(__file__).resolve().parent / "setup.py"
SPEC = importlib.util.spec_from_file_location("mtevil_setup", SETUP_PATH)
setup = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(setup)


class _Aes256Ctr:
    """Minimal pure-Python AES-256-CTR (128-bit big-endian counter) for mock DC tests."""

    _SBOX = (
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
        0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
        0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
        0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
        0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
        0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
        0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
        0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
        0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
        0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
        0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
        0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
        0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
        0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
        0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
        0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
    )
    _RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80)

    def __init__(self, key: bytes, iv: bytes) -> None:
        assert len(key) == 32 and len(iv) == 16
        w = [list(key[i : i + 4]) for i in range(0, 32, 4)]
        for i in range(8, 60):
            t = list(w[i - 1])
            if i % 8 == 0:
                t = [self._SBOX[b] for b in t[1:] + t[:1]]
                t[0] ^= self._RCON[i // 8 - 1]
            elif i % 8 == 4:
                t = [self._SBOX[b] for b in t]
            w.append([a ^ b for a, b in zip(w[i - 8], t)])
        self._rkeys = [bytes(sum(w[r * 4 : (r + 1) * 4], [])) for r in range(15)]
        self._ctr = int.from_bytes(iv, "big")
        self._buf = b""

    @staticmethod
    def _xtime(a: int) -> int:
        return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else (a << 1) & 0xFF

    def _encrypt_block(self, block: bytes) -> bytes:
        s = [a ^ b for a, b in zip(block, self._rkeys[0])]
        sb = self._SBOX
        xt = self._xtime
        for r in range(1, 15):
            s = [sb[b] for b in s]
            # ShiftRows (column-major)
            s = [
                s[0], s[5], s[10], s[15],
                s[4], s[9], s[14], s[3],
                s[8], s[13], s[2], s[7],
                s[12], s[1], s[6], s[11],
            ]
            if r < 14:
                for c in range(0, 16, 4):
                    a0, a1, a2, a3 = s[c : c + 4]
                    t = a0 ^ a1 ^ a2 ^ a3
                    s[c] ^= t ^ xt(a0 ^ a1)
                    s[c + 1] ^= t ^ xt(a1 ^ a2)
                    s[c + 2] ^= t ^ xt(a2 ^ a3)
                    s[c + 3] ^= t ^ xt(a3 ^ a0)
            rk = self._rkeys[r]
            s = [a ^ b for a, b in zip(s, rk)]
        return bytes(s)

    def xor(self, data: bytes) -> bytes:
        out = bytearray(len(data))
        pos = 0
        while pos < len(data):
            if not self._buf:
                blk = self._ctr.to_bytes(16, "big")
                self._ctr = (self._ctr + 1) & ((1 << 128) - 1)
                self._buf = self._encrypt_block(blk)
            take = min(len(data) - pos, len(self._buf))
            for i in range(take):
                out[pos + i] = data[pos + i] ^ self._buf[i]
            self._buf = self._buf[take:]
            pos += take
        return bytes(out)


class _MockTelegramDcServer:
    """Distinguishable local MTProto DC mock that separates background probes from real client req_pq_multi."""

    def __init__(self, bind_host: str = "127.0.0.1") -> None:
        import threading

        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((bind_host, 0))
        self._sock.listen(64)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.probe_connections = 0
        self.client_nonces: list[bytes] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @staticmethod
    def _recv_exact(conn: socket.socket, n: int) -> bytes | None:
        buf = bytearray()
        while len(buf) < n:
            try:
                chunk = conn.recv(n - len(buf))
            except OSError:
                return None
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def _handle(self, conn: socket.socket) -> None:
        import struct
        import time

        try:
            conn.settimeout(2.0)
            hdr = self._recv_exact(conn, 64)
            if hdr is None:
                return
            frame_enc = self._recv_exact(conn, 44)
            if frame_enc is None:
                # Background probe / check-egress closes right after 64-byte DC header.
                with self._lock:
                    self.probe_connections += 1
                return
            dec = _Aes256Ctr(hdr[8:40], hdr[40:56])
            dec.xor(bytes(64))  # advance past 64-byte obfuscated2 init header
            frame = dec.xor(frame_enc)
            if (
                len(frame) == 44
                and frame[0:4] == struct.pack("<I", 40)
                and frame[4:12] == b"\x00" * 8
                and frame[24:28] == b"\xf1\x8e\x7e\xbe"
            ):
                nonce = frame[28:44]
                with self._lock:
                    self.client_nonces.append(nonce)
                msg_id = ((int(time.time()) << 32) & ~3) + 1
                resp = (
                    struct.pack("<I", 40)
                    + (b"\x00" * 8)
                    + struct.pack("<Q", msg_id)
                    + struct.pack("<I", 20)
                    + b"\x63\x24\x16\x05"
                    + nonce
                )
                rev = hdr[8:56][::-1]
                enc = _Aes256Ctr(rev[:32], rev[32:48])
                conn.sendall(enc.xor(resp))
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _serve(self) -> None:
        import threading

        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


class SetupValidationTests(unittest.TestCase):
    def test_ipv4_and_ipv6_literals(self) -> None:
        self.assertEqual(setup.validate_host("192.0.2.10"), "192.0.2.10")
        self.assertEqual(setup.validate_host("2001:db8::1"), "2001:db8::1")
        self.assertEqual(setup.validate_host("[2001:db8::1]"), "2001:db8::1")
        self.assertTrue(setup.is_ip_literal("192.0.2.10"))
        self.assertTrue(setup.is_ip_literal("2001:db8::1"))
        self.assertFalse(setup.is_ip_literal("proxy.example.com"))

    def test_host_and_egress_reject_invalid_inputs(self) -> None:
        for bad in ("https://example.com", "example.com:443", "example.com/path", ""):
            with self.assertRaises(ValueError):
                setup.validate_host(bad)
        for bad_egress in ("0.0.0.0", "::"):
            with self.assertRaises(ValueError):
                setup.validate_egress_ip(bad_egress)
        self.assertEqual(setup.validate_egress_ip("10.203.0.9"), "10.203.0.9")

    def test_a_and_aaaa_match(self) -> None:
        rec = {"a": ["192.0.2.10"], "aaaa": ["2001:db8::1"], "cnames": []}
        ok, lines = setup.compare_dns_records(rec, ["192.0.2.10", "2001:db8::1"])
        self.assertTrue(ok)
        self.assertTrue(any("A records: OK" in l for l in lines))
        self.assertTrue(any("AAAA records: OK" in l for l in lines))

    def test_cname_chain_and_missing_domain(self) -> None:
        rec = {"a": ["192.0.2.10"], "aaaa": [], "cnames": ["edge.example.net"]}
        ok, lines = setup.compare_dns_records(rec, ["192.0.2.10"])
        self.assertTrue(ok)
        self.assertTrue(any("CNAME chain: edge.example.net" in l for l in lines))

        missing = {"a": [], "aaaa": [], "cnames": []}
        ok_m, lines_m = setup.compare_dns_records(missing, ["192.0.2.10"])
        self.assertFalse(ok_m)
        self.assertTrue(any("neither A nor AAAA" in l for l in lines_m))

    def test_right_a_with_stale_aaaa_reports_separate_divergence(self) -> None:
        rec = {"a": ["192.0.2.10"], "aaaa": ["2001:db8::99"], "cnames": []}
        ok, lines = setup.compare_dns_records(rec, ["192.0.2.10", "2001:db8::1"])
        self.assertFalse(ok)
        self.assertTrue(any("A records: OK" in l for l in lines))
        self.assertTrue(any("AAAA records: MISMATCH" in l for l in lines))

        ok2, lines2 = setup.compare_dns_records(rec, ["192.0.2.10"])
        self.assertFalse(ok2)
        self.assertTrue(any("A records: OK" in l for l in lines2))
        self.assertTrue(any("unexpected AAAA" in l for l in lines2))

    def test_cover_cert_hostname_mismatch_from_container(self) -> None:
        image = self._local_image()
        if image is None:
            self.skipTest("no local mtevil image available")
        repo = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "compose.yaml").write_text(setup.render_compose(repo, d, "direct"), encoding="utf-8")
            (d / ".env").write_text(f"MTEVIL_PROJECT=mtevil-cov-test\nMTEVIL_IMAGE={image}\nMTEVIL_BIND=127.0.0.1\nMTEVIL_PORT=26449\n", encoding="utf-8")
            (d / "config.json").write_text("{}\n", encoding="utf-8")
            base = setup.compose_cmd(d, "mtevil-cov-test")
            ok_good, out_good = setup.check_cover_from_container(base, "example.com:443", "example.com")
            self.assertTrue(ok_good, out_good)
            ok_bad, _ = setup.check_cover_from_container(base, "example.com:443", "wrong-host.invalid")
            self.assertFalse(ok_bad)

    def test_render_compose_network_host(self):
        repo_root = Path(__file__).resolve().parent.parent
        yaml_text = setup.render_compose(
            repo_root,
            repo_root / "deploy" / "wizard",
            "edge",
            network_host=True,
            health_host="127.0.0.1",
            health_port=27443,
        )
        self.assertIn("network_mode: host", yaml_text)
        self.assertNotIn("ports:", yaml_text)
        self.assertIn("127.0.0.1:27443", yaml_text)

    def test_render_compose_without_build(self):
        repo_root = Path(__file__).resolve().parent.parent
        yaml_text = setup.render_compose(
            repo_root,
            repo_root / "deploy" / "wizard",
            "direct",
            include_build=False,
        )
        self.assertNotIn("build:", yaml_text)
        self.assertIn("image:", yaml_text)
        self.assertIn("- state:/var/lib/mtevil:ro", yaml_text)
        self.assertIn("- replay:/var/lib/mtevil-replay", yaml_text)
        self.assertIn("\n  init:\n", yaml_text)
        self.assertIn("soft: 4096", yaml_text)
        self.assertIn("hard: 4096", yaml_text)
        self.assertEqual(setup.compute_compose_nofile(256), 4096)
        self.assertEqual(setup.compute_compose_nofile(2048), 4608)
        self.assertEqual(setup.compute_compose_nofile(4096), 8704)
        yaml_high = setup.render_compose(
            repo_root,
            repo_root / "deploy" / "wizard",
            "direct",
            include_build=False,
            max_connections=4096,
        )
        self.assertIn("soft: 8704", yaml_high)
        self.assertIn("hard: 8704", yaml_high)

    def test_is_port_available_and_restore_backup(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        busy_port = sock.getsockname()[1]
        try:
            self.assertFalse(setup.is_port_available("127.0.0.1", busy_port))
        finally:
            sock.close()
        self.assertTrue(setup.is_port_available("127.0.0.1", busy_port))

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "compose.yaml.bak").write_text("old-compose", encoding="utf-8")
            (d / ".env.bak").write_text("stale-env-from-previous-run", encoding="utf-8")
            (d / "config.json.bak").write_text("stale-cfg-from-previous-run", encoding="utf-8")
            (d / "compose.yaml").write_text("new-compose", encoding="utf-8")
            (d / ".env").write_text("current-env", encoding="utf-8")
            (d / "config.json").write_text("current-cfg", encoding="utf-8")
            self.assertTrue(setup.restore_backup_files(d, ["compose.yaml"]))
            self.assertEqual((d / "compose.yaml").read_text(encoding="utf-8"), "old-compose")
            self.assertEqual((d / ".env").read_text(encoding="utf-8"), "current-env")
            self.assertEqual((d / "config.json").read_text(encoding="utf-8"), "current-cfg")

    def _local_image(self):
        env_img = setup.os.environ.get("MTEVIL_TEST_IMAGE")
        candidates = ([env_img] if env_img else []) + ["mtevil:wizard-test", "ghcr.io/rsnest/mtevil:v0.1.0-alpha.5"]
        for candidate in candidates:
            try:
                rc = subprocess.run(["docker", "image", "inspect", candidate], capture_output=True).returncode
            except FileNotFoundError:
                return None
            if rc == 0:
                return candidate
        return None

    def _namespace(self) -> str:
        raw = os.environ.get("MTEVIL_TEST_NAMESPACE") or f"p{os.getpid()}"
        ns = "".join(ch for ch in raw.lower() if ch.isalnum())[-12:]
        return ns or "p"

    def _assert_clean_down(self, base: list[str]) -> None:
        stopped = subprocess.run(
            base + ["down", "-v", "--remove-orphans"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(stopped.returncode, 0, stopped.stderr)
        ps = subprocess.run(
            base + ["ps", "-q", setup.compose_service(base)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(ps.returncode, 0, ps.stderr)
        self.assertEqual(ps.stdout.strip(), "", "container still running after down")

    def _free_port(self) -> int:
        # Parallel workers get disjoint non-ephemeral port ranges; the cursor
        # keeps repeated calls inside one test distinct.
        worker = int(os.environ.get("MTEVIL_TEST_WORKER_INDEX") or 0)
        base = 18000 + (worker % 20) * 500
        cursor = getattr(self, "_port_cursor", base)
        for offset in range(500):
            port = base + ((cursor - base + offset) % 500)
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            finally:
                s.close()
            self._port_cursor = base + ((port - base + 1) % 500)
            return port
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return port

    def test_short_direct_path_defaults_non_tty_no_ansi(self):
        image = self._local_image()
        if image is None:
            self.skipTest("no local mtevil image available")
        free_port = self._free_port()
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            project = f"mtevil-short-{self._namespace()}-{free_port}"
            # Fresh Simple mode when public IPv4 is detected and default port (443) is free:
            # ONLY 2 prompts (mode selection + final confirmation)!
            # Here we test free port via is_port_available mock for 443 OR fallback to free_port.
            stdin_data = f"1\n{free_port}\ny\n"
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            try:
                with (
                    mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d), "--project", project, "--image", image, "--no-build"]),
                    mock.patch.object(sys, "stdin", io.StringIO(stdin_data)),
                    mock.patch.object(sys, "stdout", out_buf),
                    mock.patch.object(sys, "stderr", err_buf),
                    mock.patch.object(setup, "detect_local_global_ipv4", return_value="127.0.0.1"),
                    mock.patch.object(setup, "is_port_available", side_effect=lambda _ip, port: port != 443),
                ):
                    rc = setup.main()
                out = out_buf.getvalue()
                self.assertEqual(rc, 0, out + err_buf.getvalue())
                self.assertNotIn("\x1b[", out)
                self.assertIn("Конфигурация проверена", out)
                self.assertIn("HTTPS-сайт для маскировки доступен", out)
                self.assertIn("Контейнер запущен", out)
                self.assertIn("Контейнер исправен", out)
                self.assertIn("Docker healthcheck", out)
                self.assertIn(f"Каталог установки: {d.resolve()}", out)
                self.assertIn("Проверка статуса:", out)
                # Telegram link must appear on its own line.
                link_lines = [ln for ln in out.splitlines() if ln.startswith(f"https://t.me/proxy?server=127.0.0.1&port={free_port}&secret=")]
                self.assertEqual(len(link_lines), 1, out)
                base = setup.compose_cmd(d, project)
                ps = subprocess.run(
                    base + ["ps", "-q", setup.compose_service(base)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(ps.returncode, 0, ps.stderr)
                self.assertTrue(ps.stdout.strip(), "container is not running after start")
                self._assert_clean_down(base)
            finally:
                base = setup.compose_cmd(d, project)
                if (d / "compose.yaml").exists():
                    subprocess.run(base + ["down", "-v"], capture_output=True)

    def test_busy_443_prompts_new_port_and_starts_container(self):
        image = self._local_image()
        if image is None:
            self.skipTest("no local mtevil image available")
        free_port = self._free_port()
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            project = f"mtevil-port-{self._namespace()}-{free_port}"
            # Simple mode: 1 -> IP detected -> 443 busy -> enter free_port -> confirm y
            stdin_data = f"1\n{free_port}\ny\n"
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            try:
                with (
                    mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d), "--project", project, "--image", image, "--no-build"]),
                    mock.patch.object(sys, "stdin", io.StringIO(stdin_data)),
                    mock.patch.object(sys, "stdout", out_buf),
                    mock.patch.object(sys, "stderr", err_buf),
                    mock.patch.object(setup, "detect_local_global_ipv4", return_value="127.0.0.1"),
                    mock.patch.object(setup, "is_port_available", side_effect=lambda _ip, port: port != 443),
                ):
                    rc = setup.main()
                out = out_buf.getvalue()
                self.assertEqual(rc, 0, out + err_buf.getvalue())
                self.assertNotIn("\x1b[", out)
                self.assertIn("Порт 443 уже занят на этом сервере.", out)
                self.assertIn(f"https://t.me/proxy?server=127.0.0.1&port={free_port}&secret=", out)
                self._assert_clean_down(setup.compose_cmd(d, project))
            finally:
                base = setup.compose_cmd(d, project)
                if (d / "compose.yaml").exists():
                    subprocess.run(base + ["down", "-v"], capture_output=True)

    def test_advanced_settings_and_unrelated_docker_error_no_port_prompt(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "compose.yaml").write_text("old-compose", encoding="utf-8")
            (d / ".env").write_text("MTEVIL_PORT=24443\n", encoding="utf-8")
            (d / "config.json").write_text('{"sni":"example.com","cover":"example.com:443"}\n', encoding="utf-8")

            def fake_run(argv, **_kwargs):
                cmd = " ".join(argv)
                if "up -d" in cmd:
                    return subprocess.CompletedProcess(
                        argv,
                        1,
                        stdout="",
                        stderr="permission denied while trying to connect to the docker API at unix:///var/run/docker.sock",
                    )
                if "link" in cmd:
                    return subprocess.CompletedProcess(argv, 0, stdout="https://t.me/proxy?server=127.0.0.1&port=25443&secret=ee00\n", stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            # Existing config confirm y -> mode 2 (advanced) -> role 1 (direct) -> host 127.0.0.1 ->
            # port 25443 -> bind 127.0.0.1 -> network-host n -> sni example.com -> cover example.com:443 -> apply y
            stdin_data = "y\n2\n1\n127.0.0.1\n25443\n127.0.0.1\nn\nexample.com\nexample.com:443\ny\n"
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d), "--project", "mtevil-err-test", "--image", "mtevil:test", "--no-build"]),
                mock.patch.object(sys, "stdin", io.StringIO(stdin_data)),
                mock.patch.object(sys, "stdout", out_buf),
                mock.patch.object(sys, "stderr", err_buf),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "is_port_available", return_value=True),
                mock.patch.object(setup, "deployment_owns_port", return_value=False),
                mock.patch.object(setup, "volume_file_exists", return_value=True),
                mock.patch.object(setup, "check_cover_from_container", return_value=(True, "")),
                mock.patch.object(setup, "run", side_effect=fake_run),
            ):
                rc = setup.main()
            out = out_buf.getvalue()
            err = err_buf.getvalue()
            self.assertEqual(rc, 1)
            self.assertIn("IP привязки:       127.0.0.1", out)
            self.assertNotIn("Выбрать другой порт", out)
            self.assertIn("docker.sock", err)
            self.assertIn("Прежние файлы конфигурации восстановлены.", err)
            self.assertEqual((d / "compose.yaml").read_text(encoding="utf-8"), "old-compose")

    def test_detect_local_global_ipv4_and_cyrillic_yes(self):
        class FakeSock:
            def __init__(self, ip: str):
                self._ip = ip
            def connect(self, _addr):
                pass
            def getsockname(self):
                return (self._ip, 12345)
            def close(self):
                pass

        for priv in ("192.168.1.10", "10.203.0.9", "100.64.0.1"):
            with mock.patch.object(setup.socket, "socket", return_value=FakeSock(priv)):
                self.assertIsNone(setup.detect_local_global_ipv4())

        with mock.patch.object(setup.socket, "socket", return_value=FakeSock("1.1.1.1")):
            self.assertEqual(setup.detect_local_global_ipv4(), "1.1.1.1")

        with mock.patch.object(sys, "stdin", io.StringIO("у\n")), mock.patch.object(sys, "stdout", io.StringIO()):
            self.assertTrue(setup.ask_yes_no("Продолжить?", default=False))

        with mock.patch.object(sys, "stdin", io.StringIO("\n")), mock.patch.object(sys, "stdout", io.StringIO()):
            host, recs = setup.prompt_client_address("1.1.1.1")
            self.assertEqual(host, "1.1.1.1")
            self.assertIsNone(recs)

    def test_edge_failed_check_preserves_live_token_and_wait_healthy_timeout_has_abs_logs(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "compose.yaml").write_text("old-compose", encoding="utf-8")
            (d / ".env").write_text("MTEVIL_PORT=443\n", encoding="utf-8")
            (d / "config.json").write_text('{"role":"edge"}\n', encoding="utf-8")

            def fake_check_egress_fail(argv, **_kwargs):
                cmd = " ".join(argv)
                if "check-egress" in cmd:
                    return subprocess.CompletedProcess(argv, 1, stdout='[{"status":"fail"}]', stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            # Existing edge config auto-enters advanced mode:
            # confirm y -> role 2 (edge) -> host 203.0.113.10 -> port 443 -> bind default ->
            # network-host n -> sni default -> cover default -> upstream 10.203.0.9:29443 ->
            # backup n -> strategy 1 -> apply y -> reuse token n -> enter new token -> abort after check-egress fail n
            stdin_data = (
                "y\n2\n203.0.113.10\n443\n\nn\n\n\n10.203.0.9:29443\nn\n1\ny\nn\n"
                + ("a" * 32)
                + "\nn\n"
            )
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d), "--project", "mtevil-edge-tok", "--image", "mtevil:test", "--no-build"]),
                mock.patch.object(sys, "stdin", io.StringIO(stdin_data)),
                mock.patch.object(sys, "stdout", out_buf),
                mock.patch.object(sys, "stderr", err_buf),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "is_port_available", return_value=True),
                mock.patch.object(setup, "deployment_owns_port", return_value=False),
                mock.patch.object(setup, "volume_file_exists", return_value=True),
                mock.patch.object(setup, "read_volume_secret", return_value="0" * 32),
                mock.patch.object(setup, "check_cover_from_container", return_value=(True, "")),
                mock.patch.object(setup, "write_volume_secret_stdin") as mock_write_tok,
                mock.patch.object(setup, "run", side_effect=fake_check_egress_fail),
            ):
                rc = setup.main()
            self.assertEqual(rc, 1)
            for call in mock_write_tok.call_args_list:
                self.assertNotEqual(call.args[1], "/var/lib/mtevil/egress-token")

        with tempfile.TemporaryDirectory() as td2:
            d2 = Path(td2)
            out2 = io.StringIO()
            err2 = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d2), "--project", "mtevil-hc-test", "--image", "mtevil:test", "--no-build"]),
                mock.patch.object(sys, "stdin", io.StringIO("1\ny\n")),
                mock.patch.object(sys, "stdout", out2),
                mock.patch.object(sys, "stderr", err2),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "detect_local_global_ipv4", return_value="203.0.113.10"),
                mock.patch.object(setup, "is_port_available", return_value=True),
                mock.patch.object(setup, "deployment_owns_port", return_value=False),
                mock.patch.object(setup, "volume_file_exists", return_value=True),
                mock.patch.object(setup, "check_cover_from_container", return_value=(True, "")),
                mock.patch.object(setup, "wait_healthy", side_effect=TimeoutError("timeout")),
                mock.patch.object(setup, "run", return_value=subprocess.CompletedProcess([], 0, stdout="", stderr="")),
            ):
                rc2 = setup.main()
            self.assertEqual(rc2, 1)
            err_text = err2.getvalue()
            self.assertIn("healthy", err_text)
            self.assertIn(f'"{(d2 / ".env").resolve()}"', err_text)
            self.assertIn(f'"{(d2 / "compose.yaml").resolve()}"', err_text)

    def test_token_rollback_after_check_egress_passes_and_up_or_health_fails(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "compose.yaml").write_text("working-compose", encoding="utf-8")
            (d / ".env").write_text("MTEVIL_PORT=443\n", encoding="utf-8")
            (d / "config.json").write_text('{"role":"edge","egress_upstreams":["10.203.0.9:29443"]}\n', encoding="utf-8")

            old_tok = "1" * 32
            new_tok = "2" * 32
            volume_store = {
                "/var/lib/mtevil/proxy-secret": "0" * 32,
                "/var/lib/mtevil/users.json": "{}",
                "/var/lib/mtevil/egress-token": old_tok,
            }

            def fake_vol_exists(_base, path):
                return path in volume_store

            def fake_read_secret(_base, path):
                return volume_store[path]

            def fake_write_secret(_base, path, val):
                volume_store[path] = val

            def fake_run_ok(argv, **_kwargs):
                cmd = " ".join(argv)
                if "check-egress" in cmd:
                    return subprocess.CompletedProcess(argv, 0, stdout='[{"status":"ok"}]', stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            stdin_data = f"y\n2\n203.0.113.10\n443\n\nn\n\n\n10.203.0.9:29443\nn\n1\ny\nn\n{new_tok}\n"
            with (
                mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d), "--project", "mtevil-edge-rb", "--image", "mtevil:test", "--no-build"]),
                mock.patch.object(sys, "stdin", io.StringIO(stdin_data)),
                mock.patch.object(sys, "stdout", io.StringIO()),
                mock.patch.object(sys, "stderr", io.StringIO()),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "is_port_available", return_value=True),
                mock.patch.object(setup, "deployment_owns_port", return_value=False),
                mock.patch.object(setup, "volume_file_exists", side_effect=fake_vol_exists),
                mock.patch.object(setup, "read_volume_secret", side_effect=fake_read_secret),
                mock.patch.object(setup, "write_volume_secret_stdin", side_effect=fake_write_secret),
                mock.patch.object(setup, "check_cover_from_container", return_value=(True, "")),
                mock.patch.object(setup, "wait_healthy", side_effect=TimeoutError("unhealthy")),
                mock.patch.object(setup, "run", side_effect=fake_run_ok),
            ):
                rc = setup.main()
            self.assertEqual(rc, 1)
            # Verify both config files AND the live token in state volume rolled back to old_tok!
            self.assertEqual(volume_store["/var/lib/mtevil/egress-token"], old_tok)
            self.assertEqual((d / "compose.yaml").read_text(encoding="utf-8"), "working-compose")

    def test_real_container_token_rotation_rollback_reconnects_edge_to_egress(self):
        image = self._local_image()
        if image is None:
            self.skipTest("no local mtevil image available")

        eg1_port = self._free_port()
        eg2_port = self._free_port()
        edge_port = self._free_port()
        old_tok = "11111111111111111111111111111111"
        new_tok = "22222222222222222222222222222222"
        dc_eg1 = _MockTelegramDcServer()
        dc_eg2 = _MockTelegramDcServer()

        with (
            tempfile.TemporaryDirectory() as td_eg1,
            tempfile.TemporaryDirectory() as td_eg2,
            tempfile.TemporaryDirectory() as td_edge,
        ):
            d_eg1 = Path(td_eg1)
            d_eg2 = Path(td_eg2)
            d_edge = Path(td_edge)
            ns = self._namespace()
            p_eg1 = f"mtevil-eg1-{ns}-{eg1_port}"
            p_eg2 = f"mtevil-eg2-{ns}-{eg2_port}"
            p_edge = f"mtevil-edge-{ns}-{edge_port}"
            try:
                # 1. Start real Egress 1 with old_tok and point its DCs to distinguishable mock DC 1.
                stdin_eg1 = f"3\n127.0.0.1\n{eg1_port}\ny\nn\n{old_tok}\n"
                with (
                    mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d_eg1), "--project", p_eg1, "--image", image, "--no-build", "--network-host"]),
                    mock.patch.object(sys, "stdin", io.StringIO(stdin_eg1)),
                    mock.patch.object(sys, "stdout", io.StringIO()),
                    mock.patch.object(sys, "stderr", io.StringIO()),
                ):
                    self.assertEqual(setup.main(), 0)
                eg1_cfg = setup.json.loads((d_eg1 / "config.json").read_text(encoding="utf-8"))
                eg1_cfg["dc"] = [f"{i}=127.0.0.1:{dc_eg1.port}" for i in range(1, 6)]
                (d_eg1 / "config.json").write_text(setup.json.dumps(eg1_cfg, indent=2) + "\n", encoding="utf-8")
                eg1_base = setup.compose_cmd(d_eg1, p_eg1)
                setup.run(eg1_base + ["up", "-d", "--force-recreate", setup.compose_service(eg1_base)])
                setup.wait_healthy(eg1_base)

                # 2. Start real Egress 2 with new_tok and point its DCs to distinguishable mock DC 2.
                stdin_eg2 = f"3\n127.0.0.1\n{eg2_port}\ny\nn\n{new_tok}\n"
                with (
                    mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d_eg2), "--project", p_eg2, "--image", image, "--no-build", "--network-host"]),
                    mock.patch.object(sys, "stdin", io.StringIO(stdin_eg2)),
                    mock.patch.object(sys, "stdout", io.StringIO()),
                    mock.patch.object(sys, "stderr", io.StringIO()),
                ):
                    self.assertEqual(setup.main(), 0)
                eg2_cfg = setup.json.loads((d_eg2 / "config.json").read_text(encoding="utf-8"))
                eg2_cfg["dc"] = [f"{i}=127.0.0.1:{dc_eg2.port}" for i in range(1, 6)]
                (d_eg2 / "config.json").write_text(setup.json.dumps(eg2_cfg, indent=2) + "\n", encoding="utf-8")
                eg2_base = setup.compose_cmd(d_eg2, p_eg2)
                setup.run(eg2_base + ["up", "-d", "--force-recreate", setup.compose_service(eg2_base)])
                setup.wait_healthy(eg2_base)

                # 3. Start real Edge connected to Egress 1 with old_tok (background probes remain enabled).
                stdin_edge1 = f"2\n127.0.0.1\n{edge_port}\n\n\n\n127.0.0.1:{eg1_port}\nn\n1\ny\n{old_tok}\n"
                with (
                    mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d_edge), "--project", p_edge, "--image", image, "--no-build", "--network-host"]),
                    mock.patch.object(sys, "stdin", io.StringIO(stdin_edge1)),
                    mock.patch.object(sys, "stdout", io.StringIO()),
                    mock.patch.object(sys, "stderr", io.StringIO()),
                ):
                    self.assertEqual(setup.main(), 0)

                edge_base = setup.compose_cmd(d_edge, p_edge)
                self.assertEqual(setup.read_volume_secret(edge_base, "/var/lib/mtevil/egress-token"), old_tok)

                # 4. Reconfigure Edge to rotate to Egress 2 + new_tok:
                #    check-egress passes against real Egress 2, new_tok is written to real Docker volume,
                #    up -d --force-recreate runs (loading new_tok), and then wait_healthy raises TimeoutError
                #    on that 1st wait_healthy call -> setup.py's rollback restores old_tok + config and
                #    recreates the original Edge container itself (calling real wait_healthy on the 2nd call)!
                orig_wait_healthy = setup.wait_healthy
                wait_calls = 0

                def fail_first_wait_healthy(base, timeout_s=45):
                    nonlocal wait_calls
                    wait_calls += 1
                    if wait_calls == 1:
                        raise TimeoutError("simulated health timeout on rotated container")
                    return orig_wait_healthy(base, timeout_s)

                stdin_edge2 = f"y\n2\n127.0.0.1\n{edge_port}\n\n\n\n127.0.0.1:{eg2_port}\nn\n1\ny\nn\n{new_tok}\n"
                with (
                    mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d_edge), "--project", p_edge, "--image", image, "--no-build", "--network-host"]),
                    mock.patch.object(sys, "stdin", io.StringIO(stdin_edge2)),
                    mock.patch.object(sys, "stdout", io.StringIO()),
                    mock.patch.object(sys, "stderr", io.StringIO()),
                    mock.patch.object(setup, "wait_healthy", side_effect=fail_first_wait_healthy),
                ):
                    self.assertEqual(setup.main(), 1)
                self.assertEqual(wait_calls, 2)

                # 5. Without restarting Edge in the test, send a real end-to-end client request
                #    (FakeTLS + obfuscated2 + MTProto req_pq_multi) through Edge's listening port
                #    and verify the client-specific payload reached Egress 1's DC and NOT Egress 2's DC!
                self.assertEqual(setup.read_volume_secret(edge_base, "/var/lib/mtevil/egress-token"), old_tok)
                with dc_eg1._lock:
                    dc_eg1.client_nonces.clear()
                with dc_eg2._lock:
                    dc_eg2.client_nonces.clear()

                probe_proc = setup.run(
                    edge_base
                    + [
                        "exec",
                        "-T",
                        setup.compose_service(edge_base),
                        "/usr/local/bin/mtevil",
                        "probe-telegram",
                        "--config",
                        "/etc/mtevil/config.json",
                        "--address",
                        f"127.0.0.1:{edge_port}",
                        "--dc",
                        "2",
                    ],
                    check=False,
                )
                self.assertEqual(probe_proc.returncode, 0, probe_proc.stdout + probe_proc.stderr)

                with dc_eg1._lock:
                    eg1_nonces = list(dc_eg1.client_nonces)
                with dc_eg2._lock:
                    eg2_nonces = list(dc_eg2.client_nonces)
                self.assertEqual(
                    len(eg1_nonces),
                    1,
                    f"Expected client req_pq_multi payload to traverse Egress 1 (got eg1={len(eg1_nonces)}, eg2={len(eg2_nonces)})",
                )
                self.assertEqual(
                    len(eg2_nonces),
                    0,
                    f"Client req_pq_multi payload must NOT traverse Egress 2 after rollback (got eg2={len(eg2_nonces)})",
                )
            finally:
                dc_eg1.close()
                dc_eg2.close()
                for d_path, proj in ((d_edge, p_edge), (d_eg2, p_eg2), (d_eg1, p_eg1)):
                    if (d_path / "compose.yaml").exists():
                        subprocess.run(setup.compose_cmd(d_path, proj) + ["down", "-v"], capture_output=True)

    def test_version_selection_and_commit_tag_allocation(self):
        def rel(tag: str, *, draft: bool = False, assets=("install.sh", "setup.py")):
            return {
                "tag_name": tag,
                "draft": draft,
                "assets": [
                    {"name": name, "state": "uploaded", "browser_download_url": f"https://example.invalid/{tag}/{name}"}
                    for name in assets
                ],
            }

        releases = [
            rel("v0.1.0-alpha.5"),
            rel("v0.1.0-alpha.9"),
            rel("v0.1.0-alpha.10"),
            rel("v0.1.0-alpha.11", draft=True),
            rel("v0.1.0-alpha.12", assets=("install.sh",)),
        ]
        # Prerelease-only repository: default (stable channel) must fail with clear guidance.
        with self.assertRaises(ValueError) as pre_err:
            setup.select_latest_release(releases)
        self.assertIn("MTEVIL_CHANNEL=prerelease", str(pre_err.exception))
        self.assertIn("MTEVIL_VERSION=v0.1.0-alpha.10", str(pre_err.exception))

        # Explicit prerelease opt-in selects the newest valid prerelease.
        self.assertEqual(setup.select_latest_release(releases, allow_prerelease=True), "v0.1.0-alpha.10")

        releases_with_beta = releases + [rel("v0.1.0-beta.1")]
        self.assertEqual(setup.select_latest_release(releases_with_beta, allow_prerelease=True), "v0.1.0-beta.1")

        # Newer prerelease alongside older stable release (even if GitHub marks prerelease=False for Latest):
        # default stable channel must pick the stable tag, while prerelease opt-in picks the newer RC.
        mixed_releases = releases_with_beta + [
            rel("v0.1.0"),
            dict(rel("v0.2.0-rc.1"), prerelease=False),
        ]
        self.assertEqual(setup.select_latest_release(mixed_releases), "v0.1.0")
        self.assertEqual(setup.select_latest_release(mixed_releases, allow_prerelease=True), "v0.2.0-rc.1")

        with self.assertRaises(ValueError):
            setup.select_latest_release([])
        with self.assertRaises(ValueError):
            setup.select_latest_release([rel("v0.1.0-alpha.6", draft=True)], allow_prerelease=True)

        # Rerun for an already tagged commit SHA must reuse its tag without incrementing.
        tag, is_new = setup.resolve_commit_release_tag(
            ["v0.1.0-alpha.6"],
            ["v0.1.0-alpha.4", "v0.1.0-alpha.5", "v0.1.0-alpha.6"],
        )
        self.assertEqual((tag, is_new), ("v0.1.0-alpha.6", False))

        # Deliberate beta tag on the commit is reused without creating a duplicate alpha tag.
        tag_b, is_new_b = setup.resolve_commit_release_tag(
            ["v0.1.0-beta.1"],
            ["v0.1.0-alpha.5", "v0.1.0-alpha.6", "v0.1.0-beta.1"],
        )
        self.assertEqual((tag_b, is_new_b), ("v0.1.0-beta.1", False))

        # New untagged commit after alpha.5 allocates v0.1.0-alpha.6.
        tag_next, is_new_next = setup.resolve_commit_release_tag(
            [],
            ["v0.1.0-alpha.2", "v0.1.0-alpha.3", "v0.1.0-alpha.4", "v0.1.0-alpha.5"],
        )
        self.assertEqual((tag_next, is_new_next), ("v0.1.0-alpha.6", True))

    def test_pinned_install_sh_ignores_midway_newer_release(self):
        # Verify that a release-pinned copy of install.sh (MTEVIL_PINNED_VERSION="v0.1.0-alpha.6")
        # keeps v0.1.0-alpha.6 for setup.py and image even if v0.1.0-alpha.7 is published before setup.py downloads.
        install_text = (Path(__file__).resolve().parent / "install.sh").read_text(encoding="utf-8")
        self.assertIn('MTEVIL_PINNED_VERSION="__AUTO__"', install_text)
        pinned_alpha6 = install_text.replace(
            'MTEVIL_PINNED_VERSION="__AUTO__"',
            'MTEVIL_PINNED_VERSION="v0.1.0-alpha.6"',
            1,
        )
        self.assertIn('MTEVIL_PINNED_VERSION="v0.1.0-alpha.6"', pinned_alpha6)

        import http.server
        import threading

        requested_paths: list[str] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                requested_paths.append(self.path)
                if self.path == "/releases":
                    # Midway through installation, the API already advertises alpha.7 as latest!
                    body = setup.json.dumps([
                        {
                            "tag_name": "v0.1.0-alpha.6",
                            "draft": False,
                            "assets": [
                                {"name": "install.sh", "state": "uploaded", "browser_download_url": "http://127.0.0.1/a6/install.sh"},
                                {"name": "setup.py", "state": "uploaded", "browser_download_url": "http://127.0.0.1/a6/setup.py"},
                            ],
                        },
                        {
                            "tag_name": "v0.1.0-alpha.7",
                            "draft": False,
                            "assets": [
                                {"name": "install.sh", "state": "uploaded", "browser_download_url": "http://127.0.0.1/a7/install.sh"},
                                {"name": "setup.py", "state": "uploaded", "browser_download_url": "http://127.0.0.1/a7/setup.py"},
                            ],
                        },
                    ]).encode("utf-8")
                elif self.path == "/download/v0.1.0-alpha.6/setup.py":
                    body = b"import sys\nprint('SETUP_ARGS:', ' '.join(sys.argv[1:]))\n"
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_port
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                pinned_path = d / "install.alpha6.sh"
                pinned_path.write_text(pinned_alpha6, encoding="utf-8", newline="\n")
                fake_bin = d / "bin"
                fake_bin.mkdir()
                pulled_file = d / "pulled.txt"
                fake_docker = fake_bin / "docker"
                fake_docker.write_text(
                    "#!/usr/bin/env bash\n"
                    'if [ "$1" = "pull" ]; then echo "${@: -1}" > "' + str(pulled_file).replace("\\", "/") + '"; exit 0; fi\n'
                    "exit 0\n",
                    encoding="utf-8",
                    newline="\n",
                )
                try:
                    setup.os.chmod(fake_docker, 0o755)
                except OSError:
                    pass
                bash_bin = "/bin/bash" if Path("/bin/bash").is_file() else None
                if bash_bin is not None:
                    env = dict(setup.os.environ)
                    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
                    env["MTEVIL_DIR"] = str(d / "install_dir")
                    env["MTEVIL_RELEASES_API_URL"] = f"http://127.0.0.1:{port}/releases"
                    env["MTEVIL_RELEASE_BASE_URL"] = f"http://127.0.0.1:{port}/download"
                    proc = subprocess.run([bash_bin, str(pinned_path)], env=env, capture_output=True, text=True)
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertIn("/download/v0.1.0-alpha.6/setup.py", requested_paths)
                    self.assertNotIn("/releases", requested_paths)
                    self.assertEqual(pulled_file.read_text(encoding="utf-8").strip(), "ghcr.io/rsnest/mtevil:v0.1.0-alpha.6")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_traffic_snapshot_rendering_and_unavailable_metrics(self):
        # 1. When runtime stats are unavailable, all metrics render as "нет данных".
        out_none = setup.render_traffic_snapshot("edge", None, None)
        self.assertIn("клиент -> edge", out_none)
        self.assertIn("edge -> egress", out_none)
        self.assertIn("нет данных", out_none)
        self.assertNotIn("%", out_none)

        # 2. On edge, distinguish client -> edge from edge -> egress and never show retransmissions as packet-loss %.
        sample_stats = {
            "role": "edge",
            "started_unix_ms": 1700000000000,
            "ts_unix_ms": 1700000065000,
            "uptime_ms": 65000,
            "active_sessions": 3,
            "completed_sessions": 12,
            "failed_sessions": 2,
            "downstream_rx_bytes": 2048,
            "downstream_tx_bytes": 4096,
            "upstream_tx_bytes": 1536,
            "upstream_rx_bytes": 3584,
            "downstream_retrans_segs": 4,
            "upstream_retrans_segs": 1,
            "retrans_supported": True,
        }
        out_edge = setup.render_traffic_snapshot("edge", sample_stats, None)
        self.assertIn("только сокеты процесса mtevil", out_edge)
        self.assertIn("клиент -> edge", out_edge)
        self.assertIn("edge -> клиент", out_edge)
        self.assertIn("edge -> egress", out_edge)
        self.assertIn("egress -> edge", out_edge)
        self.assertIn("Активные сессии:   3", out_edge)
        self.assertIn("14 (успешно: 12, с ошибкой: 2)", out_edge)
        self.assertIn("4 сегм.", out_edge)
        self.assertIn("1 сегм.", out_edge)
        self.assertNotIn("%", out_edge)

        # 3. When retrans_supported is False, retransmissions show "нет данных".
        sample_no_retrans = dict(sample_stats, retrans_supported=False, downstream_retrans_segs=None, upstream_retrans_segs=None)
        out_no_ret = setup.render_traffic_snapshot("direct", sample_no_retrans, None)
        self.assertIn("Ретрансмиссии TCP (прокси -> клиент): нет данных", out_no_ret)
        self.assertIn("Ретрансмиссии TCP (прокси -> Telegram DC): нет данных", out_no_ret)

    def test_mtevilctl_status_update_rollback_and_traffic_commands(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    image: ${MTEVIL_IMAGE}\n", encoding="utf-8")
            (d / ".env").write_text(
                "MTEVIL_PROJECT=mtevil-direct\n"
                "MTEVIL_IMAGE=ghcr.io/rsnest/mtevil:v0.1.0-alpha.5\n"
                "MTEVIL_BIND=0.0.0.0\n"
                "MTEVIL_PORT=24443\n"
                "MTEVIL_PUBLIC_HOST=198.51.100.10\n",
                encoding="utf-8",
            )
            (d / "config.json").write_text(
                setup.json.dumps({"role": "direct", "listen": "0.0.0.0:24443", "sni": "example.com"}) + "\n",
                encoding="utf-8",
            )

            id5 = "sha256:" + "aaaa5555" * 8
            id6 = "sha256:" + "bbbb6666" * 8
            id7 = "sha256:" + "cccc7777" * 8
            current_img = {"version": "v0.1.0-alpha.5", "id": id5, "fail_healthy": False, "fail_e2e": False}
            pulled_images: list[str] = []
            tagged_images: list[tuple[str, str]] = []
            recreated_count = {"n": 0}
            probe_calls: list[str] = []

            def fake_run(argv, **kwargs):
                cmd = " ".join(argv)
                if "docker info" in cmd or "docker compose version" in cmd:
                    return subprocess.CompletedProcess(argv, 0, "ok", "")
                if "ps -q" in cmd:
                    return subprocess.CompletedProcess(argv, 0, "cid123\n", "")
                if argv[:2] == ["docker", "inspect"] and argv[2] == "cid123":
                    health = "starting" if current_img["fail_healthy"] else "healthy"
                    info = [{
                        "Image": current_img["id"],
                        "State": {
                            "Running": True,
                            "Status": "running",
                            "StartedAt": "2026-11-20T00:00:00Z",
                            "Health": {"Status": health},
                        },
                    }]
                    return subprocess.CompletedProcess(argv, 0, setup.json.dumps(info), "")
                if argv[:3] == ["docker", "image", "inspect"]:
                    target = argv[3]
                    if target in (current_img["id"], "ghcr.io/rsnest/mtevil:v0.1.0-alpha.5", "mtevil:rollback-mtevil-direct"):
                        ver = "v0.1.0-alpha.5" if "5555" in target or "alpha.5" in target or "rollback" in target else current_img["version"]
                        img_id = id5 if ver == "v0.1.0-alpha.5" else id6
                        info = [{
                            "Id": img_id,
                            "RepoDigests": [f"ghcr.io/rsnest/mtevil@{img_id}"],
                            "Config": {"Labels": {"org.opencontainers.image.version": ver}},
                        }]
                        return subprocess.CompletedProcess(argv, 0, setup.json.dumps(info), "")
                    if "alpha.6" in target or target == id6:
                        info = [{
                            "Id": id6,
                            "RepoDigests": [f"ghcr.io/rsnest/mtevil@{id6}"],
                            "Config": {"Labels": {"org.opencontainers.image.version": "v0.1.0-alpha.6"}},
                        }]
                        return subprocess.CompletedProcess(argv, 0, setup.json.dumps(info), "")
                    if "alpha.7" in target:
                        info = [{
                            "Id": id7,
                            "RepoDigests": [f"ghcr.io/rsnest/mtevil@{id7}"],
                            "Config": {"Labels": {"org.opencontainers.image.version": "v0.1.0-alpha.7"}},
                        }]
                        return subprocess.CompletedProcess(argv, 0, setup.json.dumps(info), "")
                    return subprocess.CompletedProcess(argv, 1, "", "not found")
                if argv[:2] == ["docker", "pull"]:
                    pulled_images.append(argv[2])
                    return subprocess.CompletedProcess(argv, 0, "pulled", "")
                if argv[:3] == ["docker", "image", "tag"]:
                    tagged_images.append((argv[3], argv[4]))
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if "--check-config" in cmd:
                    return subprocess.CompletedProcess(argv, 0, "configuration valid\n", "")
                if "up -d" in cmd:
                    recreated_count["n"] += 1
                    env_txt = (d / ".env").read_text(encoding="utf-8")
                    if "alpha.6" in env_txt:
                        current_img["version"] = "v0.1.0-alpha.6"
                        current_img["id"] = id6
                    elif "alpha.7" in env_txt:
                        current_img["version"] = "v0.1.0-alpha.7"
                        current_img["id"] = id7
                        current_img["fail_healthy"] = True
                    elif "rollback" in env_txt or "alpha.5" in env_txt:
                        current_img["version"] = "v0.1.0-alpha.5"
                        current_img["id"] = id5
                        current_img["fail_healthy"] = False
                        current_img["fail_e2e"] = False
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if "probe-telegram" in cmd:
                    probe_calls.append(current_img["version"])
                    if current_img["fail_e2e"]:
                        return subprocess.CompletedProcess(argv, 1, "", "probe_telegram_timeout")
                    return subprocess.CompletedProcess(argv, 0, '{"status":"ok","dc":2,"rtt_ms":42}\n', "")
                if "/var/lib/mtevil/runtime-stats.json" in cmd:
                    stats_json = setup.json.dumps({
                        "role": "direct",
                        "started_unix_ms": 1700000000000,
                        "ts_unix_ms": 1700000030000,
                        "uptime_ms": 30000,
                        "active_sessions": 2,
                        "completed_sessions": 5,
                        "failed_sessions": 0,
                        "downstream_rx_bytes": 10240,
                        "downstream_tx_bytes": 20480,
                        "upstream_tx_bytes": 9800,
                        "upstream_rx_bytes": 19900,
                        "downstream_retrans_segs": 0,
                        "upstream_retrans_segs": 0,
                        "retrans_supported": True,
                    })
                    return subprocess.CompletedProcess(argv, 0, stats_json, "")
                return subprocess.CompletedProcess(argv, 0, "", "")

            fake_releases = [
                {
                    "tag_name": "v0.1.0-alpha.6",
                    "draft": False,
                    "assets": [
                        {"name": "install.sh", "state": "uploaded", "browser_download_url": "https://example.invalid/install.sh"},
                        {"name": "setup.py", "state": "uploaded", "browser_download_url": "https://example.invalid/setup.py"},
                    ],
                }
            ]

            with (
                mock.patch.object(setup, "run", side_effect=fake_run),
                mock.patch.object(setup, "fetch_json_url", return_value=fake_releases),
                mock.patch.dict(setup.os.environ, {"MTEVIL_SKIP_ASSET_DOWNLOAD": "1"}),
            ):
                # 0. Default stable channel refuses prerelease-only feed with clear opt-in hint.
                err_stable = io.StringIO()
                with contextlib.redirect_stderr(err_stable):
                    rc_stable = setup.main(["update", "--dir", str(d)])
                self.assertEqual(rc_stable, 1)
                self.assertIn("MTEVIL_CHANNEL=prerelease", err_stable.getvalue())
                self.assertIn("v0.1.0-alpha.6", err_stable.getvalue())

                # 1. Update with --prerelease from alpha.5 -> alpha.6 succeeds and saves alpha.5 rollback snapshot.
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = setup.main(["update", "--prerelease", "--dir", str(d)])
                self.assertEqual(rc, 0)
                self.assertIn("v0.1.0-alpha.5 -> v0.1.0-alpha.6", buf.getvalue())
                self.assertTrue((d / "rollback.json").is_file())
                rb_meta = setup.json.loads((d / "rollback.json").read_text(encoding="utf-8"))
                self.assertEqual(rb_meta["version"], "v0.1.0-alpha.5")
                self.assertEqual(recreated_count["n"], 1)

                # 2. Running update again when already on alpha.6 skips restart and preserves alpha.5 rollback!
                buf2 = io.StringIO()
                with contextlib.redirect_stdout(buf2):
                    rc2 = setup.main(["update", "--prerelease", "--dir", str(d)])
                self.assertEqual(rc2, 0)
                self.assertIn("Уже установлена актуальная версия v0.1.0-alpha.6", buf2.getvalue())
                self.assertEqual(recreated_count["n"], 1)
                rb_meta_after = setup.json.loads((d / "rollback.json").read_text(encoding="utf-8"))
                self.assertEqual(rb_meta_after["version"], "v0.1.0-alpha.5")

                # 3. Status shows running version v0.1.0-alpha.6, healthy, and rollback v0.1.0-alpha.5.
                buf_st = io.StringIO()
                with contextlib.redirect_stdout(buf_st):
                    rc_st = setup.main(["status", "--dir", str(d)])
                self.assertEqual(rc_st, 0)
                st_out = buf_st.getvalue()
                self.assertIn("v0.1.0-alpha.6", st_out)
                self.assertIn("healthy", st_out)
                self.assertIn("v0.1.0-alpha.5", st_out)

                # 4. Traffic and traf --live (2 iterations) show labeled metrics.
                buf_tr = io.StringIO()
                with contextlib.redirect_stdout(buf_tr):
                    rc_tr = setup.main(["traffic", "--dir", str(d)])
                self.assertEqual(rc_tr, 0)
                self.assertIn("Активные сессии:   2", buf_tr.getvalue())
                self.assertIn("клиент -> прокси", buf_tr.getvalue())

                buf_live = io.StringIO()
                with (
                    contextlib.redirect_stdout(buf_live),
                    mock.patch.object(setup.time, "sleep", return_value=None),
                ):
                    rc_live = setup.main(["traf", "--live", "--iterations", "2", "--dir", str(d)])
                self.assertEqual(rc_live, 0)
                self.assertIn("Динамика за последнюю секунду", buf_live.getvalue())

                # 5. Rollback restores v0.1.0-alpha.5 offline without calling fetch_json_url or docker pull.
                pulls_before = len(pulled_images)
                buf_rb = io.StringIO()
                with (
                    contextlib.redirect_stdout(buf_rb),
                    mock.patch.object(setup, "fetch_json_url", side_effect=AssertionError("rollback must be offline")),
                ):
                    rc_rb = setup.main(["rollback", "--dir", str(d)])
                self.assertEqual(rc_rb, 0)
                self.assertEqual(len(pulled_images), pulls_before)
                self.assertIn("Откат выполнен: работает версия v0.1.0-alpha.5", buf_rb.getvalue())
                self.assertEqual(current_img["version"], "v0.1.0-alpha.5")

                # 6. Failed update (alpha.7 fails wait_healthy) automatically rolls back to alpha.5!
                def fail_wait_healthy(_base, timeout_s=45, *, expected_image=None):
                    if current_img["fail_healthy"]:
                        raise TimeoutError("not healthy")

                buf_fail = io.StringIO()
                err_fail = io.StringIO()
                with (
                    contextlib.redirect_stdout(buf_fail),
                    contextlib.redirect_stderr(err_fail),
                    mock.patch.object(setup, "wait_healthy", side_effect=fail_wait_healthy),
                    mock.patch.object(setup.time, "sleep", return_value=None),
                ):
                    rc_fail = setup.main(["update", "--version", "v0.1.0-alpha.7", "--dir", str(d)])
                self.assertEqual(rc_fail, 1)
                self.assertIn("Автоматический возврат предыдущей рабочей версии", err_fail.getvalue())
                self.assertEqual(current_img["version"], "v0.1.0-alpha.5")

                # 7. Healthy container that fails end-to-end Telegram probe 3 times triggers rollback and verifies restored container via E2E probe!
                current_img["fail_healthy"] = False
                probe_calls.clear()

                def up_with_e2e_failure(argv, **kwargs):
                    res = fake_run(argv, **kwargs)
                    if "up -d" in " ".join(argv) and current_img["version"] == "v0.1.0-alpha.7":
                        current_img["fail_healthy"] = False
                        current_img["fail_e2e"] = True
                    return res

                buf_e2e = io.StringIO()
                err_e2e = io.StringIO()
                with (
                    contextlib.redirect_stdout(buf_e2e),
                    contextlib.redirect_stderr(err_e2e),
                    mock.patch.object(setup, "run", side_effect=up_with_e2e_failure),
                    mock.patch.object(setup.time, "sleep", return_value=None),
                ):
                    rc_e2e = setup.main(["update", "--version", "v0.1.0-alpha.7", "--dir", str(d)])
                self.assertEqual(rc_e2e, 1)
                self.assertIn("Сквозная проверка Telegram не прошла 3 раза подряд", err_e2e.getvalue())
                self.assertIn("Сквозная проверка Telegram после отката пройдена", buf_e2e.getvalue())
                self.assertEqual(current_img["version"], "v0.1.0-alpha.5")
                self.assertEqual(probe_calls, ["v0.1.0-alpha.7", "v0.1.0-alpha.7", "v0.1.0-alpha.7", "v0.1.0-alpha.5"])

    def test_update_reexec_passes_version_and_aborts_safely_on_launch_failure(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            orig_env = (
                "MTEVIL_PROJECT=mtevil-direct\n"
                "MTEVIL_IMAGE=ghcr.io/rsnest/mtevil:v0.1.0-alpha.9\n"
                "MTEVIL_BIND=0.0.0.0\n"
                "MTEVIL_PORT=24443\n"
            )
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    image: ${MTEVIL_IMAGE}\n", encoding="utf-8")
            (d / ".env").write_text(orig_env, encoding="utf-8")
            original_cfg = b'{"role":"direct","me":{"enabled":false},"proxy_protocol_allow_from":[]}'
            (d / "config.json").write_bytes(original_cfg)

            up_called = {"n": 0}
            exec_calls: list[tuple[str, list[str]]] = []

            def fake_run(argv, **kwargs):
                cmd = " ".join(argv)
                if "docker info" in cmd or "docker compose version" in cmd:
                    return subprocess.CompletedProcess(argv, 0, "ok", "")
                if "ps -q" in cmd:
                    return subprocess.CompletedProcess(argv, 0, "cid123\n", "")
                if argv[:2] == ["docker", "inspect"] and argv[2] == "cid123":
                    info = [{"Image": "sha256:" + "9" * 64, "State": {"Running": True, "Health": {"Status": "healthy"}}}]
                    return subprocess.CompletedProcess(argv, 0, setup.json.dumps(info), "")
                if argv[:3] == ["docker", "image", "inspect"]:
                    info = [{
                        "Id": "sha256:" + "9" * 64,
                        "RepoDigests": ["ghcr.io/rsnest/mtevil@sha256:" + "9" * 64],
                        "Config": {"Labels": {"org.opencontainers.image.version": "v0.1.0-alpha.9"}},
                    }]
                    return subprocess.CompletedProcess(argv, 0, setup.json.dumps(info), "")
                if "py_compile" in cmd:
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if "up -d" in cmd:
                    up_called["n"] += 1
                return subprocess.CompletedProcess(argv, 0, "", "")

            fake_releases = [
                {
                    "tag_name": "v0.1.0-alpha.11",
                    "draft": False,
                    "assets": [
                        {"name": "install.sh", "state": "uploaded", "browser_download_url": "https://example.invalid/install.sh"},
                        {"name": "setup.py", "state": "uploaded", "browser_download_url": "https://example.invalid/setup.py"},
                    ],
                }
            ]

            def fake_download(url, dest, mode=None, expected_sha256=None):
                dest.write_text("#!/usr/bin/env python3\nprint('new setup')\n", encoding="utf-8")

            def fake_execv_fail(executable, argv):
                exec_calls.append((executable, list(argv)))
                raise OSError("exec failed")

            err = io.StringIO()
            with (
                mock.patch.object(setup, "run", side_effect=fake_run),
                mock.patch.object(setup, "fetch_json_url", return_value=fake_releases),
                mock.patch.object(setup, "fetch_release_checksums", return_value={"setup.py": "a" * 64, "mtevilctl": "b" * 64}),
                mock.patch.object(setup, "download_url_atomic", side_effect=fake_download),
                mock.patch.object(setup.os, "execv", side_effect=fake_execv_fail),
                contextlib.redirect_stderr(err),
            ):
                rc = setup.main(["update", "--prerelease", "--dir", str(d)])

            # 1. Must abort with rc=1, pass --version v0.1.0-alpha.11 and --reexec,
            #    and leave .env and running container completely untouched!
            self.assertEqual(rc, 1)
            self.assertEqual(len(exec_calls), 1)
            _, passed_argv = exec_calls[0]
            self.assertIn("--version", passed_argv)
            self.assertIn("v0.1.0-alpha.11", passed_argv)
            self.assertIn("--reexec", passed_argv)
            self.assertEqual(up_called["n"], 0)
            self.assertEqual((d / ".env").read_text(encoding="utf-8"), orig_env)
            self.assertIn("Текущий контейнер не затронут", err.getvalue())
            self.assertEqual((d / "config.json").read_bytes(), original_cfg)

            before = (d / "setup.py").read_bytes()
            with (
                mock.patch.object(setup, "run", side_effect=fake_run),
                mock.patch.object(setup, "fetch_json_url", return_value=fake_releases),
                mock.patch.object(setup, "fetch_release_checksums", return_value={"setup.py": "a" * 64, "mtevilctl": "b" * 64}),
                mock.patch.object(setup, "download_url_atomic", side_effect=setup.ChecksumError("контрольная сумма не совпала")),
                mock.patch.object(setup.os, "execv", side_effect=AssertionError("must not execute unverified setup.py")),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(setup.main(["update", "--prerelease", "--dir", str(d)]), 1)
            self.assertEqual((d / "setup.py").read_bytes(), before)
            self.assertEqual((d / ".env").read_text(encoding="utf-8"), orig_env)
            self.assertEqual(up_called["n"], 0)

            # 2. If --reexec is already set, it must NOT call os.execv again (no loop).
            exec_calls.clear()
            with (
                mock.patch.object(setup, "run", side_effect=fake_run),
                mock.patch.object(setup, "download_url_atomic", side_effect=AssertionError("must not download again on --reexec")),
                mock.patch.object(setup.os, "execv", side_effect=AssertionError("must not execv again on --reexec")),
                mock.patch.object(setup, "verify_telegram_e2e", return_value=(True, "ok")),
                mock.patch.object(setup, "wait_healthy", return_value=None),
            ):
                rc2 = setup.main(["update", "--dir", str(d), "--version", "v0.1.0-alpha.11", "--reexec"])
            self.assertEqual(rc2, 0)
            self.assertEqual(up_called["n"], 1)

    def test_install_sh_release_channel_and_explicit_pin(self):
        bash_bin = "/bin/bash" if Path("/bin/bash").is_file() else None
        if bash_bin is None:
            self.skipTest("/bin/bash not available")

        install_text = (Path(__file__).resolve().parent / "install.sh").read_text(encoding="utf-8")

        import http.server
        import threading

        state = {"releases": []}

        def make_rel(tag: str) -> dict:
            return {
                "tag_name": tag,
                "draft": False,
                "prerelease": False,
                "assets": [
                    {"name": "install.sh", "state": "uploaded", "browser_download_url": f"http://127.0.0.1/{tag}/install.sh"},
                    {"name": "setup.py", "state": "uploaded", "browser_download_url": f"http://127.0.0.1/{tag}/setup.py"},
                ],
            }

        def release_assets(tag):
            return {
                "install.sh": install_text.replace(
                    'MTEVIL_PINNED_VERSION="__AUTO__"',
                    f'MTEVIL_PINNED_VERSION="{tag}"',
                    1,
                ).encode("utf-8"),
                "setup.py": f"import sys\nprint('SELECTED_TAG={tag}', 'ARGS=' + ' '.join(sys.argv[1:]))\n".encode("utf-8"),
                "mtevilctl": b"#!/bin/sh\n",
            }

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/releases":
                    body = setup.json.dumps(state["releases"]).encode("utf-8")
                else:
                    _, _, tag, name = self.path.split("/")
                    files = release_assets(tag)
                    if name == "SHA256SUMS":
                        if state.get("missing_manifest"):
                            self.send_error(404)
                            return
                        body = "".join(
                            f"{setup.hashlib.sha256(data).hexdigest()}  {asset}\n"
                            for asset, data in files.items()
                        ).encode("utf-8")
                    else:
                        body = files[name]
                        if state.get("tamper") == name:
                            body += b"tampered"
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_port
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                inst = d / "install.sh"
                inst.write_text(install_text, encoding="utf-8", newline="\n")
                fake_bin = d / "bin"
                fake_bin.mkdir()
                pulled_file = d / "pulled.txt"
                fake_docker = fake_bin / "docker"
                fake_docker.write_text(
                    "#!/usr/bin/env bash\n"
                    'if [ "$1" = "pull" ]; then echo "${@: -1}" > "' + str(pulled_file).replace("\\", "/") + '"; exit 0; fi\n'
                    "exit 0\n",
                    encoding="utf-8",
                    newline="\n",
                )
                setup.os.chmod(fake_docker, 0o755)

                base_env = dict(setup.os.environ)
                base_env["PATH"] = f"{fake_bin}:{base_env.get('PATH', '')}"
                base_env["MTEVIL_RELEASES_API_URL"] = f"http://127.0.0.1:{port}/releases"
                base_env["MTEVIL_RELEASE_BASE_URL"] = f"http://127.0.0.1:{port}/download"
                for k in ("MTEVIL_VERSION", "MTVEIL_VERSION", "MTEVIL_CHANNEL", "MTVEIL_CHANNEL"):
                    base_env.pop(k, None)

                # Case 1: Newer prerelease alongside older stable -> default picks stable, channel=prerelease picks RC.
                state["releases"] = [make_rel("v0.1.0"), make_rel("v0.2.0-rc.1")]
                env1 = dict(base_env, MTEVIL_DIR=str(d / "case1"))
                p1 = subprocess.run([bash_bin, str(inst)], env=env1, capture_output=True, text=True)
                self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)
                self.assertIn("SELECTED_TAG=v0.1.0", p1.stdout)
                self.assertEqual(pulled_file.read_text(encoding="utf-8").strip(), "ghcr.io/rsnest/mtevil:v0.1.0")

                env1b = dict(base_env, MTEVIL_DIR=str(d / "case1b"), MTEVIL_CHANNEL="prerelease")
                p1b = subprocess.run([bash_bin, str(inst)], env=env1b, capture_output=True, text=True)
                self.assertEqual(p1b.returncode, 0, p1b.stdout + p1b.stderr)
                self.assertIn("SELECTED_TAG=v0.2.0-rc.1", p1b.stdout)
                self.assertEqual(pulled_file.read_text(encoding="utf-8").strip(), "ghcr.io/rsnest/mtevil:v0.2.0-rc.1")

                # Reject a bad second asset before overwriting the installed helpers.
                installed = d / "case1b"
                before = (installed / "setup.py").read_bytes()
                state["tamper"] = "mtevilctl"
                p_bad = subprocess.run([bash_bin, str(inst)], env=env1b, capture_output=True, text=True)
                self.assertNotEqual(p_bad.returncode, 0)
                self.assertIn("контрольная сумма mtevilctl", p_bad.stderr)
                self.assertNotIn("SELECTED_TAG", p_bad.stdout)
                self.assertEqual((installed / "setup.py").read_bytes(), before)
                state.pop("tamper")

                state["missing_manifest"] = True
                p_missing = subprocess.run([bash_bin, str(inst)], env=env1b, capture_output=True, text=True)
                self.assertNotEqual(p_missing.returncode, 0)
                self.assertIn("HTTP Error 404", p_missing.stderr)
                self.assertNotIn("SELECTED_TAG", p_missing.stdout)
                state.pop("missing_manifest")

                # Case 2: Prerelease-only repository -> default fails clearly; --prerelease succeeds.
                state["releases"] = [make_rel("v0.1.0-alpha.11"), make_rel("v0.1.0-rc.1")]
                env2 = dict(base_env, MTEVIL_DIR=str(d / "case2"))
                p2 = subprocess.run([bash_bin, str(inst)], env=env2, capture_output=True, text=True)
                self.assertEqual(p2.returncode, 1)
                self.assertIn("MTEVIL_CHANNEL=prerelease", p2.stderr)
                self.assertIn("MTEVIL_VERSION=v0.1.0-rc.1", p2.stderr)

                env2b = dict(base_env, MTEVIL_DIR=str(d / "case2b"))
                p2b = subprocess.run([bash_bin, str(inst), "--prerelease"], env=env2b, capture_output=True, text=True)
                self.assertEqual(p2b.returncode, 0, p2b.stdout + p2b.stderr)
                self.assertIn("SELECTED_TAG=v0.1.0-rc.1", p2b.stdout)

                # Case 3: Explicit version pin works even on stable channel.
                env3 = dict(base_env, MTEVIL_DIR=str(d / "case3"), MTEVIL_VERSION="v0.1.0-alpha.11")
                p3 = subprocess.run([bash_bin, str(inst)], env=env3, capture_output=True, text=True)
                self.assertEqual(p3.returncode, 0, p3.stdout + p3.stderr)
                self.assertIn("SELECTED_TAG=v0.1.0-alpha.11", p3.stdout)
                self.assertEqual(pulled_file.read_text(encoding="utf-8").strip(), "ghcr.io/rsnest/mtevil:v0.1.0-alpha.11")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_certificate_probe_knows_when_webproxy_terminates_https_elsewhere(self):
        root = Path(__file__).parent
        ordinary = setup.render_compose(root, root, "direct")
        web = setup.render_compose(root, root, "edge", tproxy_sidecar={"include_build": False})
        self.assertNotIn("MTEVIL_PUBLIC_HTTPS_CHECK", ordinary)
        self.assertIn('MTEVIL_PUBLIC_HTTPS_CHECK: "1"', web.split("  tproxy:")[0])

    def test_simple_domain_instead_of_detected_ip(self):
        with (
            tempfile.TemporaryDirectory() as td,
            mock.patch("builtins.input", side_effect=["", "proxy.example.org", ""]),
            mock.patch.object(setup, "check_prerequisites"),
            mock.patch.object(setup, "detect_local_global_ipv4", return_value="203.0.113.10"),
            mock.patch.object(setup, "resolve_domain_records",
                              return_value={"cnames": [], "a": ["203.0.113.10"], "aaaa": []}),
            mock.patch.object(setup, "is_port_available", return_value=True),
            mock.patch.object(setup, "deployment_owns_port", return_value=False),
            mock.patch.object(setup, "ensure_generated_secret", return_value=True),
            mock.patch.object(setup, "volume_file_exists", return_value=True),
            mock.patch.object(setup, "check_cover_from_container", return_value=(True, "")),
            mock.patch.object(setup, "wait_healthy", return_value=None),
            mock.patch.object(setup, "run", return_value=subprocess.CompletedProcess([], 0, "", "")),
            mock.patch.object(setup, "check_public_port_reachable", return_value=("skipped", "")),
        ):
            setup.main(["--dir", td, "--image", "mtevil:v0.1.0", "--no-build"])
            self.assertIn("MTEVIL_PUBLIC_HOST=proxy.example.org", (Path(td) / ".env").read_text())

    def test_simple_fresh_install_two_prompts_and_output_contract(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            prompts_seen: list[str] = []
            answers = iter(["", ""])  # Prompt 1: Enter (Simple [1]), Prompt 2: Enter (Confirm [Y/a/n])

            def fake_input(prompt=""):
                prompts_seen.append(prompt)
                return next(answers)

            def fake_run(argv, **_kwargs):
                cmd = " ".join(argv)
                if "link" in cmd:
                    return subprocess.CompletedProcess(
                        argv,
                        0,
                        stdout="https://t.me/proxy?server=203.0.113.10&port=443&secret=ee11223344556677889900aabbccddeeff6578616d706c652e636f6d\n",
                        stderr="",
                    )
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d), "--project", "mtevil-simple-2p", "--image", "mtevil:v0.1.0", "--no-build"]),
                mock.patch("builtins.input", side_effect=fake_input),
                mock.patch.object(sys, "stdout", out_buf),
                mock.patch.object(sys, "stderr", err_buf),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "detect_local_global_ipv4", return_value="203.0.113.10"),
                mock.patch.object(setup, "is_port_available", return_value=True),
                mock.patch.object(setup, "deployment_owns_port", return_value=False),
                mock.patch.object(setup, "ensure_generated_secret", return_value=True),
                mock.patch.object(setup, "volume_file_exists", return_value=True),
                mock.patch.object(setup, "check_cover_from_container", return_value=(True, "")),
                mock.patch.object(setup, "wait_healthy", return_value=None),
                mock.patch.object(setup, "run", side_effect=fake_run),
            ):
                rc = setup.main()
            out = out_buf.getvalue()
            self.assertEqual(rc, 0, out + err_buf.getvalue())
            # Fresh simple install with detected IPv4 and free port 443 uses strictly 2 prompts!
            self.assertEqual(len(prompts_seen), 2, prompts_seen)
            self.assertNotIn("IP интерфейса", out)
            self.assertNotIn("Адрес HTTPS-cover (host:port)", out)
            self.assertNotIn("network-host", out)
            self.assertIn("203.0.113.10 (определён автоматически)", out)
            self.assertIn("443 (свободен)", out)
            self.assertIn("Docker healthcheck", out)
            self.assertIn("[1/4] Проверка конфигурации и HTTPS-cover", out)
            self.assertIn("[2/4] Запуск контейнера", out)
            self.assertIn("[3/4] Сквозная проверка связи с Telegram", out)
            self.assertIn("[4/4] Проверка порта на публичном адресе", out)
            self.assertIn("Проверено: прокси отвечает как Telegram", out)
            self.assertIn("Проверка порта пропущена (адрес не публичный)", out)
            self.assertIn(f"Каталог установки: {d.resolve()}", out)
            self.assertIn("Проверка статуса:", out)
            self.assertIn(
                "https://t.me/proxy?server=203.0.113.10&port=443&secret=ee11223344556677889900aabbccddeeff6578616d706c652e636f6d",
                out.splitlines(),
            )

    def test_public_port_check_states_and_nonfatal_telegram_probe_failure(self):
        # skipped: private/documentation and unresolved hosts never trigger a network connection.
        with mock.patch.object(setup.socket, "create_connection", side_effect=AssertionError("must not connect")):
            self.assertEqual(setup.check_public_port_reachable("10.0.0.5", 443)[0], "skipped")
            self.assertEqual(setup.check_public_port_reachable("203.0.113.10", 443)[0], "skipped")
        # ok / unreachable for a global address.
        class _Conn:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch.object(setup.socket, "create_connection", return_value=_Conn()):
            self.assertEqual(setup.check_public_port_reachable("1.1.1.1", 443), ("ok", ""))
        with mock.patch.object(setup.socket, "create_connection", side_effect=OSError("timed out")):
            st, detail = setup.check_public_port_reachable("1.1.1.1", 443)
            self.assertEqual(st, "unreachable")
            self.assertIn("timed out", detail)

        # Wizard: failed Telegram probe and unreachable public port are warnings, not install failures,
        # and the Telegram link is still printed.
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)

            def fake_run(argv, **_kwargs):
                if "link" in " ".join(argv):
                    return subprocess.CompletedProcess(argv, 0, stdout="https://t.me/proxy?server=1.1.1.1&port=443&secret=ee00\n", stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d), "--project", "mtevil-warn", "--image", "mtevil:v0.1.0", "--no-build"]),
                mock.patch.object(sys, "stdin", io.StringIO("1\ny\n")),
                mock.patch.object(sys, "stdout", out_buf),
                mock.patch.object(sys, "stderr", err_buf),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "detect_local_global_ipv4", return_value="1.1.1.1"),
                mock.patch.object(setup, "is_port_available", return_value=True),
                mock.patch.object(setup, "deployment_owns_port", return_value=False),
                mock.patch.object(setup, "ensure_generated_secret", return_value=True),
                mock.patch.object(setup, "volume_file_exists", return_value=True),
                mock.patch.object(setup, "check_cover_from_container", return_value=(True, "")),
                mock.patch.object(setup, "wait_healthy", return_value=None),
                mock.patch.object(setup, "verify_telegram_e2e", return_value=(False, "probe_telegram_timeout")),
                mock.patch.object(setup, "check_public_port_reachable", return_value=("unreachable", "timed out")),
                mock.patch.object(setup, "run", side_effect=fake_run),
            ):
                rc = setup.main()
            self.assertEqual(rc, 0, out_buf.getvalue() + err_buf.getvalue())
            self.assertIn("Не удалось получить ответ Telegram через прокси.", err_buf.getvalue())
            self.assertIn("probe_telegram_timeout", err_buf.getvalue())
            self.assertIn("Не удалось подключиться к 1.1.1.1:443 с самого сервера", out_buf.getvalue())
            self.assertIn("ufw allow 443/tcp", out_buf.getvalue())
            self.assertIn("https://t.me/proxy?server=1.1.1.1&port=443&secret=ee00", out_buf.getvalue().splitlines())

    def test_simple_missing_ip_occupied_port_invalid_input_switch_and_cancel(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # 1. Invalid mode choice -> 1 (simple) -> missing IPv4 -> enter 198.51.100.5 ->
            #    port 443 busy -> accept suggested 25443 -> invalid confirm 'zzz' -> cancel 'n'.
            stdin_cancel = "99\n1\n198.51.100.5\n25443\nzzz\nn\n"
            out_buf = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d), "--image", "mtevil:v0.1.0", "--no-build"]),
                mock.patch.object(sys, "stdin", io.StringIO(stdin_cancel)),
                mock.patch.object(sys, "stdout", out_buf),
                mock.patch.object(sys, "stderr", io.StringIO()),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "detect_local_global_ipv4", return_value=None),
                mock.patch.object(setup, "is_port_available", side_effect=lambda _ip, port: port != 443),
                mock.patch.object(setup, "deployment_owns_port", return_value=False),
            ):
                rc = setup.main()
            out = out_buf.getvalue()
            self.assertEqual(rc, 0)
            self.assertIn("Некорректный выбор: введите 1", out)
            self.assertIn("Не удалось автоматически определить публичный IPv4", out)
            self.assertIn("Порт 443 уже занят на этом сервере.", out)
            self.assertIn("Некорректный выбор: введите y", out)
            self.assertIn("Отменено без изменений.", out)
            self.assertFalse((d / "config.json").exists())

            # 2. Switch from Simple confirmation ('a') to Advanced, verify detected IP/port carried over, then cancel at final confirm.
            # Mode 1 -> Simple confirm 'a' -> Advanced role 1 -> accept host/port/bind -> net-host n -> accept sni/cover -> cancel n.
            stdin_switch = "1\na\n1\n\n\n\nn\n\n\nn\n"
            out_sw = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d), "--image", "mtevil:v0.1.0", "--no-build"]),
                mock.patch.object(sys, "stdin", io.StringIO(stdin_switch)),
                mock.patch.object(sys, "stdout", out_sw),
                mock.patch.object(sys, "stderr", io.StringIO()),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "detect_local_global_ipv4", return_value="203.0.113.20"),
                mock.patch.object(setup, "is_port_available", return_value=True),
                mock.patch.object(setup, "deployment_owns_port", return_value=False),
            ):
                rc_sw = setup.main()
            self.assertEqual(rc_sw, 0)
            self.assertIn("Шаг 1. Роль сервера", out_sw.getvalue())
            self.assertIn("203.0.113.20:443", out_sw.getvalue())
            self.assertFalse((d / "config.json").exists())

    def test_advanced_edge_egress_rerun_preservation_and_flag_conflicts(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # 1. Conflicting --mode simple with --role edge or --network-host fails explicitly.
            err1 = io.StringIO()
            with mock.patch.object(sys, "stderr", err1):
                rc1 = setup.main(["--dir", str(d), "--mode", "simple", "--role", "edge"])
            self.assertEqual(rc1, 1)
            self.assertIn("Конфликт параметров", err1.getvalue())

            err2 = io.StringIO()
            with mock.patch.object(sys, "stderr", err2):
                rc2 = setup.main(["--dir", str(d), "--mode", "simple", "--network-host"])
            self.assertEqual(rc2, 1)
            self.assertIn("Конфликт параметров", err2.getvalue())

            # 2. Existing installation with network_mode: host + custom SNI/cover/bind:
            #    declining reconfigure leaves everything intact; accepting in Simple mode preserves all existing settings!
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    network_mode: host\n", encoding="utf-8")
            (d / ".env").write_text(
                "MTEVIL_PROJECT=mtevil-keep\nMTEVIL_IMAGE=mtevil:v0.1.0\nMTEVIL_BIND=10.0.0.5\nMTEVIL_PORT=8443\nMTEVIL_PUBLIC_HOST=198.51.100.77\n",
                encoding="utf-8",
            )
            (d / "config.json").write_text(
                setup.json.dumps({"role": "direct", "sni": "cdn.example.org", "cover": "cdn.example.org:443"}) + "\n",
                encoding="utf-8",
            )
            with (
                mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d), "--image", "mtevil:v0.1.0", "--no-build"]),
                mock.patch.object(sys, "stdin", io.StringIO("n\n")),
                mock.patch.object(sys, "stdout", io.StringIO()),
                mock.patch.object(setup, "check_prerequisites"),
            ):
                self.assertEqual(setup.main(), 0)

            def fake_run_ok(argv, **_kwargs):
                if "link" in " ".join(argv):
                    return subprocess.CompletedProcess(argv, 0, stdout="https://t.me/proxy?server=198.51.100.77&port=8443&secret=ee00\n", stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            # Confirm reconfigure (y) -> mode 1 (simple) -> confirm (y): preserves host networking, bind, SNI, cover, port, public host!
            with (
                mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d), "--image", "mtevil:v0.1.0", "--no-build"]),
                mock.patch.object(sys, "stdin", io.StringIO("y\n1\ny\n")),
                mock.patch.object(sys, "stdout", io.StringIO()),
                mock.patch.object(sys, "stderr", io.StringIO()),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "is_port_available", return_value=True),
                mock.patch.object(setup, "deployment_owns_port", return_value=True),
                mock.patch.object(setup, "ensure_generated_secret", return_value=False),
                mock.patch.object(setup, "volume_file_exists", return_value=True),
                mock.patch.object(setup, "check_cover_from_container", return_value=(True, "")),
                mock.patch.object(setup, "wait_healthy", return_value=None),
                mock.patch.object(setup, "run", side_effect=fake_run_ok),
            ):
                self.assertEqual(setup.main(), 0)
            self.assertIn("network_mode: host", (d / "compose.yaml").read_text(encoding="utf-8"))
            new_cfg = setup.json.loads((d / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(new_cfg["sni"], "cdn.example.org")
            self.assertEqual(new_cfg["listen"], "10.0.0.5:8443")

            # 3. Legacy --role egress skips mode & role prompts and validates invalid inputs with retry.
            d_eg = Path(td) / "egress"
            # invalid IP 0.0.0.0 -> valid 10.203.0.5 -> port 29443 -> net-host n -> confirm n (cancel cleanly)
            stdin_eg = "0.0.0.0\n10.203.0.5\n29443\nn\nn\n"
            out_eg = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d_eg), "--role", "egress", "--image", "mtevil:v0.1.0", "--no-build"]),
                mock.patch.object(sys, "stdin", io.StringIO(stdin_eg)),
                mock.patch.object(sys, "stdout", out_eg),
                mock.patch.object(sys, "stderr", io.StringIO()),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "is_port_available", return_value=True),
                mock.patch.object(setup, "deployment_owns_port", return_value=False),
            ):
                self.assertEqual(setup.main(), 0)
            self.assertIn("Шаг 2. Сеть и адрес выхода", out_eg.getvalue())
            self.assertIn("10.203.0.5:29443", out_eg.getvalue())

    def test_banner_tty_no_color_dumb_ascii_and_install_sh_bootstrap_once(self):
        # Unit checks for banner formatting, NO_COLOR, TERM=dumb, ASCII fallback, and non-TTY silence.
        b_color = setup.render_banner("v0.1.0", color=True, unicode_ok=True)
        self.assertIn("\033[1;32m", b_color)
        self.assertIn("mtevil", b_color)
        self.assertIn("v0.1.0", b_color)

        b_ascii = setup.render_banner("v0.1.0", color=False, unicode_ok=False)
        self.assertNotIn("\x1b[", b_ascii)
        self.assertTrue(b_ascii.isascii())
        self.assertIn("mtevil v0.1.0", b_ascii)

        non_tty_buf = io.StringIO()
        with mock.patch.object(sys, "stdout", non_tty_buf), mock.patch.dict(setup.os.environ, {}, clear=False):
            setup.os.environ.pop("MTEVIL_BANNER_SHOWN", None)
            setup.print_wizard_banner("ghcr.io/rsnest/mtevil:v0.1.0")
        self.assertEqual(non_tty_buf.getvalue(), "")

        class FakeTTY(io.StringIO):
            def isatty(self):
                return True

        with mock.patch.object(sys, "stdout", FakeTTY()), mock.patch.dict(setup.os.environ, {"NO_COLOR": "1"}):
            self.assertFalse(setup.use_color())
        with mock.patch.object(sys, "stdout", FakeTTY()), mock.patch.dict(setup.os.environ, {"TERM": "dumb"}):
            setup.os.environ.pop("NO_COLOR", None)
            self.assertFalse(setup.use_color())

        # On Linux with /bin/bash and pty: verify banner prints ONCE across bootstrap -> pinned install.sh -> setup.py,
        # --mode simple is forwarded, NO_COLOR omits ANSI, and non-TTY omits banner.
        bash_bin = "/bin/bash" if Path("/bin/bash").is_file() else None
        if bash_bin is None:
            return

        import http.server
        import pty
        import select
        import threading

        install_text = (Path(__file__).resolve().parent / "install.sh").read_text(encoding="utf-8")

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/releases":
                    body = setup.json.dumps([{
                        "tag_name": "v0.1.0",
                        "draft": False,
                        "prerelease": False,
                        "assets": [
                            {"name": "install.sh", "state": "uploaded", "browser_download_url": "http://127.0.0.1/v0.1.0/install.sh"},
                            {"name": "setup.py", "state": "uploaded", "browser_download_url": "http://127.0.0.1/v0.1.0/setup.py"},
                        ],
                    }]).encode("utf-8")
                elif self.path == "/download/v0.1.0/install.sh":
                    body = install_text.replace(
                        'MTEVIL_PINNED_VERSION="__AUTO__"',
                        'MTEVIL_PINNED_VERSION="v0.1.0"',
                        1,
                    ).encode("utf-8")
                elif self.path == "/download/v0.1.0/setup.py":
                    body = (
                        "import os, sys\n"
                        "print('BANNER_SHOWN=' + os.environ.get('MTEVIL_BANNER_SHOWN', ''))\n"
                        "print('SETUP_ARGS=' + ' '.join(sys.argv[1:]))\n"
                    ).encode("utf-8")
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_port
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                inst = d / "install.sh"
                inst.write_text(install_text, encoding="utf-8", newline="\n")
                fake_bin = d / "bin"
                fake_bin.mkdir()
                fake_docker = fake_bin / "docker"
                fake_docker.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8", newline="\n")
                setup.os.chmod(fake_docker, 0o755)

                base_env = dict(setup.os.environ)
                base_env["PATH"] = f"{fake_bin}:{base_env.get('PATH', '')}"
                base_env["MTEVIL_DIR"] = str(d / "inst_dir")
                base_env["MTEVIL_RELEASES_API_URL"] = f"http://127.0.0.1:{port}/releases"
                base_env["MTEVIL_RELEASE_BASE_URL"] = f"http://127.0.0.1:{port}/download"
                for k in ("MTEVIL_VERSION", "MTVEIL_VERSION", "MTEVIL_CHANNEL", "MTVEIL_CHANNEL", "MTEVIL_BANNER_SHOWN", "NO_COLOR"):
                    base_env.pop(k, None)

                def run_in_pty(extra_env: dict[str, str], extra_args: list[str]) -> str:
                    master_fd, slave_fd = pty.openpty()
                    env = dict(base_env, **extra_env)
                    proc = subprocess.Popen(
                        [bash_bin, str(inst)] + extra_args,
                        env=env,
                        stdin=slave_fd,
                        stdout=slave_fd,
                        stderr=slave_fd,
                        close_fds=True,
                    )
                    setup.os.close(slave_fd)
                    chunks: list[bytes] = []
                    try:
                        while True:
                            r, _, _ = select.select([master_fd], [], [], 0.2)
                            if r:
                                try:
                                    data = setup.os.read(master_fd, 4096)
                                    if not data:
                                        break
                                    chunks.append(data)
                                except OSError:
                                    break
                            elif proc.poll() is not None:
                                break
                    finally:
                        setup.os.close(master_fd)
                    proc.wait(timeout=10)
                    self.assertEqual(proc.returncode, 0, b"".join(chunks).decode("utf-8", errors="ignore"))
                    return b"".join(chunks).decode("utf-8", errors="ignore")

                # 1. Interactive TTY with NO_COLOR=1 across bootstrap -> pinned exec: banner printed ONCE, zero ANSI, --mode forwarded.
                out_nc = run_in_pty({"NO_COLOR": "1", "LANG": "C.UTF-8"}, ["--mode", "simple"])
                self.assertEqual(out_nc.count("mtevil v0.1.0"), 1, out_nc)
                self.assertNotIn("\x1b[", out_nc)
                self.assertIn("BANNER_SHOWN=1", out_nc)
                self.assertIn("--mode simple", out_nc)

                # 2. Non-TTY call omits decorative banner completely.
                p_nontty = subprocess.run([bash_bin, str(inst), "--mode", "advanced"], env=base_env, capture_output=True, text=True)
                self.assertEqual(p_nontty.returncode, 0, p_nontty.stdout + p_nontty.stderr)
                self.assertNotIn("▄▄▄▄▄", p_nontty.stdout)
                self.assertNotIn("__ __", p_nontty.stdout)
                self.assertIn("--mode advanced", p_nontty.stdout)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_network_host_unprivileged_port_check_and_failed_logs_before_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # 1. Missing / unreadable ip_unprivileged_port_start: warns cleanly and keeps host mode.
            out_none = io.StringIO()
            with (
                contextlib.redirect_stdout(out_none),
                mock.patch.object(setup, "read_unprivileged_port_start", return_value=None),
            ):
                p, nh = setup.resolve_network_host_port(d, "mtevil-direct", "0.0.0.0", 443, True)
            self.assertEqual((p, nh), (443, True))
            self.assertIn("ip_unprivileged_port_start", out_none.getvalue())

            # 2. Port 443 < 1024 without --network-host: choice 1 switches to bridge keeping port 443.
            out_br = io.StringIO()
            with (
                contextlib.redirect_stdout(out_br),
                mock.patch.object(sys, "stdin", io.StringIO("1\n")),
                mock.patch.object(setup, "read_unprivileged_port_start", return_value=1024),
            ):
                p, nh = setup.resolve_network_host_port(d, "mtevil-direct", "0.0.0.0", 443, True, explicit_network_host=False)
            self.assertEqual((p, nh), (443, False))
            self.assertIn("ip_unprivileged_port_start = 1024", out_br.getvalue())

            # 3. Explicit --network-host: declining bridge confirmation, then choice 2 rejects 80 (< 1024) and accepts 25443.
            out_exp = io.StringIO()
            with (
                contextlib.redirect_stdout(out_exp),
                mock.patch.object(sys, "stdin", io.StringIO("1\nn\n2\n80\n25443\n")),
                mock.patch.object(setup, "read_unprivileged_port_start", return_value=1024),
                mock.patch.object(setup, "is_port_available", return_value=True),
                mock.patch.object(setup, "deployment_owns_port", return_value=False),
            ):
                p, nh = setup.resolve_network_host_port(d, "mtevil-direct", "0.0.0.0", 443, True, explicit_network_host=True)
            self.assertEqual((p, nh), (25443, True))
            self.assertIn("Флаг --network-host задан явно", out_exp.getvalue())
            self.assertIn("для режима host требуется порт >= 1024", out_exp.getvalue())

            # 4. print_failed_container_logs handles OSError cleanly without blocking rollback,
            #    and prints tail=30 logs when available.
            err_os = io.StringIO()
            with (
                contextlib.redirect_stderr(err_os),
                mock.patch.object(setup, "run", side_effect=OSError("docker unavailable")),
            ):
                setup.print_failed_container_logs(["docker", "compose", "-f", str(d / "compose.yaml")])
            self.assertIn("Не удалось прочитать логи нового контейнера", err_os.getvalue())

            err_ok = io.StringIO()
            with (
                contextlib.redirect_stderr(err_ok),
                mock.patch.object(setup, "run", return_value=subprocess.CompletedProcess([], 0, stdout="bind 0.0.0.0:443 permission denied\n", stderr="")) as mock_run,
            ):
                setup.print_failed_container_logs(["docker", "compose", "-f", str(d / "compose.yaml")])
            self.assertIn("bind 0.0.0.0:443 permission denied", err_ok.getvalue())
            called_argv = mock_run.call_args.args[0]
            self.assertIn("--no-color", called_argv)
            self.assertIn("--tail=30", called_argv)

            # 5. Simple mode 's' shortcut changes SNI/cover inline and omits legacy client_mss=100;
            #    strip_legacy_default_mss removes legacy 100/1380 on update while keeping custom values.
            d_sni = d / "simple_sni"
            with (
                mock.patch.object(sys, "argv", ["setup.py", "--dir", str(d_sni), "--image", "mtevil:v0.1.4", "--no-build"]),
                mock.patch.object(sys, "stdin", io.StringIO("1\ns\nya.ru\ny\n")),
                mock.patch.object(sys, "stdout", io.StringIO()),
                mock.patch.object(sys, "stderr", io.StringIO()),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "detect_local_global_ipv4", return_value="203.0.113.55"),
                mock.patch.object(setup, "is_port_available", return_value=True),
                mock.patch.object(setup, "deployment_owns_port", return_value=False),
                mock.patch.object(setup, "ensure_generated_secret", return_value=True),
                mock.patch.object(setup, "volume_file_exists", return_value=True),
                mock.patch.object(setup, "check_cover_from_container", return_value=(True, "")),
                mock.patch.object(setup, "wait_healthy", return_value=None),
                mock.patch.object(setup, "verify_telegram_e2e", return_value=(True, "ok")),
                mock.patch.object(setup, "run", return_value=subprocess.CompletedProcess([], 0, stdout="https://t.me/proxy?server=203.0.113.55&port=443&secret=ee00\n", stderr="")),
            ):
                self.assertEqual(setup.main(), 0)
            sni_cfg = setup.json.loads((d_sni / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(sni_cfg["sni"], "ya.ru")
            self.assertEqual(sni_cfg["cover"], "ya.ru:443")
            self.assertNotIn("client_mss", sni_cfg)
            self.assertNotIn("client_mss_bulk", sni_cfg)

            legacy_cfg = d / "legacy_cfg.json"
            legacy_cfg.write_text('{"role":"direct","client_mss":100,"client_mss_bulk":1380}\n', encoding="utf-8")
            self.assertTrue(setup.strip_legacy_default_mss(legacy_cfg))
            cleaned = setup.json.loads(legacy_cfg.read_text(encoding="utf-8"))
            self.assertNotIn("client_mss", cleaned)
            self.assertNotIn("client_mss_bulk", cleaned)

    def test_mtevilctl_link_sni_user_and_setup_commands(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    image: mtevil:v0.1.5\n", encoding="utf-8")
            (d / ".env").write_text(
                "MTEVIL_PROJECT=mtevil-direct\nMTEVIL_IMAGE=mtevil:v0.1.5\nMTEVIL_BIND=0.0.0.0\nMTEVIL_PORT=443\nMTEVIL_PUBLIC_HOST=203.0.113.77\n",
                encoding="utf-8",
            )
            (d / "config.json").write_text(
                '{"role":"direct","sni":"example.com","cover":"example.com:443","users_file":"/var/lib/mtevil/users.json"}\n',
                encoding="utf-8",
            )

            # 1. prompt_sni_choice supports numbered quick-pick (1 -> mozilla.org, 2 -> wikipedia.org) and custom hostname.
            with mock.patch.object(setup, "probe_cover_reachable", return_value=(True, "TLSv1.3")):
                with mock.patch.object(sys, "stdin", io.StringIO("1\n")), mock.patch.object(sys, "stdout", io.StringIO()):
                    self.assertEqual(setup.prompt_sni_choice("example.com"), "mozilla.org")
                with mock.patch.object(sys, "stdin", io.StringIO("2\n")), mock.patch.object(sys, "stdout", io.StringIO()):
                    self.assertEqual(setup.prompt_sni_choice("example.com"), "wikipedia.org")
                with mock.patch.object(sys, "stdin", io.StringIO("custom.example.org\n")), mock.patch.object(sys, "stdout", io.StringIO()):
                    self.assertEqual(setup.prompt_sni_choice("example.com"), "custom.example.org")

            # 2. mtevilctl link (--sni ya.ru) passes --sni to mtevil link and prints the link.
            out_link = io.StringIO()
            def fake_link_run(argv, **_kw):
                cmd = " ".join(argv)
                if "ps -q" in cmd:
                    return subprocess.CompletedProcess(argv, 0, stdout="cid123\n", stderr="")
                if "mtevil link" in cmd:
                    self.assertIn("--sni ya.ru", cmd)
                    return subprocess.CompletedProcess(
                        argv,
                        0,
                        stdout="https://t.me/proxy?server=203.0.113.77&port=443&secret=ee00112233445566778899aabbccddeeff79612e7275\n",
                        stderr="",
                    )
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            with (
                mock.patch.object(sys, "argv", ["setup.py", "link", "--dir", str(d), "--sni", "ya.ru"]),
                mock.patch.object(sys, "stdout", out_link),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "run", side_effect=fake_link_run),
            ):
                self.assertEqual(setup.main(), 0)
            self.assertIn("79612e7275", out_link.getvalue())

            # 3. mtevilctl sni ya.ru saves both new_sni (ya.ru) and old_sni (example.com) in allowed-sni.txt,
            #    updates config.json with single hostname "ya.ru" (preserving 100% rollback compatibility),
            #    recreates container, and prints the new link + note that old links keep working.
            recorded_volume: dict[str, str] = {}
            def fake_sni_run(argv, **kw):
                cmd = " ".join(argv)
                if "test -s /var/lib/mtevil/allowed-sni.txt" in cmd:
                    return subprocess.CompletedProcess(argv, 0 if "allowed-sni.txt" in recorded_volume else 1, stdout="", stderr="")
                if "/bin/cat /var/lib/mtevil/allowed-sni.txt" in cmd:
                    return subprocess.CompletedProcess(argv, 0, stdout=recorded_volume.get("allowed-sni.txt", ""), stderr="")
                if "cat > /var/lib/mtevil/allowed-sni.txt" in cmd:
                    recorded_volume["allowed-sni.txt"] = kw.get("input_text") or ""
                    return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
                if "ps -q" in cmd:
                    return subprocess.CompletedProcess(argv, 0, stdout="cid123\n", stderr="")
                if "mtevil link" in cmd:
                    return subprocess.CompletedProcess(
                        argv,
                        0,
                        stdout="https://t.me/proxy?server=203.0.113.77&port=443&secret=ee00112233445566778899aabbccddeeff79612e7275\n",
                        stderr="",
                    )
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            out_sni = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["setup.py", "sni", "ya.ru", "--dir", str(d)]),
                mock.patch.object(sys, "stdout", out_sni),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "check_cover_from_container", return_value=(True, "")),
                mock.patch.object(setup, "wait_healthy", return_value=None),
                mock.patch.object(setup, "verify_telegram_e2e", return_value=(True, "DC 2 RTT 8ms")),
                mock.patch.object(setup, "run", side_effect=fake_sni_run),
            ):
                self.assertEqual(setup.main(), 0)
            updated_cfg = setup.json.loads((d / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(updated_cfg["sni"], "ya.ru")
            self.assertEqual(updated_cfg["cover"], "ya.ru:443")
            self.assertIn("ya.ru", recorded_volume.get("allowed-sni.txt", ""))
            self.assertIn("example.com", recorded_volume.get("allowed-sni.txt", ""))
            self.assertIn("Прежние ссылки клиентов со старым SNI (example.com) продолжают работать", out_sni.getvalue())

            # 4. mtevilctl user add/list/del
            out_user = io.StringIO()
            def fake_user_run(argv, **_kw):
                cmd = " ".join(argv)
                if "ps -q" in cmd:
                    return subprocess.CompletedProcess(argv, 0, stdout="cid123\n", stderr="")
                if "user-add" in cmd:
                    return subprocess.CompletedProcess(argv, 0, stdout="user 'phone' added\n", stderr="")
                if "mtevil link" in cmd:
                    self.assertIn("--user phone", cmd)
                    return subprocess.CompletedProcess(argv, 0, stdout="phone: https://t.me/proxy?server=203.0.113.77&port=443&secret=eeaa\n", stderr="")
                if "user-list" in cmd:
                    return subprocess.CompletedProcess(argv, 0, stdout="phone\n", stderr="")
                if "user-del" in cmd:
                    return subprocess.CompletedProcess(argv, 0, stdout="user 'phone' deleted\n", stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            with (
                mock.patch.object(sys, "argv", ["setup.py", "user", "add", "phone", "--dir", str(d)]),
                mock.patch.object(sys, "stdout", out_user),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "run", side_effect=fake_user_run),
            ):
                self.assertEqual(setup.main(), 0)
            self.assertIn("Пользователь 'phone' добавлен", out_user.getvalue())
            self.assertIn("phone: https://t.me/proxy", out_user.getvalue())

            out_list = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["setup.py", "user", "list", "--dir", str(d)]),
                mock.patch.object(sys, "stdout", out_list),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "run", side_effect=fake_user_run),
            ):
                self.assertEqual(setup.main(), 0)
            self.assertIn("- phone", out_list.getvalue())

            out_del = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["setup.py", "user", "del", "phone", "--dir", str(d)]),
                mock.patch.object(sys, "stdout", out_del),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "run", side_effect=fake_user_run),
            ):
                self.assertEqual(setup.main(), 0)
            self.assertIn("Пользователь 'phone' удалён", out_del.getvalue())

    def test_state_ro_user_and_sni_use_init_service_and_replay_stats_paths(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            repo_root = Path(__file__).resolve().parent.parent
            compose_text = setup.render_compose(repo_root, d, "direct", include_build=False)
            (d / "compose.yaml").write_text(compose_text, encoding="utf-8")
            (d / ".env").write_text(
                "MTEVIL_PROJECT=mtevil-ro\nMTEVIL_IMAGE=mtevil:v0.2.0-rc.1\nMTEVIL_BIND=0.0.0.0\nMTEVIL_PORT=443\nMTEVIL_PUBLIC_HOST=203.0.113.77\n",
                encoding="utf-8",
            )
            (d / "config.json").write_text(
                '{"role":"direct","sni":"example.com","cover":"example.com:443","users_file":"/var/lib/mtevil/users.json","replay_file":"/var/lib/mtevil-replay/replay.bin"}\n',
                encoding="utf-8",
            )
            calls: list[list[str]] = []

            def fake_run(argv, **_kw):
                calls.append(list(argv))
                cmd = " ".join(argv)
                if "ps -q" in cmd:
                    return subprocess.CompletedProcess(argv, 0, stdout="cid999\n", stderr="")
                if "user-add" in cmd:
                    return subprocess.CompletedProcess(argv, 0, stdout="ok\n", stderr="")
                if "mtevil link" in cmd:
                    return subprocess.CompletedProcess(argv, 0, stdout="alice: https://t.me/proxy?server=203.0.113.77&port=443&secret=eeaa\n", stderr="")
                if "user-del" in cmd:
                    return subprocess.CompletedProcess(argv, 0, stdout="ok\n", stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            with (
                mock.patch.object(sys, "argv", ["setup.py", "user", "add", "alice", "--dir", str(d)]),
                mock.patch.object(sys, "stdout", io.StringIO()),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "run", side_effect=fake_run),
            ):
                self.assertEqual(setup.main(), 0)
            add_cmds = [" ".join(c) for c in calls if "user-add" in " ".join(c)]
            self.assertEqual(len(add_cmds), 1)
            self.assertIn(" run --rm -T --no-deps --entrypoint /usr/local/bin/mtevil init user-add ", add_cmds[0])

            calls.clear()
            with (
                mock.patch.object(sys, "argv", ["setup.py", "user", "del", "alice", "--dir", str(d)]),
                mock.patch.object(sys, "stdout", io.StringIO()),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "run", side_effect=fake_run),
            ):
                self.assertEqual(setup.main(), 0)
            del_cmds = [" ".join(c) for c in calls if "user-del" in " ".join(c)]
            self.assertEqual(len(del_cmds), 1)
            self.assertIn(" run --rm -T --no-deps --entrypoint /usr/local/bin/mtevil init user-del ", del_cmds[0])

            # Verify v0.1.5 -> v0.2.0 migration across:
            # 1) standard compose, 2) customized compose (+ .pre-v0.2 backup preservation on retry),
            # 3) host-network edge compose, 4) corrupted compose (fails before touching files or stopping container).
            d_std = d / "mig_std"
            d_std.mkdir()
            std_compose = (
                "name: ${MTEVIL_PROJECT:-mtevil-direct}\n\n"
                "services:\n"
                "  mtevil:\n"
                "    image: ${MTEVIL_IMAGE:-ghcr.io/rsnest/mtevil:v0.1.5}\n"
                "    ports:\n"
                '      - "0.0.0.0:443:24443/tcp"\n'
                "    volumes:\n"
                "      - ./config.json:/etc/mtevil/config.json:ro\n"
                "      - state:/var/lib/mtevil\n\n"
                "volumes:\n"
                "  state:\n"
            )
            std_cfg = setup.json.dumps({"role": "direct", "listen": "0.0.0.0:24443", "replay_file": "/var/lib/mtevil/replay.bin"}) + "\n"
            (d_std / "compose.yaml").write_text(std_compose, encoding="utf-8")
            (d_std / "config.json").write_text(std_cfg, encoding="utf-8")
            self.assertTrue(setup.migrate_compose_and_replay_on_update(d_std, d_std / "config.json", d_std / "compose.yaml"))
            self.assertEqual((d_std / "compose.yaml.pre-v0.2").read_text(encoding="utf-8"), std_compose)
            self.assertEqual((d_std / "config.json.pre-v0.2").read_text(encoding="utf-8"), std_cfg)
            std_after = (d_std / "compose.yaml").read_text(encoding="utf-8")
            self.assertIn("state:/var/lib/mtevil:ro", std_after)
            self.assertIn("replay:/var/lib/mtevil-replay", std_after)
            self.assertIn("\n  init:\n", std_after)
            self.assertIn("\n  replay:\n", std_after)
            self.assertEqual(setup.json.loads((d_std / "config.json").read_text(encoding="utf-8"))["replay_file"], "/var/lib/mtevil-replay/replay.bin")
            self.assertFalse(setup.migrate_compose_and_replay_on_update(d_std, d_std / "config.json", d_std / "compose.yaml"))

            # 2) Custom compose: ports, environment, extra volumes, ulimits, labels, cpus/mem, extra service preserved!
            d_cust = d / "mig_custom"
            d_cust.mkdir()
            cust_compose = (
                "name: ${MTEVIL_PROJECT:-mtevil-custom}\n\n"
                "services:\n"
                "  mtevil:\n"
                "    image: ${MTEVIL_IMAGE:-ghcr.io/rsnest/mtevil:v0.1.5}\n"
                "    ports:\n"
                '      - "127.0.0.1:8443:24443/tcp"\n'
                "    environment:\n"
                "      - CUSTOM_ENV=keep_me\n"
                "    labels:\n"
                '      com.example.role: "custom-proxy"\n'
                "    cpus: \"1.50\"\n"
                "    mem_limit: 512m\n"
                "    ulimits:\n"
                "      nofile:\n"
                "        soft: 16384\n"
                "        hard: 16384\n"
                "    volumes:\n"
                "      - ./config.json:/etc/mtevil/config.json:ro\n"
                "      - state:/var/lib/mtevil\n"
                "      - ./extra-certs:/etc/extra:ro\n"
                "  sidecar:\n"
                "    image: alpine:3.20\n"
                '    command: ["sleep", "infinity"]\n\n'
                "volumes:\n"
                "  state:\n"
                "  custom_vol:\n"
            )
            (d_cust / "compose.yaml").write_text(cust_compose, encoding="utf-8")
            (d_cust / "config.json").write_text(std_cfg, encoding="utf-8")
            self.assertTrue(setup.migrate_compose_and_replay_on_update(d_cust, d_cust / "config.json", d_cust / "compose.yaml"))
            cust_after = (d_cust / "compose.yaml").read_text(encoding="utf-8")
            for must_keep in (
                '127.0.0.1:8443:24443/tcp',
                'CUSTOM_ENV=keep_me',
                'com.example.role: "custom-proxy"',
                'cpus: "1.50"',
                'mem_limit: 512m',
                'soft: 16384',
                './extra-certs:/etc/extra:ro',
                '  sidecar:',
                '  custom_vol:',
                'state:/var/lib/mtevil:ro',
                'replay:/var/lib/mtevil-replay',
                '  init:',
                '  replay:',
            ):
                self.assertIn(must_keep, cust_after)
            # Retry after modifying compose.yaml must NOT overwrite existing .pre-v0.2 backup!
            (d_cust / "compose.yaml").write_text(cust_compose.replace("CUSTOM_ENV=keep_me", "CUSTOM_ENV=retry"), encoding="utf-8")
            self.assertTrue(setup.migrate_compose_and_replay_on_update(d_cust, d_cust / "config.json", d_cust / "compose.yaml"))
            self.assertIn("CUSTOM_ENV=keep_me", (d_cust / "compose.yaml.pre-v0.2").read_text(encoding="utf-8"))

            # 3) Host-network edge compose
            d_edge = d / "mig_edge"
            d_edge.mkdir()
            edge_compose = (
                "services:\n"
                "  mtevil:\n"
                "    image: ${MTEVIL_IMAGE}\n"
                "    network_mode: host\n"
                "    volumes:\n"
                "      - ./config.json:/etc/mtevil/config.json:ro\n"
                "      - state:/var/lib/mtevil\n"
                "    healthcheck:\n"
                '      test: [CMD, /usr/local/bin/mtevil, health, --address, "127.0.0.1:443"]\n'
                "volumes:\n"
                "  state:\n"
            )
            (d_edge / "compose.yaml").write_text(edge_compose, encoding="utf-8")
            (d_edge / "config.json").write_text(
                setup.json.dumps({"role": "edge", "listen": "0.0.0.0:443", "replay_file": "/var/lib/mtevil/replay.bin"}) + "\n",
                encoding="utf-8",
            )
            self.assertTrue(setup.migrate_compose_and_replay_on_update(d_edge, d_edge / "config.json", d_edge / "compose.yaml"))
            edge_after = (d_edge / "compose.yaml").read_text(encoding="utf-8")
            self.assertIn("network_mode: host", edge_after)
            self.assertIn('"127.0.0.1:443"', edge_after)
            self.assertIn("state:/var/lib/mtevil:ro", edge_after)
            self.assertIn("replay:/var/lib/mtevil-replay", edge_after)

            # 4) Corrupted compose (tab indentation / missing volumes section) -> MigrationError without touching files!
            for bad_name, bad_yaml in (
                ("bad_tab", "services:\n\tmtevil:\n\t\tvolumes:\n\t\t\t- state:/var/lib/mtevil\nvolumes:\n  state:\n"),
                ("bad_no_vols", "services:\n  mtevil:\n    volumes:\n      - state:/var/lib/mtevil\n"),
            ):
                d_bad = d / bad_name
                d_bad.mkdir()
                (d_bad / "compose.yaml").write_text(bad_yaml, encoding="utf-8")
                (d_bad / "config.json").write_text(std_cfg, encoding="utf-8")
                with self.assertRaises(setup.MigrationError):
                    setup.migrate_compose_and_replay_on_update(d_bad, d_bad / "config.json", d_bad / "compose.yaml")
                self.assertEqual((d_bad / "compose.yaml").read_text(encoding="utf-8"), bad_yaml)
                self.assertEqual((d_bad / "config.json").read_text(encoding="utf-8"), std_cfg)
                self.assertFalse((d_bad / "compose.yaml.pre-v0.2").exists())

    def test_release_publish_flags_and_updater_channel_selection(self):
        # 1. Verify compute_release_publish_flags across prereleases, newer stable, older stable, and draft handling.
        existing = [
            {"tagName": "v0.1.5", "isDraft": False, "isPrerelease": False},
        ]
        # Prereleases (RC, alpha, beta) MUST publish as prerelease and explicitly NOT Latest.
        self.assertEqual(
            setup.compute_release_publish_flags("v0.2.0-rc.1", existing),
            ("--prerelease=true", "--latest=false"),
        )
        self.assertEqual(
            setup.compute_release_publish_flags("v0.1.0-alpha.6", existing),
            ("--prerelease=true", "--latest=false"),
        )
        self.assertEqual(
            setup.compute_release_publish_flags("v0.2.0-alpha.1", existing),
            ("--prerelease=true", "--latest=false"),
        )
        self.assertEqual(
            setup.compute_release_publish_flags("v0.2.0-beta.1", existing),
            ("--prerelease=true", "--latest=false"),
        )
        # Newer stable v0.2.0 becomes Latest (even when v0.2.0-rc.1 is already published).
        existing_with_rc = existing + [
            {"tagName": "v0.2.0-rc.1", "isDraft": False, "isPrerelease": True},
        ]
        self.assertEqual(
            setup.compute_release_publish_flags("v0.2.0", existing_with_rc),
            ("--prerelease=false", "--latest"),
        )
        # Newer patch stable v0.1.6 becomes Latest despite v0.2.0-rc.1 prerelease.
        self.assertEqual(
            setup.compute_release_publish_flags("v0.1.6", existing_with_rc),
            ("--prerelease=false", "--latest"),
        )
        # Older stable tag v0.1.4 MUST NOT steal Latest from v0.1.5.
        self.assertEqual(
            setup.compute_release_publish_flags("v0.1.4", existing_with_rc),
            ("--prerelease=false", "--latest=false"),
        )

        # 2. Verify default updater (stable channel) vs opt-in prerelease channel against the same release set.
        def gh_rel(tag: str, *, prerelease: bool = False, draft: bool = False) -> dict:
            return {
                "tag_name": tag,
                "draft": draft,
                "prerelease": prerelease,
                "assets": [
                    {"name": "install.sh", "state": "uploaded", "browser_download_url": f"https://example.invalid/{tag}/install.sh"},
                    {"name": "setup.py", "state": "uploaded", "browser_download_url": f"https://example.invalid/{tag}/setup.py"},
                ],
            }

        rels_with_pre = [
            gh_rel("v0.1.4", prerelease=False),
            gh_rel("v0.1.5", prerelease=False),
            gh_rel("v0.2.0-alpha.1", prerelease=True),
            gh_rel("v0.2.0-beta.1", prerelease=True),
            gh_rel("v0.2.0-rc.1", prerelease=True),
        ]
        self.assertEqual(setup.select_latest_release(rels_with_pre, allow_prerelease=False), "v0.1.5")
        self.assertEqual(setup.select_latest_release(rels_with_pre, allow_prerelease=True), "v0.2.0-rc.1")

        rels_with_v020 = rels_with_pre + [gh_rel("v0.2.0", prerelease=False)]
        self.assertEqual(setup.select_latest_release(rels_with_v020, allow_prerelease=False), "v0.2.0")
        self.assertEqual(setup.select_latest_release(rels_with_v020, allow_prerelease=True), "v0.2.0")

        # 3. Verify .github/workflows/release.yml wires compute_release_publish_flags and passes both flags
        #    for both new releases and existing drafts, and test offline with a mocked `gh` CLI when bash is available.
        repo_root = Path(__file__).resolve().parent.parent
        wf_text = (repo_root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("setup.compute_release_publish_flags(tag, published)", wf_text)
        self.assertNotIn("--prerelease=false ${latest_flag}", wf_text)
        self.assertNotIn("branches:\n      - main", wf_text)
        self.assertIn('tags:\n      - "v*"', wf_text)
        self.assertIn('docs/releases/${tag}.md', wf_text)
        self.assertEqual(wf_text.count('gh release edit "${tag}" --draft=false "${prerelease_flag}" "${latest_flag}"'), 2)

        bash_bin = "/bin/bash" if Path("/bin/bash").is_file() else None
        if bash_bin is not None:
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                fake_bin = d / "bin"
                fake_bin.mkdir()
                gh_log = d / "gh_calls.log"
                gh_state = d / "gh_state.json"
                fake_gh = fake_bin / "gh"
                fake_gh.write_text(
                    "#!/usr/bin/env python3\n"
                    "import json, os, sys\n"
                    "args = sys.argv[1:]\n"
                    "with open(os.environ['GH_LOG'], 'a', encoding='utf-8') as f:\n"
                    "    f.write(' '.join(args) + '\\n')\n"
                    "st = json.loads(open(os.environ['GH_STATE'], encoding='utf-8').read())\n"
                    "if args[:2] == ['release', 'list']:\n"
                    "    print(json.dumps(st['published']))\n"
                    "    raise SystemExit(0)\n"
                    "if args[:2] == ['release', 'view']:\n"
                    "    if not st.get('exists'):\n"
                    "        raise SystemExit(1)\n"
                    "    if 'isDraft' in args:\n"
                    "        print('true' if st.get('is_draft') else 'false')\n"
                    "    elif 'assets' in args:\n"
                    "        print('')\n"
                    "    raise SystemExit(0)\n"
                    "raise SystemExit(0)\n",
                    encoding="utf-8",
                    newline="\n",
                )
                setup.os.chmod(fake_gh, 0o755)

                publish_script = (
                    'set -euo pipefail\n'
                    'tag="$1"\n'
                    'read -r prerelease_flag latest_flag < <(python3 - "${tag}" <<\'PY\'\n'
                    'import json, subprocess, sys\n'
                    'sys.path.insert(0, "deploy")\n'
                    'import setup\n'
                    'tag = sys.argv[1]\n'
                    'raw = subprocess.check_output(["gh", "release", "list", "--limit", "100", "--json", "tagName,isDraft,isPrerelease"], text=True)\n'
                    'pre_flag, lat_flag = setup.compute_release_publish_flags(tag, json.loads(raw))\n'
                    'print(pre_flag, lat_flag)\n'
                    'PY\n'
                    ')\n'
                    'if gh release view "${tag}" >/dev/null 2>&1; then\n'
                    '  is_draft="$(gh release view "${tag}" --json isDraft -q .isDraft)"\n'
                    '  if [ "${is_draft}" = "true" ]; then\n'
                    '    gh release edit "${tag}" --draft=false "${prerelease_flag}" "${latest_flag}"\n'
                    '  fi\n'
                    'else\n'
                    '  gh release create "${tag}" --draft\n'
                    '  gh release edit "${tag}" --draft=false "${prerelease_flag}" "${latest_flag}"\n'
                    'fi\n'
                )
                script_path = d / "pub.sh"
                script_path.write_text(publish_script, encoding="utf-8", newline="\n")

                cases = [
                    ("v0.2.0-rc.1", False, False, "--prerelease=true --latest=false"),
                    ("v0.2.0-rc.1", True, True, "--prerelease=true --latest=false"),
                    ("v0.1.0-alpha.6", False, False, "--prerelease=true --latest=false"),
                    ("v0.2.0-beta.1", False, False, "--prerelease=true --latest=false"),
                    ("v0.2.0", False, False, "--prerelease=false --latest"),
                    ("v0.1.4", False, False, "--prerelease=false --latest=false"),
                ]
                for tag_name, exists, is_draft, expected_flags in cases:
                    gh_log.write_text("", encoding="utf-8")
                    gh_state.write_text(
                        setup.json.dumps({"published": existing, "exists": exists, "is_draft": is_draft}),
                        encoding="utf-8",
                    )
                    env = dict(setup.os.environ)
                    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
                    env["GH_LOG"] = str(gh_log)
                    env["GH_STATE"] = str(gh_state)
                    p = subprocess.run([bash_bin, str(script_path), tag_name], cwd=str(repo_root), env=env, capture_output=True, text=True)
                    self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                    edit_lines = [l for l in gh_log.read_text(encoding="utf-8").splitlines() if l.startswith("release edit ")]
                    self.assertEqual(len(edit_lines), 1, f"{tag_name} ({exists=}, {is_draft=}): {edit_lines}")
                    self.assertEqual(edit_lines[0], f"release edit {tag_name} --draft=false {expected_flags}")

    def test_failed_legacy_download_preserves_live_config(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(setup, "check_prerequisites"), \
                mock.patch.object(setup, "inspect_current_deployment", return_value=("id", None, "v0.5.2")), \
                mock.patch.object(setup, "fetch_release_checksums", side_effect=setup.ChecksumError("offline")):
            root = Path(td)
            for name in ("compose.yaml", ".env"):
                (root / name).touch()
            cfg = root / "config.json"
            original = b'{"role":"direct","me":{"enabled":false},"proxy_protocol_allow_from":[]}'
            cfg.write_bytes(original)
            cfg.chmod(0o600)
            self.assertEqual(setup.run_update_command(root, "v0.2.0"), 1)
            self.assertEqual(cfg.read_bytes(), original)
            self.assertFalse(list(root.glob("*.pre-*-downgrade")))

    @unittest.skipUnless(os.name == "posix", "POSIX file modes")
    def test_downgrade_keeps_config_mode_and_private_backups(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "config.json"
            cfg.write_bytes(b'{"me":{},"proxy_protocol_allow_from":[]}')
            cfg.chmod(0o600)
            for strip in (setup.strip_me_block_for_legacy_version,
                          setup.strip_proxy_protocol_allow_from_for_legacy_version):
                before = cfg.read_bytes()
                changed, backup = strip(cfg, "v0.2.0")
                self.assertTrue(changed)
                self.assertEqual(backup.read_bytes(), before)
                self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
                self.assertEqual(cfg.stat().st_mode & 0o777, 0o600)

    def test_strip_me_block_for_legacy_version_and_backup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "config.json"
            original = {
                "role": "direct",
                "sni": "ya.ru",
                "me": {"enabled": True, "send_client_ip": True, "pool_size": 2},
            }
            cfg.write_text(setup.json.dumps(original, indent=2) + "\n", encoding="utf-8")

            # v0.3.0 supports `me`: must not strip or create backup.
            self.assertTrue(setup.version_supports_me_config("v0.3.0"))
            self.assertTrue(setup.version_supports_me_config("v0.3.0-rc.1"))
            stripped, bk = setup.strip_me_block_for_legacy_version(cfg, "v0.3.0")
            self.assertFalse(stripped)
            self.assertIsNone(bk)
            self.assertIn("me", setup.json.loads(cfg.read_text(encoding="utf-8")))

            # v0.2.0 does NOT support `me`: must create backup and strip `me`.
            self.assertFalse(setup.version_supports_me_config("v0.2.0"))
            stripped, bk = setup.strip_me_block_for_legacy_version(cfg, "v0.2.0")
            self.assertTrue(stripped)
            self.assertIsNotNone(bk)
            assert bk is not None
            self.assertTrue(bk.is_file())
            self.assertEqual(setup.json.loads(bk.read_text(encoding="utf-8"))["me"]["enabled"], True)
            self.assertNotIn("me", setup.json.loads(cfg.read_text(encoding="utf-8")))

    def test_phase4_adtag_masking_status_wizard_and_v02_migration(self) -> None:
        # 1. ad_tag validation and masking (raw tag never echoed)
        raw_tag = "0123456789abcdef0123456789abcdef"
        self.assertEqual(setup.validate_ad_tag_hex(raw_tag.upper()), raw_tag)
        masked = setup.mask_ad_tag(raw_tag)
        self.assertEqual(masked, "0123…cdef")
        self.assertNotIn(raw_tag, masked)
        with self.assertRaises(ValueError):
            setup.validate_ad_tag_hex("too-short")
        with self.assertRaises(ValueError):
            setup.validate_ad_tag_hex("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")

        # 2. format_me_status_lines: disabled, active, degraded, split edge warning
        off = "\n".join(setup.format_me_status_lines("direct", {"role": "direct"}, None))
        self.assertIn("выключен", off)

        active = "\n".join(
            setup.format_me_status_lines(
                "direct",
                {"role": "direct", "me": {"enabled": True, "fallback_to_direct": True}},
                {
                    "me": {
                        "enabled": True,
                        "mode": "me",
                        "alive_connections": 24,
                        "total_slots": 24,
                        "config_age_secs": 125,
                        "fallback_direct_total": 0,
                        "refresh_errors": 0,
                        "backpressure_drops": 1,
                        "dropped_close_ext": 2,
                        "ad_tag": "configured",
                    }
                },
            )
        )
        self.assertIn("ME активен", active)
        self.assertIn("24/24", active)
        self.assertIn("2 мин 5 с", active)
        self.assertIn("backpressure_drops=1", active)
        self.assertIn("dropped_close_ext=2", active)
        self.assertIn("настроен", active)
        self.assertNotIn(raw_tag, active)

        degraded = "\n".join(
            setup.format_me_status_lines(
                "direct",
                {"role": "direct", "me": {"enabled": True, "fallback_to_direct": True}},
                {"me": {"enabled": True, "mode": "me_degraded_fallback_direct", "alive_connections": 0, "total_slots": 24, "fallback_direct_total": 3}},
            )
        )
        self.assertIn("ME degraded -> fallback на Direct", degraded)
        self.assertIn("fallback=3", degraded)

        edge_warn = "\n".join(
            setup.format_me_status_lines(
                "edge",
                {"role": "edge", "me": {"enabled": True, "fallback_to_direct": True, "send_client_ip": True}},
                {"me": {"enabled": False, "fallback_direct_total": 4}},
            )
        )
        self.assertIn("Предупреждение ME", edge_warn)
        self.assertIn("v0.3+", edge_warn)

        # 3. prompt_me_config: direct bridge prompts public_ipv4 & prints privacy warning
        answers = iter(["y", "y", "y", "203.0.113.10"])
        buf = io.StringIO()
        with mock.patch("builtins.input", side_effect=lambda _p="": next(answers)), contextlib.redirect_stdout(buf):
            me_blk = setup.prompt_me_config(
                "direct",
                network_host=False,
                detected_public_ip="203.0.113.10",
                existing_me=None,
            )
        out_txt = buf.getvalue()
        self.assertIn("приватность", out_txt)
        self.assertIn("NAT/Docker bridge", out_txt)
        self.assertIsNotNone(me_blk)
        assert me_blk is not None
        self.assertTrue(me_blk["enabled"])
        self.assertTrue(me_blk["send_client_ip"])
        self.assertTrue(me_blk["fallback_to_direct"])
        self.assertEqual(me_blk["public_ipv4"], "203.0.113.10")
        self.assertEqual(me_blk["pool_size"], 2)

        # 4. mtevilctl adtag set/show/clear uses init service with 0600, UID 10001, stdin (never argv), masks output
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    image: mtevil:test\n  init:\n    image: mtevil:test\n", encoding="utf-8")
            (d / ".env").write_text("MTEVIL_PROJECT=mtevil-direct\nMTEVIL_IMAGE=mtevil:test\n", encoding="utf-8")
            (d / "config.json").write_text(
                setup.json.dumps({"role": "direct", "sni": "ya.ru", "me": {"enabled": True}}),
                encoding="utf-8",
            )
            recorded_runs: list[tuple[list[str], str | None]] = []

            def fake_subproc_run(cmd, **kwargs):
                recorded_runs.append((list(cmd), kwargs.get("input")))
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            def fake_run(cmd, check=True):
                if "ps" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="cid123\n", stderr="")
                if "stat -c" in " ".join(cmd):
                    return subprocess.CompletedProcess(cmd, 0, stdout="10001:10001 600\n", stderr="")
                if "cat" in " ".join(cmd):
                    return subprocess.CompletedProcess(cmd, 0, stdout=raw_tag + "\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            out_set = io.StringIO()
            with (
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "compose_cmd", return_value=["docker", "compose"]),
                mock.patch.object(setup, "compose_service", return_value="mtevil"),
                mock.patch.object(setup, "compose_write_service", return_value="init"),
                mock.patch.object(setup, "run", side_effect=fake_run),
                mock.patch.object(setup.subprocess, "run", side_effect=fake_subproc_run),
                mock.patch.object(setup.sys.stdin, "isatty", return_value=True),
                mock.patch.object(setup.getpass, "getpass", return_value=raw_tag),
                contextlib.redirect_stdout(out_set),
            ):
                # Hidden interactive prompt (no CLI arg -> getpass, avoids shell history)
                rc_set = setup.run_adtag_command(d, "set", None)
                rc_show = setup.run_adtag_command(d, "show")
                rc_clear = setup.run_adtag_command(d, "clear")
            self.assertEqual((rc_set, rc_show, rc_clear), (0, 0, 0))
            self.assertEqual(len(recorded_runs), 1)
            set_cmd, set_stdin = recorded_runs[0]
            self.assertIn("init", set_cmd)
            self.assertNotIn(raw_tag, " ".join(set_cmd))
            self.assertNotIn("|| true", " ".join(set_cmd))
            self.assertEqual(set_stdin, raw_tag + "\n")
            self.assertIn("chmod 0600", " ".join(set_cmd))
            self.assertIn("10001:10001", " ".join(set_cmd))
            self.assertIn("0123…cdef", out_set.getvalue())
            self.assertIn("владелец 10001:10001", out_set.getvalue())
            self.assertNotIn(raw_tag, out_set.getvalue())

            # Non-TTY stdin pipe works without CLI arg too
            recorded_runs.clear()
            with (
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "compose_cmd", return_value=["docker", "compose"]),
                mock.patch.object(setup, "compose_service", return_value="mtevil"),
                mock.patch.object(setup, "compose_write_service", return_value="init"),
                mock.patch.object(setup, "run", side_effect=fake_run),
                mock.patch.object(setup.subprocess, "run", side_effect=fake_subproc_run),
                mock.patch("sys.stdin", io.StringIO(raw_tag + "\n")),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(setup.run_adtag_command(d, "set", None), 0)
            self.assertEqual(recorded_runs[0][1], raw_tag + "\n")

        # 5. Migration v0.2.0 -> v0.3 preserves custom compose and keeps ME disabled
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            custom_compose = (
                "services:\n"
                "  mtevil:\n"
                "    image: ${MTEVIL_IMAGE}\n"
                "    # custom operator comment\n"
                "    volumes:\n"
                "      - ./config.json:/etc/mtevil/config.json:ro\n"
                "      - state:/var/lib/mtevil:ro\n"
                "      - replay:/var/lib/mtevil-replay:rw\n"
                "  init:\n"
                "    image: ${MTEVIL_IMAGE}\n"
                "    profiles: [init]\n"
                "    volumes:\n"
                "      - state:/var/lib/mtevil:rw\n"
                "      - replay:/var/lib/mtevil-replay:rw\n"
                "volumes:\n"
                "  state:\n"
                "  replay:\n"
            )
            (d / "compose.yaml").write_text(custom_compose, encoding="utf-8")
            (d / "config.json").write_text(
                setup.json.dumps({"role": "direct", "sni": "ya.ru", "replay_file": "/var/lib/mtevil-replay/replay.bin"}),
                encoding="utf-8",
            )
            changed = setup.migrate_compose_and_replay_on_update(d, d / "config.json", d / "compose.yaml")
            self.assertFalse(changed)
            self.assertIn("# custom operator comment", (d / "compose.yaml").read_text(encoding="utf-8"))
            self.assertNotIn("me", setup.json.loads((d / "config.json").read_text(encoding="utf-8")))

    def test_default_sni_not_example_and_cover_warning_and_existing_preserved(self):
        self.assertNotEqual(setup.DEFAULT_SNI, "example.com")
        self.assertNotIn("example.com", [d for d, _ in setup.POPULAR_SNIS])
        with (
            mock.patch.object(setup, "probe_cover_reachable", return_value=(False, "timed out")),
            mock.patch.object(sys, "stdin", io.StringIO("wikipedia.org\n")),
            mock.patch.object(sys, "stdout", new_callable=io.StringIO) as out_buf,
        ):
            chosen = setup.prompt_sni_choice()
        self.assertEqual(chosen, "wikipedia.org")
        self.assertIn("Предупреждение: cover wikipedia.org:443 не отвечает", out_buf.getvalue())
        self.assertIn("fake_tls_cert_bytes", out_buf.getvalue())

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / ".env").write_text("MTEVIL_IMAGE=ghcr.io/rsnest/mtevil:v0.3.0\n", encoding="utf-8")
            (d / "config.json").write_text(
                setup.json.dumps({"role": "direct", "sni": "example.com", "cover": "example.com:443"}),
                encoding="utf-8",
            )
            loaded = setup.load_existing_defaults(d)
            self.assertEqual(loaded["config"]["sni"], "example.com")
            self.assertEqual(loaded["config"]["cover"], "example.com:443")

    def test_format_handshake_diag_lines(self):
        lines = setup.format_handshake_diag_lines(
            "direct",
            {
                "uptime_ms": 3_600_000,
                "completed_sessions": 85,
                "failed_sessions": 15,
                "client_hello_incomplete_timeout": 12,
                "client_hello_incomplete_close": 2,
                "inner_header_incomplete": 3,
                "last_client_hello_incomplete": {
                    "received_bytes": 1448,
                    "expected_bytes": 1549,
                    "timeout": True,
                },
            },
        )
        self.assertEqual(
            lines,
            [
                "  Сбои handshake:    таймаут ClientHello=12, закрытие сокета=2, после ServerHello=3",
                "  Доля обрывов:      client_hello_incomplete=14/100 (14.0%), inner_header_incomplete=3/100 (3.0%) [за 1 ч 0 мин 0 с, сессий=100]",
                "  Подсказка:         зафиксированы обрывы handshake/TLS — смотрите ADR-005 (разделы про порт :443, размер ClientHello и WebProxy).",
                "  Последний обрыв:   ClientHello: получено 1448 из 1549 байт (таймаут)",
            ],
        )
        clean_lines = setup.format_handshake_diag_lines(
            "edge",
            {
                "uptime_ms": 120_000,
                "completed_sessions": 10,
                "failed_sessions": 0,
                "client_hello_incomplete_timeout": 0,
                "client_hello_incomplete_close": 0,
                "inner_header_incomplete": 0,
            },
        )
        self.assertEqual(
            clean_lines,
            [
                "  Сбои handshake:    таймаут ClientHello=0, закрытие сокета=0, после ServerHello=0",
                "  Доля обрывов:      client_hello_incomplete=0/10 (0.0%), inner_header_incomplete=0/10 (0.0%) [за 2 мин 0 с, сессий=10]",
            ],
        )
        self.assertEqual(setup.format_handshake_diag_lines("egress", {"client_hello_incomplete_timeout": 1}), [])

    def test_self_steal_wizard_port_owner_loop_check_host_mode_and_reconfigure_preserve(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # 1. Busy 443 prints owner + self-steal hint, and non-443 prints soft note.
            with (
                mock.patch.object(setup, "deployment_owns_port", return_value=False),
                mock.patch.object(setup, "is_port_available", side_effect=[False, True]),
                mock.patch.object(setup, "describe_port_owner", return_value="nginx (pid 4321)"),
                mock.patch.object(setup, "find_free_port", return_value=24443),
                mock.patch.object(sys, "stdin", io.StringIO("24443\n")),
                mock.patch.object(sys, "stdout", new_callable=io.StringIO) as out_buf,
            ):
                chosen_port = setup.ensure_available_port(d, "mtevil-direct", "0.0.0.0", 443)
            self.assertEqual(chosen_port, 24443)
            self.assertIn("nginx (pid 4321)", out_buf.getvalue())
            self.assertIn("self-steal", out_buf.getvalue())
            self.assertIn("нестандартный порт 24443", out_buf.getvalue())

            # 2. Loop detection prevents cover from pointing back to mtevil's own entry port.
            self.assertTrue(setup.cover_loops_to_public_entry("127.0.0.1:443", "0.0.0.0", 443, "site.example.org", "site.example.org"))
            self.assertTrue(setup.cover_loops_to_public_entry("site.example.org:443", "0.0.0.0", 443, "site.example.org", "site.example.org"))
            self.assertFalse(setup.cover_loops_to_public_entry("127.0.0.1:8443", "0.0.0.0", 443, "site.example.org", "site.example.org"))

            # 3. resolve_network_host_port with allow_bridge_fallback=False never offers bridge for loopback-cover.
            with (
                mock.patch.object(setup, "read_unprivileged_port_start", return_value=1024),
                mock.patch.object(setup, "find_free_port", return_value=24443),
                mock.patch.object(setup, "deployment_owns_port", return_value=False),
                mock.patch.object(setup, "is_port_available", return_value=True),
                mock.patch.object(sys, "stdin", io.StringIO("24443\n")),
                mock.patch.object(sys, "stdout", new_callable=io.StringIO) as host_out,
            ):
                port_out, net_host_out = setup.resolve_network_host_port(
                    d,
                    "mtevil-direct",
                    "0.0.0.0",
                    443,
                    True,
                    explicit_network_host=True,
                    allow_bridge_fallback=False,
                )
            self.assertEqual((port_out, net_host_out), (24443, True))
            self.assertIn("автоматический переход в bridge недоступен", host_out.getvalue())

            # 4. choose_wizard_mode supports self-steal (option 3 and default="self-steal").
            with mock.patch.object(sys, "stdin", io.StringIO("3\n")), mock.patch.object(sys, "stdout", io.StringIO()):
                self.assertEqual(setup.choose_wizard_mode(), "self-steal")
            with mock.patch.object(sys, "stdin", io.StringIO("\n")), mock.patch.object(sys, "stdout", io.StringIO()):
                self.assertEqual(setup.choose_wizard_mode(default="self-steal"), "self-steal")

            # 5. Failing check_cover_from_container in --self-steal aborts BEFORE touching live config.json.
            (d / "config.json").write_text('{"role":"direct","sni":"old.example.org","cover":"127.0.0.1:8443"}\n', encoding="utf-8")
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    image: old\n", encoding="utf-8")
            (d / ".env").write_text("MTEVIL_PORT=443\n", encoding="utf-8")
            with (
                mock.patch.object(sys, "argv", ["mtevilctl", "--self-steal", "--no-build", "--dir", str(d)]),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "prompt_client_address", return_value=("site.example.org", None)),
                mock.patch.object(setup, "deployment_owns_port", return_value=True),
                mock.patch.object(setup, "read_unprivileged_port_start", return_value=0),
                mock.patch.object(setup, "ensure_generated_secret", return_value=False),
                mock.patch.object(setup, "volume_file_exists", return_value=True),
                mock.patch.object(setup, "record_allowed_snis_in_volume"),
                mock.patch.object(setup, "check_cover_from_container", return_value=(False, "verify error:self-signed")),
                mock.patch.object(setup, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")),
                mock.patch.object(sys, "stdin", io.StringIO("y\nsite.example.org\n443\n0.0.0.0\n127.0.0.1:8443\n")),
                mock.patch.object(sys, "stdout", io.StringIO()),
                mock.patch.object(sys, "stderr", new_callable=io.StringIO) as err_buf,
            ):
                rc = setup.main()
            self.assertEqual(rc, 1)
            self.assertIn("Проверка cover перед развёртыванием не пройдена", err_buf.getvalue())
            self.assertIn("old.example.org", (d / "config.json").read_text(encoding="utf-8"))

    def _run_self_steal_wizard(
        self,
        deploy_dir: Path,
        stdin_text: str,
        *,
        role_arg: str | None = None,
        local_https_ok: tuple[bool, str] = (True, "TLSv1.3, HTTP/1.1 200 OK"),
        public_https_ok: tuple[bool, str] = (True, "TLSv1.3, HTTP/1.1 200 OK"),
        telegram_ok: tuple[bool, str] = (True, "DC2 ping OK"),
        public_port_status: tuple[str, str] = ("ok", "open"),
        cover_check_ok: tuple[bool, str] = (True, "Verify return code: 0 (ok)"),
        prev_image_id: str | None = None,
        restored_image_id: str | None = None,
        had_allowed_sni: bool = True,
        had_users_json: bool = True,
        created_proxy_secret: bool = False,
        existing_token: str | None = None,
        check_config_rc: int = 0,
        real_snapshot: bool = False,
        build_image: str | None = None,
    ):
        argv = ["mtevilctl", "--self-steal", "--no-build", "--dir", str(deploy_dir)]
        if build_image:
            argv.remove("--no-build")
            argv.extend(["--image", build_image])
        if role_arg:
            argv.extend(["--role", role_arg])
        run_calls: list[list[str]] = []

        def fake_run(cmd, **_kw):
            cmd_l = list(cmd)
            run_calls.append(cmd_l)
            if "--check-config" in cmd_l:
                return mock.Mock(returncode=check_config_rc, stdout="", stderr="bad config" if check_config_rc else "")
            return mock.Mock(returncode=0, stdout="ok", stderr="")

        def fake_https_get(host, port, sni, timeout_s=5.0):
            if host in ("127.0.0.1", "localhost", "::1"):
                return local_https_ok
            return public_https_ok

        def fake_vol_exists(_base, path):
            if path == "/var/lib/mtevil/allowed-sni.txt":
                return had_allowed_sni
            if path == "/var/lib/mtevil/users.json":
                return had_users_json
            if path == "/var/lib/mtevil/proxy-secret":
                return not created_proxy_secret
            if existing_token is not None and "egress-token" in path or (existing_token is not None and path.endswith("custom-edge-tok")):
                return True
            return True

        inspect_seq = [(prev_image_id, None, "0.3.1")]
        if restored_image_id is not None or prev_image_id is not None:
            inspect_seq.append((restored_image_id if restored_image_id is not None else prev_image_id, None, "0.3.1"))

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        import contextlib
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "argv", argv))
            stack.enter_context(mock.patch.object(setup, "check_prerequisites"))
            stack.enter_context(mock.patch.object(setup, "prompt_client_address", return_value=("site.example.org", None)))
            stack.enter_context(mock.patch.object(setup, "deployment_owns_port", return_value=True))
            stack.enter_context(mock.patch.object(setup, "is_port_available", return_value=True))
            stack.enter_context(mock.patch.object(setup, "read_unprivileged_port_start", return_value=0))
            stack.enter_context(mock.patch.object(setup, "inspect_current_deployment", side_effect=inspect_seq))
            save_rb = stack.enter_context(mock.patch.object(
                setup, "save_rollback_snapshot", wraps=setup.save_rollback_snapshot,
            ))
            if not real_snapshot:
                save_rb.return_value = "mtevil:rollback-mtevil-direct"
            stack.enter_context(mock.patch.object(setup, "ensure_generated_secret", return_value=created_proxy_secret))
            stack.enter_context(mock.patch.object(setup, "volume_file_exists", side_effect=fake_vol_exists))
            stack.enter_context(mock.patch.object(setup, "read_volume_secret", return_value=existing_token or "oldtok"))
            stack.enter_context(mock.patch.object(setup, "read_allowed_snis_from_volume", return_value=["old.example.org"] if had_allowed_sni else []))
            rec_snis = stack.enter_context(mock.patch.object(setup, "record_allowed_snis_in_volume"))
            write_vol = stack.enter_context(mock.patch.object(setup, "write_volume_secret_stdin"))
            rem_vol = stack.enter_context(mock.patch.object(setup, "remove_volume_file"))
            stack.enter_context(mock.patch.object(setup, "check_cover_from_container", return_value=cover_check_ok))
            wait_h = stack.enter_context(mock.patch.object(setup, "wait_healthy"))
            stack.enter_context(mock.patch.object(setup, "probe_local_https_get", side_effect=fake_https_get))
            stack.enter_context(mock.patch.object(setup, "verify_telegram_e2e", return_value=telegram_ok))
            stack.enter_context(mock.patch.object(setup, "check_public_port_reachable", return_value=public_port_status))
            stack.enter_context(mock.patch.object(setup, "run", side_effect=fake_run))
            stack.enter_context(mock.patch.object(sys, "stdin", io.StringIO(stdin_text)))
            stack.enter_context(mock.patch.object(sys, "stdout", out_buf))
            stack.enter_context(mock.patch.object(sys, "stderr", err_buf))
            rc = setup.main()
        return rc, out_buf.getvalue(), err_buf.getvalue(), run_calls, rec_snis, write_vol, wait_h, rem_vol, save_rb

    def test_self_steal_reconfigure_preserves_direct_and_edge_settings(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # 1. Direct reconfigure preserves me, client_mss, max_connections, fake_tls_cert_bytes.
            (d / "config.json").write_text(
                setup.json.dumps(
                    {
                        "role": "direct",
                        "listen": "0.0.0.0:443",
                        "secret_file": "/var/lib/mtevil/proxy-secret",
                        "users_file": "/var/lib/mtevil/users.json",
                        "replay_file": "/var/lib/mtevil-replay/replay.bin",
                        "sni": "old.example.org",
                        "cover": "127.0.0.1:8443",
                        "max_connections": 777,
                        "client_mss": 1200,
                        "fake_tls_cert_bytes": 4320,
                        "me": {"enabled": True, "public_ipv4": "198.51.100.4", "pool_size": 4},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    image: old\n", encoding="utf-8")
            (d / ".env").write_text("MTEVIL_PORT=443\nMTEVIL_PUBLIC_HOST=old.example.org\n", encoding="utf-8")

            rc, _out, err, _calls, _rec, _wv, _wh, _rv, _sb = self._run_self_steal_wizard(
                d,
                "y\nsite.example.org\n443\n0.0.0.0\n127.0.0.1:8443\n",
            )
            self.assertEqual(rc, 0, msg=err)
            cfg = setup.json.loads((d / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(cfg["sni"], "site.example.org")
            self.assertEqual(cfg["cover"], "127.0.0.1:8443")
            self.assertEqual(cfg["max_connections"], 777)
            self.assertEqual(cfg["client_mss"], 1200)
            self.assertEqual(cfg["fake_tls_cert_bytes"], 4320)
            self.assertEqual(cfg["me"], {"enabled": True, "public_ipv4": "198.51.100.4", "pool_size": 4})

            # 2. Edge reconfigure preserves egress_strategy and egress_token_file.
            (d / "config.json").write_text(
                setup.json.dumps(
                    {
                        "role": "direct",
                        "listen": "0.0.0.0:443",
                        "sni": "old.example.org",
                        "cover": "127.0.0.1:8443",
                        "max_connections": 512,
                        "egress_upstreams": ["10.0.0.2:29443"],
                        "egress_strategy": "ordered",
                        "egress_token_file": "/var/lib/mtevil/custom-token",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            rc, _out, err, _calls, _rec, _wv, _wh, _rv, _sb = self._run_self_steal_wizard(
                d,
                "y\nsite.example.org\n443\n0.0.0.0\n127.0.0.1:8443\n10.0.0.2:29443\ny\n",
                role_arg="edge",
            )
            self.assertEqual(rc, 0, msg=err)
            edge_cfg = setup.json.loads((d / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(edge_cfg["egress_strategy"], "ordered")
            self.assertEqual(edge_cfg["egress_token_file"], "/var/lib/mtevil/custom-token")
            self.assertEqual(edge_cfg["max_connections"], 512)

            # 3. Explicit role change (edge -> direct) does NOT carry over egress settings.
            rc, _out, err, _calls, _rec, _wv, _wh, _rv, _sb = self._run_self_steal_wizard(
                d,
                "y\nsite.example.org\n443\n0.0.0.0\n127.0.0.1:8443\n",
                role_arg="direct",
            )
            self.assertEqual(rc, 0, msg=err)
            switched_cfg = setup.json.loads((d / "config.json").read_text(encoding="utf-8"))
            self.assertNotIn("egress_upstreams", switched_cfg)
            self.assertNotIn("egress_strategy", switched_cfg)

    def test_self_steal_preflight_failure_leaves_config_and_allowed_snis_untouched(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            orig_cfg = '{"role":"direct","sni":"old.example.org","cover":"127.0.0.1:8443"}\n'
            (d / "config.json").write_text(orig_cfg, encoding="utf-8")
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    image: old\n", encoding="utf-8")
            (d / ".env").write_text("MTEVIL_PORT=443\n", encoding="utf-8")

            rc, _out, err, _calls, rec_snis, _wv, _wh, _rv, _sb = self._run_self_steal_wizard(
                d,
                "y\nsite.example.org\n443\n0.0.0.0\n127.0.0.1:8443\n",
                cover_check_ok=(False, "verify error:self-signed"),
            )
            self.assertEqual(rc, 1)
            self.assertIn("Проверка cover перед развёртыванием не пройдена", err)
            self.assertEqual((d / "config.json").read_text(encoding="utf-8"), orig_cfg)
            rec_snis.assert_not_called()

    def test_self_steal_rollback_on_broken_https_and_failed_telegram_and_fresh_stop(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            orig_cfg = '{"role":"direct","sni":"old.example.org","cover":"127.0.0.1:8443"}\n'
            (d / "config.json").write_text(orig_cfg, encoding="utf-8")
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    image: old\n", encoding="utf-8")
            (d / ".env").write_text("MTEVIL_PORT=443\n", encoding="utf-8")

            # 1. Healthy container with broken HTTPS fallback triggers rollback.
            rc, _out, err, calls, _rec, write_vol, wait_h, _rv, _sb = self._run_self_steal_wizard(
                d,
                "y\nsite.example.org\n443\n0.0.0.0\n127.0.0.1:8443\n",
                local_https_ok=(False, "connection reset"),
            )
            self.assertEqual(rc, 1)
            self.assertIn("Проверка локального HTTPS GET", err)
            self.assertEqual((d / "config.json").read_text(encoding="utf-8"), orig_cfg)
            self.assertTrue(any("--force-recreate" in c for c in calls))
            self.assertEqual(wait_h.call_count, 2)
            self.assertTrue(any("allowed-sni.txt" in str(c) for c in write_vol.call_args_list))

            # 2. Failed Telegram probe after HTTPS succeeds triggers rollback.
            rc2, _out2, err2, calls2, _rec2, _wv2, wait_h2, _rv2, _sb2 = self._run_self_steal_wizard(
                d,
                "y\nsite.example.org\n443\n0.0.0.0\n127.0.0.1:8443\n",
                telegram_ok=(False, "dc_timeout"),
            )
            self.assertEqual(rc2, 1)
            self.assertIn("Сквозная проверка Telegram через self-steal не пройдена", err2)
            self.assertEqual((d / "config.json").read_text(encoding="utf-8"), orig_cfg)
            self.assertTrue(any("--force-recreate" in c for c in calls2))
            self.assertEqual(wait_h2.call_count, 2)

        # 3. Fresh install failure stops & removes failed candidate and cleans newly created state files.
        with tempfile.TemporaryDirectory() as td_fresh:
            d_fresh = Path(td_fresh)
            rc3, _out3, err3, calls3, _rec3, _wv3, _wh3, rem_vol, _sb3 = self._run_self_steal_wizard(
                d_fresh,
                "site.example.org\n443\n0.0.0.0\n127.0.0.1:8443\n",
                telegram_ok=(False, "dc_timeout"),
                had_allowed_sni=False,
                had_users_json=False,
                created_proxy_secret=True,
            )
            self.assertEqual(rc3, 1)
            self.assertIn("Неудачный кандидат остановлен", err3)
            self.assertTrue(any("stop" in c for c in calls3))
            self.assertTrue(any("rm" in c for c in calls3))
            removed_paths = [c[0][1] for c in rem_vol.call_args_list]
            self.assertIn("/var/lib/mtevil/allowed-sni.txt", removed_paths)
            self.assertIn("/var/lib/mtevil/proxy-secret", removed_paths)
            self.assertIn("/var/lib/mtevil/users.json", removed_paths)

    def test_self_steal_success_when_public_address_is_unreachable(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            rc, out, err, _calls, _rec, _wv, _wh, _rv, _sb = self._run_self_steal_wizard(
                d,
                "site.example.org\n443\n0.0.0.0\n127.0.0.1:8443\n",
                public_https_ok=(False, "timed out"),
                public_port_status=("unreachable", "timed out"),
            )
            self.assertEqual(rc, 0, msg=err)
            self.assertIn("Локальный вход: HTTPS GET", out)
            self.assertIn("Публичный HTTPS GET", err)
            self.assertIn("откат не требуется", err)
            self.assertTrue((d / "config.json").is_file())

    def test_source_build_after_rollback_uses_a_separate_image_tag(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            rb = "mtevil:rollback-mtevil-direct"
            (d / "config.json").write_text('{"role":"direct","sni":"old.example.org","cover":"127.0.0.1:8443"}\n')
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    image: " + rb + "\n")
            (d / ".env").write_text(f"MTEVIL_IMAGE={rb}\nMTEVIL_PORT=443\n")
            rc, _, err, calls, *_ = self._run_self_steal_wizard(
                d, "y\nsite.example.org\n443\n0.0.0.0\n127.0.0.1:8443\n",
                prev_image_id="sha256:" + "a" * 64, build_image=rb, real_snapshot=True,
            )
            self.assertEqual(rc, 0, err)
            self.assertTrue(any("build" in args for args in calls))
            self.assertIn(f"MTEVIL_IMAGE={rb}\n", (d / ".env.rollback").read_text())
            self.assertNotIn(rb, (d / ".env").read_text())

    def test_rejected_preflight_preserves_previous_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "config.json").write_text('{"role":"direct","sni":"old.example.org","cover":"127.0.0.1:8443"}\n')
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    image: mtevil:local\n")
            (d / ".env").write_text("MTEVIL_IMAGE=mtevil:local\nMTEVIL_PORT=443\n")
            old = {"rollback.json": b'{"version":"v0.7.0"}', ".env.rollback": b"old",
                   "compose.yaml.rollback": b"previous", "config.json.rollback": b"{}"}
            for name, data in old.items():
                (d / name).write_bytes(data)
            rc, _, err, *_ = self._run_self_steal_wizard(
                d, "y\nsite.example.org\n443\n0.0.0.0\n127.0.0.1:8443\n",
                check_config_rc=1, prev_image_id="sha256:" + "a" * 64, real_snapshot=True,
            )
            self.assertEqual(rc, 1)
            self.assertIn("Конфигурация не прошла проверку", err)
            self.assertFalse((d / ".update-pending").exists())
            self.assertEqual({name: (d / name).read_bytes() for name in old}, old)

    def test_self_steal_failed_check_config_skips_allowed_sni_and_image_pin_verified(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "config.json").write_text('{"role":"direct","sni":"old.example.org","cover":"127.0.0.1:8443"}\n', encoding="utf-8")
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    image: mtevil:local\n", encoding="utf-8")
            (d / ".env").write_text("MTEVIL_IMAGE=mtevil:local\nMTEVIL_PORT=443\n", encoding="utf-8")

            # 1. Failed --check-config never writes allowed-sni.txt.
            rc, _out, err, _calls, rec_snis, _wv, _wh, _rv, save_rb = self._run_self_steal_wizard(
                d,
                "y\nsite.example.org\n443\n0.0.0.0\n127.0.0.1:8443\n",
                check_config_rc=1,
                prev_image_id="sha256:old111",
            )
            self.assertEqual(rc, 1)
            self.assertIn("Конфигурация не прошла проверку", err)
            rec_snis.assert_not_called()
            save_rb.assert_called_once()

            # 2. Failed probe with mismatched restored image ID flags mismatch.
            rc2, _out2, err2, _calls2, _rec2, _wv2, _wh2, _rv2, _sb2 = self._run_self_steal_wizard(
                d,
                "y\nsite.example.org\n443\n0.0.0.0\n127.0.0.1:8443\n",
                local_https_ok=(False, "502 Bad Gateway"),
                prev_image_id="sha256:old111",
                restored_image_id="sha256:wrong222",
            )
            self.assertEqual(rc2, 1)
            self.assertIn("другим image ID", err2)

    def test_edge_nondefault_egress_token_file_rotation_and_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            custom_path = "/var/lib/mtevil/custom-edge-tok"
            (d / "config.json").write_text(
                setup.json.dumps(
                    {
                        "role": "direct",
                        "listen": "0.0.0.0:443",
                        "sni": "old.example.org",
                        "cover": "127.0.0.1:8443",
                        "egress_upstreams": ["10.0.0.2:29443"],
                        "egress_token_file": custom_path,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    image: old\n", encoding="utf-8")
            (d / ".env").write_text("MTEVIL_PORT=443\n", encoding="utf-8")

            new_tok = "b" * 32
            rc, _out, err, _calls, _rec, write_vol, _wh, rem_vol, _sb = self._run_self_steal_wizard(
                d,
                f"y\nsite.example.org\n443\n0.0.0.0\n127.0.0.1:8443\n10.0.0.2:29443\nn\n{new_tok}\n",
                role_arg="edge",
                existing_token="a" * 32,
                telegram_ok=(False, "dc_timeout"),
            )
            self.assertEqual(rc, 1, msg=err)
            write_calls = [(c[0][1], c[0][2]) for c in write_vol.call_args_list]
            self.assertIn((f"{custom_path}.candidate", new_tok), write_calls)
            self.assertIn((custom_path, new_tok), write_calls)
            self.assertIn((custom_path, "a" * 32), write_calls)
            self.assertIn(f"{custom_path}.candidate", [c[0][1] for c in rem_vol.call_args_list])

    def test_probe_local_https_get_split_reads_truncated_redirects_and_502(self):
        import ssl

        class FakeTlsSock:
            def __init__(self, chunks: list[bytes]):
                self._chunks = list(chunks)

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def version(self):
                return "TLSv1.3"

            def getpeercert(self):
                return {"subject": ((("commonName", "site.example.org"),),)}

            def sendall(self, _data):
                return None

            def recv(self, _n):
                return self._chunks.pop(0) if self._chunks else b""

        class FakeCtx:
            def __init__(self, chunks):
                self._chunks = chunks

            def wrap_socket(self, _sock, server_hostname=None):
                return FakeTlsSock(self._chunks)

        def run_probe(chunks):
            with (
                mock.patch("socket.create_connection", return_value=mock.MagicMock()),
                mock.patch.object(ssl, "create_default_context", return_value=FakeCtx(chunks)),
            ):
                return setup.probe_local_https_get("127.0.0.1", 443, "site.example.org")

        ok_split, msg_split = run_probe([b"HTTP/1.1 ", b"302 Found", b"\r\nLocation: /ok\r\n\r\n"])
        self.assertTrue(ok_split, msg=msg_split)
        self.assertIn("302 Found", msg_split)

        ok_404, msg_404 = run_probe([b"HTTP/1.1 404 Not Found\r\n\r\n"])
        self.assertTrue(ok_404, msg=msg_404)

        ok_trunc, msg_trunc = run_probe([b"HTTP/"])
        self.assertFalse(ok_trunc)
        self.assertIn("неполный", msg_trunc)

        ok_502, msg_502 = run_probe([b"HTTP/1.1 502 Bad Gateway\r\n\r\n"])
        self.assertFalse(ok_502)
        self.assertIn("502 Bad Gateway", msg_502)

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux Docker host")
    def test_linux_real_two_image_rollback_restores_image_id_and_telegram(self):
        image = self._local_image()
        if image is None:
            self.skipTest("no local mtevil image available")

        port = self._free_port()
        ns = self._namespace()
        proj = f"mtevil-twoimg-{ns}-{port}"
        shared_tag = f"mtevil:test-two-img-{ns}-{port}"
        dc = _MockTelegramDcServer()
        setup.run(["docker", "image", "tag", image, shared_tag])

        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as bad_ctx:
            d = Path(td)
            base = setup.compose_cmd(d, proj)
            try:
                # 1. Deploy good image under shared_tag and verify Telegram E2E.
                stdin_good = f"{port}\n0.0.0.0\nmozilla.org\nmozilla.org:443\ny\n"
                err_good = io.StringIO()
                with (
                    mock.patch.object(sys, "argv", ["setup.py", "--mode", "advanced", "--role", "direct", "--dir", str(d), "--project", proj, "--image", shared_tag, "--no-build", "--network-host"]),
                    mock.patch.object(setup, "prompt_client_address", return_value=("127.0.0.1", None)),
                    mock.patch.object(setup, "check_cover_from_container", return_value=(True, "ok")),
                    mock.patch.object(setup, "probe_cover_reachable", return_value=(True, "TLSv1.3")),
                    mock.patch.object(setup, "verify_telegram_e2e", return_value=(True, "mock")),
                    mock.patch.object(sys, "stdin", io.StringIO(stdin_good)),
                    mock.patch.object(sys, "stdout", io.StringIO()),
                    mock.patch.object(sys, "stderr", err_good),
                ):
                    self.assertEqual(setup.main(), 0, msg=err_good.getvalue())

                cfg = setup.json.loads((d / "config.json").read_text(encoding="utf-8"))
                cfg["dc"] = [f"{i}=127.0.0.1:{dc.port}" for i in range(1, 6)]
                (d / "config.json").write_text(setup.json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
                setup.run(base + ["up", "-d", "--force-recreate", setup.compose_service(base)])
                setup.wait_healthy(base)
                orig_img_id, _, _ = setup.inspect_current_deployment(d, proj, shared_tag)
                self.assertIsNotNone(orig_img_id)
                ok_before, detail_before = setup.verify_telegram_e2e(base, attempts=2, delay_s=0.5, dc=2)
                self.assertTrue(ok_before, msg=detail_before)

                # 2. Build a distinct failing candidate image under the exact same shared_tag.
                # Compose run passes --check-config explicitly. Run that check
                # normally and simulate a hung service only on compose up.
                entrypoint = [
                    "/bin/sh", "-c",
                    'if [ "$#" -gt 0 ]; then exec /usr/local/bin/mtevil "$@"; fi; exec sleep 300',
                    "rollback-fixture",
                ]
                (Path(bad_ctx) / "Dockerfile").write_text(
                    f"FROM {shared_tag}\nENTRYPOINT {setup.json.dumps(entrypoint)}\nCMD []\n",
                    encoding="utf-8",
                )
                setup.run(["docker", "build", "-t", shared_tag, bad_ctx])
                bad_img_id, _, _ = setup.inspect_image_metadata(shared_tag)
                self.assertIsNotNone(bad_img_id)
                self.assertNotEqual(bad_img_id, orig_img_id)

                # 3. Reconfigure with --self-steal using shared_tag: pins orig_img_id, fails healthcheck/HTTPS, rolls back.
                orig_wait = setup.wait_healthy
                started_images = []

                def fast_wait(b, timeout_s=45):
                    cid = setup.run(b + ["ps", "-q", setup.compose_service(b)]).stdout.strip()
                    started_images.append(setup.run(["docker", "inspect", "-f", "{{.Image}}", cid]).stdout.strip())
                    return orig_wait(b, timeout_s=6)

                with (
                    mock.patch.object(sys, "argv", ["setup.py", "--self-steal", "--no-build", "--dir", str(d), "--project", proj, "--image", shared_tag]),
                    mock.patch.object(setup, "prompt_client_address", return_value=("127.0.0.1", None)),
                    mock.patch.object(setup, "check_cover_from_container", return_value=(True, "ok")),
                    mock.patch.object(setup, "wait_healthy", side_effect=fast_wait),
                    mock.patch.object(sys, "stdin", io.StringIO(f"y\nmozilla.org\n{port}\n0.0.0.0\n127.0.0.1:8443\n")),
                    mock.patch.object(sys, "stdout", io.StringIO()),
                    mock.patch.object(sys, "stderr", io.StringIO()),
                ):
                    rc = setup.main()
                self.assertEqual(rc, 1)

                self.assertIn(bad_img_id, started_images, "candidate did not reach the health check")
                restored_id, _, _ = setup.inspect_current_deployment(d, proj, f"mtevil:rollback-{proj}")
                self.assertEqual(restored_id, orig_img_id)
                ok_after, detail_after = setup.verify_telegram_e2e(base, attempts=2, delay_s=0.5, dc=2)
                self.assertTrue(ok_after, msg=detail_after)
            finally:
                dc.close()
                setup.run(base + ["down", "-v", "--remove-orphans"], check=False)
                setup.run(["docker", "rmi", "-f", shared_tag, f"mtevil:rollback-{proj}"], check=False)

    def test_format_cover_status_lines(self):
        cfg = {"role": "direct", "sni": "site.example.org", "cover": "127.0.0.1:8443"}
        with mock.patch.object(setup, "probe_cover_status", return_value=(True, "TLSv1.3, HTTP/1.1 200 OK", 45)):
            lines_ok = setup.format_cover_status_lines("direct", cfg, "0.0.0.0", "443")
        self.assertEqual(len(lines_ok), 1)
        self.assertIn("HTTPS GET OK", lines_ok[0])
        self.assertIn("45 дн.", lines_ok[0])

        with mock.patch.object(setup, "probe_cover_status", return_value=(True, "TLSv1.3, HTTP/1.1 200 OK", 10)):
            lines_warn = setup.format_cover_status_lines("direct", cfg, "0.0.0.0", "443")
        self.assertEqual(len(lines_warn), 2)
        self.assertIn("10 дн.", lines_warn[1])
        self.assertIn("< 14", lines_warn[1])

        with mock.patch.object(setup, "probe_cover_status", return_value=(False, "502 Bad Gateway", None)):
            lines_err = setup.format_cover_status_lines("direct", cfg, "0.0.0.0", "443")
        self.assertEqual(len(lines_err), 1)
        self.assertIn("ошибка (502 Bad Gateway)", lines_err[0])

    def test_announce_release_regex_accepts_alpha_beta_rc_and_stable(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "announce_release",
            Path(__file__).resolve().parent.parent / ".github" / "announce_release.py",
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for valid in ("v0.3.3", "v1.0.0", "v0.1.0-alpha.12", "v0.4.0-beta.1", "v0.3.3-rc.2"):
            self.assertIsNotNone(mod.RELEASE_TAG.fullmatch(valid), valid)
        for invalid in ("0.3.3", "v01.2.3", "v1.2", "main", "v1.0.0-"):
            self.assertIsNone(mod.RELEASE_TAG.fullmatch(invalid), invalid)

    def test_announce_release_pins_only_stable_releases(self):
        import importlib.util
        import os

        spec = importlib.util.spec_from_file_location(
            "announce_release",
            Path(__file__).resolve().parent.parent / ".github" / "announce_release.py",
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        for tag, expect_pin in (("v0.3.4", True), ("v0.3.4-rc.1", False)):
            pinned_calls = []
            with mock.patch.dict(
                os.environ,
                {
                    "TELEGRAM_BOT_TOKEN": "123:abc",
                    "TELEGRAM_CHAT_ID": "@mtevil_chat",
                    "TELEGRAM_MESSAGE_THREAD_ID": "22",
                    "GITHUB_REPOSITORY": "RsNest/mtevil",
                },
                clear=False,
            ), mock.patch.object(
                mod,
                "github_api",
                side_effect=[
                    {"id": 99, "draft": False, "body": "- Исправили загрузку", "html_url": f"https://github.com/RsNest/mtevil/releases/tag/{tag}"},
                    {},
                ],
            ), mock.patch.object(
                mod, "send_telegram", return_value=("sent", "777")
            ), mock.patch.object(
                mod,
                "pin_telegram_message",
                side_effect=lambda tok, ch, mid: pinned_calls.append((tok, ch, mid)) or (True, "pinned"),
            ):
                rc = mod.main(tag)
            self.assertEqual(rc, 0)
            if expect_pin:
                self.assertEqual(pinned_calls, [("123:abc", "@mtevil_chat", "777")])
            else:
                self.assertEqual(pinned_calls, [])

        # Pin failure must warn without failing the announcement job.
        with mock.patch.dict(
            os.environ,
            {
                "TELEGRAM_BOT_TOKEN": "123:abc",
                "TELEGRAM_CHAT_ID": "@mtevil_chat",
                "TELEGRAM_MESSAGE_THREAD_ID": "22",
                "GITHUB_REPOSITORY": "RsNest/mtevil",
            },
            clear=False,
        ), mock.patch.object(
            mod,
            "github_api",
            side_effect=[
                {"id": 99, "draft": False, "body": "- Исправили загрузку", "html_url": "https://github.com/RsNest/mtevil/releases/tag/v0.3.4"},
                {},
            ],
        ), mock.patch.object(
            mod, "send_telegram", return_value=("sent", "778")
        ), mock.patch.object(
            mod, "pin_telegram_message", return_value=(False, "Telegram HTTP 403")
        ):
            self.assertEqual(mod.main("v0.3.4"), 0)

    def test_webproxy_vectors_validators_and_link_derivation(self):
        # Normative bridge capability vectors from telegramdesktop/tproxy-server (PROTOCOL.md & BASE_PATH.md)
        self.assertEqual(
            setup.derive_webproxy_capability(
                "proxy.example.com", "", "000102030405060708090a0b0c0d0e0f"
            ),
            "MHLEY5PmW1GWqJkSrlmJpvJUiLhBH_QKy6yKg8a0JPk",
        )
        self.assertEqual(
            setup.derive_webproxy_capability(
                "proxy.example.com", "", "dd000102030405060708090a0b0c0d0e0f"
            ),
            "IpJrt3e7sKtzPyoXy6w-Zj6GGEvsvclN66JzQEfPYLA",
        )
        self.assertEqual(
            setup.derive_webproxy_capability(
                "proxy.example.com", "dobry-cola-super-app", "000102030405060708090a0b0c0d0e0f"
            ),
            "hHz99Xs93EN1j91G9gpNepXwGNNt5YdAFkEVk_LlqdQ",
        )
        self.assertEqual(
            setup.derive_webproxy_capability(
                "proxy.example.com", "dobry-cola-super-app", "dd000102030405060708090a0b0c0d0e0f"
            ),
            "TGUkZaevsavLbHvlNWipnRoYxgzZ51ioWvbxgGT3wHo",
        )

        # Normative link format vectors from tproxy-server README.md
        root_links = setup.format_webproxy_links(
            "proxy.example.com", "", "000102030405060708090a0b0c0d0e0f"
        )
        self.assertEqual(
            root_links["tme"],
            "https://t.me/webproxy?server=proxy.example.com&secret=000102030405060708090a0b0c0d0e0f",
        )
        self.assertEqual(
            root_links["tg"],
            "tg://webproxy?server=proxy.example.com&secret=000102030405060708090a0b0c0d0e0f",
        )
        pref_links = setup.format_webproxy_links(
            "proxy.example.com", "phcf2vfe7zgbrslg", "8561944064fc730cbfa4473562d8ec59"
        )
        self.assertEqual(pref_links["secret"], "cIVhlEBk_HMMv6RHNWLY7Fk")
        self.assertEqual(
            pref_links["tme"],
            "https://t.me/webproxy?server=proxy.example.com%2Fphcf2vfe7zgbrslg&secret=cIVhlEBk_HMMv6RHNWLY7Fk",
        )

        # Validators & IDNA Punycode normalization
        self.assertEqual(setup.validate_webproxy_hostname("пример.рф"), "xn--e1afmkfd.xn--p1ai")
        with self.assertRaises(ValueError):
            setup.validate_webproxy_hostname("203.0.113.10")
        with self.assertRaises(ValueError):
            setup.validate_webproxy_hostname("https://proxy.example.com")
        with self.assertRaises(ValueError):
            setup.validate_webproxy_base_path("/leading")
        self.assertEqual(setup.validate_webproxy_base_path("App_1/bridge-v2"), "App_1/bridge-v2")
        self.assertEqual(setup.validate_webproxy_upstream("http://127.0.0.1:3000/"), "http://127.0.0.1:3000")
        with self.assertRaises(ValueError):
            setup.validate_webproxy_upstream("https://127.0.0.1:3000")
        with self.assertRaises(ValueError):
            setup.validate_loopback_endpoint("0.0.0.0:8080")

        df = setup.render_tproxy_dockerfile()
        self.assertIn(setup.TPROXY_SERVER_COMMIT, df)
        self.assertIn(setup.TPROXY_SERVER_TARBALL_SHA256, df)
        self.assertIn("USER 10001:10001", df)
        caddy_s, nginx_s = setup.render_webproxy_reverse_proxy_snippets("proxy.example.com", "t7k2xw", "127.0.0.1:8080")
        self.assertIn("handle /t7k2xw/*", caddy_s)
        self.assertIn("access_log off;", nginx_s)
        self.assertIn("location /t7k2xw/", nginx_s)

    def test_webproxy_wizard_reconfigure_link_status_and_rollback(self):
        import json

        with mock.patch.object(setup, "ask", return_value="4"), mock.patch("builtins.print"):
            self.assertEqual(setup.choose_wizard_mode(), "webproxy")
        with mock.patch.object(setup, "ask", return_value="4"), mock.patch("builtins.print"):
            self.assertEqual(setup.choose_wizard_mode(default="webproxy"), "webproxy")

        sec_default = "8561944064fc730cbfa4473562d8ec59"
        sec_alice = "000102030405060708090a0b0c0d0e0f"

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            # Seed existing edge installation with custom settings to verify preservation + rollback
            orig_cfg = {
                "role": "edge",
                "listen": "0.0.0.0:443",
                "secret_file": "/var/lib/mtevil/proxy-secret",
                "users_file": "/var/lib/mtevil/users.json",
                "replay_file": "/var/lib/mtevil-replay/replay.bin",
                "sni": "mozilla.org",
                "cover": "mozilla.org:443",
                "egress_upstreams": ["10.99.0.2:29443"],
                "egress_strategy": "ordered",
                "egress_token_file": "/var/lib/mtevil/custom-tok",
                "max_connections": 512,
                "me": {"enabled": True, "fallback_to_direct": True},
            }
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    image: mtevil:local\n", encoding="utf-8")
            (d / ".env").write_text("MTEVIL_PROJECT=mtevil-edge\nMTEVIL_IMAGE=mtevil:local\nMTEVIL_BIND=0.0.0.0\nMTEVIL_PORT=443\n", encoding="utf-8")
            (d / "config.json").write_text(json.dumps(orig_cfg), encoding="utf-8")

            def run_wp_attempt(*, tp_check_rc=0, readyz_ok=(True, "ok")):
                stdin_lines = "\n".join(
                    [
                        "y",                     # confirm reconfigure
                        "proxy.example.com",     # public_hostname
                        "phcf2vfe7zgbrslg",      # base_path
                        "websocket",             # carrier_mode
                        "127.0.0.1:8080",        # listen
                        "127.0.0.1:8081",        # admin_listen
                        "static",                # site mode
                        "127.0.0.1",             # mtevil bind_ip
                        "2398",                  # mtevil port
                        "10.99.0.2:29443",       # egress upstream
                        "y",                     # keep existing MTV2 token
                    ]
                ) + "\n"

                def fake_run(cmd, **_kw):
                    cmd_l = list(cmd)
                    if "-check" in cmd_l:
                        return mock.Mock(returncode=tp_check_rc, stdout="", stderr="bad tproxy cfg" if tp_check_rc else "")
                    return mock.Mock(returncode=0, stdout="ok", stderr="")

                def fake_read_vol(_base, path):
                    if path.endswith("proxy-secret"):
                        return sec_default
                    if path.endswith("users.json"):
                        return json.dumps({"alice": sec_alice})
                    return "00" * 16

                import contextlib

                out_b, err_b = io.StringIO(), io.StringIO()
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(sys, "argv", ["mtevilctl", "setup", "--webproxy", "--no-build", "--dir", str(d)]))
                    stack.enter_context(mock.patch.object(setup, "check_prerequisites"))
                    stack.enter_context(mock.patch.object(setup, "deployment_owns_port", return_value=True))
                    stack.enter_context(mock.patch.object(setup, "is_port_available", return_value=True))
                    stack.enter_context(mock.patch.object(setup, "read_unprivileged_port_start", return_value=0))
                    stack.enter_context(mock.patch.object(setup, "inspect_current_deployment", return_value=("sha256:prev", None, "0.3.2")))
                    stack.enter_context(mock.patch.object(setup, "save_rollback_snapshot", return_value="mtevil:rollback-mtevil-edge"))
                    stack.enter_context(mock.patch.object(setup, "volume_file_exists", side_effect=lambda _b, p: not p.endswith(("tproxy-token.key", "tproxy-profiles.json"))))
                    stack.enter_context(mock.patch.object(setup, "ensure_generated_secret", return_value=False))
                    stack.enter_context(mock.patch.object(setup, "ensure_tproxy_token_key", return_value=True))
                    stack.enter_context(mock.patch.object(setup, "read_volume_secret", side_effect=fake_read_vol))
                    stack.enter_context(mock.patch.object(setup, "read_allowed_snis_from_volume", return_value=["mozilla.org"]))
                    stack.enter_context(mock.patch.object(setup, "record_allowed_snis_in_volume"))
                    stack.enter_context(mock.patch.object(setup, "write_volume_secret_stdin"))
                    rem_vol = stack.enter_context(mock.patch.object(setup, "remove_volume_file"))
                    stack.enter_context(mock.patch.object(setup, "wait_healthy"))
                    stack.enter_context(mock.patch.object(setup, "wait_service_healthy"))
                    stack.enter_context(mock.patch.object(setup, "probe_tproxy_readyz", return_value=readyz_ok))
                    stack.enter_context(mock.patch.object(setup, "verify_telegram_e2e", return_value=(True, "DC2 ping OK")))
                    stack.enter_context(mock.patch.object(setup, "probe_local_https_get", return_value=(False, "Connection refused")))
                    stack.enter_context(mock.patch.object(setup, "check_public_port_reachable", return_value=("unreachable", "closed")))
                    stack.enter_context(mock.patch.object(setup, "run", side_effect=fake_run))
                    stack.enter_context(mock.patch.object(sys, "stdin", io.StringIO(stdin_lines)))
                    stack.enter_context(mock.patch.object(sys, "stdout", out_b))
                    stack.enter_context(mock.patch.object(sys, "stderr", err_b))
                    rc = setup.main()
                return rc, out_b.getvalue(), err_b.getvalue(), rem_vol

            # 1) Failed tproxy -check preflight leaves live files untouched & removes candidate token key
            rc1, _o1, e1, rem1 = run_wp_attempt(tp_check_rc=1)
            self.assertEqual(rc1, 1)
            self.assertIn("Конфигурация tproxy-server не прошла проверку", e1)
            self.assertFalse((d / "tproxy.json").exists())
            self.assertEqual(json.loads((d / "config.json").read_text(encoding="utf-8"))["sni"], "mozilla.org")
            self.assertTrue(any("/var/lib/mtevil/tproxy-token.key" in c.args for c in rem1.call_args_list))

            # 2) Failed post-start /readyz rolls back live files & cleans newly created tproxy.json / tproxy.Dockerfile
            rc2, _o2, e2, rem2 = run_wp_attempt(readyz_ok=(False, "503 backend down"))
            self.assertEqual(rc2, 1)
            self.assertIn("Проверка готовности tproxy-server", e2)
            self.assertFalse((d / "tproxy.json").exists())
            self.assertFalse((d / "tproxy.Dockerfile").exists())
            self.assertEqual(json.loads((d / "config.json").read_text(encoding="utf-8"))["sni"], "mozilla.org")

            # 3) Successful webproxy setup preserves edge settings, enables dd, writes sidecar & prints links
            rc3, o3, e3, _rem3 = run_wp_attempt()
            self.assertEqual(rc3, 0, e3)
            new_cfg = json.loads((d / "config.json").read_text(encoding="utf-8"))
            self.assertTrue(new_cfg["enable_dd"])
            self.assertEqual(new_cfg["max_connections"], 512)
            self.assertEqual(new_cfg["egress_token_file"], "/var/lib/mtevil/custom-tok")
            self.assertTrue(new_cfg["me"]["enabled"])
            self.assertEqual(new_cfg["listen"], "127.0.0.1:2398")
            self.assertTrue((d / "tproxy.json").is_file())
            self.assertTrue((d / "tproxy.Dockerfile").is_file())
            self.assertTrue((d / "Caddyfile.webproxy.example").is_file())
            self.assertTrue((d / "nginx.webproxy.example").is_file())
            self.assertIn("tproxy:", (d / "compose.yaml").read_text(encoding="utf-8"))
            self.assertIn(
                "https://t.me/webproxy?server=proxy.example.com%2Fphcf2vfe7zgbrslg&secret=cIVhlEBk_HMMv6RHNWLY7Fk",
                o3,
            )

            # 4) mtevilctl link --all and status work on the webproxy deployment
            link_out = io.StringIO()
            with (
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "volume_file_exists", return_value=True),
                mock.patch.object(
                    setup,
                    "read_volume_secret",
                    side_effect=lambda _b, p: sec_default if p.endswith("proxy-secret") else json.dumps({"alice": sec_alice}),
                ),
                mock.patch.object(sys, "stdout", link_out),
            ):
                self.assertEqual(setup.run_link_command(d, all_users=True), 0)
            self.assertIn("[default] https://t.me/webproxy?", link_out.getvalue())
            self.assertIn("[alice] tg://webproxy?", link_out.getvalue())

            saved_post = setup.load_existing_defaults(d)
            with (
                mock.patch.object(setup, "run", return_value=mock.Mock(returncode=0, stdout="cid123\n", stderr="")),
                mock.patch.object(setup, "probe_tproxy_readyz", return_value=(True, "ok")),
            ):
                wp_stat = setup.format_webproxy_status_lines(["docker", "compose"], saved_post)
            self.assertEqual(len(wp_stat), 1)
            self.assertIn("ready (proxy.example.com/phcf2vfe7zgbrslg", wp_stat[0])

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux Docker host")
    def test_linux_real_webproxy_tproxy_sidecar_bridge_site_and_user_sync(self):
        image = self._local_image()
        if image is None:
            self.skipTest("no local mtevil image available")

        used_ports: set[int] = set()

        def next_distinct_port() -> int:
            for _ in range(20):
                cand = self._free_port()
                if cand not in used_ports:
                    used_ports.add(cand)
                    return cand
            self.fail("could not allocate distinct free port")

        mtevil_port = next_distinct_port()
        tp_listen_port = next_distinct_port()
        tp_admin_port = next_distinct_port()
        ns = self._namespace()
        proj = f"mtevil-wp-{ns}-{mtevil_port}"
        tp_tag = f"mtevil-tproxy:test-{ns}-{mtevil_port}"
        dc = _MockTelegramDcServer()

        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as tp_ctx:
            d = Path(td)
            base = setup.compose_cmd(d, proj)
            try:
                # 1. Build the real pinned telegramdesktop/tproxy-server sidecar image.
                (Path(tp_ctx) / "Dockerfile").write_text(setup.render_tproxy_dockerfile(), encoding="utf-8")
                setup.run(["docker", "build", "-t", tp_tag, tp_ctx])

                # 2. Deploy mtevil + tproxy via setup --webproxy.
                stdin_wp = "\n".join(
                    [
                        "proxy.example.com",
                        "t7k2xw",
                        "websocket",
                        f"127.0.0.1:{tp_listen_port}",
                        f"127.0.0.1:{tp_admin_port}",
                        "static",
                        "127.0.0.1",
                        str(mtevil_port),
                    ]
                ) + "\n"
                err_wp = io.StringIO()
                out_wp = io.StringIO()
                with (
                    mock.patch.object(
                        sys,
                        "argv",
                        [
                            "setup.py",
                            "setup",
                            "--webproxy",
                            "--no-build",
                            "--dir",
                            str(d),
                            "--project",
                            proj,
                            "--image",
                            image,
                            "--tproxy-image",
                            tp_tag,
                        ],
                    ),
                    mock.patch.object(setup, "verify_telegram_e2e", return_value=(True, "mock-initial")),
                    mock.patch.object(setup, "probe_local_https_get", return_value=(False, "not-bound-443")),
                    mock.patch.object(setup, "check_public_port_reachable", return_value=("unreachable", "not-bound-443")),
                    mock.patch.object(sys, "stdin", io.StringIO(stdin_wp)),
                    mock.patch.object(sys, "stdout", out_wp),
                    mock.patch.object(sys, "stderr", err_wp),
                ):
                    self.assertEqual(setup.main(), 0, msg=err_wp.getvalue())

                # Point mtevil DCs to our local mock DC and verify real E2E + /readyz.
                cfg = setup.json.loads((d / "config.json").read_text(encoding="utf-8"))
                cfg["dc"] = [f"{i}=127.0.0.1:{dc.port}" for i in range(1, 6)]
                (d / "config.json").write_text(setup.json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
                setup.run(base + ["up", "-d", "--force-recreate", setup.compose_service(base), "tproxy"])
                setup.wait_healthy(base)
                setup.wait_service_healthy(base, "tproxy")

                ok_e2e, detail_e2e = setup.verify_telegram_e2e(base, attempts=2, delay_s=0.5, dc=2)
                self.assertTrue(ok_e2e, msg=detail_e2e)
                rd_ok, rd_detail = setup.probe_tproxy_readyz(f"127.0.0.1:{tp_admin_port}")
                self.assertTrue(rd_ok, msg=rd_detail)

                def http_get(path: str):
                    import urllib.error
                    import urllib.request

                    req = urllib.request.Request(
                        f"http://127.0.0.1:{tp_listen_port}{path}",
                        headers={"Host": "proxy.example.com", "X-Forwarded-For": "203.0.113.7"},
                        method="GET",
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=5) as resp:
                            return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8", errors="replace")
                    except urllib.error.HTTPError as exc:
                        return exc.code, dict(exc.headers.items()), exc.read().decode("utf-8", errors="replace")

                # 3. Unauthenticated GET / serves the static index.html; wrong bridge does NOT reveal bridge.
                st_root, _hdr_root, body_root = http_get("/")
                self.assertEqual(st_root, 200)
                self.assertIn("Service online.", body_root)

                st_bad, _hdr_bad, body_bad = http_get("/t7k2xw/?bridge=wrong")
                self.assertNotIn("https://proxy.example.com/t7k2xw/", body_bad)
                self.assertIn(st_bad, (200, 404))

                # 4. Authentic derived bridge capability serves the tproxy-server JS bridge with CSP!
                default_sec = setup.read_volume_secret(base, "/var/lib/mtevil/proxy-secret")
                cap_default = setup.derive_webproxy_capability("proxy.example.com", "t7k2xw", default_sec)
                st_br, hdr_br, body_br = http_get(f"/t7k2xw/?bridge={cap_default}")
                self.assertEqual(st_br, 200, msg=body_br[:300])
                hdr_lower = {k.lower(): v for k, v in hdr_br.items()}
                self.assertIn("content-security-policy", hdr_lower)
                self.assertIn("https://proxy.example.com/t7k2xw/", body_br)
                self.assertIn("websocket", body_br)

                # 5. mtevilctl user add bob syncs tproxy-profiles.json and activates bob's capability!
                with mock.patch.object(sys, "stdout", io.StringIO()):
                    self.assertEqual(setup.run_user_command(d, "add", "bob"), 0)
                setup.wait_service_healthy(base, "tproxy")
                users_map = setup.read_users_map_from_volume(base)
                self.assertIn("bob", users_map)
                cap_bob = setup.derive_webproxy_capability("proxy.example.com", "t7k2xw", users_map["bob"])
                st_bob, _hdr_bob, body_bob = http_get(f"/t7k2xw/?bridge={cap_bob}")
                self.assertEqual(st_bob, 200, msg=body_bob[:300])
                self.assertIn("https://proxy.example.com/t7k2xw/", body_bob)
            finally:
                dc.close()
                setup.run(base + ["down", "-v", "--remove-orphans"], check=False)
                setup.run(["docker", "rmi", "-f", tp_tag], check=False)

    def test_v040_validators_sni_hygiene_and_reverse_proxy_snippets(self):
        # 1. SNI / domain hygiene linter
        self.assertEqual(setup.lint_sni_hygiene("news-portal.example.org"), [])
        w_mtevil = setup.lint_sni_hygiene("mtevil-wizard.example.org")
        self.assertEqual(len(w_mtevil), 1)
        self.assertIn("'mtevil'", w_mtevil[0])
        w_multi = setup.lint_sni_hygiene("xray-vpn.example.com")
        self.assertIn("'vpn'", w_multi[0])
        self.assertIn("'xray'", w_multi[0])

        # 2. Egress upstream validator + secret WS path redaction
        self.assertEqual(setup.validate_egress_upstream("10.203.0.9:29443"), "10.203.0.9:29443")
        self.assertEqual(setup.validate_egress_upstream("tcp://10.203.0.9:29443"), "tcp://10.203.0.9:29443")
        self.assertEqual(
            setup.validate_egress_upstream("wss://CH.Example.com:443/ws/9f3c8a1b"),
            "wss://ch.example.com/ws/9f3c8a1b",
        )
        self.assertEqual(
            setup.validate_egress_upstream("wss://[2001:db8::1]:8443/ws/sec?connect=127.0.0.1:18443"),
            "wss://[2001:db8::1]:8443/ws/sec?connect=127.0.0.1:18443",
        )
        self.assertEqual(
            setup.redact_egress_upstream("wss://ch.example.com/ws/9f3c8a1b"),
            "wss://ch.example.com:443/***",
        )
        self.assertNotIn("9f3c8a1b", setup.redact_egress_upstream("wss://ch.example.com/ws/9f3c8a1b"))
        for bad in (
            "wss://ch.example.com/",
            "wss://ch.example.com",
            "wss://0.0.0.0/ws/abc",
            "wss://ch.example.com/ws/abc?bad=1",
            "wss://ch.example.com/ws/abc#frag",
        ):
            with self.assertRaises(ValueError, msg=bad):
                setup.validate_egress_upstream(bad)

        # 3. Reverse proxy & shared-443 & managed-caddy snippets
        eg_c, eg_n = setup.render_egress_ws_reverse_proxy_snippets("egress.example.com", "/ws/9f3c", "127.0.0.1:29443")
        self.assertIn("@mtevil_egress path /ws/9f3c", eg_c)
        self.assertIn("log_skip @mtevil_egress", eg_c)
        self.assertIn("location = /ws/9f3c", eg_n)
        self.assertIn("access_log off;", eg_n)
        loc_block = eg_n.split("location = /ws/9f3c", 1)[1].split("}", 1)[0]
        self.assertIn("access_log off;", loc_block)

        xr_s, ng_s = setup.render_shared_443_snippets("media.example.com", "127.0.0.1:24443")
        self.assertIn('"xver": 2', xr_s)
        self.assertIn("proxy_protocol on;", ng_s)
        self.assertIn("ssl_preread on;", ng_s)

        wp_c_cdn, wp_n_cdn = setup.render_webproxy_reverse_proxy_snippets(
            "proxy.example.com", "", "127.0.0.1:8080", cdn_mode=True
        )
        self.assertIn("Full (Strict)", wp_c_cdn)
        self.assertIn("$http_cf_connecting_ip", wp_n_cdn)

        comp = setup.render_compose(
            Path("."),
            Path("."),
            "direct",
            network_host=True,
            include_build=False,
            tproxy_sidecar={"config_name": "tproxy.json", "include_build": False},
            managed_caddy={"caddyfile_name": "Caddyfile"},
        )
        self.assertIn("\n  caddy:\n", comp)
        self.assertIn("caddy_data:", comp)
        self.assertIn("./Caddyfile:/etc/caddy/Caddyfile:ro", comp)

    def test_v040_egress_tuning_shared443_and_managed_caddy_commands(self):
        import contextlib
        import json

        with mock.patch.object(setup, "ask", return_value="5"), mock.patch("builtins.print"):
            self.assertEqual(setup.choose_wizard_mode(), "shared-443")

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            edge_cfg = {
                "role": "edge",
                "listen": "0.0.0.0:443",
                "secret_file": "/var/lib/mtevil/proxy-secret",
                "users_file": "/var/lib/mtevil/users.json",
                "replay_file": "/var/lib/mtevil-replay/replay.bin",
                "sni": "mozilla.org",
                "cover": "mozilla.org:443",
                "egress_upstreams": ["wss://ch.example.com/ws/topsecret1"],
                "egress_strategy": "ordered",
                "egress_hedge_ms": 400,
                "egress_token_file": "/var/lib/mtevil/egress-token",
            }
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    image: mtevil:local\n", encoding="utf-8")
            (d / ".env").write_text(
                "MTEVIL_PROJECT=mtevil-edge\nMTEVIL_IMAGE=mtevil:local\nMTEVIL_BIND=0.0.0.0\nMTEVIL_PORT=443\nMTEVIL_PUBLIC_HOST=203.0.113.5\n",
                encoding="utf-8",
            )
            (d / "config.json").write_text(json.dumps(edge_cfg), encoding="utf-8")

            def fake_ok_run(_cmd, **_kw):
                return mock.Mock(returncode=0, stdout="ok", stderr="")

            # 1. mtevilctl egress list redacts secret WS path; add / hedge / strategy / del work cleanly
            out_list = io.StringIO()
            with mock.patch.object(setup, "check_prerequisites"), mock.patch.object(sys, "stdout", out_list):
                self.assertEqual(setup.run_egress_command(d, "list"), 0)
            self.assertIn("wss://ch.example.com:443/***", out_list.getvalue())
            self.assertNotIn("topsecret1", out_list.getvalue())

            # Refuses deleting the sole upstream
            with mock.patch.object(setup, "check_prerequisites"), mock.patch.object(sys, "stderr", io.StringIO()):
                self.assertEqual(setup.run_egress_command(d, "del", "1"), 1)

            with (
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "run", side_effect=fake_ok_run),
                mock.patch.object(setup, "wait_healthy"),
                mock.patch.object(sys, "stdout", io.StringIO()),
            ):
                self.assertEqual(setup.run_egress_command(d, "add", "wss://nl.example.com/ws/topsecret2"), 0)
                self.assertEqual(setup.run_egress_command(d, "hedge", "250"), 0)
                self.assertEqual(setup.run_egress_command(d, "strategy", "round-robin"), 0)

            updated = json.loads((d / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(
                updated["egress_upstreams"],
                ["wss://ch.example.com/ws/topsecret1", "wss://nl.example.com/ws/topsecret2"],
            )
            self.assertEqual(updated["egress_hedge_ms"], 250)
            self.assertEqual(updated["egress_strategy"], "round-robin")

            with (
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "run", side_effect=fake_ok_run),
                mock.patch.object(setup, "wait_healthy"),
                mock.patch.object(sys, "stdout", io.StringIO()),
            ):
                self.assertEqual(setup.run_egress_command(d, "del", "2"), 0)
            self.assertEqual(len(json.loads((d / "config.json").read_text(encoding="utf-8"))["egress_upstreams"]), 1)

            # 2. mtevilctl tuning sets & clears client_mss / client_mss_bulk and warns about RFC 9293 upload
            out_tun = io.StringIO()
            with (
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "run", side_effect=fake_ok_run),
                mock.patch.object(setup, "wait_healthy"),
                mock.patch.object(sys, "stdout", out_tun),
            ):
                self.assertEqual(setup.run_tuning_command(d, handshake_mss="280", bulk_mss="1400"), 0)
            self.assertIn("RFC 9293", out_tun.getvalue())
            tun_cfg = json.loads((d / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(tun_cfg["client_mss"], 280)
            self.assertEqual(tun_cfg["client_mss_bulk"], 1400)

            with (
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "run", side_effect=fake_ok_run),
                mock.patch.object(setup, "wait_healthy"),
                mock.patch.object(sys, "stdout", io.StringIO()),
            ):
                self.assertEqual(setup.run_tuning_command(d, handshake_mss="off", bulk_mss="off"), 0)
            tun_cleared = json.loads((d / "config.json").read_text(encoding="utf-8"))
            self.assertNotIn("client_mss", tun_cleared)
            self.assertNotIn("client_mss_bulk", tun_cleared)

            # 3. Shared-443 wizard configures proxy_protocol=True and MTEVIL_PUBLIC_PORT=443
            d_sh = d / "shared443"
            stdin_sh = "\n".join(
                [
                    "media.example.org",   # SNI
                    "media.example.org:443",  # cover
                    "203.0.113.10",        # public_host
                    "24443",               # local port
                ]
            ) + "\n"
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(sys, "argv", ["mtevilctl", "setup", "--shared-443", "--no-build", "--dir", str(d_sh)]))
                stack.enter_context(mock.patch.object(setup, "check_prerequisites"))
                stack.enter_context(mock.patch.object(setup, "deployment_owns_port", return_value=True))
                stack.enter_context(mock.patch.object(setup, "is_port_available", return_value=True))
                stack.enter_context(mock.patch.object(setup, "read_unprivileged_port_start", return_value=0))
                stack.enter_context(mock.patch.object(setup, "volume_file_exists", return_value=True))
                stack.enter_context(mock.patch.object(setup, "ensure_generated_secret", return_value=False))
                stack.enter_context(mock.patch.object(setup, "read_allowed_snis_from_volume", return_value=[]))
                stack.enter_context(mock.patch.object(setup, "record_allowed_snis_in_volume"))
                stack.enter_context(mock.patch.object(setup, "check_cover_from_container", return_value=(True, "ok")))
                stack.enter_context(mock.patch.object(setup, "wait_healthy"))
                stack.enter_context(mock.patch.object(setup, "verify_telegram_e2e", return_value=(True, "ok")))
                stack.enter_context(mock.patch.object(setup, "check_public_port_reachable", return_value=("ok", "")))
                stack.enter_context(mock.patch.object(setup, "run", side_effect=fake_ok_run))
                stack.enter_context(mock.patch.object(sys, "stdin", io.StringIO(stdin_sh)))
                stack.enter_context(mock.patch.object(sys, "stdout", io.StringIO()))
                stack.enter_context(mock.patch.object(sys, "stderr", io.StringIO()))
                self.assertEqual(setup.main(), 0)

            sh_saved = setup.load_existing_defaults(d_sh)
            self.assertTrue(sh_saved["shared_443"])
            self.assertTrue(sh_saved["config"]["proxy_protocol"])
            self.assertEqual(setup.resolve_client_server_and_port(sh_saved), ("203.0.113.10", 443))
            self.assertTrue((d_sh / "xray.shared443.example.json").is_file())
            self.assertTrue((d_sh / "nginx.stream443.example.conf").is_file())

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux Docker host")
    def test_linux_real_wss_egress_and_shared443_e2e(self):
        img = self._local_image()
        if img is None:
            self.skipTest("no local mtevil image available")
        import os
        import shutil
        import ssl
        import subprocess
        import threading

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ca_key = root / "ca.key"
            ca_crt = root / "ca.pem"
            srv_key = root / "srv.key"
            srv_csr = root / "srv.csr"
            srv_ext = root / "srv.ext"
            srv_crt = root / "srv.pem"

            # 1. Generate ephemeral Root CA + leaf cert for egress.example.test via openssl
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(ca_key),
                    "-out",
                    str(ca_crt),
                    "-days",
                    "2",
                    "-subj",
                    "/CN=mtevil-test-ca",
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(srv_key),
                    "-out",
                    str(srv_csr),
                    "-subj",
                    "/CN=egress.example.test",
                ],
                check=True,
                capture_output=True,
            )
            srv_ext.write_text("subjectAltName=DNS:egress.example.test\n", encoding="utf-8")
            subprocess.run(
                [
                    "openssl",
                    "x509",
                    "-req",
                    "-in",
                    str(srv_csr),
                    "-CA",
                    str(ca_crt),
                    "-CAkey",
                    str(ca_key),
                    "-CAcreateserial",
                    "-out",
                    str(srv_crt),
                    "-days",
                    "2",
                    "-extfile",
                    str(srv_ext),
                ],
                check=True,
                capture_output=True,
            )
            ca_crt.chmod(0o644)

            dc = _MockTelegramDcServer()
            used_ports: set[int] = set()

            def next_port() -> int:
                for _ in range(20):
                    cand = self._free_port()
                    if cand not in used_ports:
                        used_ports.add(cand)
                        return cand
                self.fail("could not allocate distinct free port")

            eg_port = next_port()
            tls_port = next_port()
            edge_port = next_port()
            token_hex = "ab" * 16
            ws_secret_path = "/ws/e2e-live-secret-99"

            # 2. Local TLS 1.3 terminator forwarding encrypted WSS to 127.0.0.1:eg_port
            tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))
            tls_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tls_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tls_sock.bind(("127.0.0.1", tls_port))
            tls_sock.listen(32)
            stop_tls = threading.Event()

            def _pipe(src, dst):
                try:
                    while True:
                        chunk = src.recv(16384)
                        if not chunk:
                            try:
                                dst.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                            break
                        dst.sendall(chunk)
                except OSError:
                    pass
                finally:
                    try:
                        src.close()
                    except OSError:
                        pass

            def _tls_accept_loop():
                tls_sock.settimeout(0.5)
                while not stop_tls.is_set():
                    try:
                        raw_cl, _ = tls_sock.accept()
                    except TimeoutError:
                        continue
                    except OSError:
                        break
                    def _handle(cl_s):
                        try:
                            ssl_cl = tls_ctx.wrap_socket(cl_s, server_side=True)
                            be = socket.create_connection(("127.0.0.1", eg_port), timeout=3)
                            t1 = threading.Thread(target=_pipe, args=(ssl_cl, be), daemon=True)
                            t2 = threading.Thread(target=_pipe, args=(be, ssl_cl), daemon=True)
                            t1.start()
                            t2.start()
                        except Exception:
                            try:
                                cl_s.close()
                            except OSError:
                                pass
                    threading.Thread(target=_handle, args=(raw_cl,), daemon=True).start()

            tls_thread = threading.Thread(target=_tls_accept_loop, daemon=True)
            tls_thread.start()

            eg_dir = root / "egress"
            edge_dir = root / "edge"
            ns = self._namespace()
            eg_project = f"mtevil-eg-wss-{ns}"
            edge_project = f"mtevil-ed-wss-{ns}"
            eg_base = setup.compose_cmd(eg_dir, eg_project)
            edge_base = setup.compose_cmd(edge_dir, edge_project)
            try:
                # 3. Deploy egress container with --egress-ws
                stdin_eg = "\n".join(
                    [
                        "127.0.0.1",  # bind_ip
                        str(eg_port),
                        "y",          # Применить конфигурацию и запустить контейнер?
                        "y",          # Это первый узел egress (сгенерировать новый токен MTV2)?
                        "n",          # Показать сгенерированный токен MTV2?
                    ]
                ) + "\n"
                err_eg = io.StringIO()
                with (
                    mock.patch.object(
                        sys,
                        "argv",
                        [
                            "setup.py",
                            "--dir",
                            str(eg_dir),
                            "--project",
                            eg_project,
                            "--image",
                            img,
                            "--no-build",
                            "--egress-ws",
                            "--egress-ws-path",
                            ws_secret_path,
                            "--egress-domain",
                            "egress.example.test",
                        ],
                    ),
                    mock.patch.object(sys, "stdin", io.StringIO(stdin_eg)),
                    mock.patch.object(sys, "stdout", io.StringIO()),
                    mock.patch.object(sys, "stderr", err_eg),
                ):
                    self.assertEqual(setup.main(), 0, msg=err_eg.getvalue())

                self.assertTrue((eg_dir / "Caddyfile.egress.example").is_file())
                setup.write_volume_secret_stdin(eg_base, "/var/lib/mtevil/egress-token", token_hex)
                eg_cfg = setup.json.loads((eg_dir / "config.json").read_text(encoding="utf-8"))
                eg_cfg["dc"] = [f"{i}=127.0.0.1:{dc.port}" for i in range(1, 6)]
                (eg_dir / "config.json").write_text(setup.json.dumps(eg_cfg, indent=2) + "\n", encoding="utf-8")
                setup.run(eg_base + ["up", "-d", "--force-recreate", setup.compose_service(eg_base)])
                setup.wait_healthy(eg_base)

                # 4. Deploy edge container in --shared-443 mode dialing wss://egress.example.test
                wss_uri = f"wss://egress.example.test:{tls_port}{ws_secret_path}?connect=127.0.0.1:{tls_port}"
                edge_dir.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ca_crt, edge_dir / "egress-ca.pem")
                (edge_dir / "egress-ca.pem").chmod(0o644)

                stdin_ed = "\n".join(
                    [
                        "mozilla.org",       # sni
                        "mozilla.org:443",   # cover
                        "203.0.113.55",      # public_host
                        str(edge_port),      # local port
                        f"127.0.0.1:{eg_port}",  # initial raw tcp upstream for initial check-egress before mounting CA
                        token_hex,           # MTV2/MTV3 token
                    ]
                ) + "\n"
                err_ed = io.StringIO()
                with (
                    mock.patch.object(
                        sys,
                        "argv",
                        [
                            "setup.py",
                            "--dir",
                            str(edge_dir),
                            "--project",
                            edge_project,
                            "--image",
                            img,
                            "--no-build",
                            "--shared-443",
                            "--role",
                            "edge",
                        ],
                    ),
                    mock.patch.object(setup, "check_cover_from_container", return_value=(True, "ok")),
                    mock.patch.object(setup, "check_public_port_reachable", return_value=("ok", "")),
                    mock.patch.object(sys, "stdin", io.StringIO(stdin_ed)),
                    mock.patch.object(sys, "stdout", io.StringIO()),
                    mock.patch.object(sys, "stderr", err_ed),
                ):
                    self.assertEqual(setup.main(), 0, msg=err_ed.getvalue())

                # Mount CA cert and switch edge strictly to `wss://egress.example.test:...`!
                ed_cfg = setup.json.loads((edge_dir / "config.json").read_text(encoding="utf-8"))
                ed_cfg["egress_upstreams"] = [wss_uri]
                ed_cfg["egress_tls_ca_file"] = "/etc/mtevil/egress-ca.pem"
                (edge_dir / "config.json").write_text(setup.json.dumps(ed_cfg, indent=2) + "\n", encoding="utf-8")
                ed_comp = setup.render_compose(
                    Path("."),
                    edge_dir,
                    "edge",
                    "config.json",
                    network_host=True,
                    health_host="127.0.0.1",
                    health_port=edge_port,
                    include_build=False,
                    extra_volumes=["./egress-ca.pem:/etc/mtevil/egress-ca.pem:ro"],
                )
                (edge_dir / "compose.yaml").write_text(ed_comp, encoding="utf-8")
                setup.run(edge_base + ["up", "-d", "--force-recreate", setup.compose_service(edge_base)])
                setup.wait_healthy(edge_base)

                # Verify check-egress over real WSS + OpenSSL CA validation AND probe-telegram over PROXY v2 + WSS!
                with mock.patch.object(sys, "stdout", io.StringIO()) as chk_out:
                    self.assertEqual(setup.run_egress_command(edge_dir, "check"), 0)
                self.assertIn("wss://egress.example.test:", chk_out.getvalue())
                self.assertNotIn("e2e-live-secret-99", chk_out.getvalue())

                ok_tg, detail_tg = setup.verify_telegram_e2e(edge_base, attempts=2, delay_s=0.5, dc=2)
                self.assertTrue(ok_tg, msg=detail_tg)
            finally:
                stop_tls.set()
                try:
                    tls_sock.close()
                except OSError:
                    pass
                dc.close()
                setup.run(edge_base + ["down", "-v", "--remove-orphans"], check=False)
                setup.run(eg_base + ["down", "-v", "--remove-orphans"], check=False)

    def test_v041_hardening_experimental_labels_and_h2_log_warning(self):
        import contextlib

        mtevilctl_text = (Path(__file__).resolve().parent / "mtevilctl").read_text(encoding="utf-8")
        self.assertIn("[experimental]", mtevilctl_text)
        self.assertIn("--managed-caddy|--cdn experimental", mtevilctl_text)

        # CLI --help includes [experimental] markers for --managed-caddy and --cdn.
        help_buf = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["setup.py", "--help"]),
            contextlib.redirect_stdout(help_buf),
            self.assertRaises(SystemExit),
        ):
            setup.main()
        help_txt = help_buf.getvalue()
        self.assertIn("--managed-caddy", help_txt)
        self.assertIn("--cdn", help_txt)
        self.assertIn("[experimental]", help_txt)

        # tuning output marks [experimental]
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    image: x\n", encoding="utf-8")
            (d / ".env").write_text("MTEVIL_ROLE=direct\n", encoding="utf-8")
            (d / "config.json").write_text(
                '{"role":"direct","listen":"0.0.0.0:443","sni":"example.com","cover":"example.com:443"}\n',
                encoding="utf-8",
            )
            tun_out = io.StringIO()
            with (
                mock.patch.object(setup, "check_prerequisites"),
                contextlib.redirect_stdout(tun_out),
            ):
                rc = setup.run_tuning_command(d)
            self.assertEqual(rc, 0)
            self.assertIn("[experimental]", tun_out.getvalue())

        # H2: nginx location has explicit access_log off; Caddy has log_skip @mtevil_egress.
        eg_c, eg_n = setup.render_egress_ws_reverse_proxy_snippets("egress.example.com", "/ws/secret-token", "127.0.0.1:29443")
        self.assertIn("log_skip @mtevil_egress", eg_c)
        loc_block = eg_n.split("location = /ws/secret-token", 1)[1].split("}", 1)[0]
        self.assertIn("access_log off;", loc_block)

    def test_p1_repo_hygiene_linter_catches_leaks_and_passes_clean_tree(self):
        import importlib.util

        hygiene_path = Path(__file__).resolve().parent.parent / "scripts" / "check_repo_hygiene.py"
        spec = importlib.util.spec_from_file_location("check_repo_hygiene", str(hygiene_path))
        self.assertIsNotNone(spec)
        hygiene = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(hygiene)

        # Clean real repo passes cleanly.
        self.assertEqual(hygiene.scan_repo(hygiene.REPO_ROOT), [])

        # Temp directory catches non-allowlisted domain, public IP, partial CIDR, and AS number.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad_dom = "node.nonexistent-private-domain." + "tech"
            bad_ip = ".".join(["93", "184", "216", "34"])
            bad_pfx = ".".join(["93", "184"]) + "/16"
            bad_asn = "AS" + "12345"
            bad_isp1 = "МГ" + "ТС"
            bad_isp2 = "Ростеле" + "коме"
            bad_hoster = "Hetz" + "ner"
            (root / "clean.md").write_text("Host edge.example.org IP 203.0.113.10 IPv6 2001:db8::1 на российском провайдере\n", encoding="utf-8")
            (root / "bad_dom.md").write_text(f"SNI {bad_dom}\n", encoding="utf-8")
            (root / "bad_ip.md").write_text(f"Server 198.51.100.1 ok vs {bad_ip} bad and prefix {bad_pfx}\n", encoding="utf-8")
            (root / "bad_asn.md").write_text(f"Carrier {bad_asn}\n", encoding="utf-8")
            (root / "bad_isp.md").write_text(f"Link on {bad_isp1}, {bad_isp2} and {bad_hoster}\n", encoding="utf-8")
            with mock.patch.object(hygiene.subprocess, "check_output", side_effect=OSError("no git")):
                errs = hygiene.scan_repo(root)
            joined = "\n".join(errs)
            self.assertNotIn("clean.md", joined)
            self.assertIn("bad_dom.md", joined)
            self.assertIn("bad_ip.md", joined)
            self.assertIn("bad_asn.md", joined)
            self.assertEqual(joined.count("bad_isp.md"), 3)

        # Q2: legacy one-off ops scripts are absent from deploy/ and unused by Dockerfile / release.yml
        repo_root = hygiene.REPO_ROOT
        for removed_name in ("hour_monitor.py", "port443_guard.py", "window_capture.py"):
            self.assertFalse((repo_root / "deploy" / removed_name).exists(), msg=removed_name)
            self.assertNotIn(removed_name, (repo_root / "Dockerfile").read_text(encoding="utf-8"))
            self.assertNotIn(removed_name, (repo_root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))

    def test_p2_proxy_protocol_migration_bridge_host_loopback_and_corrupted(self):
        import contextlib

        # 1. Loopback addresses (IPv4, IPv6, IPv4-mapped IPv6) require no migration.
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    network_mode: host\n", encoding="utf-8")
            for listen in ("127.0.0.1:24443", "[::1]:24443", "[::ffff:127.0.0.1]:24443"):
                (d / "config.json").write_text(
                    setup.json.dumps({"role": "direct", "listen": listen, "proxy_protocol": True}),
                    encoding="utf-8",
                )
                status, sug, _, _ = setup.inspect_proxy_protocol_config(d, d / "config.json")
                self.assertEqual((status, sug), ("ok", []))

        # 2. Bridge + HAProxy: stops cleanly before docker pull when unconfirmed, updates with gateway CIDR when confirmed.
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    image: mtevil:v0.4.0\n", encoding="utf-8")
            (d / ".env").write_text("MTEVIL_PROJECT=mtevil-bridge\nMTEVIL_IMAGE=mtevil:v0.4.0\n", encoding="utf-8")
            orig_cfg = {
                "role": "direct",
                "listen": "0.0.0.0:24443",
                "proxy_protocol": True,
                "sni": "example.org",
                "cover": "example.org:443",
            }
            (d / "config.json").write_text(setup.json.dumps(orig_cfg), encoding="utf-8")

            called_cmds: list[list[str]] = []

            def fake_run_bridge(argv, **_kwargs):
                called_cmds.append(list(argv))
                if argv[:3] == ["docker", "network", "inspect"] and argv[3] == "mtevil-bridge_default":
                    payload = setup.json.dumps([{"IPAM": {"Config": [{"Subnet": "172.24.0.0/16", "Gateway": "172.24.0.1"}]}}])
                    return subprocess.CompletedProcess(argv, 0, stdout=payload, stderr="")
                if "pull" in argv:
                    return subprocess.CompletedProcess(argv, 1, stdout="", stderr="stop-after-check")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            # 2a. Non-interactive -> stops BEFORE docker pull without touching config.json
            err_buf = io.StringIO()
            with (
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "inspect_current_deployment", return_value=("id0", None, "v0.4.0")),
                mock.patch.object(setup, "run", side_effect=fake_run_bridge),
                mock.patch.object(sys.stdin, "isatty", return_value=False),
                mock.patch.dict(setup.os.environ, {"MTEVIL_SKIP_ASSET_DOWNLOAD": "1"}),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(err_buf),
            ):
                rc = setup.run_update_command(d, "v0.4.1", reexec=True)
            self.assertEqual(rc, 1)
            self.assertIn("172.24.0.1/32", err_buf.getvalue())
            self.assertFalse(any("pull" in c for c in called_cmds))
            self.assertEqual(setup.json.loads((d / "config.json").read_text(encoding="utf-8")), orig_cfg)

            # 2b. Interactive confirmed -> writes gateway CIDR + backup BEFORE docker pull
            called_cmds.clear()
            fake_tty = io.StringIO("y\n\n")
            with (
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "inspect_current_deployment", return_value=("id0", None, "v0.4.0")),
                mock.patch.object(setup, "run", side_effect=fake_run_bridge),
                mock.patch.object(sys, "stdin", fake_tty),
                mock.patch.object(fake_tty, "isatty", return_value=True, create=True),
                mock.patch.dict(setup.os.environ, {"MTEVIL_SKIP_ASSET_DOWNLOAD": "1"}),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                rc2 = setup.run_update_command(d, "v0.4.1", reexec=True)
            # Stopped on mocked `pull` AFTER successful migration
            self.assertEqual(rc2, 1)
            self.assertTrue(any("pull" in c for c in called_cmds))
            migrated = setup.json.loads((d / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(migrated["proxy_protocol_allow_from"], ["172.24.0.1/32"])
            self.assertTrue((d / "config.json.pre-v041-pp.bak").is_file())

        # 3. Host-network with AWG subnet listen + wildcard 0.0.0.0 + wizard check
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "compose.yaml").write_text("services:\n  mtevil:\n    network_mode: host\n", encoding="utf-8")
            (d / "config.json").write_text(
                setup.json.dumps({"role": "edge", "listen": "10.203.0.2:24443", "proxy_protocol": True}),
                encoding="utf-8",
            )
            status, sug, reason, _ = setup.inspect_proxy_protocol_config(d, d / "config.json")
            self.assertEqual(status, "needs_allow_from")
            self.assertEqual(sug, ["10.203.0.0/24"])
            self.assertIn("host-network", reason)

            # Wildcard 0.0.0.0 on host-network inspects AWG interface addresses
            (d / "config.json").write_text(
                setup.json.dumps({"role": "direct", "listen": "0.0.0.0:24443", "proxy_protocol": True}),
                encoding="utf-8",
            )
            def fake_ip_addr(argv, **_kwargs):
                if argv[:2] == ["ip", "-o"]:
                    return subprocess.CompletedProcess(
                        argv, 0, stdout="7: awg0    inet 10.204.5.2/24 scope global awg0\n", stderr=""
                    )
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")
            with mock.patch.object(setup, "run", side_effect=fake_ip_addr):
                st_w, sug_w, _, _ = setup.inspect_proxy_protocol_config(d, d / "config.json")
            self.assertEqual(st_w, "needs_allow_from")
            self.assertEqual(sug_w, ["10.204.5.0/24"])
            self.assertNotIn("127.0.0.1/32", sug_w)

            # Q3a: CGNAT (RFC 6598) and IPv6 ULA get /24 and /64, while public/non-private IPs NEVER expand beyond /32 or /128!
            for listen_val, expected_sug in (
                ("100.64.5.9:24443", ["100.64.5.0/24"]),
                ("[fd12:3456::2]:24443", ["fd12:3456::/64"]),
                ("203.0.113.50:24443", ["203.0.113.50/32"]),
                ("[2001:db8::42]:24443", ["2001:db8::42/128"]),
            ):
                (d / "config.json").write_text(
                    setup.json.dumps({"role": "direct", "listen": listen_val, "proxy_protocol": True}),
                    encoding="utf-8",
                )
                st_q3, sug_q3, _, _ = setup.inspect_proxy_protocol_config(d, d / "config.json")
                self.assertEqual(st_q3, "needs_allow_from")
                self.assertEqual(sug_q3, expected_sug, msg=listen_val)

            # Q3b: Wildcard 0.0.0.0 with NO suitable tunnel/bridge interfaces returns [] (NEVER 127.0.0.1/32)
            #      and requires explicit --proxy-protocol-allow-from!
            (d / "config.json").write_text(
                setup.json.dumps({"role": "direct", "listen": "0.0.0.0:24443", "proxy_protocol": True}),
                encoding="utf-8",
            )
            def fake_only_public_eth(argv, **_kwargs):
                if argv[:2] == ["ip", "-o"]:
                    return subprocess.CompletedProcess(
                        argv,
                        0,
                        stdout=(
                            "1: lo    inet 127.0.0.1/8 scope host lo\n"
                            "2: eth0  inet 203.0.113.10/24 scope global eth0\n"
                        ),
                        stderr="",
                    )
                if "pull" in argv:
                    return subprocess.CompletedProcess(argv, 1, stdout="", stderr="stop-after-pull")
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")

            with mock.patch.object(setup, "run", side_effect=fake_only_public_eth):
                st_empty, sug_empty, _, _ = setup.inspect_proxy_protocol_config(d, d / "config.json")
            self.assertEqual(st_empty, "needs_allow_from")
            self.assertEqual(sug_empty, [])

            # Non-interactive update without --proxy-protocol-allow-from fails and mentions --proxy-protocol-allow-from
            (d / ".env").write_text("MTEVIL_PROJECT=mtevil-direct\nMTEVIL_IMAGE=mtevil:v0.4.0\n", encoding="utf-8")
            err_empty = io.StringIO()
            with (
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "inspect_current_deployment", return_value=("id0", None, "v0.4.0")),
                mock.patch.object(setup, "run", side_effect=fake_only_public_eth),
                mock.patch.object(sys.stdin, "isatty", return_value=False),
                mock.patch.dict(setup.os.environ, {"MTEVIL_SKIP_ASSET_DOWNLOAD": "1"}),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(err_empty),
            ):
                rc_empty = setup.main(["update", "--dir", str(d), "--version", "v0.4.1", "--reexec"])
            self.assertEqual(rc_empty, 1)
            self.assertIn("--proxy-protocol-allow-from", err_empty.getvalue())
            self.assertNotIn("127.0.0.1/32", err_empty.getvalue())

            # Passing explicit --proxy-protocol-allow-from succeeds in migration even non-interactively!
            with (
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "inspect_current_deployment", return_value=("id0", None, "v0.4.0")),
                mock.patch.object(setup, "run", side_effect=fake_only_public_eth),
                mock.patch.object(sys.stdin, "isatty", return_value=False),
                mock.patch.dict(setup.os.environ, {"MTEVIL_SKIP_ASSET_DOWNLOAD": "1"}),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                rc_explicit = setup.main([
                    "update",
                    "--dir",
                    str(d),
                    "--version",
                    "v0.4.1",
                    "--reexec",
                    "--proxy-protocol-allow-from",
                    "10.203.0.0/24, 172.17.0.1/32",
                ])
            # Reached mocked `docker pull` after writing explicit allow_from
            self.assertEqual(rc_explicit, 1)
            cfg_after_cli = setup.json.loads((d / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(cfg_after_cli["proxy_protocol_allow_from"], ["10.203.0.0/24", "172.17.0.1/32"])

            # Invalid --proxy-protocol-allow-from rejected immediately by CLI parser
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    setup.main(["update", "--dir", str(d), "--proxy-protocol-allow-from", "not-a-cidr"]),
                    1,
                )

            # Wizard reconfigure preserves proxy_protocol=True with non-loopback bind_ip and stops if unconfirmed
            (d / ".env").write_text("MTEVIL_PROJECT=mtevil-direct\nMTEVIL_BIND=10.203.0.2\nMTEVIL_PORT=24443\n", encoding="utf-8")
            (d / "config.json").write_text(
                setup.json.dumps({
                    "role": "direct",
                    "listen": "10.203.0.2:24443",
                    "proxy_protocol": True,
                    "sni": "example.org",
                    "cover": "127.0.0.1:8443",
                }),
                encoding="utf-8",
            )
            # self-steal reconfigure: y (reconfigure) -> sni -> host -> port -> bind -> cover -> apply y -> non-tty pp decline -> exit 1
            wiz_in = io.StringIO("y\nexample.org\n24443\n10.203.0.2\n127.0.0.1:8443\ny\n")
            wiz_err = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["setup.py", "--self-steal", "--dir", str(d), "--image", "mtevil:test", "--no-build"]),
                mock.patch.object(setup, "check_prerequisites"),
                mock.patch.object(setup, "inspect_current_deployment", return_value=("id0", None, "v0.4.0")),
                mock.patch.object(setup, "is_port_available", return_value=True),
                mock.patch.object(setup, "deployment_owns_port", return_value=True),
                mock.patch.object(setup, "prompt_client_address", return_value=("example.org", None)),
                mock.patch.object(setup, "check_cover_from_container", return_value=(True, "ok")),
                mock.patch.object(sys, "stdin", wiz_in),
                mock.patch.object(wiz_in, "isatty", return_value=False, create=True),
                mock.patch.object(sys, "stdout", io.StringIO()),
                mock.patch.object(sys, "stderr", wiz_err),
            ):
                wiz_rc = setup.main()
            self.assertEqual(wiz_rc, 1)
            self.assertIn("10.203.0.0/24", wiz_err.getvalue())

        # 4. Corrupted configuration fails cleanly BEFORE docker pull / container replacement
        for bad_raw in (
            "{not valid json",
            "[]",
            setup.json.dumps({"role": "direct", "listen": "bad-listen", "proxy_protocol": True}),
            setup.json.dumps({"role": "direct", "listen": "0.0.0.0:24443", "proxy_protocol": True, "proxy_protocol_allow_from": ["not-cidr"]}),
            setup.json.dumps({"role": "egress", "listen": "127.0.0.1:29443", "proxy_protocol": True}),
        ):
            with tempfile.TemporaryDirectory() as td:
                d = Path(td)
                (d / "compose.yaml").write_text("services:\n  mtevil:\n    image: mtevil:v0.4.0\n", encoding="utf-8")
                (d / ".env").write_text("MTEVIL_PROJECT=mtevil-bad\n", encoding="utf-8")
                (d / "config.json").write_text(bad_raw, encoding="utf-8")
                pull_called = []
                err_b = io.StringIO()
                with (
                    mock.patch.object(setup, "check_prerequisites"),
                    mock.patch.object(setup, "inspect_current_deployment", return_value=("id0", None, "v0.4.0")),
                    mock.patch.object(setup, "run", side_effect=lambda argv, **k: pull_called.append(argv) or subprocess.CompletedProcess(argv, 0, "", "")),
                    mock.patch.dict(setup.os.environ, {"MTEVIL_SKIP_ASSET_DOWNLOAD": "1"}),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(err_b),
                ):
                    rc_bad = setup.run_update_command(d, "v0.4.1", reexec=True)
                self.assertEqual(rc_bad, 1, msg=bad_raw)
                self.assertEqual(pull_called, [])
                self.assertEqual((d / "config.json").read_text(encoding="utf-8"), bad_raw)

        # 5. Downgrade / rollback to < v0.4.1 strips proxy_protocol_allow_from with 0600 backup
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            cfg_p = d / "config.json"
            cfg_p.write_text(
                setup.json.dumps({
                    "role": "direct",
                    "listen": "0.0.0.0:24443",
                    "proxy_protocol": True,
                    "proxy_protocol_allow_from": ["172.18.0.1/32"],
                }),
                encoding="utf-8",
            )
            self.assertEqual(setup.strip_proxy_protocol_allow_from_for_legacy_version(cfg_p, "v0.4.1"), (False, None))
            stripped_ok, bak_p = setup.strip_proxy_protocol_allow_from_for_legacy_version(cfg_p, "v0.4.0")
            self.assertTrue(stripped_ok)
            self.assertIsNotNone(bak_p)
            self.assertTrue(bak_p.is_file())
            self.assertNotIn("proxy_protocol_allow_from", setup.json.loads(cfg_p.read_text(encoding="utf-8")))

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux Docker host")
    def test_linux_real_v040_to_head_update_matrix_and_rollback(self):
        self._run_update_matrix("v0.4.0")

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux Docker host")
    def test_linux_real_v041_to_head_direct_split_and_rollback(self):
        self._run_update_matrix("v0.4.1")

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux Docker host")
    def test_linux_real_v060_traffic_upgrade(self):
        self._run_update_matrix("v0.6.0")

    def _run_update_matrix(self, base_tag: str):
        import hashlib
        import http.server
        import ipaddress
        import os
        import threading

        head_img = self._local_image()
        if head_img is None:
            self.skipTest("no local mtevil image available")

        v040_img = "ghcr.io/rsnest/mtevil:v0.4.0"
        base_img = f"{v040_img.rsplit(':', 1)[0]}:{base_tag}"
        setup.run(["docker", "pull", base_img])
        base_id, _, _ = setup.inspect_image_metadata(base_img)
        head_id, _, _ = setup.inspect_image_metadata(head_img)
        self.assertIsNotNone(base_id)
        self.assertIsNotNone(head_id)
        self.assertNotEqual(base_id, head_id)

        repo_root = Path(__file__).resolve().parent.parent
        base_setup_bytes = subprocess.check_output(["git", "show", f"{base_tag}:deploy/setup.py"], cwd=str(repo_root))
        base_ctl_bytes = subprocess.check_output(["git", "show", f"{base_tag}:deploy/mtevilctl"], cwd=str(repo_root))

        if base_tag in ("v0.4.1", "v0.6.0"):
            expected = subprocess.check_output(["git", "rev-parse", base_tag + "^{commit}"], cwd=repo_root, text=True).strip()
            revision = setup.run(["docker", "image", "inspect", "--format", '{{index .Config.Labels "org.opencontainers.image.revision"}}', base_img]).stdout.strip()
            self.assertEqual(revision, expected, "base image revision differs from release tag")

        import build_panel
        dist = Path(self.enterContext(tempfile.TemporaryDirectory()))
        build_panel.build(repo_root / "deploy", dist)
        head_setup_bytes = (dist / "setup.py").read_bytes()
        head_panel_bytes = (dist / "panel.pyz").read_bytes()
        head_ctl_bytes = (repo_root / "deploy" / "mtevilctl").read_bytes()
        head_inst_bytes = (repo_root / "deploy" / "install.sh").read_bytes()
        sha_lines = (
            f"{hashlib.sha256(head_inst_bytes).hexdigest()}  install.sh\n"
            f"{hashlib.sha256(head_setup_bytes).hexdigest()}  setup.py\n"
            f"{hashlib.sha256(head_ctl_bytes).hexdigest()}  mtevilctl\n"
            f"{hashlib.sha256(head_panel_bytes).hexdigest()}  panel.pyz\n"
        ).encode("utf-8")
        assets_map = {
            "/download/v0.7.0/install.sh": head_inst_bytes,
            "/download/v0.7.0/setup.py": head_setup_bytes,
            "/download/v0.7.0/mtevilctl": head_ctl_bytes,
            "/download/v0.7.0/panel.pyz": head_panel_bytes,
            "/download/v0.7.0/SHA256SUMS": sha_lines,
        }
        class _RelHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                path_only = self.path.split("?", 1)[0]
                if path_only == "/releases":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(releases_payload)
                    return
                if path_only in assets_map:
                    body = assets_map[path_only]
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, *_args):
                return

        rel_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RelHandler)
        rel_port = rel_srv.server_address[1]
        dl_base = f"http://{rel_srv.server_address[0]}:{rel_port}/download/v0.7.0"
        releases_payload = setup.json.dumps([
            {
                "tag_name": "v0.7.0",
                "draft": False,
                "prerelease": False,
                "assets": [
                    {"name": "install.sh", "state": "uploaded", "browser_download_url": f"{dl_base}/install.sh"},
                    {"name": "setup.py", "state": "uploaded", "browser_download_url": f"{dl_base}/setup.py"},
                    {"name": "mtevilctl", "state": "uploaded", "browser_download_url": f"{dl_base}/mtevilctl"},
                    {"name": "panel.pyz", "state": "uploaded", "browser_download_url": f"{dl_base}/panel.pyz"},
                    {"name": "SHA256SUMS", "state": "uploaded", "browser_download_url": f"{dl_base}/SHA256SUMS"},
                ],
            }
        ]).encode("utf-8")
        rel_thr = threading.Thread(target=rel_srv.serve_forever, daemon=True)
        rel_thr.start()

        dc_host = _MockTelegramDcServer(bind_host="0.0.0.0")
        secret_hex = "11" * 16
        token_hex = "22" * 16
        active_bases: list[list[str]] = []

        def run_ctl(d: Path, *ctl_args: str) -> subprocess.CompletedProcess[str]:
            env = dict(os.environ)
            env["MTEVIL_DIR"] = str(d)
            env["MTEVIL_RELEASES_API_URL"] = f"http://127.0.0.1:{rel_port}/releases?per_page=30"
            env["MTEVIL_RELEASE_BASE_URL"] = f"http://127.0.0.1:{rel_port}/download"
            env["MTEVIL_UPDATE_IMAGE"] = head_img
            return subprocess.run(
                ["bash", str(d / "mtevilctl"), *ctl_args],
                env=env,
                stdin=subprocess.DEVNULL,
                text=True,
                capture_output=True,
                check=False,
            )

        def probe(base: list[str], role: str, phase: str) -> None:
            ok, _ = setup.verify_telegram_e2e(base, attempts=2, delay_s=0.5)
            self.assertTrue(ok, f"{role} {phase} probe-telegram failed")
            print(f"UPDATE_PROBE | {base_tag} | {role} | {phase} | probe-telegram=PASS", flush=True)

        def boot_base_node(
            d: Path,
            proj: str,
            role: str,
            cfg_dict: dict[str, object],
            *,
            network_host: bool,
            bind_ip: str,
            host_port: int,
            extra_env: str = "",
        ) -> list[str]:
            d.mkdir(parents=True, exist_ok=True)
            (d / "setup.py").write_bytes(base_setup_bytes)
            (d / "setup.py").chmod(0o755)
            (d / "mtevilctl").write_bytes(base_ctl_bytes)
            (d / "mtevilctl").chmod(0o755)
            hc_host = bind_ip if (network_host and bind_ip not in ("0.0.0.0", "::", "")) else "127.0.0.1"
            comp = setup.render_compose(
                repo_root,
                d,
                role,
                "config.json",
                network_host=network_host,
                health_host=hc_host,
                health_port=host_port if network_host else None,
                include_build=False,
            )
            comp = comp.replace("interval: 30s", "interval: 2s").replace("start_period: 5s", "start_period: 1s")
            (d / "compose.yaml").write_text(comp, encoding="utf-8")
            env_body = (
                f"MTEVIL_PROJECT={proj}\n"
                f"MTEVIL_IMAGE={base_img}\n"
                f"MTEVIL_BIND={bind_ip}\n"
                f"MTEVIL_PORT={host_port}\n"
                + extra_env
            )
            (d / ".env").write_text(env_body, encoding="utf-8")
            if base_tag == "v0.6.0" and role in ("direct", "edge"):
                cfg_dict["users_file"] = "/var/lib/mtevil/users.json"
            (d / "config.json").write_text(setup.json.dumps(cfg_dict, indent=2) + "\n", encoding="utf-8")
            base = setup.compose_cmd(d, proj)
            active_bases.append(base)
            if role in ("direct", "edge"):
                setup.write_volume_secret_stdin(base, "/var/lib/mtevil/proxy-secret", secret_hex)
            if role in ("edge", "egress"):
                setup.write_volume_secret_stdin(base, "/var/lib/mtevil/egress-token", token_hex)
            setup.run(base + ["up", "-d", setup.compose_service(base)])
            setup.wait_healthy(base)
            return base

        proxy_stop = threading.Event()
        proxy_socks: list[socket.socket] = []

        def start_proxy_v2_forwarder(target_port: int) -> int:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            srv.listen(32)
            srv.settimeout(0.2)
            proxy_socks.append(srv)
            rp_port = srv.getsockname()[1]
            pp_hdr = (
                b"\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c"
                + bytes([198, 51, 100, 44, 203, 0, 113, 10, 0xCA, 0xFE, 0x01, 0xBB])
            )

            def _pump(src: socket.socket, dst: socket.socket) -> None:
                try:
                    while not proxy_stop.is_set():
                        data = src.recv(16384)
                        if not data:
                            break
                        dst.sendall(data)
                except OSError:
                    pass
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            def _accept_loop() -> None:
                while not proxy_stop.is_set():
                    try:
                        cl, _ = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    try:
                        up = socket.create_connection(("127.0.0.1", target_port), timeout=3.0)
                        up.sendall(pp_hdr)
                    except OSError:
                        cl.close()
                        continue
                    t1 = threading.Thread(target=_pump, args=(cl, up), daemon=True)
                    t2 = threading.Thread(target=_pump, args=(up, cl), daemon=True)
                    t1.start()
                    t2.start()

            threading.Thread(target=_accept_loop, daemon=True).start()
            return rp_port

        try:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                dc_loop = [f"{i}=127.0.0.1:{dc_host.port}" for i in range(1, 6)]
                ns = self._namespace()

                # --- 1. DIRECT (base -> HEAD -> rollback) ---
                p_dir = self._free_port()
                d_dir = root / "direct"
                proj_dir = f"mtevil-u-dir-{ns}-{p_dir}"
                base_dir = boot_base_node(
                    d_dir,
                    proj_dir,
                    "direct",
                    {
                        "role": "direct",
                        "listen": f"127.0.0.1:{p_dir}",
                        "secret_file": "/var/lib/mtevil/proxy-secret",
                        "replay_file": "/var/lib/mtevil-replay/replay.bin",
                        "sni": "mozilla.org",
                        "cover": "127.0.0.1:9",
                        "dc": dc_loop,
                    },
                    network_host=True,
                    bind_ip="127.0.0.1",
                    host_port=p_dir,
                )
                self.assertEqual(setup.inspect_current_deployment(d_dir, proj_dir, base_img)[0], base_id)
                probe(base_dir, "direct", "before")
                r_up = run_ctl(d_dir, "update")
                self.assertEqual(r_up.returncode, 0, msg="controller step failed: r_up")
                self.assertEqual((d_dir / "panel.pyz").read_bytes(), head_panel_bytes)
                self.assertEqual(setup.inspect_current_deployment(d_dir, proj_dir, head_img)[0], head_id)
                probe(base_dir, "direct", "HEAD")
                if base_tag == "v0.6.0":
                    cid = setup.run(base_dir + ["ps", "-q", setup.compose_service(base_dir)]).stdout.strip()
                    self.assertTrue(cid)
                    for args in [("flow", "auto", "90"), ("flow", "off")]:
                        changed = run_ctl(d_dir, *args)
                        self.assertEqual(changed.returncode, 0, changed.stderr)
                        self.assertEqual(setup.run(base_dir + ["ps", "-q", setup.compose_service(base_dir)]).stdout.strip(), cid)
                    probe(base_dir, "direct", "after live policy")
                r_rb = run_ctl(d_dir, "rollback")
                self.assertEqual(r_rb.returncode, 0, msg="controller step failed: r_rb")
                self.assertEqual(setup.inspect_current_deployment(d_dir, proj_dir, base_img)[0], base_id)
                probe(base_dir, "direct", "rollback")
                print(f"UPDATE_MATRIX_RESULT | direct | {base_tag}=PASS | update=PASS | rollback=PASS", flush=True)

                # --- 2. SPLIT edge -> egress (base -> HEAD -> rollback) ---
                p_eg = self._free_port()
                p_ed = self._free_port()
                d_eg = root / "split_egress"
                d_ed = root / "split_edge"
                proj_eg = f"mtevil-u-eg-{ns}-{p_eg}"
                proj_ed = f"mtevil-u-ed-{ns}-{p_ed}"
                base_eg = boot_base_node(
                    d_eg,
                    proj_eg,
                    "egress",
                    {
                        "role": "egress",
                        "listen": f"127.0.0.1:{p_eg}",
                        "egress_token_file": "/var/lib/mtevil/egress-token",
                        "dc": dc_loop,
                    },
                    network_host=True,
                    bind_ip="127.0.0.1",
                    host_port=p_eg,
                )
                base_ed = boot_base_node(
                    d_ed,
                    proj_ed,
                    "edge",
                    {
                        "role": "edge",
                        "listen": f"127.0.0.1:{p_ed}",
                        "secret_file": "/var/lib/mtevil/proxy-secret",
                        "replay_file": "/var/lib/mtevil-replay/replay.bin",
                        "sni": "mozilla.org",
                        "cover": "127.0.0.1:9",
                        "egress_upstreams": [f"127.0.0.1:{p_eg}"],
                        "egress_token_file": "/var/lib/mtevil/egress-token",
                    },
                    network_host=True,
                    bind_ip="127.0.0.1",
                    host_port=p_ed,
                )
                self.assertEqual(setup.inspect_current_deployment(d_eg, proj_eg, base_img)[0], base_id)
                self.assertEqual(setup.inspect_current_deployment(d_ed, proj_ed, base_img)[0], base_id)
                probe(base_ed, "split", "before")
                r_eg_up = run_ctl(d_eg, "update")
                self.assertEqual(r_eg_up.returncode, 0, msg="controller step failed: r_eg_up")
                self.assertEqual(setup.inspect_current_deployment(d_eg, proj_eg, head_img)[0], head_id)
                probe(base_ed, "split", "egress-updated")
                r_ed_up = run_ctl(d_ed, "update")
                self.assertEqual(r_ed_up.returncode, 0, msg="controller step failed: r_ed_up")
                self.assertEqual(setup.inspect_current_deployment(d_ed, proj_ed, head_img)[0], head_id)
                probe(base_ed, "split", "HEAD")
                r_ed_rb = run_ctl(d_ed, "rollback")
                self.assertEqual(r_ed_rb.returncode, 0, msg="controller step failed: r_ed_rb")
                self.assertEqual(setup.inspect_current_deployment(d_ed, proj_ed, base_img)[0], base_id)
                probe(base_ed, "split", "edge-rolled-back")
                r_eg_rb = run_ctl(d_eg, "rollback")
                self.assertEqual(r_eg_rb.returncode, 0, msg="controller step failed: r_eg_rb")
                self.assertEqual(setup.inspect_current_deployment(d_ed, proj_ed, base_img)[0], base_id)
                self.assertEqual(setup.inspect_current_deployment(d_eg, proj_eg, base_img)[0], base_id)
                probe(base_ed, "split", "rollback")
                print(f"UPDATE_MATRIX_RESULT | split (edge->egress) | {base_tag}=PASS | update=PASS | rollback=PASS", flush=True)

                if base_tag in ("v0.4.1", "v0.6.0"):
                    return  # Remaining cases exercise the v0.4.0 proxy protocol migration.

                # --- 3. SHARED-443 LOOPBACK (base -> HEAD -> rollback) ---
                p_sh = self._free_port()
                d_sh = root / "shared443"
                proj_sh = f"mtevil-u-sh-{ns}-{p_sh}"
                base_sh = boot_base_node(
                    d_sh,
                    proj_sh,
                    "direct",
                    {
                        "role": "direct",
                        "listen": f"127.0.0.1:{p_sh}",
                        "secret_file": "/var/lib/mtevil/proxy-secret",
                        "replay_file": "/var/lib/mtevil-replay/replay.bin",
                        "sni": "mozilla.org",
                        "cover": "127.0.0.1:9",
                        "proxy_protocol": True,
                        "dc": dc_loop,
                    },
                    network_host=True,
                    bind_ip="127.0.0.1",
                    host_port=p_sh,
                    extra_env="MTEVIL_SHARED_443=1\nMTEVIL_PUBLIC_PORT=443\n",
                )
                self.assertTrue(setup.verify_telegram_e2e(base_sh, attempts=2, delay_s=0.5)[0])
                r_sh_up = run_ctl(d_sh, "update")
                self.assertEqual(r_sh_up.returncode, 0, msg="controller step failed: r_sh_up")
                self.assertEqual(setup.inspect_current_deployment(d_sh, proj_sh, head_img)[0], head_id)
                r_sh_rb = run_ctl(d_sh, "rollback")
                self.assertEqual(r_sh_rb.returncode, 0, msg="controller step failed: r_sh_rb")
                self.assertEqual(setup.inspect_current_deployment(d_sh, proj_sh, base_img)[0], base_id)
                print("UPDATE_MATRIX_RESULT | shared-443 loopback | v0.4.0=PASS | update=PASS | rollback=PASS", flush=True)

                # --- 4. BRIDGE + REVERSE PROXY WITH proxy_protocol ---
                p_br = self._free_port()
                d_br = root / "bridge_pp"
                proj_br = f"mtevil-u-br-{ns}-{p_br}"
                base_br = boot_base_node(
                    d_br,
                    proj_br,
                    "direct",
                    {
                        "role": "direct",
                        "listen": "0.0.0.0:24443",
                        "secret_file": "/var/lib/mtevil/proxy-secret",
                        "replay_file": "/var/lib/mtevil-replay/replay.bin",
                        "sni": "mozilla.org",
                        "cover": "127.0.0.1:9",
                        "proxy_protocol": True,
                        "dc": dc_loop,
                    },
                    network_host=False,
                    bind_ip="127.0.0.1",
                    host_port=p_br,
                )
                cid_br0 = setup.run(base_br + ["ps", "-q", "mtevil"]).stdout.strip()
                insp_br = setup.json.loads(setup.run(["docker", "inspect", cid_br0]).stdout)[0]
                br_gw_ip = ""
                for net_obj in (insp_br.get("NetworkSettings", {}).get("Networks") or {}).values():
                    if net_obj.get("Gateway"):
                        br_gw_ip = str(net_obj["Gateway"]).strip()
                        break
                self.assertTrue(bool(br_gw_ip))
                br_gw_cidr = f"{br_gw_ip}/32"
                cfg_br = setup.json.loads((d_br / "config.json").read_text(encoding="utf-8"))
                cfg_br["dc"] = [f"{i}={br_gw_ip}:{dc_host.port}" for i in range(1, 6)]
                (d_br / "config.json").write_text(setup.json.dumps(cfg_br, indent=2) + "\n", encoding="utf-8")
                setup.run(base_br + ["up", "-d", "--force-recreate", setup.compose_service(base_br)])
                setup.wait_healthy(base_br)

                rp_port = start_proxy_v2_forwarder(p_br)
                probe_dir = root / "ext_probe"
                probe_dir.mkdir(parents=True, exist_ok=True)
                (probe_dir / "secret").write_text(secret_hex + "\n", encoding="utf-8")
                (probe_dir / "probe.json").write_text(
                    setup.json.dumps({
                        "role": "direct",
                        "listen": "127.0.0.1:24443",
                        "secret_file": "/probe/secret",
                        "sni": "mozilla.org",
                        "cover": "127.0.0.1:9",
                        "proxy_protocol": False,
                        "dc": ["2=127.0.0.1:9"],
                    }),
                    encoding="utf-8",
                )

                def check_via_reverse_proxy() -> None:
                    pr = setup.run(
                        [
                            "docker",
                            "run",
                            "--rm",
                            "--network",
                            "host",
                            "-v",
                            f"{probe_dir}:/probe:ro",
                            head_img,
                            "probe-telegram",
                            "--config",
                            "/probe/probe.json",
                            "--address",
                            f"127.0.0.1:{rp_port}",
                            "--dc",
                            "2",
                            "--timeout-secs",
                            "5",
                        ],
                        check=False,
                    )
                    self.assertEqual(pr.returncode, 0, msg=pr.stdout + pr.stderr)

                check_via_reverse_proxy()
                cid_before_br = setup.run(base_br + ["ps", "-q", "mtevil"]).stdout.strip()
                # 4a. Update without flag stops BEFORE container replacement and explains
                r_br_fail = run_ctl(d_br, "update")
                self.assertNotEqual(r_br_fail.returncode, 0)
                self.assertIn("--proxy-protocol-allow-from", r_br_fail.stderr)
                self.assertIn(br_gw_cidr, r_br_fail.stderr)
                self.assertEqual(setup.run(base_br + ["ps", "-q", "mtevil"]).stdout.strip(), cid_before_br)
                self.assertEqual(setup.inspect_current_deployment(d_br, proj_br, base_img)[0], base_id)
                check_via_reverse_proxy()

                # 4b. Update with --proxy-protocol-allow-from succeeds and external reverse proxy works!
                r_br_ok = run_ctl(d_br, "update", "--proxy-protocol-allow-from", br_gw_cidr)
                self.assertEqual(r_br_ok.returncode, 0, msg="controller step failed: r_br_ok")
                self.assertTrue((d_br / "config.json.pre-v041-pp.bak").is_file())
                self.assertEqual(setup.inspect_current_deployment(d_br, proj_br, head_img)[0], head_id)
                check_via_reverse_proxy()

                # 4c. Rollback restores v0.4.0 cleanly (strips proxy_protocol_allow_from) and reverse proxy works!
                r_br_rb = run_ctl(d_br, "rollback")
                self.assertEqual(r_br_rb.returncode, 0, msg="controller step failed: r_br_rb")
                self.assertEqual(setup.inspect_current_deployment(d_br, proj_br, base_img)[0], base_id)
                self.assertNotIn(
                    "proxy_protocol_allow_from",
                    setup.json.loads((d_br / "config.json").read_text(encoding="utf-8")),
                )
                check_via_reverse_proxy()
                print("UPDATE_MATRIX_RESULT | bridge + reverse proxy (proxy_protocol) | v0.4.0=PASS | pre_stop_explain=PASS | update_with_flag=PASS | rollback=PASS", flush=True)

                # --- 5. HOST-NETWORK WITH TUNNEL / PRIVATE SUBNET ---
                host_priv_ip: str | None = None
                ip_out = setup.run(["ip", "-o", "-4", "addr", "show"], check=False).stdout or ""
                for line in ip_out.splitlines():
                    parts = line.split()
                    if len(parts) >= 4:
                        cand_ip = ipaddress.IPv4Address(parts[3].split("/", 1)[0])
                        if setup._is_private_cgnat_or_ula_ip(cand_ip):
                            host_priv_ip = str(cand_ip)
                            break
                self.assertIsNotNone(host_priv_ip, "expected at least one RFC1918/CGNAT IPv4 on Linux Docker host")
                priv_subnet = str(ipaddress.ip_network(f"{host_priv_ip}/24", strict=False))
                s_priv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s_priv.bind((host_priv_ip, 0))
                p_tun = s_priv.getsockname()[1]
                s_priv.close()

                d_tun = root / "host_tunnel"
                proj_tun = f"mtevil-u-tun-{ns}-{p_tun}"
                base_tun = boot_base_node(
                    d_tun,
                    proj_tun,
                    "direct",
                    {
                        "role": "direct",
                        "listen": f"{host_priv_ip}:{p_tun}",
                        "secret_file": "/var/lib/mtevil/proxy-secret",
                        "replay_file": "/var/lib/mtevil-replay/replay.bin",
                        "sni": "mozilla.org",
                        "cover": "127.0.0.1:9",
                        "proxy_protocol": True,
                        "dc": dc_loop,
                    },
                    network_host=True,
                    bind_ip=host_priv_ip,
                    host_port=p_tun,
                )
                self.assertTrue(setup.verify_telegram_e2e(base_tun, attempts=2, delay_s=0.5)[0])
                cid_before_tun = setup.run(base_tun + ["ps", "-q", "mtevil"]).stdout.strip()
                r_tun_fail = run_ctl(d_tun, "update")
                self.assertNotEqual(r_tun_fail.returncode, 0)
                self.assertIn(priv_subnet, r_tun_fail.stderr)
                self.assertEqual(setup.run(base_tun + ["ps", "-q", "mtevil"]).stdout.strip(), cid_before_tun)

                r_tun_ok = run_ctl(d_tun, "update", "--proxy-protocol-allow-from", priv_subnet)
                self.assertEqual(r_tun_ok.returncode, 0, msg="controller step failed: r_tun_ok")
                self.assertEqual(setup.inspect_current_deployment(d_tun, proj_tun, head_img)[0], head_id)

                r_tun_rb = run_ctl(d_tun, "rollback")
                self.assertEqual(r_tun_rb.returncode, 0, msg="controller step failed: r_tun_rb")
                self.assertEqual(setup.inspect_current_deployment(d_tun, proj_tun, base_img)[0], base_id)
                self.assertTrue(setup.verify_telegram_e2e(base_tun, attempts=2, delay_s=0.5)[0])
                print("UPDATE_MATRIX_RESULT | host-network tunnel subnet | v0.4.0=PASS | pre_stop_explain=PASS | update_with_flag=PASS | rollback=PASS", flush=True)
        finally:
            proxy_stop.set()
            for ps in proxy_socks:
                try:
                    ps.close()
                except OSError:
                    pass
            rel_srv.shutdown()
            rel_srv.server_close()
            dc_host.close()
            for b in reversed(active_bases):
                setup.run(b + ["down", "-v", "--remove-orphans"], check=False)


if __name__ == "__main__":
    prog = unittest.main(verbosity=2, exit=False)
    if setup.os.environ.get("MTEVIL_REQUIRE_ALL_TESTS") == "1" and prog.result.skipped:
        print(f"ERROR: MTEVIL_REQUIRE_ALL_TESTS=1 but {len(prog.result.skipped)} test(s) were skipped", file=sys.stderr)
        raise SystemExit(1)
    raise SystemExit(0 if prog.result.wasSuccessful() else 1)
