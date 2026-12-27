"""Linux loopback tests for admission, FD exhaustion and panel independence.

    python3 -B scripts/check_capacity.py target/debug/mtevil

Only the test's own data-plane child receives a lower RLIMIT_NOFILE. The
mock DC and real panel have no route to a live proxy, Docker or Telegram.
"""
from http.client import HTTPConnection
import json
import multiprocessing
import os
from pathlib import Path
import resource
import secrets
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest


def serve_panel(pipe, stats):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
    import panel
    import panel_data

    class LocalStats:
        def snapshot(self):
            return panel_data._snapshot("egress", {}, True, json.loads(stats.read_text()), {})

    with panel.Server(LocalStats(), port=0) as server:
        session, csrf = server.owner.exchange(server.owner.token)
        headers = {"Cookie": f"{panel.COOKIE}={session}",
                   "X-Mtevil-Request": "panel", "X-Mtevil-Csrf": csrf}
        pipe.send((server.server_port, headers))
        pipe.close()
        server.serve_forever()


def receive(sock, size):
    payload = bytearray()
    while len(payload) < size:
        chunk = sock.recv(size - len(payload))
        if not chunk:
            raise EOFError("Relay closed during transfer")
        payload.extend(chunk)
    return payload


class Capacity(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.dc = socket.create_server(("127.0.0.1", 0))
        self.dc.settimeout(4)
        self.addCleanup(self.dc.close)
        self.stats = base / "stats.json"
        self.log = base / "events"
        self.cfg = base / "config.json"
        self.key = secrets.token_bytes(16)
        token = base / "key"
        token.write_text(self.key.hex())
        self.config = dict(role="egress", listen="127.0.0.1:0", egress_token_file=str(token),
                           dc=[f"2=127.0.0.1:{self.dc.getsockname()[1]}"], dc_probe_interval_secs=0,
                           egress_accept_legacy=True, max_connections=256)
        self.sent = 0

    def wait_for(self, condition):
        until = time.monotonic() + 6
        while time.monotonic() < until:
            if value := condition():
                return value
            time.sleep(0.02)
        self.fail("Timed out waiting for local proxy state")

    def snapshot(self):
        return json.loads(self.stats.read_text())

    def event(self, name):
        for line in self.log.read_text().split("\n")[:-1]:
            if line.startswith("{"):
                row = json.loads(line)
                if row["event"] == name:
                    return row["details"]
        return None

    def launch(self, limit):
        self.cfg.write_text(json.dumps(self.config))
        with self.log.open("wb") as stream:
            # Spawn before any panel or background work. This worker is a direct
            # child: it cannot be replaced by a supervisor while we measure FDs.
            self.worker = subprocess.Popen(
                [BINARY, "--config", self.cfg], start_new_session=True,
                preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit)),
                env={"TOKIO_WORKER_THREADS": "2", "MTEVIL_STATS_FILE": str(self.stats)},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=stream)
        self.addCleanup(self.stop_worker)

    def stop_worker(self):
        if self.worker.poll() is None:
            self.worker.terminate()
            try:
                self.assertEqual(self.worker.wait(timeout=8), 0)
            except subprocess.TimeoutExpired:
                self.worker.kill()
                self.worker.wait()
                raise

    def start(self, limit):
        self.launch(limit)
        startup = self.wait_for(lambda: self.event("startup"))
        self.assertEqual(startup["rlimit_nofile"], limit)
        self.assertEqual(startup["effective_max_connections"], 16)
        self.address = ("127.0.0.1", int(startup["listen"].split(":")[-1]))
        self.wait_for(self.stats.exists)
        self.started = self.snapshot()["started_unix_ms"]

    def connect(self):
        client = socket.create_connection(self.address, timeout=4)
        self.addCleanup(client.close)
        # One ordinary local MTV2 relay to our mock DC. Each pair remains open
        # while new connections wait and the separate panel process disappears.
        client.sendall(b"MTV2" + struct.pack("<hH", 2, 0) + self.key)
        return client

    def accept(self, client):
        peer, _ = self.dc.accept()
        self.addCleanup(peer.close)
        peer.settimeout(4)
        self.assertEqual(client.recv(1), b"\0")
        return client, peer

    def transfer(self, pair):
        client, peer = pair
        sample = (bytes(range(256)) * 64)[4:]
        for _ in range(64):
            block = self.sent.to_bytes(4, "big") + sample
            client.sendall(block)
            self.assertTrue(receive(peer, len(block)) == block, "uplink data mismatch")
            peer.sendall(block)
            self.assertTrue(receive(client, len(block)) == block, "downlink data mismatch")
            self.sent += len(block)

    def finish(self, pair):
        for sock in pair:
            sock.shutdown(socket.SHUT_WR)
        for sock in pair:
            self.assertEqual(sock.recv(1), b"")
            sock.close()

    def check_totals(self, completed):
        self.wait_for(lambda: self.snapshot()["completed_sessions"] >= completed)
        stats = self.snapshot()
        self.assertEqual(stats["started_unix_ms"], self.started)
        self.assertEqual(stats["completed_sessions"], completed)
        self.assertEqual(stats["active_sessions"], 0)
        self.assertEqual(stats["active_relays"], 0)
        self.assertEqual(stats["upstream_rx_bytes"], self.sent)
        self.assertEqual(stats["upstream_tx_bytes"], self.sent)
        self.assertEqual(stats["failed_sessions"], 0)
        return stats

    def test_limit_too_small_rejects_startup(self):
        self.launch(159)
        self.assertNotEqual(self.worker.wait(timeout=5), 0)
        self.assertIn("effective max_connections (15) is below minimum 16", self.log.read_text())

    def test_full_capacity_survives_panel_freeze_and_loss(self):
        self.start(160)
        active = [self.accept(self.connect()) for _ in range(16)]
        self.wait_for(lambda: self.snapshot()["active_relays"] == 16)
        used = len(list(Path(f"/proc/{self.worker.pid}/fd").iterdir()))
        queued = self.connect()
        self.assertFalse(select.select([queued, self.dc], [], [], 0.1)[0])

        ctx = multiprocessing.get_context("spawn")
        reader, writer = ctx.Pipe(duplex=False)
        panel = ctx.Process(target=serve_panel, args=(writer, self.stats))
        panel.start()
        writer.close()
        try:
            with reader:
                self.assertTrue(reader.poll(5))
                port, headers = reader.recv()
            api = HTTPConnection("127.0.0.1", port, timeout=2)
            self.addCleanup(api.close)
            api.request("GET", "/api/state", headers=headers)
            reply = api.getresponse()
            self.assertEqual(reply.status, 200)
            state = json.loads(reply.read())["state"]
            self.assertEqual(state["active_sessions"], 16)
            self.assertEqual(state["started_unix_ms"], self.started)
            self.transfer(active[0])
            os.kill(panel.pid, signal.SIGSTOP)
            stalled = HTTPConnection("127.0.0.1", port, timeout=0.25)
            self.addCleanup(stalled.close)
            stalled.request("GET", "/")
            with self.assertRaises(TimeoutError):
                stalled.getresponse()
            self.transfer(active[0])
        finally:
            panel.kill()
            panel.join(timeout=5)
        self.assertEqual(panel.exitcode, -signal.SIGKILL)
        self.transfer(active[0])
        self.assertFalse(select.select([queued, self.dc], [], [], 0)[0])
        self.assertEqual(self.snapshot()["active_sessions"], 16)
        start = time.monotonic()
        self.finish(active.pop())
        replacement = self.accept(queued)
        delay = (time.monotonic() - start) * 1000
        self.transfer(replacement)
        for pair in [*active, replacement]:
            self.finish(pair)
        self.assertEqual(self.check_totals(17)["accept_errors"]["total"], 0)
        print(f"NOFILE=160, cap=256→16, fd_used={used}, 17th admitted {delay:.1f} ms after release, "
              f"panel responsive/frozen/killed, {self.sent} verified bytes each way")

    def test_actual_emfile_recovers_and_keeps_existing_relay(self):
        self.config["max_connections"] = 16
        self.start(256)
        current = self.accept(self.connect())
        self.transfer(current)
        # Only the single-threaded parent can reap this direct child. Do not
        # poll/wait for it while changing and restoring its soft limit.
        pid = self.worker.pid
        previous = resource.prlimit(pid, resource.RLIMIT_NOFILE, (3, 256))
        try:
            queued = self.connect()
            event = self.wait_for(lambda: self.event("accept_error"))
            self.assertEqual((event["kind"], event["action"]), ("emfile", "backoff"))
            self.transfer(current)
            self.assertFalse(select.select([queued, self.dc], [], [], 0)[0])
        finally:
            resource.prlimit(pid, resource.RLIMIT_NOFILE, previous)
        start = time.monotonic()
        replacement = self.accept(queued)
        delay = (time.monotonic() - start) * 1000
        self.transfer(current)
        self.transfer(replacement)
        self.finish(current)
        self.finish(replacement)
        errors = self.check_totals(2)["accept_errors"]
        self.assertGreater(errors["emfile"], 0)
        self.assertEqual(errors["fatal"], 0)
        print(f"NOFILE=256→3→256, EMFILE={errors['emfile']}, resumed in {delay:.1f} ms, "
              f"{self.sent} verified bytes each way")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 scripts/check_capacity.py path/to/mtevil")
    BINARY = Path(sys.argv[1]).resolve()
    unittest.main(argv=[sys.argv[0]], verbosity=2)
