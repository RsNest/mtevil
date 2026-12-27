"""Linux process regression. Run python3 scripts/check_watchdog.py target/debug/mtevil.

Uses temporary files, ephemeral loopback listeners and pidfds for workers
of this test's own supervisors. No running deployment or Docker is involved.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest


if __name__ == "__main__" and len(sys.argv) != 2:
    raise SystemExit("usage: python3 scripts/check_watchdog.py path/to/mtevil")
BINARY = Path(sys.argv[1]).resolve() if __name__ == "__main__" else None


class SupervisorTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.entry = [BINARY, "--supervise"]
        self.env = dict(os.environ, TOKIO_WORKER_THREADS="2")

    def command(self, *args, supervised=True):
        return subprocess.run([*(self.entry if supervised else [BINARY]), *args],
                              env=self.env, timeout=5, capture_output=True, check=True).stdout

    def wait_for(self, condition, seconds=5):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            value = condition()
            if value:
                return value
            time.sleep(0.05)
        self.fail(f"Condition not reached in {seconds}s")

    @contextmanager
    def server(self, role, fail_writes=False, upstream=None):
        base = self.root / role
        base.mkdir()
        cfg = dict(role=role, listen="127.0.0.1:0", dc=["2=127.0.0.1:1"], dc_probe_interval_secs=0)
        if role != "egress":
            secret = base / "key"
            self.command("secret", "--output", secret)
            cfg.update(secret_file=str(secret), sni="example.org", cover="127.0.0.1:1",
                       fake_tls_cert_bytes=4096)
            if upstream:
                cfg["egress_upstreams"] = [upstream]
        config = base / "config.json"
        config.write_text(json.dumps(cfg))
        self.command("--config", config, "--check-config")
        stats = base / "stats.json"
        if fail_writes:
            stats.mkdir()  # An atomic file rename cannot replace a directory.
        log = base / "log"
        with log.open("wb") as stream:
            proc = subprocess.Popen([*self.entry, "--config", config], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=stream, start_new_session=True,
                                    env=dict(self.env, MTEVIL_STATS_FILE=str(stats)))
            try:
                self.wait_for(lambda: self.events(log, "startup"))
                yield proc, log, stats
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=12)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)

    @staticmethod
    def events(log, event):
        messages = (line for line in log.read_text().split("\n")[:-1] if line.startswith("{"))
        return [r["details"] for r in map(json.loads, messages) if r["event"] == event]

    def signal_worker(self, proc, signum):
        children = Path(f"/proc/{proc.pid}/task/{proc.pid}/children")
        (pid,) = children.read_text().split()
        fd = os.pidfd_open(int(pid))
        try:
            self.assertIsNone(proc.poll())
            self.assertEqual(children.read_text().split(), [pid])
            signal.pidfd_send_signal(fd, signum)
        finally:
            os.close(fd)

    def test_invalid_configuration_fails_without_retry(self):
        cfg = self.root / "bad.json"
        cfg.write_text("{}")
        run = subprocess.run([*self.entry, "--config", cfg], capture_output=True, env=self.env, timeout=5)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn(b"secret_file or users_file is required", run.stderr)
        self.assertNotIn(b"watchdog_restart", run.stderr)

    def test_frozen_and_killed_worker_recover_but_write_failure_does_not_restart(self):
        with self.server("direct", fail_writes=True) as (direct, direct_log, _), \
                self.server("egress") as (proc, log, stats):
            self.wait_for(lambda: self.events(direct_log, "runtime_stats_write_error"))
            self.wait_for(stats.exists)
            first = json.loads(self.command("stats", "--stats-file", stats))["started_unix_ms"]
            (stats.parent / f"drain-{first}").mkdir()
            self.wait_for(lambda: json.loads(stats.read_text())["draining"])
            self.signal_worker(proc, signal.SIGSTOP)
            # The kernel still queues TCP connections for a frozen process.
            initial = self.events(log, "startup")[0]["listen"]
            self.command("health", "--address", initial, supervised=False)
            self.wait_for(lambda: json.loads(stats.read_text())["started_unix_ms"] != first, 32)
            self.assertFalse(json.loads(stats.read_text())["draining"])
            self.command("health", "--address", self.events(log, "startup")[1]["listen"])
            second = json.loads(stats.read_text())["started_unix_ms"]
            self.signal_worker(proc, signal.SIGKILL)
            self.wait_for(lambda: json.loads(stats.read_text())["started_unix_ms"] != second, 10)
            self.command("health", "--address", self.events(log, "startup")[2]["listen"])
            restarts = self.events(log, "watchdog_restart")
            self.assertEqual([r["reason"] for r in restarts], ["heartbeat_timeout", "worker_exit"])
            self.assertEqual([r["delay_secs"] for r in restarts], [1, 2])
            self.assertFalse(self.events(direct_log, "watchdog_restart"))
            self.command("health", "--address", self.events(direct_log, "startup")[0]["listen"])
            proc.send_signal(signal.SIGINT)
            direct.terminate()
            self.assertEqual(proc.wait(timeout=8), 0)
            self.assertEqual(direct.wait(timeout=8), 0)
            self.assertTrue(self.events(direct_log, "shutdown"))

    def test_stop_during_backoff_does_not_spawn_again(self):
        with self.server("egress") as (proc, log, _):
            self.signal_worker(proc, signal.SIGKILL)
            self.wait_for(lambda: self.events(log, "watchdog_restart"))
            proc.terminate()
            self.assertEqual(proc.wait(timeout=5), 0)
            self.assertEqual(len(self.events(log, "startup")), 1)

    def test_replacing_binary_path_does_not_break_worker_restart(self):
        executable = self.root / "mtevil"
        shutil.copy2(BINARY, executable)
        self.entry[0] = executable
        with self.server("egress") as (proc, log, stats):
            self.wait_for(stats.exists)
            replacement = self.root / "next"
            shutil.copy2(executable, replacement)
            replacement.replace(executable)
            self.signal_worker(proc, signal.SIGKILL)
            self.wait_for(lambda: len(self.events(log, "startup")) == 2)
            self.command("health", "--address", self.events(log, "startup")[1]["listen"])

    def test_operator_stop_of_frozen_edge_reaps_worker_without_restart(self):
        with self.server("egress") as (_, upstream_log, _):
            address = self.events(upstream_log, "startup")[0]["listen"]
            with self.server("edge", upstream=address) as (proc, log, stats):
                self.wait_for(stats.exists)
                self.signal_worker(proc, signal.SIGSTOP)
                proc.terminate()
                self.assertEqual(proc.wait(timeout=12), 0)
                self.assertEqual(len(self.events(log, "watchdog_forced_stop")), 1)
                self.assertFalse(self.events(log, "watchdog_restart"))


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
