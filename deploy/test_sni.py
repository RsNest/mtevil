"""Transactional SNI changes, without Docker."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import setup


class SniTests(unittest.TestCase):
    def simulate(self, failure=None, previous="extra.example.org\n", cover="127.0.0.1:8443"):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "compose.yaml").touch()
            (root / ".env").touch()
            path = root / "config.json"
            original = json.dumps({"sni": "old.example.org", "cover": cover}).encode()
            path.write_bytes(original)
            snapshot = Mock(return_value=previous)
            if failure == "read":
                snapshot.side_effect = RuntimeError("volume unreadable")
            write = Mock()
            restart = Mock(side_effect=[RuntimeError("up"), None] if failure == "up" else None)
            health = Mock(side_effect=[TimeoutError(), None] if failure == "health" else None)
            probe = Mock(return_value=(failure != "probe", "test"))
            with patch.multiple(
                setup, check_prerequisites=Mock(), compose_service=Mock(return_value="mtevil"),
                check_cover_from_container=probe, snapshot_snis=snapshot, replace_snis=write,
                run=restart, wait_healthy=health, print_failed_container_logs=Mock(),
                verify_telegram_e2e=Mock(return_value=(True, "test")), run_link_command=Mock()
            ):
                code = setup.run_sni_command(root, "new.example.org")
            if failure:
                self.assertEqual(code, 1)
                self.assertEqual(path.read_bytes(), original)
                if failure in ("up", "health"):
                    self.assertEqual(write.call_count, 2)
                    self.assertEqual(write.call_args.args[1], previous)
                    self.assertEqual(restart.call_count, 2)
                    self.assertEqual(health.call_count, 2 if failure == "health" else 1)
                else:
                    write.assert_not_called()
                    restart.assert_not_called()
            else:
                self.assertEqual(code, 0)
                self.assertEqual(json.loads(path.read_bytes())["cover"], cover)
                self.assertEqual(probe.call_args.args[1:], (cover, "new.example.org"))
                self.assertEqual(write.call_args.args[1], "new.example.org\nold.example.org\nextra.example.org\n")

    def test_restore_snapshot(self):
        for failure in ("up", "health"):
            for previous in (None, "", "extra.example.org\n"):
                with self.subTest(failure=failure, previous=previous):
                    self.simulate(failure, previous)

    def test_custom_backend(self):
        self.simulate()
        self.simulate(cover="backend.example.org:9443")

    def test_preflight_fails_closed(self):
        self.simulate("read")
        self.simulate("probe")
