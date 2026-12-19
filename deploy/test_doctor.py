import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import setup


class DoctorTests(unittest.TestCase):
    def test_report(self):
        for role, healthy in (("direct", True), ("edge", False), ("egress", True)):
            with self.subTest(role=role), tempfile.TemporaryDirectory() as d:
                (Path(d) / "compose.yaml").touch()
                saved = {"config": {"role": role, "sni": "private.example.org"}, "MTEVIL_PORT": "443"}
                probe = Mock(return_value=(True, "private", 15))
                output = io.StringIO()
                with patch.multiple(
                    setup, load_existing_defaults=Mock(return_value=saved), compose_service=Mock(return_value="proxy"),
                    run=Mock(return_value=Mock(returncode=0, stdout="private")),
                    read_container_runtime_stats=Mock(return_value={"failed_sessions": 4, "name": "private",
                                                                    "active_sessions": "private"}),
                    probe_cover_status=probe, verify_telegram_e2e=Mock(return_value=(healthy, "private")),
                ), contextlib.redirect_stdout(output):
                    self.assertEqual(setup.main(["doctor", "--json", "--dir", d]), int(not healthy))
                data = json.loads(output.getvalue())
                self.assertNotIn("private", output.getvalue())
                self.assertEqual(data["counters"], {"failed_sessions": 4})
                self.assertEqual(data["telegram_dc2"], healthy)
                self.assertEqual(probe.called, role != "egress")
                self.assertEqual(data["https"], None if role == "egress" else True)

    def test_missing_installation(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(setup.doctor_report(Path(d)), {"error": "installation_missing"})

    def test_backup_counters(self):
        for count, label in ((0, "попыток не было"), (4, "1/4 (25.0%)")):
            stats = {"dc_backup_started": count, "dc_backup_won": int(count > 0)}
            self.assertIn(label, setup.render_traffic_snapshot("direct", stats, None))
