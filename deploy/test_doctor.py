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
                    probe_cover_status=probe, run_telegram_probe=Mock(return_value=Mock(returncode=int(not healthy), stdout='{"status":"ok","dc":2,"address":"private"}')),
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


class MediaDoctorTests(unittest.TestCase):
    def setUp(self):
        self.first = dict(started_unix_ms=1000, ts_unix_ms=2000, downstream_tx_bytes=300,
                          upstream_rx_bytes=600, downstream_retrans_segs=1, dc_backup_started=2,
                          dc_backup_won=1, upstream_retrans_segs=None, secret="private")
        self.last = dict(self.first, ts_unix_ms=5500, downstream_tx_bytes=3800,
                         upstream_rx_bytes=7600, downstream_retrans_segs=3, dc_backup_won=2)

    def test_interval(self):
        window = setup.media_interval(self.first, self.last)
        self.assertEqual(window["elapsed_ms"], 3500)
        self.assertEqual(window["downstream_bytes_per_sec"], 1000)
        self.assertEqual(window["upstream_bytes_per_sec"], 2000)
        self.assertEqual(window["delta"]["downstream_retrans_segs"], 2)
        self.assertNotIn("upstream_retrans_segs", window["delta"])
        self.assertNotIn("secret", window["delta"])
        self.assertIn("к Edge", " ".join(setup.media_lines("egress", window)))
        self.assertIn("от Egress", " ".join(setup.media_lines("edge", window)))

    def test_discontinuity(self):
        for changed, expected in [
            ({"started_unix_ms": 4000}, "process_restarted"),
            ({"ts_unix_ms": 2000}, "stale_stats"),
            ({"ts_unix_ms": None}, "missing_timestamps"),
            ({"downstream_tx_bytes": 1}, "counter_reset"),
            ({"upstream_rx_bytes": None}, "missing_bytes"),
        ]:
            with self.subTest(changed=changed):
                self.assertEqual(setup.media_interval(self.first, dict(self.last, **changed)), {"error": expected})
        self.assertEqual(setup.media_interval(None, self.last), {"error": "missing_stats"})

    def test_combined_cli(self):
        events = []
        snapshots = iter([self.first, self.last])

        def sample(*_):
            events.append("sample")
            return next(snapshots)

        def probe(base, svc, dc, timeout):
            events.append(dc)
            data = dict(dc=dc, status="ok", rtt_ms=dc * 10, address="private")
            return Mock(returncode=int(dc == 4), stdout=json.dumps(data))

        def https(*args, **kwargs):
            events.append("https")
            return True, "", 20

        saved = {"config": {"role": "direct", "sni": "private.example.org"}, "MTEVIL_PORT": "443"}
        with tempfile.TemporaryDirectory() as d, patch.multiple(
            setup, load_existing_defaults=Mock(return_value=saved), compose_service=Mock(return_value="proxy"),
            run=Mock(return_value=Mock(returncode=0, stdout="cid")),
            read_container_runtime_stats=sample, run_telegram_probe=probe,
            probe_cover_status=https,
        ), patch.object(setup.time, "sleep") as sleep, contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            (Path(d) / "compose.yaml").touch()
            rc = setup.main(["doctor", "--dir", d, "--media", "3", "--all-dcs", "--json"])
            sleep.assert_called_once_with(3)
            self.assertEqual(rc, 1)
            self.assertEqual(events[:3], ["sample", "sample", "https"])
            self.assertCountEqual(events[3:], [1, 2, 3, 4, 5])
            report = json.loads(out.getvalue())
            self.assertNotIn("private", out.getvalue())
            self.assertTrue(report["telegram_dc2"])
            self.assertEqual(report["dcs"]["2"]["rtt_ms"], 20)
            self.assertEqual(report["dcs"]["4"], {"ok": False, "rtt_ms": None})
            self.assertEqual(report["media"]["delta"]["dc_backup_won"], 1)

    def test_reject_invalid_args(self):
        for args in (["doctor", "--media", "2"], ["doctor", "--media", "301"], ["setup", "--all-dcs"]):
            with self.subTest(args=args), self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                setup.main(args)

    def test_bad_probe_output(self):
        for raw in ("", "[]", '{"status":"ok","dc":1}', '{"status":"error","dc":2}'):
            with patch.object(setup, "run_telegram_probe", return_value=Mock(returncode=0, stdout=raw)):
                self.assertEqual(setup.probe_dc([], "svc", 2), {"ok": False, "rtt_ms": None})


class QualityTests(unittest.TestCase):
    @staticmethod
    def report(seconds=30, **fields):
        delta = dict.fromkeys(setup.MEDIA_FIELDS, 0)
        delta.update(downstream_tx_bytes=10 * 1024**2, upstream_rx_bytes=10 * 1024**2,
                     media_delivered_bytes=9 * 1024**2, downstream_retrans_segs=15,
                     failed_sessions=1, completed_sessions=3, media_read_gaps=2)
        delta.update(fields)
        return {"role": "edge", "media": {"elapsed_ms": seconds * 1000, "delta": delta},
                "dcs": {"2": {"ok": True, "rtt_ms": 150}}}

    def test_comparison_normalizes_duration_and_volume(self):
        a = self.report()
        b = self.report(60, media_slow_writes=2, media_slow_write_ms=5000)
        b["dcs"]["2"] = {"ok": False, "rtt_ms": None}
        result = setup.compare_measurements(a, b)
        self.assertEqual(result["metrics"]["read_gaps_per_min"], {"before": 4, "after": 2, "change": -2, "counts": [2, 2]})
        self.assertEqual(result["metrics"]["media_bytes_per_sec"]["change"], -157286.4)
        self.assertEqual(result["metrics"]["downstream_retrans_per_mib"]["after"], 1.5)
        self.assertEqual(result["metrics"]["failed_percent"]["after"], 25)
        advice = " ".join(result["recommendations"])
        for text in ("Edge → Egress", "прокси → клиент", "DC 2", "Скорость медиа снизилась"):
            self.assertIn(text, advice)

    def test_legacy_and_no_activity(self):
        idle = self.report(media_delivered_bytes=0, media_read_gaps=0, downstream_tx_bytes=0,
                           completed_sessions=0, failed_sessions=0)
        old = self.report()
        for key in setup.MEDIA_FIELDS:
            del old["media"]["delta"][key]
        result = setup.compare_measurements(idle, old)
        for key in ("read_gaps_per_min", "media_bytes_per_sec", "failed_percent", "downstream_retrans_per_mib"):
            self.assertNotIn(key, result["metrics"])
        self.assertIn("Нет детальных", " ".join(result["recommendations"]))
        self.assertIn("не видно", " ".join(setup.recommendations(idle)))

    def test_quiet_tail_requires_previous_progress(self):
        sample = dict(started_unix_ms=1000, ts_unix_ms=2000, downstream_tx_bytes=0,
                      upstream_rx_bytes=0, media_delivered_bytes=0)
        mid = dict(sample, ts_unix_ms=5000, media_delivered_bytes=65536)
        end = dict(mid, ts_unix_ms=8000)
        self.assertEqual(setup.observed_window(sample, mid, end)["quiet_tail_ms"], 3000)
        for other in (None, dict(mid, started_unix_ms=3000), dict(mid, ts_unix_ms=7000),
                      dict(mid, media_delivered_bytes=0)):
            self.assertNotIn("quiet_tail_ms", setup.observed_window(sample, other, end))
        self.assertNotIn("quiet_tail_ms", setup.observed_window(sample, mid, dict(end, media_delivered_bytes=65537)))

    def test_cli_offline_and_private(self):
        with tempfile.TemporaryDirectory() as d, patch.object(setup, "run", side_effect=AssertionError):
            a, b = Path(d) / "wifi.json", Path(d) / "lte.json"
            first, second = self.report(), self.report(45)
            first["dcs"]["2"]["details"] = "private"
            second["recommendations"] = ["private"]
            second["media"]["delta"]["private"] = 42
            a.write_text(json.dumps(first))
            b.write_text(json.dumps(second))
            cmd = ["doctor", "--compare", str(a), str(b)]
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(setup.main(cmd + ["--json"]), 0)
                self.assertNotIn("private", out.getvalue())
                self.assertEqual(json.loads(out.getvalue())["elapsed_ms"], [30000, 45000])
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(setup.main(cmd), 0)
                self.assertIn("DC 2", out.getvalue())
                self.assertIn("Скорость медиа", out.getvalue())
                self.assertIn("за замер 2 → 2", out.getvalue())
                self.assertIn("-33.3%", out.getvalue())
            for content, code in ((dict(second, role="egress"), "different_roles"),
                                  (self.report(failed_sessions=-1), "invalid_measurement"),
                                  (self.report(media_read_gaps=True), "invalid_measurement"),
                                  ({"role": "direct", "media": {"error": "counter_reset"}}, "invalid_measurement"),
                                  ([], "invalid_measurement")):
                b.write_text(json.dumps(content))
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(setup.main(cmd + ["--json"]), 1)
                    self.assertEqual(json.loads(out.getvalue()), {"error": code})

    def test_synthetic_counter_deltas(self):
        first = dict.fromkeys(setup.MEDIA_FIELDS, 100)
        first.update(downstream_tx_bytes=10, upstream_rx_bytes=12, started_unix_ms=2000, ts_unix_ms=3000)
        last = dict(first, media_read_gaps=101, media_read_gap_ms=2150, media_delivered_bytes=200000, ts_unix_ms=8000)
        result = setup.media_interval(first, last)
        self.assertEqual(result["delta"]["media_read_gaps"], 1)
        self.assertEqual(result["delta"]["media_read_gap_ms"], 2050)
        self.assertIn("2050", " ".join(setup.media_lines("direct", result)))

    def test_only_shared_dc_results_compared(self):
        a, b = self.report(), self.report()
        b["dcs"]["2"]["rtt_ms"] = 210
        a["dcs"]["1"] = {"ok": True, "rtt_ms": 120}
        result = setup.compare_measurements(a, b)
        self.assertEqual(list(result["dcs"]), ["2"])
        self.assertEqual(result["dcs"]["2"]["change_ms"], 60)
        self.assertIn("Списки DC различаются", " ".join(result["recommendations"]))
