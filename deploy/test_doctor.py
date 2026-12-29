import contextlib
import io
import json
from pathlib import Path
import subprocess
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


class DoctorTimeoutTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        (root / "compose.yaml").touch()
        (root / "config.json").write_text('{"role":"egress"}')
        self.cmd = ["doctor", "--dir", str(root)]

    def run_check(self, docker, *args):
        with patch.object(subprocess, "run", side_effect=docker), \
                contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(setup.main([*self.cmd, *args]), 1)
        self.assertNotIn("private", out.getvalue() + err.getvalue())
        return out.getvalue()

    @staticmethod
    def timeout(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"], output=b"private", stderr=b"private")

    def test_compose_ps_timeout_has_machine_code_and_recovery_step(self):
        def docker(argv, **kwargs):
            self.assertIn("ps", argv)
            self.assertTrue(0 < kwargs["timeout"] <= 10)
            self.timeout(argv, **kwargs)

        self.assertEqual(json.loads(self.run_check(docker, "--json")), {"error": "compose_timeout"})
        self.assertIn("docker info", self.run_check(docker))

    def test_stopped_container_is_distinct_from_unavailable_compose(self):
        stopped = Mock(return_value=subprocess.CompletedProcess([], 0, ""))
        self.assertIn("mtevilctl status", self.run_check(stopped))
        self.assertIn("docker compose version", self.run_check(FileNotFoundError("private")))

    def test_dc_compose_timeout_preserves_other_results_and_offline_diagnosis(self):
        def docker(argv, **kwargs):
            if "ps" in argv:
                return subprocess.CompletedProcess(argv, 0, "private")
            if "/bin/cat" in argv:
                return subprocess.CompletedProcess(argv, 0, '{"failed_sessions":2}')
            dc = int(argv[argv.index("--dc") + 1])
            self.assertTrue(int(argv[-1]) < kwargs["timeout"] <= 15)
            if dc == 2:
                self.timeout(argv, **kwargs)
            return subprocess.CompletedProcess(argv, 0, json.dumps({"status": "ok", "dc": dc, "rtt_ms": dc}))

        report = json.loads(self.run_check(docker, "--all-dcs", "--json"))
        self.assertFalse(report["telegram_dc2"])
        self.assertEqual(report["counters"], {"failed_sessions": 2})
        self.assertEqual(report["dcs"]["2"], {"ok": False, "rtt_ms": None, "error": "compose_timeout"})
        self.assertEqual([dc for dc, item in report["dcs"].items() if item["ok"]], ["1", "3", "4", "5"])
        self.assertNotIn("Нет ответа от DC 2", " ".join(report["recommendations"]))
        self.assertIn("docker info", self.run_check(docker))
        report["media"] = {"elapsed_ms": 3000, "delta": {"upstream_rx_bytes": 1, "downstream_tx_bytes": 1}}
        report["dcs"]["3"]["error"] = "private"
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "measurement.json"
            path.write_text(json.dumps(report))
            loaded = setup.load_measurement(path)
        self.assertEqual(loaded["dcs"]["2"], report["dcs"]["2"])
        self.assertNotIn("private", json.dumps(loaded))

    def test_stats_timeout_keeps_dc_and_never_uses_initial_sample_as_current(self):
        def docker(argv, **kwargs):
            nonlocal reads
            if "ps" in argv:
                return subprocess.CompletedProcess(argv, 0, "private")
            if "/bin/cat" in argv:
                self.assertTrue(0 < kwargs["timeout"] <= 10)
                reads += 1
                if reads == fail_at:
                    self.timeout(argv, **kwargs)
                return subprocess.CompletedProcess(argv, 0, '{"failed_sessions":3}')
            return subprocess.CompletedProcess(argv, 0, '{"status":"ok","dc":2}')

        for args, fail_at in [((), 1), (("--media", "3"), 1), (("--media", "3"), 2)]:
            with self.subTest(args=args, fail_at=fail_at), patch.object(setup.time, "sleep") as sleep:
                reads = 0
                report = json.loads(self.run_check(docker, *args, "--json"))
                self.assertEqual(sleep.call_count, fail_at - 1)
                self.assertEqual(report["stats_error"], "compose_timeout")
                self.assertEqual(report["counters"], {})
                self.assertTrue(report["telegram_dc2"])
                if args:
                    self.assertEqual(report["media"], {"error": "compose_timeout"})

    def test_midpoint_timeout_keeps_measured_delta_and_omits_quiet_tail(self):
        now = int(setup.time.time() * 1000)
        sample = dict(started_unix_ms=now - 1000, ts_unix_ms=now, upstream_rx_bytes=1, downstream_tx_bytes=1)
        samples = [sample, subprocess.TimeoutExpired(["private"], 4),
                   dict(sample, ts_unix_ms=now + 6000, downstream_tx_bytes=2001)]
        with patch.object(setup, "read_container_runtime_stats", side_effect=samples), \
                patch.object(setup.time, "sleep"):
            result = subprocess.CompletedProcess([], 0, '{"status":"ok","dc":2}')
            report = json.loads(self.run_check(Mock(return_value=result), "--media", "6", "--json"))
        self.assertEqual(report["stats_error"], "compose_timeout")
        self.assertEqual(report["media"]["delta"]["downstream_tx_bytes"], 2000)
        self.assertNotIn("quiet_tail_ms", report["media"])


class MediaDoctorTests(unittest.TestCase):
    def setUp(self):
        now_ms = int(setup.time.time() * 1000)
        self.first = dict(started_unix_ms=now_ms - 5000, ts_unix_ms=now_ms,
                          downstream_tx_bytes=300, upstream_rx_bytes=600,
                          downstream_retrans_segs=1, dc_backup_started=2,
                          dc_backup_won=1, upstream_retrans_segs=None, secret="private")
        self.last = dict(self.first, ts_unix_ms=now_ms + 3500, downstream_tx_bytes=3800,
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

        def sample(*_, **kwargs):
            events.append("sample")
            return next(snapshots)

        def probe(base, svc, dc, timeout, **kwargs):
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


class ProgressDiagnosticsTests(unittest.TestCase):
    @staticmethod
    def report(seconds=30, **fields):
        delta = dict.fromkeys(setup.MEDIA_FIELDS, 0)
        delta.update(downstream_tx_bytes=10 * 1024**2, upstream_rx_bytes=10 * 1024**2,
                     media_delivered_bytes=9 * 1024**2,
                     media_completed_bytes=9 * 1024**2, media_completed_frames=20,
                     downstream_retrans_segs=15, failed_sessions=0, completed_sessions=1)
        delta.update(fields)
        return {"role": "direct", "me": {"enabled": False, "mode": "disabled"},
                "media": {"elapsed_ms": seconds * 1000, "delta": delta},
                "dcs": {"2": {"ok": True, "rtt_ms": 120}}}

    def test_recommendations_include_basis_and_next_for_each_scenario(self):
        rich = self.report(
            media_delivered_bytes=1000, media_completed_bytes=500,
            media_completed_frames=1, media_read_gaps=2, media_read_gap_ms=5000,
            media_slow_writes=1, media_slow_write_ms=2500, media_write_failures=1,
            downstream_retrans_segs=3, upstream_retrans_segs=4, dc_backup_won=1,
            dc_backup_started=2, egress_failover_total=1, failed_sessions=1,
        )
        rich["counters"] = {"active_sessions": 2, "client_hello_incomplete_timeout": 1}
        rich["media"]["quiet_tail_ms"] = 3000
        rich["https"] = False
        rich["certificate_days"] = 5
        rich["dcs"] = {"2": {"ok": False, "rtt_ms": None}}
        advice = setup.recommendations(rich)
        joined = " ".join(advice)
        for tip in advice:
            self.assertIn("Основание:", tip)
            self.assertIn("Следующий замер:", tip)
        self.assertIn("DC и маршрут", joined)
        self.assertIn("другой клиентской сети", joined)
        self.assertIn("агрегат", joined)
        self.assertIn("частично принято байт=500", joined)
        self.assertIn("media_completed_frames=1", joined)
        self.assertIn("не устанавливают причину предыдущей паузы", joined)

        partial = self.report(media_delivered_bytes=12, media_completed_bytes=0,
                              media_completed_frames=0)
        partial_advice = " ".join(setup.recommendations(partial))
        self.assertIn("частично принято байт=12", partial_advice)
        self.assertIn("ни один кадр не завершён", partial_advice)

        zero = self.report(media_delivered_bytes=0, media_completed_bytes=0,
                           media_completed_frames=0, downstream_tx_bytes=0,
                           upstream_rx_bytes=0, completed_sessions=0)
        zero_advice = " ".join(setup.recommendations(zero))
        self.assertIn("нельзя отличить отсутствие загрузки, молчание источника или обрыв", zero_advice)
        for tip in setup.recommendations(zero):
            self.assertIn("Основание:", tip)
            self.assertIn("Следующий замер:", tip)

    def test_me_mode_explicitly_reports_absent_media_data(self):
        report = self.report(media_delivered_bytes=0, media_completed_bytes=0,
                             media_completed_frames=0, downstream_tx_bytes=1024,
                             upstream_rx_bytes=2048)
        report["me"] = {"enabled": True, "mode": "me"}
        advice = setup.recommendations(report)
        joined = " ".join(advice)
        self.assertIn("детальные счётчики медиа отсутствуют — данных нет", joined)
        self.assertNotIn("Передачи по медиа-DC не видно", joined)
        for tip in advice:
            self.assertIn("Основание:", tip)
            self.assertIn("Следующий замер:", tip)
        self.assertTrue(any("me.enabled=true, mode=me" in tip for tip in advice))

    def test_compare_zero_traffic_and_quiet_tail_have_no_winner(self):
        active = self.report()
        idle = self.report(media_delivered_bytes=0, media_completed_bytes=0,
                           media_completed_frames=0, downstream_tx_bytes=0,
                           upstream_rx_bytes=0, completed_sessions=0)
        idle["dcs"] = {"2": {"ok": True, "rtt_ms": 90}}
        result = setup.compare_measurements(idle, active)
        self.assertFalse(result["comparable"])
        self.assertIn("zero_media_traffic", result["limitations"])
        joined = " ".join(result["recommendations"])
        self.assertIn("победитель не определяется", joined)
        self.assertNotIn("Скорость медиа снизилась", joined)
        self.assertNotIn("Скорость медиа выросла", joined)
        for tip in result["recommendations"]:
            self.assertIn("Основание:", tip)
            self.assertIn("Следующий замер:", tip)

        tail = self.report(seconds=45)
        tail["media"]["quiet_tail_ms"] = 4000
        result = setup.compare_measurements(active, tail)
        self.assertFalse(result["comparable"])
        self.assertIn("quiet_tail", result["limitations"])
        joined = " ".join(result["recommendations"])
        self.assertIn("не определяется", joined)
        self.assertNotIn("Скорость медиа снизилась", joined)
        self.assertNotIn("Скорость медиа выросла", joined)

    def test_compare_keeps_unmeasured_tail_unknown_in_either_order(self):
        incomplete = dict(self.report(), stats_error="compose_timeout")
        with tempfile.TemporaryDirectory() as d:
            missing, complete = Path(d) / "missing.json", Path(d) / "complete.json"
            missing.write_text(json.dumps(incomplete))
            for tail in (None, 3000):
                other = self.report(seconds=45)
                if tail:
                    other["media"]["quiet_tail_ms"] = tail
                complete.write_text(json.dumps(other))
                for a, b, label in ((missing, complete, "первом"), (complete, missing, "втором")):
                    with self.subTest(tail=tail, missing=label), contextlib.redirect_stdout(io.StringIO()) as out:
                        self.assertEqual(setup.main(["doctor", "--compare", str(a), str(b), "--json"]), 0)
                        result = json.loads(out.getvalue())
                        self.assertFalse(result["comparable"])
                        self.assertIn("stats_timeout", result["limitations"])
                        self.assertIn("media_bytes_per_sec", result["metrics"])
                        advice = " ".join(result["recommendations"])
                        self.assertIn("Docker Compose", advice)
                        self.assertIn(f"в {label} замере", advice.lower())
                        self.assertNotIn("первого=0", advice)
                        self.assertNotIn("второго=0", advice)
                        if tail:
                            self.assertIn("quiet_tail", result["limitations"])
                            self.assertIn("замера=3000 ", advice)

    def test_compare_me_mode_and_old_json_limitations(self):
        me_a = self.report(media_delivered_bytes=0, media_completed_bytes=0,
                           media_completed_frames=0)
        me_b = self.report(media_delivered_bytes=0, media_completed_bytes=0,
                           media_completed_frames=0, seconds=45)
        me_a["me"] = {"enabled": True, "mode": "me"}
        me_b["me"] = {"enabled": True, "mode": "me_degraded_fallback_direct"}
        result = setup.compare_measurements(me_a, me_b)
        self.assertFalse(result["comparable"])
        self.assertIn("me_media_unavailable", result["limitations"])
        joined = " ".join(result["recommendations"])
        self.assertIn("Middle Proxy", joined)
        self.assertIn("данных нет", joined)

        old = self.report()
        for key in setup.COMPLETED_MEDIA_FIELDS:
            del old["media"]["delta"][key]
        old.pop("me", None)
        new = self.report(seconds=60)
        result = setup.compare_measurements(old, new)
        self.assertTrue(result["comparable"])
        self.assertIn("completed_fields_missing", result["limitations"])
        self.assertNotIn("media_completed_bytes_per_sec", result["metrics"])
        self.assertNotIn("media_completed_frames_per_min", result["metrics"])
        self.assertIn("media_bytes_per_sec", result["metrics"])
        joined = " ".join(result["recommendations"])
        self.assertIn("старый JSON", joined)
        self.assertIn("Основание:", joined)
        self.assertIn("Следующий замер:", joined)

    def test_compare_different_durations_use_actual_elapsed_and_basis(self):
        first = self.report(seconds=20, media_delivered_bytes=2 * 1024**2,
                            media_completed_bytes=2 * 1024**2,
                            downstream_tx_bytes=2 * 1024**2,
                            upstream_rx_bytes=2 * 1024**2, media_read_gaps=1)
        second = self.report(seconds=40, media_delivered_bytes=2 * 1024**2,
                             media_completed_bytes=2 * 1024**2,
                             downstream_tx_bytes=2 * 1024**2,
                             upstream_rx_bytes=2 * 1024**2, media_read_gaps=1)
        result = setup.compare_measurements(first, second)
        self.assertEqual(result["elapsed_ms"], [20000, 40000])
        self.assertTrue(result["comparable"])
        self.assertEqual(result["metrics"]["media_bytes_per_sec"]["before"], 104857.6)
        self.assertEqual(result["metrics"]["media_bytes_per_sec"]["after"], 52428.8)
        self.assertEqual(result["metrics"]["read_gaps_per_min"]["counts"], [1, 1])
        self.assertEqual(result["metrics"]["read_gaps_per_min"]["before"], 3.0)
        self.assertEqual(result["metrics"]["read_gaps_per_min"]["after"], 1.5)
        speed = next(t for t in result["recommendations"] if "Скорость медиа снизилась" in t)
        self.assertIn("фактическое время", speed)
        self.assertIn("20000 мс", speed)
        self.assertIn("40000 мс", speed)
        self.assertIn("Следующий замер:", speed)

    def test_compare_rejects_counter_reset_stale_snapshot_and_bad_old_json(self):
        with tempfile.TemporaryDirectory() as d:
            first, second = Path(d) / "a.json", Path(d) / "b.json"
            first.write_text(json.dumps(self.report()))
            for reason in ("counter_reset", "stale_stats", "process_restarted", "missing_stats"):
                second.write_text(json.dumps({"role": "direct", "media": {"error": reason}}))
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(setup.main(["doctor", "--compare", str(first), str(second), "--json"]), 1)
                    self.assertEqual(json.loads(out.getvalue()), {"error": "invalid_measurement"})
            second.write_text(json.dumps({"role": "direct", "media": {"elapsed_ms": 0, "delta": {}}}))
            with self.assertRaises(ValueError):
                setup.load_measurement(second)

    def test_load_measurement_sanitizes_me_aggregate_and_old_json(self):
        report = self.report(seconds=15)
        report["media"]["aggregate"] = True
        report["me"] = {"enabled": True, "mode": "private-mode", "secret": "private"}
        report["counters"] = {"active_sessions": 3, "secret": "private"}
        report["media"]["delta"]["private"] = 42
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "a.json"
            path.write_text(json.dumps(report))
            loaded = setup.load_measurement(path)
        self.assertTrue(loaded["media"]["aggregate"])
        self.assertEqual(loaded["me"], {"enabled": True, "mode": "unknown"})
        self.assertEqual(loaded["counters"], {"active_sessions": 3})
        self.assertNotIn("private", json.dumps(loaded))

    def test_doctor_report_marks_edge_me_mode_and_absence(self):
        saved = {"config": {"role": "edge", "sni": "private.example.org",
                            "me": {"enabled": True}},
                 "MTEVIL_PORT": "443"}
        now_ms = int(setup.time.time() * 1000)
        stats = {"started_unix_ms": now_ms - 1000, "ts_unix_ms": now_ms,
                 "downstream_tx_bytes": 10, "upstream_rx_bytes": 20,
                 "me": {"enabled": False, "mode": "disabled"}}
        for key in setup.MEDIA_FIELDS:
            stats[key] = 0
        after = dict(stats, ts_unix_ms=now_ms + 3000, downstream_tx_bytes=110,
                     upstream_rx_bytes=220)
        with tempfile.TemporaryDirectory() as d, patch.multiple(
            setup, load_existing_defaults=Mock(return_value=saved),
            compose_service=Mock(return_value="proxy"),
            run=Mock(return_value=Mock(returncode=0, stdout="cid")),
            read_container_runtime_stats=Mock(side_effect=[stats, after]),
            run_telegram_probe=Mock(return_value=Mock(returncode=0, stdout='{"status":"ok","dc":2,"rtt_ms":25}')),
            probe_cover_status=Mock(return_value=(True, "", 30)),
        ), patch.object(setup.time, "sleep") as sleep, contextlib.redirect_stderr(io.StringIO()):
            (Path(d) / "compose.yaml").touch()
            report = setup.doctor_report(Path(d), media=3)
            sleep.assert_called_once_with(3)
        self.assertEqual(report["me"], {"enabled": True, "mode": "mtv4"})
        joined = " ".join(report["recommendations"])
        self.assertIn("детальные счётчики медиа отсутствуют — данных нет", joined)
        for tip in report["recommendations"]:
            self.assertIn("Основание:", tip)
            self.assertIn("Следующий замер:", tip)

    def test_observed_window_aggregate_and_partial_media_lines(self):
        sample = dict(started_unix_ms=1000, ts_unix_ms=2000, downstream_tx_bytes=10,
                      upstream_rx_bytes=20, media_delivered_bytes=100,
                      media_completed_bytes=80, media_completed_frames=1,
                      media_read_gaps=0, media_read_gap_ms=0,
                      media_slow_writes=0, media_slow_write_ms=0,
                      media_write_failures=0, completed_sessions=0,
                      failed_sessions=0, active_sessions=2)
        window = setup.observed_window(sample, None, dict(sample, ts_unix_ms=5000))
        self.assertTrue(window["aggregate"])
        single = dict(sample, active_sessions=1)
        self.assertNotIn("aggregate", setup.observed_window(single, None, dict(single, ts_unix_ms=5000)))
        lines = " ".join(setup.media_lines("direct", window))
        self.assertIn("Завершено кадров получателю", lines)
        self.assertIn("Передано в завершённых кадрах", lines)
        self.assertIn("Частично принято в незавершённом кадре", lines)


class RuntimeStatsFreshnessTests(unittest.TestCase):
    def test_doctor_recognizes_stale_runtime_stats_file(self):
        now_ms = int(setup.time.time() * 1000)
        stale = {"role": "direct", "started_unix_ms": now_ms - 120000,
                 "ts_unix_ms": now_ms - 60000, "downstream_tx_bytes": 10,
                 "upstream_rx_bytes": 20, "failed_sessions": 4,
                 "me": {"enabled": True, "mode": "mtv4"}}
        saved = {"config": {"role": "direct", "sni": "private.example.org"}, "MTEVIL_PORT": "443"}
        with tempfile.TemporaryDirectory() as d, patch.multiple(
            setup, load_existing_defaults=Mock(return_value=saved),
            compose_service=Mock(return_value="proxy"),
            run=Mock(return_value=Mock(returncode=0, stdout="cid")),
            read_container_runtime_stats=Mock(return_value=stale),
            run_telegram_probe=Mock(return_value=Mock(returncode=0, stdout='{"status":"ok","dc":2,"rtt_ms":25}')),
            probe_cover_status=Mock(return_value=(True, "", 30)),
        ):
            (Path(d) / "compose.yaml").touch()
            report = setup.doctor_report(Path(d))
            self.assertEqual(report["counters"], {})
            self.assertEqual(report["me"], {"enabled": False, "mode": "disabled"})
            self.assertGreaterEqual(report["stats_stale_ms"], 60000)
            self.assertNotIn("media", report)
            joined = " ".join(report["recommendations"])
            self.assertIn("устарел", joined)
            self.assertIn("Основание:", joined)
            self.assertIn("Следующий замер:", joined)
            with patch.object(setup.time, "sleep") as sleep:
                media_report = setup.doctor_report(Path(d), media=3)
                sleep.assert_not_called()
            self.assertEqual(media_report["media"], {"error": "stale_stats"})
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                rc = setup.main(["doctor", "--dir", d, "--json"])
            self.assertEqual(rc, 1)
            data = json.loads(out.getvalue())
            self.assertGreaterEqual(data["stats_stale_ms"], 60000)
            self.assertNotIn("private", out.getvalue())

    def test_media_rejects_frozen_and_expired_final_sample(self):
        first = dict(started_unix_ms=1000, ts_unix_ms=10000, failed_sessions=1)
        for timestamp, end_time in ((10000, 13), (11000, 20)):
            last = dict(first, ts_unix_ms=timestamp, me={"enabled": True, "mode": "mtv4"})
            with self.subTest(timestamp=timestamp), tempfile.TemporaryDirectory() as d, patch.multiple(
                setup, load_existing_defaults=Mock(return_value={"config": {"role": "direct"}}),
                compose_service=Mock(return_value="proxy"),
                run=Mock(return_value=Mock(returncode=0, stdout="cid")),
                read_container_runtime_stats=Mock(side_effect=[first, last]),
                run_telegram_probe=Mock(return_value=Mock(returncode=0, stdout='{"status":"ok","dc":2}')),
            ), patch.object(setup.time, "sleep"), patch.object(setup.time, "time", side_effect=[10, end_time]), \
                    contextlib.redirect_stderr(io.StringIO()):
                (Path(d) / "compose.yaml").touch()
                report = setup.doctor_report(Path(d), media=3)
                self.assertEqual(report["media"], {"error": "stale_stats"})
                self.assertEqual(report["counters"], {})
                self.assertFalse(report["me"]["enabled"])

    def test_fresh_runtime_stats_is_not_marked_stale(self):
        now_ms = int(setup.time.time() * 1000)
        fresh = {"role": "direct", "started_unix_ms": now_ms - 1000,
                 "ts_unix_ms": now_ms, "downstream_tx_bytes": 10,
                 "upstream_rx_bytes": 20}
        self.assertLessEqual(setup.runtime_stats_age_ms(fresh), setup.RUNTIME_STATS_STALE_AFTER_MS)
        self.assertIsNone(setup.runtime_stats_age_ms({"role": "direct"}))
        self.assertEqual(setup.runtime_stats_age_ms(fresh, now_ms + 60000), 60000)
