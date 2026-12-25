import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import setup


class TrafficControls(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "config.json"
        self.path.write_text('{"role":"edge","egress_strategy":"smart","flow_mbps":90}')
        for name in (".env", "compose.yaml"):
            (self.root / name).touch()

    def flow(self, *args):
        return setup.main(["flow", "--dir", str(self.root), *args])

    def test_validation_and_noop_without_docker(self):
        with patch.object(setup, "check_prerequisites") as prereqs:
            self.assertEqual(self.flow(), 0)
            self.assertEqual(self.flow("90"), 0)
            for args in (["zero"], ["0"], ["10001"], ["12", "off"]):
                self.assertNotEqual(self.flow(*args), 0)
            self.path.write_text('{"role":"egress"}')
            self.assertNotEqual(self.flow("12"), 0)
            prereqs.assert_not_called()

    def test_update_and_disable_preserve_strategy(self):
        apply = Mock(return_value=(True, "ok"))
        with patch.multiple(setup, check_prerequisites=Mock(), compose_service=Mock(return_value="proxy"),
                            _apply_updated_config_safely=apply):
            self.assertEqual(self.flow("100"), 0)
            self.assertEqual(apply.call_args.args[-1]["flow_mbps"], 100)
            self.assertEqual(self.flow("off"), 0)
            self.assertEqual(apply.call_args.args[-1], {"role": "edge", "egress_strategy": "smart"})
            apply.return_value = (False, "bad config")
            self.assertEqual(self.flow("120"), 1)

    def test_old_binary_receives_compatible_config(self):
        before = self.path.read_bytes()
        setup.prepare_legacy_traffic(self.path, "v0.6.0")
        self.assertEqual(before, self.path.read_bytes())
        setup.prepare_legacy_traffic(self.path, "v0.5.2")
        setup.prepare_legacy_traffic(self.path, "v0.5.2")
        backup = self.root / "config.json.pre-traffic-downgrade"
        self.assertEqual(backup.read_bytes(), before)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(self.path.read_text()), {"role": "edge", "egress_strategy": "ordered"})

    def test_snapshot_and_wizard(self):
        text = setup.render_traffic_snapshot("edge", {"flow_mbps": 90, "flow_waits": 17}, None)
        self.assertIn("90 Мбит/с", text)
        self.assertIn("17 по лимиту", text)
        with patch.object(setup, "ask", side_effect=lambda _, default: default):
            self.assertEqual(setup.choose_egress_strategy("smart"), "smart")

    def test_multipath_and_flow_share_version_boundary(self):
        def multipath(*args):
            return setup.main(["multipath", "--dir", str(self.root), *args])
        self.assertEqual(multipath("on"), 1)
        self.path.write_text('{"role":"edge","egress_upstreams":["127.0.0.1:1234"],"flow_mbps":90,"egress_mptcp":true}')
        self.assertEqual(multipath("on"), 0)
        self.assertEqual(multipath("auto"), 2)
        setup.prepare_legacy_traffic(self.path, "v0.6.0")
        cfg = json.loads(self.path.read_text())
        self.assertTrue(cfg["egress_mptcp"])
        self.assertEqual(cfg["flow_mbps"], 90)
        setup.prepare_legacy_traffic(self.path, "v0.5.2")
        cfg = json.loads(self.path.read_text())
        self.assertNotIn("egress_mptcp", cfg)
        self.assertNotIn("flow_mbps", cfg)

    def test_drain_waits_for_confirmed_cutoff(self):
        import time
        now = int(time.time() * 1000)
        first = dict(role="egress", started_unix_ms=42, ts_unix_ms=now-20,
                     draining=False, active_relays=0)
        for last, expected in [(dict(draining=True, active_relays=0), 0),
                               (dict(started_unix_ms=43), 1), (dict(ts_unix_ms=1), 1)]:
            data = [first, dict(first, draining=True, active_relays=1), dict(first, **last)]
            if expected == 0:
                data[-1]["ts_unix_ms"] = now
            apply = Mock(return_value=0)
            run = Mock(return_value=Mock(returncode=0))
            with patch.object(setup, "run", run), patch.object(setup.time, "sleep"), patch.object(
                    setup, "read_container_runtime_stats", side_effect=data):
                self.assertEqual(setup.update_after_drain(["compose"], "proxy", 5, apply), expected)
                self.assertEqual(apply.call_count, int(expected == 0))
                self.assertEqual(run.call_args.args[0][-2:], ["/bin/rmdir", "/var/lib/mtevil-replay/drain-42"])

    def test_drain_timeout_never_recreates(self):
        import time
        stats = dict(role="egress", started_unix_ms=4, ts_unix_ms=int(time.time()*1000),
                     draining=False, active_relays=8)
        apply = Mock()
        with patch.object(setup, "run", return_value=Mock(returncode=0)), patch.object(
                setup, "read_container_runtime_stats", return_value=stats), patch.object(
                setup.time, "monotonic", side_effect=[1, 7]):
            self.assertEqual(setup.update_after_drain([], "proxy", 5, apply), 1)
        apply.assert_not_called()
