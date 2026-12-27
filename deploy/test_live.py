import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import setup


class LiveTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        cfg = {"role": "edge", "users_file": "/var/lib/mtevil/users.json",
               "egress_upstreams": ["127.0.0.1:2345", "127.0.0.2:2345"]}
        (self.root / "config.json").write_text(json.dumps(cfg))
        (self.root / "compose.yaml").write_text("services:\n  edge:\n  init:\n")
        (self.root / ".env").touch()
        self.control = setup.LiveTraffic(self.root)

    def test_commands(self):
        p = {"weights": {}, "paused": [], "ceiling": 0}
        self.control.change(p, "flow", ["auto"])
        self.assertEqual(p["ceiling"], 100)
        self.control.change(p, "flow", ["auto", "85"])
        self.assertTrue(p["adaptive"])
        self.assertEqual(p["ceiling"], 85)
        with patch.object(setup, "read_users_map_from_volume", return_value={"bob": "unused"}):
            self.control.change(p, "user", ["weight", "bob", "3"])
            self.assertEqual(p["weights"], {"bob": 3})
            for args in [["weight", "bob", "17"], ["weight", "unknown", "1"]]:
                with self.assertRaises(ValueError):
                    self.control.change(p, "user", args)
        self.control.change(p, "egress", ["pause", "2"])
        self.assertEqual(p["paused"], [1])
        with self.assertRaises(ValueError):
            self.control.change(p, "egress", ["pause", "1"])
        self.control.change(p, "egress", ["resume", "2"])
        self.assertFalse(p["paused"])
        self.control.change(p, "egress", ["strategy", "smart"])
        self.control.change(p, "diagnostics", ["on"])
        self.assertTrue(p["diagnostics"])
        self.assertEqual(p["strategy"], "smart")
        for args in [["auto", "0"], ["auto", "10001"], ["auto", "off"], ["0"]]:
            with self.assertRaises(ValueError):
                self.control.change(p, "flow", args)

    def test_rollback_on_missing_confirmation(self):
        old = {"revision": 7, "ceiling": 50}
        with patch.object(self.control, "fresh", return_value={"policy_revision": 7}), \
                patch.object(self.control, "read", return_value=old), \
                patch.object(self.control, "publish", side_effect=[TimeoutError(), None]) as write:
            with self.assertRaisesRegex(ValueError, "отменены"):
                self.control.execute("flow", ["auto", "90"])
            self.assertEqual(write.call_args.args[0], old)
            self.assertEqual(write.call_count, 2)

    def test_stale_data(self):
        with patch.object(setup, "read_container_runtime_stats", return_value={"role": "edge", "ts_unix_ms": 1}):
            with self.assertRaises(ValueError):
                self.control.fresh()

    def test_cluster_identity(self):
        info = [{"address": "127.0.0.1"}, {"address": "127.0.0.2"}]
        routes = self.control.cfg["egress_upstreams"]
        setup.verify_cluster_routes(routes, info)
        info[0]["address"] = "127.0.0.3"
        with self.assertRaises(ValueError):
            setup.verify_cluster_routes(routes, info)

    def test_schedule_waits_for_continuous_idle(self):
        now = setup.datetime.datetime.now().strftime("%H:%M")
        session_counts = [{"active_sessions": n} for n in [0, 1, 0, 0]]
        with patch.object(setup.LiveTraffic, "fresh", side_effect=session_counts), \
                patch.object(setup.time, "sleep"), patch.object(setup.time, "monotonic", side_effect=[0, 80, 140]), \
                patch.object(setup, "run_update_command", return_value=0) as update:
            self.assertEqual(setup.run_schedule(self.root, [now], None), 0)
            update.assert_called_once()
            self.assertEqual(setup.run_schedule(self.root, ["24:30"], None), 2)
