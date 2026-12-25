"""Exercise the installed Bash entrypoint without touching a deployment."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class CliTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="proxy test ")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "setup.py").write_text("import json,sys; print(json.dumps(sys.argv[1:]))")

    def cli(self, *args, check=True):
        return subprocess.run(["bash", str(Path(__file__).with_name("mtevilctl")), *args],
                              env=dict(os.environ, MTEVIL_DIR=str(self.root)), text=True,
                              capture_output=True, check=check)

    def test_shortcuts(self):
        for short, full in [
            (["check", "--json"], ["doctor", "--json"]),
            (["watch"], ["traffic", "--live"]),
            (["users", "add", "phone"], ["user", "add", "phone"]),
            (["users", "remove", "bob"], ["user", "del", "bob"]),
            (["routes", "check"], ["egress", "check"]),
            (["traf", "--live"], ["traffic", "--live"]),
            (["reconfigure"], ["setup"]),
        ]:
            with self.subTest(short=short):
                self.assertEqual(self.cli(*short).stdout, self.cli(*full).stdout)
                self.assertEqual(json.loads(self.cli(*short).stdout),
                                 [full[0], "--dir", str(self.root), *full[1:]])

    def test_help_never_dispatches(self):
        self.assertIn("watch", self.cli().stdout)
        self.assertIn("tuning", self.cli("help", "all").stdout)
        topic = self.cli("users", "remove", "phone", "--help").stdout
        self.assertEqual(topic, self.cli("help", "user").stdout)
        self.assertIn("user add", topic)
        self.assertNotIn("rollback", topic)
        self.assertNotEqual(self.cli("help", "unknown", check=False).returncode, 0)
