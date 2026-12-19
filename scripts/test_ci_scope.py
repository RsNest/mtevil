import unittest
from unittest.mock import patch
from ci_scope import ALL, scope, select


class ScopeTests(unittest.TestCase):
    def test_paths(self):
        for path, expected in {
            "README.md": set(),
            "docs/releases/v0.4.3.md": set(),
            "deploy/setup.py": {"docker"},
            "crates/data-plane/src/main.rs": {"rust", "docker"},
            "crates/harness/src/main.rs": {"rust"},
            "crates/proto/src/wire.rs": {"rust", "docker", "fuzz"},
            "crates/egress/src/lib.rs": {"rust", "docker", "fuzz"},
            "fuzz/fuzz_targets/test.rs": {"fuzz"},
            "deny.toml": {"security"},
            "Cargo.lock": ALL,
            "crates/guard/Cargo.toml": ALL,
            ".github/workflows/ci.yml": ALL,
            "unknown": ALL,
        }.items():
            with self.subTest(path=path):
                self.assertEqual(select([path]), expected)
        self.assertEqual(select(["deploy/setup.py", "deny.toml"]), {"docker", "security"})

    def test_fallback(self):
        for event, base in (("workflow_dispatch", "abc"), ("push", "0" * 40), ("pull_request", "")):
            with patch.dict("os.environ", GITHUB_EVENT_NAME=event, BASE_SHA=base):
                self.assertEqual(scope(), ALL)
