"""Real v0.7.0 links across both legacy and staged CLI handoffs, on a local DC."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.parse

import build_panel
import setup
import test_setup


DEPLOY = Path(__file__).resolve().parent
OLD = "v0.7.0"
TARGET = "v0.8.0"  # Local release fixture, built from the current checkout.


def _git(*args):
    return subprocess.check_output(["git", *args], cwd=DEPLOY.parent)


def _release(directory):
    build_panel.build(DEPLOY, directory)
    for name in ("mtevilctl", "install.sh"):
        shutil.copyfile(DEPLOY / name, directory / name)
    assets = {name: (directory / name).read_bytes() for name in (*setup.RELEASE_TOOLS, "install.sh")}
    (directory / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in assets.items()
    ))
    return {name: assets[name] for name in setup.RELEASE_TOOLS}


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("docker"), "requires Linux Docker")
class Upgrade070Tests(unittest.TestCase):
    def test_linux_real_v070_links_update_and_rollback(self):
        old_image = f"ghcr.io/rsnest/mtevil:{OLD}"
        head_image = os.environ.get("MTEVIL_TEST_IMAGE", "mtevil:ci")
        if setup.inspect_image_metadata(old_image)[0] is None and os.environ.get("CI") == "true":
            # Public base image, like the other upgrade jobs. No registry
            # credentials are injected into the controller under test.
            setup.run(["docker", "pull", old_image], timeout=180)
        old_id = setup.inspect_image_metadata(old_image)[0]
        head_id = setup.inspect_image_metadata(head_image)[0]
        self.assertTrue(old_id and head_id, "preload v0.7.0 and set MTEVIL_TEST_IMAGE")
        self.assertNotEqual(old_id, head_id)
        for image, ref in ((old_image, OLD), (head_image, "HEAD")):
            revision = setup.run(["docker", "image", "inspect", "--format",
                                  '{{index .Config.Labels "org.opencontainers.image.revision"}}', image]).stdout
            self.assertEqual(revision.strip(), _git("rev-parse", ref + "^{commit}").decode().strip())

        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        old_tools = {name: _git("show", f"{OLD}:deploy/{name}") for name in ("setup.py", "mtevilctl")}
        new_tools = _release(tmp / "releases" / TARGET)
        # Never try to fetch the already verified CI artifact from Docker Hub.
        # Exercise the actual update path for a cached, explicit image.
        wrapper = tmp / "docker"
        wrapper.write_text("""#!/bin/sh
if [ "$1" = pull ]; then exit 1; fi
exec "$REAL_DOCKER" "$@"
""")
        wrapper.chmod(0o755)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("MTEVIL_", "MTVEIL_"))}
        env.update(PATH=f"{tmp}{os.pathsep}{os.environ['PATH']}", REAL_DOCKER=shutil.which("docker"),
                   MTEVIL_RELEASE_BASE_URL=(tmp / "releases").as_uri(), MTEVIL_UPDATE_IMAGE=head_image)
        dc = test_setup._MockTelegramDcServer()
        self.addCleanup(dc.close)
        fixture = test_setup.SetupValidationTests()
        for handoff in ("legacy", "staged"):
            with self.subTest(handoff=handoff):
                root = tmp / handoff
                root.mkdir()
                for name, data in old_tools.items():
                    (root / name).write_bytes(data)
                    (root / name).chmod(0o755)
                self._check_tools(root, old_tools)
                port = fixture._free_port()
                project = f"mtevil-u070-{fixture._namespace()}-{port}"
                base = setup.compose_cmd(root, project)
                cfg = self._configure(root, port, dc.port, project, old_image)
                with contextlib.ExitStack() as cleanup:
                    cleanup.callback(setup.run, ["docker", "image", "rm", f"mtevil:rollback-{project}"],
                                     check=False, timeout=30)
                    cleanup.callback(fixture._assert_clean_down, base)
                    keys = {"primary": secrets.token_hex(16), "phone": secrets.token_hex(16)}
                    setup.write_volume_secret_stdin(base, cfg["secret_file"], keys["primary"])
                    setup.write_volume_file(base, cfg["users_file"], json.dumps({"phone": keys["phone"]}))
                    setup.run(base + ["up", "-d", "--pull", "never", "mtevil"], timeout=90)
                    setup.wait_healthy(base)
                    cli_env = dict(env, MTEVIL_DIR=str(root))
                    cli = ["bash", str(root / "mtevilctl")]
                    links = self._links(cli, cli_env)
                    for name, link in links.items():
                        self._save_probe(base, cfg, name, link, keys[name])
                    self._check_phase(root, base, cli, cli_env, old_id, links, dc, cfg)

                    # The old updater overwrites both scripts before --reexec.
                    # Only a staged updater can snapshot the original scripts.
                    updater = cli if handoff == "legacy" else [sys.executable, str(DEPLOY / "setup.py")]
                    self._command(updater + ["update", "--version", TARGET], cli_env)
                    self._check_tools(root, new_tools)
                    snap = new_tools if handoff == "legacy" else old_tools
                    self._check_tools(root, snap, suffix=".rollback")
                    self._check_phase(root, base, cli, cli_env, head_id, links, dc, cfg)
                    self._command(cli + ["rollback"], cli_env)
                    self._check_tools(root, snap)
                    self._check_phase(root, base, cli, cli_env, old_id, links, dc, cfg)

    def _configure(self, root, port, dc_port, project, old_image):
        # Render the old release's compose file, not the current template.
        old = runpy.run_path(str(root / "setup.py"))
        compose = old["render_compose"](DEPLOY.parent, root, "direct", network_host=True,
                                         health_port=port, include_build=False)
        (root / "compose.yaml").write_text(compose.replace("interval: 30s", "interval: 2s"))
        (root / ".env").write_text(
            f"MTEVIL_PROJECT={project}\nMTEVIL_IMAGE={old_image}\nMTEVIL_BIND=127.0.0.1\n"
            f"MTEVIL_PUBLIC_HOST=127.0.0.1\nMTEVIL_PORT={port}\n"
        )
        cfg = {
            "role": "direct", "listen": f"127.0.0.1:{port}", "flow_mbps": 73,
            "secret_file": "/var/lib/mtevil/proxy-secret", "users_file": "/var/lib/mtevil/users.json",
            "replay_file": "/var/lib/mtevil-replay/replay.bin", "sni": "example.org",
            "cover": "127.0.0.1:9", "dc": [f"{i}=127.0.0.1:{dc_port}" for i in range(1, 6)],
        }
        (root / "config.json").write_text(json.dumps(cfg, indent=2) + "\n")
        return cfg

    def _command(self, argv, env):
        result = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=180)
        # Output can include personal links. Do not copy it to a CI assertion.
        self.assertEqual(result.returncode, 0, f"controller failed at {argv[2]}")
        return result.stdout.strip()

    def _links(self, cli, env):
        return {
            "primary": self._command(cli + ["link"], env),
            "phone": self._command(cli + ["link", "--user", "phone"], env).removeprefix("phone: "),
        }

    def _save_probe(self, base, cfg, name, link, key):
        # Derive a standalone probe config from the *original* link. Keeping
        # users_file would let probe-telegram silently pick the primary key.
        url = urllib.parse.urlsplit(link)
        self.assertTrue((url.scheme, url.netloc, url.path) == ("https", "t.me", "/proxy"))
        fields = urllib.parse.parse_qs(url.query)
        address = f"{fields['server'][0]}:{fields['port'][0]}"
        self.assertTrue(address == cfg["listen"])
        secret = fields["secret"][0]
        self.assertTrue(secret == "ee" + key + cfg["sni"].encode().hex())
        path = f"/var/lib/mtevil/test-{name}"
        probe = dict(cfg, listen=address, secret_file=path, sni=bytes.fromhex(secret[34:]).decode())
        del probe["users_file"]
        setup.write_volume_secret_stdin(base, path, secret[2:34])
        setup.write_volume_file(base, path + ".json", json.dumps(probe))

    def _check_tools(self, root, tools, suffix=""):
        for name in setup.RELEASE_TOOLS:
            path = root / (name + suffix)
            self.assertFalse(path.is_symlink())
            self.assertEqual(path.is_file(), name in tools, path.name)
            if name in tools:
                self.assertEqual(hashlib.sha256(path.read_bytes()).digest(),
                                 hashlib.sha256(tools[name]).digest(), path.name)
                if suffix:
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                elif name != "panel.pyz":
                    self.assertTrue(os.access(path, os.X_OK))

    def _check_phase(self, root, base, cli, env, image_id, links, dc, cfg):
        cid = setup.run(base + ["ps", "-q", "mtevil"]).stdout.strip()
        self.assertTrue(cid)
        self.assertEqual(setup.run(["docker", "inspect", "-f", "{{.Image}}", cid]).stdout.strip(), image_id)
        self.assertEqual(json.loads((root / "config.json").read_text()), cfg)
        self.assertFalse((root / ".update-pending").exists())
        self.assertTrue(self._links(cli, env) == links, "a v0.7.0 link changed")
        for name in links:
            before = len(dc.client_nonces)
            result = setup.run(base + ["exec", "-T", "mtevil", "mtevil", "probe-telegram", "--config",
                                       f"/var/lib/mtevil/test-{name}.json"], check=False, timeout=20)
            self.assertEqual(result.returncode, 0, f"original {name} link failed")
            self.assertGreater(len(dc.client_nonces), before, f"{name} did not reach the local DC")
