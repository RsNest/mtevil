"""Select CI jobs from a complete, NUL-delimited Git diff. Unknown inputs run all jobs.

Selected names are job/suite flags consumed by .github/workflows/ci.yml:
  rust, docker, security, fuzz, browser,
  deploy_unit, deploy_smoke, deploy_integration, deploy_upgrade
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess

DEPLOY_SUITES = ("unit", "smoke", "integration", "upgrade")
DEPLOY_FLAGS = frozenset(f"deploy_{suite}" for suite in DEPLOY_SUITES)
FULL_DEPLOY = frozenset({"docker", *DEPLOY_FLAGS})
ALL = frozenset({"rust", "docker", "security", "fuzz", "browser", *DEPLOY_FLAGS})

DATA_PLANE = frozenset({"rust", "docker", "deploy_smoke"})
# Startup/config/reload/access changes affect deployed behavior and upgrade
# compatibility: run the full deploy matrix (unit, smoke, integration, upgrade).
DEPLOY_SENSITIVE = frozenset({
    "crates/data-plane/src/config.rs",
    "crates/data-plane/src/main.rs",
    "crates/data-plane/src/access.rs",
    "crates/data-plane/src/background.rs",
})
DEPLOY_SENSITIVE_PREFIXES = (
    "crates/data-plane/src/config/",
    "crates/data-plane/src/access/",
    "crates/data-plane/src/background/",
)
SENSITIVE_DEPLOY = frozenset({"rust", *FULL_DEPLOY})
CORE_CRATES = frozenset({"rust", "docker", "deploy_smoke", "fuzz"})
GUARD = frozenset({"rust", "docker", "deploy_smoke"})
RELEASE_PATHS = frozenset({
    ".github/announce_release.py",
    ".github/workflows/release.yml",
})
DOC_PATHS = frozenset({
    ".github/pull_request_template.md", "CONTRIBUTING.md", "README.md", "deploy/README.md", "task.md", ".gitignore",
})


def _full_ci() -> set[str]:
    return set(ALL)


def select(paths) -> set[str]:
    jobs: set[str] = set()
    for path in paths:
        # These run in the mandatory Python checks on every push/PR.
        if path in {".github/announce_pr.py", "scripts/test_community.py"}:
            continue
        if path in RELEASE_PATHS or path.startswith(".github/workflows/"):
            return _full_ci()
        if path.startswith(("docs/", ".github/ISSUE_TEMPLATE/")) or path in DOC_PATHS:
            continue
        if Path(path).name in {"Cargo.toml", "Cargo.lock"}:
            return _full_ci()
        if path in DEPLOY_SENSITIVE or path.startswith(DEPLOY_SENSITIVE_PREFIXES):
            jobs.update(SENSITIVE_DEPLOY)
        elif path == "deny.toml":
            jobs.add("security")
        elif path.startswith("fuzz/"):
            jobs.add("fuzz")
        elif path.startswith("scripts/panel_browser"):
            jobs.add("browser")
        elif path in {"Dockerfile", ".dockerignore", "scripts/check_docker_hot.py"} or path.startswith("deploy/"):
            jobs.update(FULL_DEPLOY)
            if (path in {"deploy/setup.py", "deploy/build_panel.py"}
                    or path.startswith(("deploy/panel_assets/", "deploy/vendor/"))
                    or (path.startswith("deploy/panel") and path.endswith(".py"))):
                jobs.add("browser")
        elif path == "crates/data-plane/src/ws_egress.rs":
            # Keep the shared WS header and frame fuzzers coupled to their consumer.
            jobs.update(CORE_CRATES)
        elif path.startswith("crates/data-plane/"):
            jobs.update(DATA_PLANE)
        elif path.startswith(("crates/proto/", "crates/me-pool/", "crates/egress/")):
            jobs.update(CORE_CRATES)
        elif path.startswith("crates/guard/"):
            jobs.update(GUARD)
        elif path.startswith("crates/harness/"):
            jobs.add("rust")
        elif path.startswith("tests/"):
            jobs.update(DATA_PLANE)
        else:
            return _full_ci()
    return jobs


def deploy_matrix(selected) -> list[str]:
    """Suites executed as a GitHub Actions matrix job.

    Unit has its own Python version matrix. A smoke-only selection runs inline in the
    Docker build job to avoid artifact transfer and a second runner startup;
    multi-suite selections run smoke/integration/upgrade in parallel.
    """
    selected_suites = [suite for suite in DEPLOY_SUITES if f"deploy_{suite}" in selected]
    matrix = [suite for suite in ("smoke", "integration", "upgrade") if suite in selected_suites]
    if matrix == ["smoke"]:
        return []
    return matrix


def scope() -> set[str]:
    event = os.environ.get("GITHUB_EVENT_NAME")
    # A reusable workflow sees its caller's push event, even for an existing tag.
    if os.environ.get("GITHUB_REF_TYPE") == "tag":
        return _full_ci()
    if event not in {"pull_request", "push"}:
        return _full_ci()
    # PR checkout is the synthetic merge commit. Compare against its base parent.
    base = os.environ.get("BASE_SHA", "")
    if not base or not base.strip("0"):
        return _full_ci()
    diff = subprocess.run(
        [
            "git",
            "diff",
            "--no-renames",
            "--name-only",
            "-z",
            base,
            "HEAD",
            "--",
        ],
        stdout=subprocess.PIPE,
        check=False,
    )
    if diff.returncode or not diff.stdout:
        return _full_ci()
    return select(os.fsdecode(diff.stdout).rstrip("\0").split("\0"))


if __name__ == "__main__":
    selected = scope()
    for job in sorted(ALL):
        print(f"{job}={str(job in selected).lower()}")
    print(f"deploy_matrix={json.dumps(deploy_matrix(selected), separators=(',', ':'))}")
