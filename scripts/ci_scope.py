"""Select CI jobs from a complete, NUL-delimited Git diff. Unknown inputs run all jobs."""
import os
import subprocess

ALL = {"rust", "docker", "security", "fuzz"}


def select(paths):
    jobs = set()
    for path in paths:
        if path.startswith(("docs/", ".github/ISSUE_TEMPLATE/")) or path in {
            "README.md", "deploy/README.md", "task.md", ".gitignore"
        }:
            continue
        if path in {"Dockerfile", ".dockerignore", ".github/announce_release.py"} or path.startswith("deploy/"):
            jobs.add("docker")
        elif path == "deny.toml":
            jobs.add("security")
        elif path.startswith("fuzz/"):
            jobs.add("fuzz")
            if path.endswith(("/Cargo.toml", "/Cargo.lock")):
                jobs.add("security")
        elif path.startswith(("crates/", "tests/")):
            jobs.add("rust")
            if not path.startswith("crates/harness/"):
                jobs.add("docker")
            if path.startswith(("crates/proto/", "crates/me-pool/", "crates/egress/")):
                jobs.add("fuzz")
            if path.endswith(("/Cargo.toml", "/Cargo.lock")):
                return ALL
        else:
            return ALL
    return jobs


def scope():
    event = os.environ.get("GITHUB_EVENT_NAME")
    if event not in {"pull_request", "push"}:
        return ALL
    # PR checkout is the synthetic merge commit. Compare against its base parent.
    base = os.environ.get("BASE_SHA", "")
    if not base or not base.strip("0"):
        return ALL
    diff = subprocess.run(
        ["git", "diff", "--no-renames", "--name-only", "-z", base, "HEAD", "--"],
        stdout=subprocess.PIPE,
    )
    if diff.returncode or not diff.stdout:
        return ALL
    return select(os.fsdecode(diff.stdout).rstrip("\0").split("\0"))


if __name__ == "__main__":
    selected = scope()
    for job in sorted(ALL):
        print(f"{job}={str(job in selected).lower()}")
