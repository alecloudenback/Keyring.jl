"""Check General's Keyring versions against GitHub without executing released code."""

import json
import subprocess
import time
import tomllib

REPO = "alecloudenback/Keyring.jl"


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True)


def verify(tag, expected_tree):
    repo = f"repos/{REPO}"
    commit = json.loads(gh("api", f"{repo}/commits/refs/tags/{tag}"))
    if commit["commit"]["tree"]["sha"] != expected_tree:
        raise SystemExit(f"{tag} does not match the tree registered in General")

    release = json.loads(gh("api", f"{repo}/releases/tags/{tag}"))
    if not release["immutable"] or release["draft"]:
        raise SystemExit(f"{tag} needs a published immutable release")

    # GitHub may still be issuing the attestation when TagBot returns.
    for delay in (0, 5, 15, 30):
        time.sleep(delay)
        result = subprocess.run(["gh", "release", "verify", tag, "--repo", REPO])
        if result.returncode == 0:
            print(f"{tag} verified at {commit['sha']} (tree {expected_tree})")
            return
    raise SystemExit(f"Could not verify the attestation for {tag}")


if __name__ == "__main__":
    versions = tomllib.loads(gh(
        "api", "repos/JuliaRegistries/General/contents/K/Keyring/Versions.toml",
        "-H", "Accept: application/vnd.github.raw+json",
    ))
    for version, entry in versions.items():
        if not entry.get("yanked", False):
            verify(f"v{version}", entry["git-tree-sha1"])
