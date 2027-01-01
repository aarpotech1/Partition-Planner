#!/usr/bin/env python3
"""House updater for Partition Planner: automatically update and rebuild.
Inside a git clone: pulls the newest code; if VERSION changed, re-runs
install.sh (which rebuilds from source). Outside a clone: reports the
latest GitHub release and where to get it. Nothing is faked: a failed
pull or build stops the update and says so."""
import json, subprocess, sys, urllib.request
from pathlib import Path
REPO = "aarpotech1/Partition-Planner"
root = Path(__file__).parent

def sh(*args):
    return subprocess.run(args, cwd=root, capture_output=True, text=True)

def main():
    version_file = root / "VERSION"
    before = version_file.read_text().strip() if version_file.exists() else "none"
    if (root / ".git").exists():
        pull = sh("git", "pull", "--ff-only")
        if pull.returncode != 0:
            print("update failed at git pull:"); print(pull.stderr.strip()); return 1
        after = version_file.read_text().strip()
        if after != before:
            print(f"updated {before} -> {after}; rebuilding on install...")
            build = subprocess.run(["sh", "install.sh"], cwd=root)
            return build.returncode
        print(f"already current at {before}; nothing to rebuild")
        return 0
    try:
        with urllib.request.urlopen(f"https://api.github.com/repos/{REPO}/releases/latest", timeout=15) as r:
            latest = json.load(r)["tag_name"]
        print(f"installed {before}; latest release {latest}: https://github.com/{REPO}/releases")
    except Exception as e:
        print(f"no release found yet ({e}); installed version {before}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
