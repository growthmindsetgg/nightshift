"""Pre-push secret scan: working tree + every blob in the full git history.

    python scripts/secret_scan.py [--extra-file PATH]

Exits 1 if anything secret-looking is found. `--extra-file` holds extra
literal strings to look for (one per line; e.g. personal values that must
never be published); the file itself is never printed.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

PATTERNS = {
    "anthropic_key": re.compile(rb"sk-ant-[A-Za-z0-9_\-]{16,}"),
    "openai_key": re.compile(rb"\bsk-(?:proj-)?[A-Za-z0-9]{32,}"),
    "github_token": re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    "aws_key": re.compile(rb"\bAKIA[0-9A-Z]{16}\b"),
    "slack_token": re.compile(rb"\bxox[baprs]-[A-Za-z0-9\-]{10,}"),
    "private_key": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "env_assignment": re.compile(rb"(?m)^(?:ANTHROPIC_API_KEY|OPENAI_API_KEY|GITHUB_TOKEN)=[^\s#]{8,}"),
    "windows_user_path": re.compile(rb"(?i)C:[\\/]+Users[\\/]+(?!x[\\/]|runneradmin|<)[A-Za-z0-9._-]+[\\/]"),
}


def git(*args) -> bytes:
    return subprocess.run(["git", *args], capture_output=True, check=True).stdout


# Obviously fake values used by the test suite.
ALLOW = [b"sk-ant-abcdefghijklmnop"]


def scan_bytes(data: bytes, extras: list[bytes]) -> list[str]:
    for a in ALLOW:
        data = data.replace(a, b"")
    hits = [name for name, rx in PATTERNS.items() if rx.search(data)]
    hits += ["extra-literal" for e in extras if e and e in data]
    return hits


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--extra-file")
    a = ap.parse_args()
    extras = []
    if a.extra_file and Path(a.extra_file).is_file():
        extras = [l.strip().encode() for l in Path(a.extra_file).read_text(encoding="utf-8").splitlines() if l.strip()]
    found = []
    # 1. working tree (tracked + untracked, not ignored)
    files = git("ls-files", "-co", "--exclude-standard", "-z").split(b"\0")
    for f in filter(None, files):
        p = Path(f.decode())
        if p.is_file():
            for h in scan_bytes(p.read_bytes(), extras):
                found.append(f"worktree {p}: {h}")
    # 2. every blob ever committed
    objs = git("rev-list", "--objects", "--all").decode(errors="replace").splitlines()
    for line in objs:
        sha, _, path = line.partition(" ")
        if git("cat-file", "-t", sha).strip() != b"blob":
            continue
        for h in scan_bytes(git("cat-file", "-p", sha), extras):
            found.append(f"history {path or sha[:10]} ({sha[:10]}): {h}")
    # 3. commit metadata (author/committer emails, messages)
    meta = git("log", "--all", "--format=%an <%ae>|%cn <%ce>|%B")
    for h in scan_bytes(meta, extras):
        found.append(f"commit metadata: {h}")
    for f in found:
        print("SECRET?", f)
    print(f"secret scan: {len(found)} finding(s) in {len(files)} files and {len(objs)} history objects")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
