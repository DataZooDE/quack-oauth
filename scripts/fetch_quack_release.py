#!/usr/bin/env python3
"""Download quack's signed v2.0.1 release file for the test host and check it against its pin.

    uv run --no-project python scripts/fetch_quack_release.py [--platform linux_amd64] [--out build/quack_release]

Reads test/host/quack_release.lock (platform, url, sha256 of the decompressed file). Writes
<out>/<platform>/quack.duckdb_extension only when the SHA-256 matches; a file already there with the
right hash is kept. A mismatch is an error and nothing is written. Standard library only.
"""

import argparse
import gzip
import hashlib
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "test" / "host" / "quack_release.lock"


def pins():
    for line in LOCK.read_text().splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            platform, url, sha = line.split()
            yield platform, url, sha


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--platform", action="append", help="default: every platform in the lock file")
    ap.add_argument("--out", default=str(ROOT / "build" / "quack_release"))
    args = ap.parse_args()
    bad = 0
    for platform, url, sha in pins():
        if args.platform and platform not in args.platform:
            continue
        target = Path(args.out) / platform / "quack.duckdb_extension"
        if target.exists() and hashlib.sha256(target.read_bytes()).hexdigest() == sha:
            print(f"ok       {platform} {target}")
            continue
        # the CDN refuses Python's default User-Agent; the SHA-256 pin is the control, not the transport
        req = urllib.request.Request(url, headers={"User-Agent": "quack-oauth-test-fetch"})
        with urllib.request.urlopen(req, timeout=300) as r:
            data = gzip.decompress(r.read())
        got = hashlib.sha256(data).hexdigest()
        if got != sha:
            print(f"MISMATCH {platform}: {got} != {sha} ({url})", file=sys.stderr)
            bad += 1
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(".part")
        tmp.write_bytes(data)
        tmp.replace(target)
        print(f"fetched  {platform} {len(data)} bytes -> {target}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
