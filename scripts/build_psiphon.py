#!/usr/bin/env python3
"""Build psiphon-tunnel-core.exe (ConsoleClient) from the pinned
Shirokhorshid fork for Windows CI packaging.

Fail-closed: FORK_COMMIT must be pinned after verifying the fork's
ConsoleClient (embedded-entries flag, DataStoreDirectory spelling)
and that the built binary contains the CDN-fronting config keys.
Stock Psiphon-Labs builds silently ignore those keys. See
docs/tor-psiphon.md, including the GPLv3 source-offer duty and the
network-access gate. Requires Go (version from the fork's go.mod).
"""

import argparse
import pathlib
import subprocess
import sys

FORK_REPO = "https://github.com/shirokhorshid/psiphon-tunnel-core"
# Pinned 2026-12-12 after verifying the fork at this commit carries
# the CDN-fronting config keys (psiphon/config.go:
# FrontedMeekDialOverrides / FrontedMeekCDNScanSpec) and a
# ConsoleClient main package. Network use remains gated by the
# Psiphon terms decision in docs/tor-psiphon.md; this pin only makes
# the build reproducible.
FORK_COMMIT = "520f37c980df6909830ad541b42c305e648ed60d"
REQUIRED_STRINGS = (
    b"FrontedMeekDialOverrides",
    b"FrontedMeekCDNScanSpec",
    b"FRONTED-MEEK-CDN-OSSH",
)


def run(cmd, cwd=None, env=None):
    print("+", " ".join(cmd))
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, help="output directory")
    parser.add_argument("--work", default="psiphon-core-src")
    args = parser.parse_args()
    if not FORK_COMMIT:
        print(
            "FORK_COMMIT is empty: verify the fork ConsoleClient, pin "
            "the commit in scripts/build_psiphon.py, then re-run.",
            file=sys.stderr,
        )
        return 2
    import os

    work = pathlib.Path(args.work)
    if not work.exists():
        run(["git", "clone", FORK_REPO, str(work)])
    run(["git", "checkout", FORK_COMMIT], cwd=work)
    out = pathlib.Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    exe = out / "psiphon-tunnel-core.exe"
    env = dict(os.environ, GOOS="windows", GOARCH="amd64", CGO_ENABLED="0")
    run(
        ["go", "build", "-o", str(exe), "./ConsoleClient"],
        cwd=work,
        env=env,
    )
    blob = exe.read_bytes()
    missing = [s.decode() for s in REQUIRED_STRINGS if s not in blob]
    if missing:
        print(
            f"built binary lacks CDN-fronting keys {missing}; "
            "wrong fork/build, refusing to ship",
            file=sys.stderr,
        )
        return 3
    print(f"built {exe} ({len(blob)} bytes), CDN keys verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
