#!/usr/bin/env python3
"""Build engines/soar-client.exe from third_party/soar-client.

Upstream getlantern/soar (Apache-2.0) is a client library plus
soar-server; there is no upstream client binary to fetch, so CI
builds our wrapper (SOCKS5 / TCP-forward front over
soar.NewClient + DialContext) from source.

Fail-closed pinning, three ways:
1. SOAR_VERSION below must match the require in
   third_party/soar-client/go.mod exactly, or the build refuses.
2. Modules resolve through the Go checksum database
   (GOSUMDB=sum.golang.org, GOFLAGS=-mod=mod so go.sum is written
   and verified in the CI checkout); GOPROXY/GONOSUMDB overrides
   from the environment are discarded, never honoured.
3. After building, the binary must contain the wrapper's own
   flag strings, and the upstream Apache-2.0 LICENSE must be
   copied beside it as soar-licence.txt, or nothing ships.

Soar is pre-release and client/server protocol versions must
match: bump SOAR_VERSION and go.mod together, deliberately.
Requires Go >= the go directive in go.mod (1.25.0).
"""

import argparse
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
WRAPPER_DIR = ROOT / "third_party" / "soar-client"

SOAR_MODULE = "github.com/getlantern/soar"
SOAR_VERSION = "v0.2.6"  # upstream commit 2a113bf20907a305c6bfb4b0f49141a88a10b5ce
REQUIRED_STRINGS = (b"soar-client SOCKS5 listening", b"forward-target")


def run(cmd, cwd, env):
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def pinned_version() -> str:
    go_mod = (WRAPPER_DIR / "go.mod").read_text(encoding="utf-8")
    match = re.search(
        rf"^\s*require\s+{re.escape(SOAR_MODULE)}\s+(\S+)",
        go_mod,
        re.MULTILINE,
    )
    if not match:
        # Block form: require ( github.com/getlantern/soar vX )
        match = re.search(
            rf"^\s*{re.escape(SOAR_MODULE)}\s+(v\S+)", go_mod, re.MULTILINE
        )
    if not match:
        print(f"build_soar: no {SOAR_MODULE} require in go.mod", file=sys.stderr)
        raise SystemExit(2)
    return match.group(1)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, help="engines output directory")
    parser.add_argument(
        "--check-pin-only",
        action="store_true",
        help="verify the go.mod pin matches SOAR_VERSION and exit",
    )
    args = parser.parse_args()

    version = pinned_version()
    if version != SOAR_VERSION:
        print(
            f"build_soar: go.mod pins {SOAR_MODULE} {version} but "
            f"scripts/build_soar.py pins {SOAR_VERSION}; refusing to "
            "build an unreviewed Soar (bump both together)",
            file=sys.stderr,
        )
        return 2
    if args.check_pin_only:
        print(f"soar pin OK: {SOAR_MODULE} {SOAR_VERSION}")
        return 0

    out = pathlib.Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    exe = out / "soar-client.exe"

    env = dict(os.environ)
    # Discard caller overrides that would weaken verification.
    for var in ("GOPROXY", "GONOSUMDB", "GONOSUMCHECK", "GOFLAGS"):
        env.pop(var, None)
    env.update(
        GOOS="windows",
        GOARCH="amd64",
        CGO_ENABLED="0",
        GOFLAGS="-mod=mod",
        GOSUMDB="sum.golang.org",
        GOPROXY="https://proxy.golang.org,direct",
    )

    # Resolve + checksum-verify the pinned module before building,
    # and confirm the resolved version is the pin (no replace drift).
    run(["go", "mod", "download", f"{SOAR_MODULE}@{SOAR_VERSION}"],
        cwd=WRAPPER_DIR, env=env)
    listed = subprocess.run(
        ["go", "list", "-m", SOAR_MODULE],
        cwd=WRAPPER_DIR, env=env, check=True,
        capture_output=True, text=True,
    ).stdout.strip()
    if listed != f"{SOAR_MODULE} {SOAR_VERSION}":
        print(f"build_soar: resolved {listed!r}, expected pin "
              f"{SOAR_MODULE} {SOAR_VERSION}; refusing", file=sys.stderr)
        return 3

    run(
        ["go", "build", "-trimpath", "-ldflags", "-s -w",
         "-o", str(exe), "."],
        cwd=WRAPPER_DIR, env=env,
    )

    blob = exe.read_bytes()
    missing = [s.decode() for s in REQUIRED_STRINGS if s not in blob]
    if missing:
        print(f"build_soar: binary lacks wrapper strings {missing}; "
              "wrong build, refusing to ship", file=sys.stderr)
        return 4

    # Apache-2.0: ship the upstream licence text beside the binary.
    mod_cache = subprocess.run(
        ["go", "env", "GOMODCACHE"], cwd=WRAPPER_DIR, env=env,
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    licence_src = (
        pathlib.Path(mod_cache) / "github.com" / "getlantern"
        / f"soar@{SOAR_VERSION}" / "LICENSE"
    )
    if not licence_src.is_file():
        print(f"build_soar: upstream LICENSE not found at {licence_src}; "
              "refusing to ship without it", file=sys.stderr)
        return 5
    (out / "soar-licence.txt").write_bytes(licence_src.read_bytes())

    print(f"soar-client.exe: {len(blob)} bytes, built from wrapper + "
          f"{SOAR_MODULE} {SOAR_VERSION} (Apache-2.0, licence staged)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
