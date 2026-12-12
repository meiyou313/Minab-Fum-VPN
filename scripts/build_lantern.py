#!/usr/bin/env python3
"""Build the Lantern radiance sidecar (getlantern/radiance, GPL-3.0).

Fail-closed: refuses to run until PINNED_COMMIT is filled with a
reviewed upstream commit AND the Lantern network-access decision
(permission vs user-enabled optional engine, docs/dns-tunnels.md)
is recorded. No prebuilt radiance releases exist, so CI builds
from source with Go; the GPL-3.0 source offer must ship with it.
"""
import argparse
import pathlib
import subprocess
import sys

PINNED_COMMIT = ""  # fill after licence/permission review
REPO = "https://github.com/getlantern/radiance.git"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--work", default="target/lantern-src")
    args = ap.parse_args()
    if not PINNED_COMMIT:
        print("build_lantern: PINNED_COMMIT empty — refusing to build "
              "unreviewed Lantern code (see docs/dns-tunnels.md)",
              file=sys.stderr)
        return 2
    work = pathlib.Path(args.work)
    if not (work / ".git").exists():
        subprocess.run(["git", "clone", "--filter=blob:none", REPO, str(work)],
                       check=True)
    subprocess.run(["git", "-C", str(work), "checkout", "--detach",
                    PINNED_COMMIT], check=True)
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    exe = out / "radiance.exe"
    subprocess.run(["go", "build", "-trimpath", "-o", str(exe.resolve()), "."],
                   cwd=work, check=True)
    # GPL-3.0 licence text ships beside the binary.
    for name in ("LICENSE", "LICENSE.md", "COPYING"):
        src = work / name
        if src.exists():
            (out / "radiance-licence.txt").write_bytes(src.read_bytes())
            break
    else:
        print("build_lantern: no licence file in radiance tree",
              file=sys.stderr)
        return 2
    print(f"built {exe}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
