#!/usr/bin/env python3
"""Build the vendored aether engine sidecar for Windows packaging.

The engine lives in third_party/aether (with third_party/quiche as
path dependencies; see third_party/README.md). It is built as a
separate cargo invocation because it has its own toolchain floor
(`rust-version = "1.98"` in third_party/aether/Cargo.toml) and a
native BoringSSL build (needs CMake + Ninja + NASM on the Windows
runner, per upstream CI evidence in third_party/README.md).

The resulting `aether.exe` is copied to --out; the service expects
it beside `minab-fum-service.exe` in the install directory. The
file keeps its factual upstream name; product branding is
Minab Fum VPN (third_party/TRADEMARK.aether.md).

Fail-closed: a too-old rustc, a failed cargo build, or a missing
output binary all abort packaging. This script never fabricates a
placeholder sidecar.
"""

import argparse
import pathlib
import re
import shutil
import subprocess
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST = REPO_ROOT / "third_party" / "aether" / "Cargo.toml"
MIN_RUSTC = (1, 98, 0)


def run(cmd, cwd=None, env=None):
    print("+", " ".join(str(c) for c in cmd))
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def rustc_version() -> tuple[int, int, int] | None:
    try:
        out = subprocess.run(
            ["rustc", "--version"], capture_output=True, text=True, check=True
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    match = re.search(r"rustc (\d+)\.(\d+)\.(\d+)", out)
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, help="output directory for aether.exe")
    parser.add_argument(
        "--target",
        default="x86_64-pc-windows-msvc",
        help="cargo target triple (default x86_64-pc-windows-msvc)",
    )
    parser.add_argument(
        "--features",
        default="",
        help="extra cargo features for the engine (e.g. 'tor'); default none",
    )
    parser.add_argument(
        "--target-dir",
        default=str(REPO_ROOT / "third_party" / "aether" / "target"),
        help="cargo target directory (default third_party/aether/target)",
    )
    args = parser.parse_args()

    if not MANIFEST.is_file():
        print(f"engine manifest not found: {MANIFEST}", file=sys.stderr)
        return 2
    version = rustc_version()
    if version is None:
        print("rustc not found on PATH; install Rust >= 1.98 first", file=sys.stderr)
        return 2
    if version < MIN_RUSTC:
        print(
            f"rustc {'.'.join(map(str, version))} is too old: the vendored engine "
            f"requires >= {'.'.join(map(str, MIN_RUSTC))} (rust-version in "
            "third_party/aether/Cargo.toml)",
            file=sys.stderr,
        )
        return 2
    for tool in ("cmake", "ninja", "nasm"):
        if shutil.which(tool) is None:
            print(
                f"WARNING: {tool} not on PATH; the BoringSSL native build "
                "will likely fail (upstream CI installs CMake/Ninja/NASM)",
                file=sys.stderr,
            )

    cmd = [
        "cargo",
        "build",
        "--release",
        "--manifest-path",
        str(MANIFEST),
        "--target",
        args.target,
        "--target-dir",
        args.target_dir,
        "--bin",
        "aether",
    ]
    if args.features:
        cmd += ["--features", args.features]
    try:
        run(cmd)
    except subprocess.CalledProcessError as error:
        print(f"cargo build failed with exit code {error.returncode}", file=sys.stderr)
        return 3

    exe_name = "aether.exe" if "windows" in args.target else "aether"
    built = pathlib.Path(args.target_dir) / args.target / "release" / exe_name
    if not built.is_file():
        print(f"built sidecar not found at {built}; refusing to ship", file=sys.stderr)
        return 4
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    target = out / "aether.exe"
    shutil.copy2(built, target)
    print(f"sidecar staged: {built} -> {target} ({target.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
