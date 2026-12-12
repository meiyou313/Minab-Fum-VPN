#!/usr/bin/env python3
"""Fetch the pinned official Wintun DLL for Windows CI packaging.

Wintun's prebuilt-binaries licence (docs/wintun-licence.md) allows
redistributing the unmodified signed `wintun.dll` alongside an app
that uses only the documented `wintun.h` API. The DLL is therefore
fetched in CI, never committed to git.

Pin (verified 2026-12-12 against the official download page
https://www.wintun.net/ , which lists this SHA2-256 for the 0.14.1
zip; corroborated by several independent projects pinning the same
digest for the same URL):

    version  0.14.1
    URL      https://www.wintun.net/builds/wintun-0.14.1.zip
    SHA-256  07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51

Fail-closed: a hash mismatch or a missing DLL aborts packaging.
Licence files found in the zip are extracted next to the DLL; if
the zip layout ever stops carrying them the script warns loudly
(the notices file staged by scripts/stage_packaging.py still ships)
instead of silently dropping the obligation.
"""

import argparse
import hashlib
import pathlib
import sys
import urllib.request
import zipfile

WINTUN_VERSION = "0.14.1"
URL = f"https://www.wintun.net/builds/wintun-{WINTUN_VERSION}.zip"
PINNED_SHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
# Architecture directory inside the zip -> our packaging target.
ARCH_DIRS = {"amd64": "amd64", "arm64": "arm64", "x86": "x86"}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, help="output directory for wintun.dll")
    parser.add_argument(
        "--arch",
        default="amd64",
        choices=sorted(ARCH_DIRS),
        help="DLL architecture inside the zip (default amd64)",
    )
    parser.add_argument(
        "--zip",
        default="",
        help="use an already-downloaded zip instead of fetching (still hash-checked)",
    )
    args = parser.parse_args()

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    archive = pathlib.Path(args.zip) if args.zip else out / f"wintun-{WINTUN_VERSION}.zip"
    if not args.zip:
        print(f"downloading {URL}")
        urllib.request.urlretrieve(URL, archive)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != PINNED_SHA256:
        print(
            f"SHA256 mismatch: got {digest}, pinned {PINNED_SHA256}; refusing to ship",
            file=sys.stderr,
        )
        return 3
    print(f"SHA256 verified: {digest}")

    dll_member = f"wintun/bin/{ARCH_DIRS[args.arch]}/wintun.dll"
    licences = 0
    with zipfile.ZipFile(archive) as zf:
        names = zf.namelist()
        if dll_member not in names:
            print(
                f"{dll_member} not in zip (entries: {names}); refusing to ship",
                file=sys.stderr,
            )
            return 4
        (out / "wintun.dll").write_bytes(zf.read(dll_member))
        print(f"extracted {dll_member} -> {out / 'wintun.dll'}")
        for name in names:
            base = pathlib.PurePosixPath(name).name.lower()
            if "licen" in base or "copying" in base:
                target = out / pathlib.PurePosixPath(name).name
                target.write_bytes(zf.read(name))
                licences += 1
                print(f"extracted licence {name} -> {target}")
    if licences == 0:
        print(
            "WARNING: no licence file found in the Wintun zip; the staged "
            "THIRD-PARTY-NOTICES.md must carry the prebuilt-binaries licence "
            "text (docs/wintun-licence.md) before release",
            file=sys.stderr,
        )
    if not args.zip:
        archive.unlink()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
