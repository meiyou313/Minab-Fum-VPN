#!/usr/bin/env python3
"""Fetch the pinned Xray-core Windows sidecar for SHARD / Warp exit.

Pin verified 2026-12-12: downloaded the official release asset and
matched its SHA-256 against the publisher's own `.dgst` file.

    version  v26.11.9 (XTLS/Xray-core)
    URL      https://github.com/XTLS/Xray-core/releases/download/
             v26.11.9/Xray-windows-64.zip
    SHA-256  1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d

Honest limit (docs/foxy-shard.md): upstream Android uses an Xray
*fork* (finalmask / fp=unsafe / ECH extensions). Stock Xray runs
plain VLESS/Trojan/Shadowsocks/SOCKS/Hysteria2 nodes but will reject
fork-only fields; the SHARD transport must surface that as a node
failure, never a fake connect. Replacing this pin with the fork
build is a pre-release decision.

Fail-closed: hash mismatch, missing xray.exe or missing LICENSE
aborts packaging. The zip's bundled wintun.dll is NOT extracted
(our own pinned Wintun ships separately, docs/wintun-licence.md).
"""

import argparse
import hashlib
import pathlib
import sys
import urllib.request
import zipfile

XRAY_VERSION = "v26.11.9"
URL = (
    "https://github.com/XTLS/Xray-core/releases/download/"
    f"{XRAY_VERSION}/Xray-windows-64.zip"
)
PINNED_SHA256 = "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d"
WANTED = {"xray.exe", "geoip.dat", "geosite.dat", "LICENSE"}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, help="output directory (staging/xray)")
    parser.add_argument("--zip", default="", help="use a local zip instead of downloading")
    args = parser.parse_args()

    if args.zip:
        blob = pathlib.Path(args.zip).read_bytes()
    else:
        print(f"downloading {URL}")
        with urllib.request.urlopen(URL) as resp:  # noqa: S310 (pinned URL)
            blob = resp.read()
    digest = hashlib.sha256(blob).hexdigest()
    if digest != PINNED_SHA256:
        print(f"SHA-256 mismatch: got {digest}, pinned {PINNED_SHA256}", file=sys.stderr)
        return 2

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    import io

    found = set()
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        for name in zf.namelist():
            base = pathlib.PurePosixPath(name).name
            if base in WANTED:
                target = out / ("xray-LICENSE.txt" if base == "LICENSE" else base)
                target.write_bytes(zf.read(name))
                found.add(base)
    missing = WANTED - found
    if missing:
        print(f"zip is missing required files: {sorted(missing)}", file=sys.stderr)
        return 2
    print(f"xray {XRAY_VERSION} staged in {out} (stock build; see fork note)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
