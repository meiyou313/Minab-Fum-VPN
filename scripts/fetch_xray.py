#!/usr/bin/env python3
"""Fetch the pinned Xray-core Windows sidecar for SHARD / Warp exit.

Pin verified 2026-12-12: downloaded the release asset and matched
its SHA-256 against the publisher's own `.dgst` file.

    version  v26.12.8 (patterniha/Xray-core fork, commit 6de03d0)
    URL      https://github.com/patterniha/Xray-core/releases/download/
             v26.12.8/Xray-windows-64.zip
    SHA-256  c0d2d605b91e4b1ce0c88416303e8725e7bc36caf7309ca23a5ab8ced4e5f639

Why the fork: stock Xray already has finalmask/fp=unsafe/ECH, but
rejects VLESS/Trojan security=none to public IPs at config load
(~44% of the SHARD pool); the fork disables that validation, like
upstream Android's pin. MPL-2.0; LICENSE ships from the zip.
`echOutbound` exists in neither build (silent no-op, documented).

Fail-closed: hash mismatch, missing xray.exe or missing LICENSE
aborts packaging. The zip's bundled wintun.dll is NOT extracted
(our own pinned Wintun ships separately, docs/wintun-licence.md).
"""

import argparse
import hashlib
import io
import os
import pathlib
import sys
import urllib.request
import zipfile

XRAY_VERSION = "v26.12.8"
URL = (
    "https://github.com/patterniha/Xray-core/releases/download/"
    f"{XRAY_VERSION}/Xray-windows-64.zip"
)
PINNED_SHA256 = "c0d2d605b91e4b1ce0c88416303e8725e7bc36caf7309ca23a5ab8ced4e5f639"
WANTED = {"xray.exe", "geoip.dat", "geosite.dat", "LICENSE"}


MAX_ZIP_BYTES = 128 * 1024 * 1024
MAX_MEMBER_BYTES = {
    "xray.exe": 128 * 1024 * 1024,
    "geoip.dat": 64 * 1024 * 1024,
    "geosite.dat": 64 * 1024 * 1024,
    "LICENSE": 1024 * 1024,
}


def download(url: str) -> bytes:
    """Streamed, size-capped, timed download (fail-closed)."""
    request = urllib.request.Request(url, headers={"User-Agent": "MinabFumVPN/0.1"})
    chunks = []
    total = 0
    with urllib.request.urlopen(request, timeout=60) as resp:  # noqa: S310 (pinned URL)
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_ZIP_BYTES:
                raise ValueError(f"download exceeds {MAX_ZIP_BYTES} bytes")
            chunks.append(chunk)
    return b"".join(chunks)


def extract(blob: bytes, out: pathlib.Path) -> list[str]:
    """Extract exactly the wanted members, verified. Raises
    ValueError on duplicates, traversal names, oversize or
    implausible content; writes via tmp+replace so a failed
    staging never leaves a half-written sidecar."""
    out.mkdir(parents=True, exist_ok=True)
    found: dict[str, bytes] = {}
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        for info in zf.infolist():
            base = pathlib.PurePosixPath(info.filename).name
            if base not in WANTED:
                continue
            if info.filename.startswith("/") or ".." in pathlib.PurePosixPath(
                info.filename
            ).parts:
                raise ValueError(f"unsafe zip member name: {info.filename!r}")
            if base in found:
                raise ValueError(f"duplicate zip member: {base}")
            if info.file_size > MAX_MEMBER_BYTES[base]:
                raise ValueError(f"zip member too large: {base} ({info.file_size} bytes)")
            data = zf.read(info)
            if not data:
                raise ValueError(f"zip member is empty: {base}")
            if base == "xray.exe" and not data.startswith(b"MZ"):
                raise ValueError("xray.exe is not a Windows PE executable (no MZ header)")
            found[base] = data
    missing = WANTED - set(found)
    if missing:
        raise ValueError(f"zip is missing required files: {sorted(missing)}")
    written = []
    for base, data in sorted(found.items()):
        # stage_packaging.py looks for LICENSE beside the exe;
        # xray-LICENSE.txt is kept as a descriptive copy.
        names = ["LICENSE", "xray-LICENSE.txt"] if base == "LICENSE" else [base]
        for name in names:
            tmp = out / f".{name}.tmp"
            tmp.write_bytes(data)
            os.replace(tmp, out / name)
            written.append(name)
    return written


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, help="output directory (staging/xray)")
    parser.add_argument("--zip", default="", help="use a local zip instead of downloading")
    args = parser.parse_args()

    try:
        if args.zip:
            blob = pathlib.Path(args.zip).read_bytes()
            if len(blob) > MAX_ZIP_BYTES:
                print("local zip exceeds size cap", file=sys.stderr)
                return 2
        else:
            print(f"downloading {URL}")
            blob = download(URL)
    except (OSError, ValueError) as exc:
        print(f"download failed: {exc}", file=sys.stderr)
        return 2
    digest = hashlib.sha256(blob).hexdigest()
    if digest != PINNED_SHA256:
        print(f"SHA-256 mismatch: got {digest}, pinned {PINNED_SHA256}", file=sys.stderr)
        return 2

    out = pathlib.Path(args.out)
    try:
        written = extract(blob, out)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f"extract failed: {exc}", file=sys.stderr)
        return 2
    print(
        f"xray {XRAY_VERSION} staged in {out}: {', '.join(written)} "
        "(patterniha fork; docs/xray-fork-evaluation.md)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
