#!/usr/bin/env python3
"""Fetch the pinned Tor Expert Bundle for Windows CI packaging.

Pin: Tor Browser 16.0.4 (tor 0.4.9.18), windows-x86_64 expert
bundle. SHA-256 taken 2026-12-12 from the official Tor Project
distribution directory's signed-build sums file
(https://dist.torproject.org/torbrowser/16.0.4/sha256sums-signed-build.txt,
line `tor-expert-bundle-windows-x86_64-16.0.4.tar.gz`). That sums
file carries an OpenPGP signature (.asc, key
EF6E286DDA85EA2A4BA7DE684E2C6E8793298290); the signature was not
independently verified when this pin was recorded — verify it
before first release and whenever the pin is bumped. The hash
check below is fail-closed either way. See docs/tor-psiphon.md.
Extracts tor.exe, lyrebird.exe, geoip data and licence files into
--out; refuses to ship without licence notices. Conjure is dropped
(unused upstream, licence unverified).
"""

import argparse
import hashlib
import pathlib
import sys
import tarfile
import urllib.request

TB_VERSION = "16.0.4"  # tor 0.4.9.18
ARCH = "x86_64"
URL = (
    f"https://dist.torproject.org/torbrowser/{TB_VERSION}/"
    f"tor-expert-bundle-windows-{ARCH}-{TB_VERSION}.tar.gz"
)
# From dist.torproject.org sha256sums-signed-build.txt (see above);
# empty = refuse to fetch.
PINNED_SHA256 = "a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9"

KEEP_SUFFIXES = (
    "tor/tor.exe",
    "tor/pluggable_transports/lyrebird.exe",
    "data/geoip",
    "data/geoip6",
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, help="output tor/ directory")
    args = parser.parse_args()
    if not PINNED_SHA256:
        print(
            "PINNED_SHA256 is empty: verify the bundle .asc signature, "
            "pin the SHA256 in scripts/fetch_tor.py, then re-run.",
            file=sys.stderr,
        )
        return 2
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    archive = out / "tor-expert-bundle.tar.gz"
    print(f"downloading {URL}")
    urllib.request.urlretrieve(URL, archive)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != PINNED_SHA256:
        print(f"SHA256 mismatch: got {digest}, pinned {PINNED_SHA256}", file=sys.stderr)
        return 3
    licences = 0
    with tarfile.open(archive) as tar:
        for member in tar.getmembers():
            name = member.name.replace("\\", "/")
            # The expert bundle ships per-component licence texts as
            # docs/<component>.txt (tor.txt, lyrebird.txt, libevent.txt,
            # openssl.txt, zlib.txt) — no "licence"/"copying" in the
            # names. Conjure is dropped, so its licence goes too.
            is_licence = (
                name.startswith("docs/")
                and name.endswith(".txt")
                and pathlib.Path(name).name != "conjure.txt"
            )
            if not (name.endswith(KEEP_SUFFIXES) or is_licence):
                continue
            target = out / pathlib.Path(name).name
            if is_licence:
                # Rename so stage_packaging.py's licence glob picks
                # them up and the staged names say what they are.
                target = out / f"{pathlib.Path(name).stem}-licence.txt"
            if name.endswith("lyrebird.exe"):
                target = out / "pluggable_transports" / "lyrebird.exe"
            target.parent.mkdir(parents=True, exist_ok=True)
            source = tar.extractfile(member)
            if source is None:
                continue
            target.write_bytes(source.read())
            licences += 1 if is_licence else 0
            print(f"extracted {name} -> {target}")
    archive.unlink()
    for required in ("tor.exe", "pluggable_transports/lyrebird.exe", "geoip", "geoip6"):
        if not (out / required).is_file():
            print(f"missing {required} in bundle layout; check extraction", file=sys.stderr)
            return 4
    if licences == 0:
        print("no licence files found in bundle; refusing to ship", file=sys.stderr)
        return 5
    for required in ("tor-licence.txt", "lyrebird-licence.txt"):
        if not (out / required).is_file():
            print(f"missing {required} in bundle docs/; refusing to ship", file=sys.stderr)
            return 5
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
