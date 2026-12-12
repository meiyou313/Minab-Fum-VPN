#!/usr/bin/env python3
"""Fetch/build DNS-tunnel client engines for Windows CI packaging.

Pinned + hash-verified, fail-closed (verified 2026-12-12 against
publisher SHA256SUMS / per-file .sha256 and GitHub asset digests):

- MasterDNS / StormDNS / CottenDNS: official Windows amd64 zips.
- VayDNS: official bare exe + .sha256.
- DNSTT: no official Windows binary exists; built from source at a
  pinned commit (CC0). Requires Go + git in CI.
- Soar: library only upstream; our wrapper is built separately
  by scripts/build_soar.py into the same engines directory.
- NoizDNS: licence unverified; deliberately not fetched.

Output names match stage_packaging.py engines/* entries.
"""
import argparse
import hashlib
import io
import os
import pathlib
import subprocess
import sys
import time
import urllib.request
import zipfile

ENGINES = [
    {
        "name": "masterdns-client.exe",
        "url": "https://github.com/masterking32/MasterDnsVPN/releases/download/"
               "v2026.11.18.210322-7198b45/MasterDnsVPN_Client_Windows_AMD64.zip",
        "sha256": "168b6a3f88d49b7bb4856069c95cf2c487637e4123526a616f28e7958ea315ad",
        "zip_glob_suffix": "_Client_Windows_AMD64_",
        "licence": "MIT (MasterDnsVPN)",
    },
    {
        "name": "stormdns-client.exe",
        "url": "https://github.com/nullroute1970/StormDNS/releases/download/"
               "v2026.05.13.223445-87348df/StormDNS_Client_Windows_AMD64.zip",
        "sha256": "090049525fe044d2ebdf0bc620f5f0e85efa26c562bcf61654bdf486d3293a48",
        "zip_glob_suffix": "_Client_Windows_AMD64_",
        "licence": "MIT (StormDNS / MasterDnsVPN notices)",
    },
    {
        "name": "cottendns-client.exe",
        "url": "https://github.com/TaJirax/cottenDNS/releases/download/"
               "v2026.11.04.181149-ac8e86e/CottenDns_Client_Windows_AMD64.zip",
        "sha256": "47878ba847fafc6ce41b844dd2ccbf34d3900e73ea551f2da774bd4464ec2419",
        "zip_glob_suffix": "_Client_Windows_AMD64_",
        "licence": "MIT (cottenDNS) + Apache-2.0 Soar parts; ship zip notices",
    },
    {
        "name": "vaydns-client.exe",
        "url": "https://github.com/net2share/vaydns/releases/download/"
               "v0.2.8/vaydns-client-windows-amd64.exe",
        "sha256": "69630f07a39a86ba20f4ceca0d2a493fe0405e19ff628cca7eb1427313a49ecf",
        "zip_glob_suffix": None,
        "licence": "CC0-1.0 (VayDNS)",
    },
]

DNSTT_REPO = "https://www.bamsoftware.com/git/dnstt.git"
DNSTT_COMMIT = "0c5c52a57d899c05428c116898941761a2ed83c2"  # v1.20260501.0


def download(url: str) -> bytes:
    last = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "MinabFumVPN-CI"})
            with urllib.request.urlopen(req, timeout=180) as resp:
                return resp.read()
        except Exception as exc:  # transient CDN/network failure
            last = exc
            if attempt < 2:
                time.sleep(5 * (attempt + 1))
    raise SystemExit(f"download failed after 3 attempts: {url}: {last}")


def write_atomic(target: pathlib.Path, blob: bytes) -> None:
    """Write via a temp sibling + rename, and refuse non-PE
    payloads: a partial/corrupt engine must never be left where
    stage_packaging.py would accept it as present."""
    if not blob.startswith(b"MZ"):
        raise SystemExit(f"{target.name}: payload is not a Windows PE (no MZ header)")
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_bytes(blob)
    tmp.replace(target)


def fetch_engine(engine: dict, out: pathlib.Path) -> None:
    blob = download(engine["url"])
    digest = hashlib.sha256(blob).hexdigest()
    if digest != engine["sha256"]:
        raise SystemExit(
            f"{engine['name']}: SHA-256 mismatch {digest} != pinned "
            f"{engine['sha256']}; refusing to ship"
        )
    target = out / engine["name"]
    if engine["zip_glob_suffix"]:
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            names = zf.namelist()
            exes = [
                n for n in names
                if engine["zip_glob_suffix"] in pathlib.Path(n).name
                and n.lower().endswith(".exe")
            ]
            if len(exes) != 1:
                raise SystemExit(
                    f"{engine['name']}: expected one client exe in zip, got {exes}"
                )
            write_atomic(target, zf.read(exes[0]))
            # Ship bundled licence/notice files next to the engine.
            for n in names:
                base = pathlib.Path(n).name
                if any(tag in base.upper() for tag in ("LICENSE", "LICENCE", "NOTICE", "COPYING")):
                    (out / f"{engine['name']}-{base}").write_bytes(zf.read(n))
    else:
        write_atomic(target, blob)
        # Bare-exe engines ship no licence file; stage a notice so
        # the installer payload carries the licence attribution.
        (out / f"{engine['name']}-licence.txt").write_text(
            f"{engine['name']}: {engine['licence']}\nSource: {engine['url']}\n",
            encoding="utf-8",
        )
    print(f"{engine['name']}: {target.stat().st_size} bytes, sha256 verified "
          f"({engine['licence']})")


def build_dnstt(out: pathlib.Path, work: pathlib.Path) -> None:
    if not (work / ".git").exists():
        subprocess.run(["git", "clone", DNSTT_REPO, str(work)], check=True)
    else:
        # Reused checkout: it must be the pinned upstream, and the
        # pinned commit must be present (fetch if a shallow/old
        # clone lacks it). Fail closed on a foreign tree.
        remote = subprocess.run(
            ["git", "remote", "get-url", "origin"], cwd=work,
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        if "bamsoftware.com/git/dnstt" not in remote:
            raise SystemExit(f"dnstt work dir remote {remote!r} is not upstream; refusing")
        subprocess.run(["git", "fetch", "origin"], cwd=work, check=False)
    subprocess.run(["git", "checkout", DNSTT_COMMIT], cwd=work, check=True)
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=work, check=True,
        capture_output=True, text=True,
    ).stdout.strip()
    if head != DNSTT_COMMIT:
        raise SystemExit(f"dnstt checkout {head} != pinned {DNSTT_COMMIT}")
    env = dict(os.environ, GOOS="windows", GOARCH="amd64", CGO_ENABLED="0")
    exe = out / "dnstt-client.exe"
    subprocess.run(
        ["go", "build", "-trimpath", "-o", str(exe), "./dnstt-client"],
        cwd=work, env=env, check=True,
    )
    if not exe.read_bytes()[:2] == b"MZ":
        raise SystemExit("dnstt-client.exe: built payload is not a Windows PE")
    # Ship the upstream licence text beside the engine.
    for name in ("COPYING", "LICENSE", "LICENCE"):
        licence = work / name
        if licence.is_file():
            (out / f"dnstt-client.exe-{name}").write_bytes(licence.read_bytes())
            break
    else:
        (out / "dnstt-client.exe-licence.txt").write_text(
            "dnstt-client.exe: CC0-1.0 / public domain (David Fifield)\n"
            f"Source: {DNSTT_REPO} at {DNSTT_COMMIT}\n",
            encoding="utf-8",
        )
    print(f"dnstt-client.exe: {exe.stat().st_size} bytes, built from "
          f"pinned commit {DNSTT_COMMIT[:12]} (CC0-1.0)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, help="engines output directory")
    ap.add_argument("--work", default="dnstt-src")
    ap.add_argument("--skip-dnstt-build", action="store_true",
                    help="fetch only (local checks without Go)")
    args = ap.parse_args()
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for engine in ENGINES:
        fetch_engine(engine, out)
    if args.skip_dnstt_build:
        print("dnstt: skipped (--skip-dnstt-build)")
    else:
        build_dnstt(out, pathlib.Path(args.work))
    print("soar: built by scripts/build_soar.py (wrapper over pinned library)")
    print("noizdns: licence unverified — deliberately not fetched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
