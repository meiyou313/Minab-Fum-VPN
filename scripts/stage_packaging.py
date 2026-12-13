#!/usr/bin/env python3
"""Assemble the installer staging directory (`staging/`).

`src-tauri/tauri.conf.json` bundles `../staging/` as Tauri
resources with target `""`, which on Windows copies the tree
recursively into the install directory beside the app executable
(Tauri docs: "Embedding Additional Files"). That is exactly where
the service resolves its sidecars:

    staging/
      minab-fum-service.exe     privileged Windows service
      aether.exe                vendored engine sidecar (build_aether.py)
      wintun.dll                official signed DLL (fetch_wintun.py)
      psiphon-tunnel-core.exe   Psiphon ConsoleClient (build_psiphon.py)
      tor/tor.exe               Tor Expert Bundle (fetch_tor.py)
      tor/pluggable_transports/lyrebird.exe
      tor/geoip, tor/geoip6
      xray/xray.exe             SHARD sidecar (fetch_xray.py, pinned)
      engines/*.exe             DNS-tunnel clients + lanternd/lantern
                            (Lantern bundled by default since 2026-12-13)
      THIRD-PARTY-NOTICES.md    licence notices (scripts/third-party-notices.md)
      PACKAGING-MANIFEST.txt    what was staged / what is missing

Why resources and not Tauri `externalBin`: the service and sidecars
are resolved by the service relative to its own executable, not
spawned through Tauri's shell sidecar API, and several payloads are
directories (tor/) or a DLL (wintun.dll), which externalBin does
not model. Resources preserve the tree verbatim.

Fail-closed by default: the core set (service, aether, wintun)
must be present or packaging aborts. `--allow-missing` exists for
CI smoke builds that only verify the installer shape; it still
records every missing piece in PACKAGING-MANIFEST.txt, and the
service reports absent sidecars honestly at runtime (it never
pretends a transport exists). Missing optional sidecars
(psiphon/tor/xray) are warnings unless named in `--require`.

Staged binaries are build outputs: never commit them. `staging/`
in git contains only a README explaining this.
"""

import argparse
import pathlib
import shutil
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
NOTICES_SOURCE = REPO_ROOT / "scripts" / "third-party-notices.md"

# name -> (staging relative path, required-by-default)
PAYLOADS = {
    "service": ("minab-fum-service.exe", True),
    "aether": ("aether.exe", True),
    "wintun": ("wintun.dll", True),
    "psiphon": ("psiphon-tunnel-core.exe", False),
    "tor": ("tor/tor.exe", False),
    "lyrebird": ("tor/pluggable_transports/lyrebird.exe", False),
    "xray": ("xray/xray.exe", False),
    "lanternd": ("engines/lanternd.exe", True),
    "lantern-cli": ("engines/lantern.exe", True),
    "lantern-headless": ("engines/lantern-headless.exe", False),
    "masterdns": ("engines/masterdns-client.exe", False),
    "stormdns": ("engines/stormdns-client.exe", False),
    "cottendns": ("engines/cottendns-client.exe", False),
    "dnstt": ("engines/dnstt-client.exe", False),
    "vaydns": ("engines/vaydns-client.exe", False),
    "soar": ("engines/soar-client.exe", False),
}


def stage_file(source: pathlib.Path, target: pathlib.Path) -> int:
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, target)
    return target.stat().st_size


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--staging",
        default=str(REPO_ROOT / "staging"),
        help="staging directory (default <repo>/staging)",
    )
    parser.add_argument("--service-exe", default="", help="built minab-fum-service.exe")
    parser.add_argument("--aether-exe", default="", help="built aether.exe sidecar")
    parser.add_argument("--wintun-dll", default="", help="fetched official wintun.dll")
    parser.add_argument("--psiphon-exe", default="", help="built psiphon-tunnel-core.exe")
    parser.add_argument(
        "--tor-dir",
        default="",
        help="directory from scripts/fetch_tor.py (tor.exe, pluggable_transports/, geoip*)",
    )
    parser.add_argument("--xray-exe", default="", help="xray.exe sidecar (SHARD)")
    parser.add_argument("--xray-dir", default="",
                        help="fetch_xray.py output dir (xray.exe + geoip/geosite/LICENSE)")
    parser.add_argument("--engines-dir", default="",
                        help="dir with engines/*.exe sidecars (DNS clients, lanternd/lantern)")
    parser.add_argument(
        "--require",
        default="",
        help="comma-separated extra payload names that must be present "
        f"(any of: {', '.join(PAYLOADS)})",
    )
    parser.add_argument(
        "--allow-missing",
        action="store_true",
        help="smoke builds only: stage what exists, record the rest as missing",
    )
    args = parser.parse_args()

    staging = pathlib.Path(args.staging)
    staging.mkdir(parents=True, exist_ok=True)
    required = {name for name, (_, req) in PAYLOADS.items() if req}
    for name in filter(None, (part.strip() for part in args.require.split(","))):
        if name not in PAYLOADS:
            print(f"unknown payload in --require: {name}", file=sys.stderr)
            return 2
        required.add(name)

    sources = {
        "service": args.service_exe,
        "aether": args.aether_exe,
        "wintun": args.wintun_dll,
        "psiphon": args.psiphon_exe,
        "xray": args.xray_exe,
    }
    if args.xray_dir and not sources["xray"]:
        sources["xray"] = str(pathlib.Path(args.xray_dir) / "xray.exe")
    if args.engines_dir:
        for name, (relative, _) in PAYLOADS.items():
            if relative.startswith("engines/"):
                sources[name] = str(pathlib.Path(args.engines_dir) / pathlib.Path(relative).name)
    manifest: list[str] = []
    missing: list[str] = []

    for name, (relative, _) in PAYLOADS.items():
        target = staging / relative
        source_text = sources.get(name, "")
        if name in ("tor", "lyrebird"):
            # Both come from the fetch_tor.py output directory.
            if args.tor_dir:
                candidate = pathlib.Path(args.tor_dir) / pathlib.Path(relative).relative_to("tor")
                source_text = str(candidate)
        if source_text and pathlib.Path(source_text).is_file():
            size = stage_file(pathlib.Path(source_text), target)
            manifest.append(f"PRESENT {relative} ({size} bytes, from {source_text})")
            print(manifest[-1])
        elif target.is_file() and not source_text:
            # Already staged by an earlier step (e.g. fetch scripts
            # writing straight into staging/). Only trusted when no
            # explicit source was given: with an explicit source
            # that is missing, a pre-staged file is stale (previous
            # build) and must not ship as if current.
            manifest.append(f"PRESENT {relative} ({target.stat().st_size} bytes, pre-staged)")
            print(manifest[-1])
        elif target.is_file():
            target.unlink()
            missing.append(name)
            manifest.append(f"MISSING {relative} (stale pre-staged copy removed)")
            print(manifest[-1], file=sys.stderr)
        else:
            missing.append(name)
            manifest.append(f"MISSING {relative}")
            print(manifest[-1], file=sys.stderr)

    # Tor data files ride along with tor.exe when present.
    if args.tor_dir:
        tor_dir = pathlib.Path(args.tor_dir)
        for extra in ("geoip", "geoip6"):
            candidate = tor_dir / extra
            if candidate.is_file():
                size = stage_file(candidate, staging / "tor" / extra)
                manifest.append(f"PRESENT tor/{extra} ({size} bytes)")
        for licence in sorted(tor_dir.glob("*[Ll]icen*")) + sorted(tor_dir.glob("*[Cc]opying*")):
            if licence.is_file():
                stage_file(licence, staging / "tor" / licence.name)
                manifest.append(f"PRESENT tor/{licence.name} (licence)")

    # Xray geo data + licence ride along (MPL-2.0).
    if args.xray_dir:
        xray_dir = pathlib.Path(args.xray_dir)
        for extra in ("geoip.dat", "geosite.dat", "LICENSE"):
            candidate = xray_dir / extra
            if candidate.is_file():
                stage_file(candidate, staging / "xray" / extra)
                manifest.append(f"PRESENT xray/{extra}")
    # Engine licence texts beside engines/*.exe.
    if args.engines_dir:
        # Case-insensitive: fetch scripts stage e.g.
        # "masterdns-client.exe-LICENSE.txt" (uppercase) on a
        # case-sensitive filesystem too.
        for licence in sorted(pathlib.Path(args.engines_dir).iterdir()):
            lower = licence.name.lower()
            if licence.is_file() and (
                any(tag in lower for tag in ("licence", "license", "notice", "copying"))
                or lower.endswith("-source.txt")
                or lower == "radiance-manifest.json"
            ):
                stage_file(licence, staging / "engines" / licence.name)
                manifest.append(f"PRESENT engines/{licence.name} (licence)")

    if NOTICES_SOURCE.is_file():
        stage_file(NOTICES_SOURCE, staging / "THIRD-PARTY-NOTICES.md")
        manifest.append("PRESENT THIRD-PARTY-NOTICES.md")
    else:
        missing.append("notices")
        manifest.append("MISSING THIRD-PARTY-NOTICES.md (scripts/third-party-notices.md)")
        print(manifest[-1], file=sys.stderr)

    (staging / "PACKAGING-MANIFEST.txt").write_text(
        "Minab Fum VPN packaging manifest\n"
        "Generated by scripts/stage_packaging.py; MISSING entries mean the\n"
        "corresponding transport reports itself unavailable at runtime.\n\n"
        + "\n".join(manifest)
        + "\n",
        encoding="utf-8",
    )

    blocking = [name for name in missing if name in required or name == "notices"]
    if blocking and not args.allow_missing:
        print(
            f"required payload(s) missing: {', '.join(blocking)}; "
            "refusing to package an installer without them "
            "(use --allow-missing only for installer-shape smoke builds)",
            file=sys.stderr,
        )
        return 3
    if missing:
        print(f"warning: optional payload(s) missing: {', '.join(missing)}", file=sys.stderr)
    print(f"staging ready at {staging}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
