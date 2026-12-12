#!/usr/bin/env python3
"""CI sidecar orchestration: one step for the workflow to call.

Runs the pinned fetch/build scripts in order and then stages
everything. Parent workflow (browser-edited) only needs:

    python scripts/ci_sidecars.py --service-exe target/release/minab-fum-service.exe

Fail-closed for required payloads (service/aether/wintun/tor/
lyrebird/xray). Psiphon and Lantern are attempted but their
scripts are fail-closed gates (terms/permission decisions), so a
refusal is recorded in the manifest as MISSING, not hidden, and
does not block the installer shape. Set --require-psiphon /
--require-lantern once those decisions land.
"""
import argparse
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def run(cmd: list[str], required: bool) -> bool:
    print("+", " ".join(cmd), flush=True)
    rc = subprocess.run(cmd, cwd=ROOT).returncode
    if rc != 0:
        print(f"step failed rc={rc}: {' '.join(cmd)}", file=sys.stderr)
        if required:
            raise SystemExit(rc)
        return False
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--service-exe", required=True)
    ap.add_argument("--require-psiphon", action="store_true")
    ap.add_argument("--require-lantern", action="store_true")
    args = ap.parse_args()
    py = sys.executable
    sidecars = ROOT / "target" / "sidecars"
    engines = sidecars / "engines"
    engines.mkdir(parents=True, exist_ok=True)

    run([py, "scripts/build_aether.py", "--out", str(sidecars)], True)
    run([py, "scripts/fetch_wintun.py", "--out", "staging"], True)
    run([py, "scripts/fetch_tor.py", "--out", str(sidecars / "tor")], True)
    run([py, "scripts/fetch_xray.py", "--out", str(sidecars / "xray")], True)
    run([py, "scripts/fetch_dns_engines.py", "--out", str(engines)], True)
    psiphon_ok = run(
        [py, "scripts/build_psiphon.py", "--out", str(sidecars)],
        args.require_psiphon,
    )
    lantern_ok = run(
        [py, "scripts/build_lantern.py", "--out", str(engines)],
        args.require_lantern,
    )

    require = ["tor", "lyrebird", "xray", "masterdns", "stormdns",
               "cottendns", "dnstt", "vaydns"]
    if psiphon_ok:
        require.append("psiphon")
    if lantern_ok:
        require.append("radiance")
    run([
        py, "scripts/stage_packaging.py",
        "--service-exe", args.service_exe,
        "--aether-exe", str(sidecars / "aether.exe"),
        "--tor-dir", str(sidecars / "tor"),
        "--xray-dir", str(sidecars / "xray"),
        "--psiphon-exe", str(sidecars / "psiphon-tunnel-core.exe"),
        "--engines-dir", str(engines),
        "--require", ",".join(require),
    ], True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
