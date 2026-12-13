#!/usr/bin/env python3
"""CI sidecar orchestration: one step for the workflow to call.

Runs the pinned fetch/build scripts in order and then stages
everything. Parent workflow (browser-edited) only needs:

    python scripts/ci_sidecars.py --service-exe target/release/minab-fum-service.exe

Fail-closed for required payloads (service/aether/wintun/tor/
lyrebird/xray/lantern). Psiphon is attempted but its script is a
fail-closed gate, so a refusal is recorded in the manifest as
MISSING, not hidden. Lantern is bundled in the standard installer
(user decision 2026-12-13, docs/decisions.md): it is always built
and required (--skip-lantern exists only for local smoke builds and
must not be used for release CI). The radiance build needs
Go >= the pinned go.mod version (1.26.10) on PATH — the workflow
must set up Go before this step.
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
    ap.add_argument("--require-lantern", action="store_true",
                    help="deprecated no-op: Lantern is always built+required")
    ap.add_argument("--include-lantern", action="store_true",
                    help="deprecated no-op: Lantern is bundled by default")
    ap.add_argument("--skip-lantern", action="store_true",
                    help="local smoke builds only: skip Lantern "
                         "(never for release CI)")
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
    # Soar has no upstream client binary: build our wrapper over
    # the pinned getlantern/soar library (fail-closed pin).
    run([py, "scripts/build_soar.py", "--out", str(engines)], True)
    # Remove stale optional sidecars first: if the build below
    # fails/refuses, a previous run's binary must not be staged
    # as if it were built from the current pin.
    for stale in (sidecars / "psiphon-tunnel-core.exe",
                  engines / "lanternd.exe", engines / "lantern.exe"):
        stale.unlink(missing_ok=True)
    psiphon_ok = run(
        [py, "scripts/build_psiphon.py", "--out", str(sidecars)],
        args.require_psiphon,
    )
    lantern_ok = False
    if args.skip_lantern:
        print("lantern: SKIPPED via --skip-lantern (local smoke only; "
              "standard installer must bundle it)")
    else:
        lantern_ok = run(
            [py, "scripts/build_lantern.py", "--out", str(engines)],
            True,
        )

    require = ["tor", "lyrebird", "xray", "masterdns", "stormdns",
               "cottendns", "dnstt", "vaydns", "soar"]
    if psiphon_ok:
        require.append("psiphon")
    if lantern_ok:
        require += ["lanternd", "lantern-cli"]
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
