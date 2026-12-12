#!/usr/bin/env python3
r"""Build the Lantern radiance sidecars (getlantern/radiance, GPL-3.0).

OPT-IN ONLY — permission gate (docs/dns-tunnels.md §Lantern):
radiance code is GPL-3.0, but Lantern's service Terms grant personal,
non-commercial use with no trademark rights and no clause expressly
authorising third-party clients. Bundling a client that uses
Lantern's production network is therefore a permission decision
(written permission from Brave New Software Project, or a deliberate
user-enabled-optional-component decision), NOT a default. This script
refuses to build unless the caller passes --opt-in (or sets
MINAB_FUM_LANTERN_OPT_IN=1), and scripts/ci_sidecars.py only calls it
under --include-lantern / --require-lantern. Default installers do
not contain Lantern.

Build facts verified 2026-12-12 against the pinned tree (plain-text
review; the build itself is verified by the opt-in CI run):
- No prebuilt radiance releases; build from Go source. go.mod at the
  pin requires Go 1.26.10 — CI must set up that toolchain first.
- The daemon is ./cmd/lanternd and the IPC CLI is ./cmd/lantern
  (upstream Makefile build-daemon/build-cli); the repo root is a
  library package, not a binary.
- SOCKS inbound exists ONLY in the `novpn` build tag
  (vpn/boxoptions_novpn.go): a mixed HTTP/SOCKS inbound at
  RADIANCE_SOCKS_ADDRESS replaces the TUN. The default build is
  TUN-only, and RADIANCE_USE_SOCKS_PROXY (still in upstream's README)
  is not read by common/env at this pin — the tag is the switch.
- Daemon tags = upstream Makefile TAGS + novpn. CLI: no tags on
  Windows (Makefile build-cli).
- The daemon does not auto-connect; the supervisor drives
  `lantern set --smart-routing …` + `lantern connect --name auto`
  over the fixed Windows named pipe \\.\pipe\Lantern\lantern
  (crates/core/src/lantern.rs). That pipe also means an official
  Lantern install's daemon would collide — see docs.
- GPL-3.0: licence text + a SOURCE note (repo, pinned commit, tags)
  ship beside the binaries; corresponding source must be published
  with any build that bundles them.
"""
import argparse
import os
import pathlib
import subprocess
import sys

# Pinned 2026-12-12: `git ls-remote` HEAD of getlantern/radiance
# main, commit dated 2026-12-11 ("Keep purchase analytics in sync
# with the latest config (#826)"). Verified in-tree: LICENSE
# (GPL-3.0), cmd/lanternd + cmd/lantern, vpn/boxoptions_novpn.go
# SOCKS inbound, common/env keys, Makefile tags, go 1.26.10.
PINNED_COMMIT = "1f24956e1f70745b89de8330ddfae1f5b348b2b7"
REPO = "https://github.com/getlantern/radiance.git"
DAEMON_TAGS = "novpn,with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme"
# Strings that must be in the built daemon, proving the novpn SOCKS
# inbound (not a TUN-only build) was compiled in.
DAEMON_REQUIRED_STRINGS = (b"RADIANCE_SOCKS_ADDRESS", b"http-socks-in")
CLI_REQUIRED_STRINGS = (b"connect",)


def run(cmd, cwd=None, env=None):
    print("+", " ".join(str(c) for c in cmd), flush=True)
    subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, check=True)


def fetch_pinned(work: pathlib.Path) -> None:
    """Fetch exactly PINNED_COMMIT (shallow) and verify HEAD."""
    if not (work / ".git").exists():
        work.mkdir(parents=True, exist_ok=True)
        run(["git", "init", str(work)])
        run(["git", "-C", str(work), "remote", "add", "origin", REPO])
    run(["git", "-C", str(work), "fetch", "--depth", "1", "origin",
         PINNED_COMMIT])
    run(["git", "-C", str(work), "checkout", "--detach", "FETCH_HEAD"])
    head = subprocess.run(
        ["git", "-C", str(work), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True).stdout.strip()
    if head != PINNED_COMMIT:
        print(f"build_lantern: HEAD {head} != pinned {PINNED_COMMIT}; "
              "refusing to build unreviewed code", file=sys.stderr)
        raise SystemExit(2)


def verify_tree(work: pathlib.Path) -> pathlib.Path:
    """Fail closed if the pinned tree lacks what supervision needs."""
    for rel in ("cmd/lanternd/lanternd.go", "cmd/lantern/lantern.go",
                "vpn/boxoptions_novpn.go", "common/env/env.go"):
        if not (work / rel).is_file():
            print(f"build_lantern: pinned tree missing {rel}",
                  file=sys.stderr)
            raise SystemExit(2)
    novpn = (work / "vpn/boxoptions_novpn.go").read_text(
        encoding="utf-8", errors="replace")
    if "SocksAddress" not in novpn:
        print("build_lantern: novpn SOCKS inbound not found; upstream "
              "changed the SOCKS route, re-review before building",
              file=sys.stderr)
        raise SystemExit(2)
    for name in ("LICENSE", "LICENSE.md", "COPYING"):
        src = work / name
        if src.is_file():
            return src
    print("build_lantern: no licence file in radiance tree",
          file=sys.stderr)
    raise SystemExit(2)


def build_one(work, out, exe_name, package, tags, required, env):
    exe = out / exe_name
    ldflags = ("-s -w "
               "-X github.com/getlantern/radiance/common.Commit="
               + PINNED_COMMIT[:7])
    cmd = ["go", "build", "-trimpath", "-ldflags", ldflags]
    if tags:
        cmd += ["-tags", tags]
    cmd += ["-o", str(exe.resolve()), package]
    run(cmd, cwd=work, env=env)
    blob = exe.read_bytes()
    if not blob.startswith(b"MZ"):
        print(f"build_lantern: {exe_name} is not a Windows PE binary",
              file=sys.stderr)
        raise SystemExit(3)
    missing = [s.decode() for s in required if s not in blob]
    if missing:
        print(f"build_lantern: {exe_name} lacks {missing}; wrong "
              "tags/build, refusing to ship", file=sys.stderr)
        raise SystemExit(3)
    print(f"built {exe} ({len(blob)} bytes)")
    return exe


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, help="output directory (engines/)")
    ap.add_argument("--work", default="target/lantern-src")
    ap.add_argument(
        "--opt-in", action="store_true",
        help="acknowledge the Lantern network-access permission gate "
             "(docs/dns-tunnels.md); without it this script refuses")
    args = ap.parse_args()
    if not args.opt_in and os.environ.get("MINAB_FUM_LANTERN_OPT_IN") != "1":
        print("build_lantern: refusing — Lantern is opt-in only. "
              "Bundling a client for Lantern's production network "
              "needs the permission decision in docs/dns-tunnels.md; "
              "pass --opt-in only once that decision is recorded.",
              file=sys.stderr)
        return 2
    if not PINNED_COMMIT:
        print("build_lantern: PINNED_COMMIT empty — refusing to build "
              "unreviewed Lantern code", file=sys.stderr)
        return 2

    work = pathlib.Path(args.work)
    fetch_pinned(work)
    licence = verify_tree(work)
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, GOOS="windows", GOARCH="amd64",
               CGO_ENABLED="0")
    build_one(work, out, "lanternd.exe", "./cmd/lanternd",
              DAEMON_TAGS, DAEMON_REQUIRED_STRINGS, env)
    build_one(work, out, "lantern.exe", "./cmd/lantern",
              "", CLI_REQUIRED_STRINGS, env)
    # GPL-3.0 licence text + source offer note ship beside the binaries.
    (out / "radiance-licence.txt").write_bytes(licence.read_bytes())
    (out / "radiance-SOURCE.txt").write_text(
        "Lantern radiance (lanternd.exe + lantern.exe), GPL-3.0.\n"
        f"Source: {REPO} at commit {PINNED_COMMIT}\n"
        f"Daemon build tags: {DAEMON_TAGS}\n"
        "Built from source by scripts/build_lantern.py; corresponding "
        "source is the pinned upstream tree above.\n",
        encoding="utf-8")
    print("lantern sidecars built (opt-in); stage with "
          "stage_packaging.py --require lanternd,lantern-cli")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
