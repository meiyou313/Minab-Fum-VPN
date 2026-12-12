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
- Hardening (batch E2): the Go toolchain is checked against the
  go.mod requirement before building (an older toolchain would
  silently download another), the pinned tree is verified beyond
  file presence (env keys, CLI smart-routing flag, Makefile TAGS,
  GPL-3.0 licence text, go.mod version), `common.Version` is
  stamped with a pinned-build identifier instead of upstream's
  `dev` default (config-API acceptance still needs the opt-in
  Windows spike), and a SHA-256 manifest ships beside the
  binaries. `--self-test` runs the pure parsing checks with no
  network and no build; it does not bypass the opt-in gate, which
  still guards every actual build.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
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
CLI_REQUIRED_STRINGS = (b"connect", b"smart-routing")
# go.mod at the pin requires Go 1.26.10; CI must provide at least
# this. verify_tree fails closed if go.mod ever requires more, so
# the pin review bumps this and the CI toolchain together.
MIN_GO = (1, 26, 10)
# Env keys the supervisor sets (crates/core/src/lantern.rs) that
# must exist in common/env at the pin.
REQUIRED_ENV_KEYS = (
    "RADIANCE_SOCKS_ADDRESS",
    "RADIANCE_DATA_PATH",
    "RADIANCE_LOG_PATH",
    "RADIANCE_COUNTRY",
)


def parse_go_version(text):
    """'go version go1.26.10 windows/amd64' / 'go 1.26.10' -> tuple."""
    match = re.search(r"go\s*(\d+)\.(\d+)(?:\.(\d+))?", text)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)),
            int(match.group(3) or 0))


def parse_go_mod_version(text):
    """The `go x.y[.z]` directive of a go.mod, or None."""
    for line in text.splitlines():
        match = re.match(r"\s*go\s+(\d+)\.(\d+)(?:\.(\d+))?\s*$", line)
        if match:
            return (int(match.group(1)), int(match.group(2)),
                    int(match.group(3) or 0))
    return None


def parse_makefile_tags(text):
    """The TAGS assignment of the upstream Makefile as a set."""
    for line in text.splitlines():
        match = re.match(r"\s*TAGS\s*[:?+]?=\s*(\S+)", line)
        if match:
            return {tag for tag in match.group(1).split(",") if tag}
    return None


def opt_in_ok(flag, env):
    return bool(flag) or env.get("MINAB_FUM_LANTERN_OPT_IN") == "1"


def ldflags():
    # Stamp Commit and a pinned-build Version: upstream defaults
    # common.Version to "dev", which the config API may reject.
    # The stamp is an honest build identifier, not an upstream
    # release version; acceptance is part of the Windows spike.
    return ("-s -w "
            "-X github.com/getlantern/radiance/common.Commit="
            + PINNED_COMMIT[:7]
            + " -X github.com/getlantern/radiance/common.Version="
            + "0.0.0-pinned." + PINNED_COMMIT[:7])


def check_go_toolchain():
    try:
        out = subprocess.run(["go", "version"], check=True,
                             capture_output=True, text=True).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"build_lantern: Go toolchain not runnable ({exc}); "
              f"CI must set up Go >= {'.'.join(map(str, MIN_GO))} first",
              file=sys.stderr)
        raise SystemExit(2)
    version = parse_go_version(out)
    if version is None or version < MIN_GO:
        print(f"build_lantern: {out.strip()!r} is older than the "
              f"pinned go.mod requirement "
              f"{'.'.join(map(str, MIN_GO))}; refusing (an older "
              "toolchain would silently download another)",
              file=sys.stderr)
        raise SystemExit(2)
    return out.strip()


def run(cmd, cwd=None, env=None):
    print("+", " ".join(str(c) for c in cmd), flush=True)
    subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, check=True)


def fetch_pinned(work: pathlib.Path) -> None:
    """Fetch exactly PINNED_COMMIT (shallow) and verify HEAD."""
    if not (work / ".git").exists():
        work.mkdir(parents=True, exist_ok=True)
        run(["git", "init", str(work)])
        run(["git", "-C", str(work), "remote", "add", "origin", REPO])
    else:
        remote = subprocess.run(
            ["git", "-C", str(work), "remote", "get-url", "origin"],
            capture_output=True, text=True).stdout.strip()
        if remote != REPO:
            print(f"build_lantern: existing work dir origin {remote!r} "
                  f"!= {REPO!r}; refusing to build from it",
                  file=sys.stderr)
            raise SystemExit(2)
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
    env_go = (work / "common/env/env.go").read_text(
        encoding="utf-8", errors="replace")
    missing_keys = [k for k in REQUIRED_ENV_KEYS if k not in env_go]
    if missing_keys:
        print(f"build_lantern: common/env lacks {missing_keys}; the "
              "supervisor env contract changed, re-review before "
              "building", file=sys.stderr)
        raise SystemExit(2)
    cli_src = "\n".join(
        f.read_text(encoding="utf-8", errors="replace")
        for f in sorted((work / "cmd/lantern").glob("*.go")))
    if "smart-routing" not in cli_src or "connect" not in cli_src:
        print("build_lantern: cmd/lantern lacks connect/smart-routing; "
              "the CLI supervision contract changed, re-review "
              "before building", file=sys.stderr)
        raise SystemExit(2)
    go_mod = work / "go.mod"
    required = (parse_go_mod_version(go_mod.read_text(
        encoding="utf-8", errors="replace")) if go_mod.is_file() else None)
    if required is None or required > MIN_GO:
        print(f"build_lantern: go.mod requires {required}, pin review "
              f"expects <= {MIN_GO}; bump MIN_GO and the CI toolchain "
              "together after re-review", file=sys.stderr)
        raise SystemExit(2)
    makefile = work / "Makefile"
    tags = (parse_makefile_tags(makefile.read_text(
        encoding="utf-8", errors="replace")) if makefile.is_file() else None)
    expected = set(DAEMON_TAGS.split(",")) - {"novpn"}
    if tags != expected:
        print(f"build_lantern: Makefile TAGS {tags} != expected "
              f"{expected}; upstream build tags changed, re-review "
              "before building", file=sys.stderr)
        raise SystemExit(2)
    for name in ("LICENSE", "LICENSE.md", "COPYING"):
        src = work / name
        if src.is_file():
            text = src.read_text(encoding="utf-8", errors="replace")
            if "GNU GENERAL PUBLIC LICENSE" not in text or \
                    "Version 3" not in text:
                print("build_lantern: radiance licence is not GPL-3.0 "
                      "text; re-review before building", file=sys.stderr)
                raise SystemExit(2)
            return src
    print("build_lantern: no licence file in radiance tree",
          file=sys.stderr)
    raise SystemExit(2)


def build_one(work, out, exe_name, package, tags, required, env):
    exe = out / exe_name
    cmd = ["go", "build", "-trimpath", "-buildvcs=false",
           "-ldflags", ldflags()]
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


def self_test() -> int:
    """Pure parsing/gate checks; no network, no build, no opt-in
    needed because nothing is built or bundled."""
    assert parse_go_version("go version go1.26.10 windows/amd64") == (1, 26, 10)
    assert parse_go_version("go1.25.0") == (1, 25, 0)
    assert parse_go_version("no version here") is None
    assert parse_go_mod_version("module x\n\ngo 1.26.10\n") == (1, 26, 10)
    assert parse_go_mod_version("module x\n") is None
    assert parse_makefile_tags("TAGS=with_gvisor,with_quic\n") == {
        "with_gvisor", "with_quic"}
    assert parse_makefile_tags("TAGS := with_gvisor\n") == {"with_gvisor"}
    assert parse_makefile_tags("OTHER=1\n") is None
    assert opt_in_ok(True, {})
    assert opt_in_ok(False, {"MINAB_FUM_LANTERN_OPT_IN": "1"})
    assert not opt_in_ok(False, {})
    assert not opt_in_ok(False, {"MINAB_FUM_LANTERN_OPT_IN": "yes"})
    flags = ldflags()
    assert "common.Commit=" + PINNED_COMMIT[:7] in flags
    assert "common.Version=0.0.0-pinned." + PINNED_COMMIT[:7] in flags
    # The daemon tag set is upstream Makefile TAGS + novpn only.
    assert DAEMON_TAGS.split(",")[0] == "novpn"
    print("build_lantern self-test ok (no build performed; the "
          "opt-in gate still guards every build)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", help="output directory (engines/)")
    ap.add_argument("--work", default="target/lantern-src")
    ap.add_argument(
        "--opt-in", action="store_true",
        help="acknowledge the Lantern network-access permission gate "
             "(docs/dns-tunnels.md); without it this script refuses")
    ap.add_argument(
        "--self-test", action="store_true",
        help="run pure parsing/gate checks only (no network, no build)")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not args.out:
        ap.error("--out is required unless --self-test")
    if not opt_in_ok(args.opt_in, os.environ):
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

    go_version = check_go_toolchain()
    work = pathlib.Path(args.work)
    fetch_pinned(work)
    licence = verify_tree(work)
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, GOOS="windows", GOARCH="amd64",
               CGO_ENABLED="0", GOFLAGS="-mod=readonly", GOWORK="off")
    built = [
        build_one(work, out, "lanternd.exe", "./cmd/lanternd",
                  DAEMON_TAGS, DAEMON_REQUIRED_STRINGS, env),
        build_one(work, out, "lantern.exe", "./cmd/lantern",
                  "", CLI_REQUIRED_STRINGS, env),
    ]
    # Provenance manifest beside the binaries: exactly what was
    # built, from what pin, with what hashes (opt-in acknowledged).
    manifest = {
        "component": "lantern-radiance",
        "opt_in": True,
        "repo": REPO,
        "pinned_commit": PINNED_COMMIT,
        "daemon_tags": DAEMON_TAGS,
        "go_toolchain": go_version,
        "licence": "GPL-3.0",
        "files": {
            exe.name: {
                "sha256": hashlib.sha256(exe.read_bytes()).hexdigest(),
                "size": exe.stat().st_size,
            }
            for exe in built
        },
    }
    (out / "radiance-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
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
