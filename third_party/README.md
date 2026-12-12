# Vendored third-party code

Vendored 2026-12-12 (phase 3b) as one unit, because the engine's
Cargo path dependencies require the sibling layout
(`aether` → `../quiche/quiche`, `../quiche/octets`).

## Provenance

- Source repository: `mbm110/MSN-GUARD`
  (https://github.com/mbm110/MSN-GUARD), branch `master`
- Exact upstream commit: `bfb48bd7761fe7ecc352fbb47be44087c2398a9d`
- Copied paths:
  - `core/aether/` → `third_party/aether/` (engine crate v2.3.0,
    AGPL-3.0-only, by CluvexStudio)
  - `core/quiche/` → `third_party/quiche/` (Cloudflare quiche
    workspace, quiche crate v0.29.3, BSD-2-Clause; includes the
    `octets` and `qlog` crates the engine path-depends on)
  - `core/LICENSE` → `third_party/LICENSE.aether` (AGPL-3.0 text)
  - `core/TRADEMARK.md` → `third_party/TRADEMARK.aether.md`
  - quiche's own `COPYING` (BSD-2-Clause) stays at
    `third_party/quiche/COPYING`

## Exclusions (only these)

- `quiche/.github/` — upstream CI definitions, not needed to build
  and must not run as this repo's workflows.
- `quiche/h3i/h3i-demo.gif`, `quiche/tokio-quiche/docs/worker.png` —
  binary images; the snapshot push channel is UTF-8-only and they are
  not build inputs.

No build artifacts, no prebuilt binaries, no `target/` directories
were vendored.

## Patches

**None to code.** The tree is byte-identical to upstream at the
pinned commit apart from the exclusions above and one mechanical
change: 10 symlinks inside quiche (`*/COPYING -> ../COPYING`,
`quiche/README.md -> ../README.md`) were materialised as regular
files with identical content, because the snapshot push channel
rejects symlinks. Any future patch must be listed here
with its reason, kept minimal, and re-applied consciously on re-sync.

## Licence / trademark obligations

- The engine is AGPL-3.0-only; this project is AGPL-3.0 and publishes
  corresponding source (this repository) for the sidecar binary as
  built. Shipping `aether.exe` without this source tree would break
  that obligation.
- quiche is BSD-2-Clause; keep `COPYING` and copyright notices.
- The "Aether" name/logo/branding must not be used for this product
  (see `TRADEMARK.aether.md`). The sidecar file keeps its factual
  upstream name `aether.exe` in process listings and docs only;
  product UI branding is Minab Fum VPN.
- Other crates the engine depends on (boring/BoringSSL, boringtun,
  smoltcp, …) are fetched from crates.io at build time and carry
  their own licences; a full third-party licence inventory is a
  pre-release task.

## Building the sidecar (Windows)

Upstream CI evidence (`core/.github/workflows/release.yml` in the
source repo): `windows-latest`, MSVC target, Go + CMake/Ninja + NASM
installed before `cargo build --release` (BoringSSL native build),
`rust-version = "1.98"` floor from `aether/Cargo.toml`. Our CI does
not build the sidecar yet (workflow changes are pending the
workflows-permission route); until that job is green, the service
honestly reports the sidecar as absent. First build must verify:
`aether.exe --version`, `--help`, then a SOCKS-mode connect with exit
IP checked through the listener.

## Re-sync process

1. Fetch the new upstream commit; record it here.
2. Replace `aether/` + `quiche/` together (never one without the
   other — path deps pin the pair).
3. Re-apply the exclusions and any patches listed above.
4. Diff the `AETHER_*` env surface and settings inventory against
   `crates/core/src/config.rs`; update the projection in the same
   change.
