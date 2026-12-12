# Core integration — upstream `core/aether` analysis and plan

Status: phase 3b. The engine is vendored under `third_party/`
(aether + quiche @ upstream `bfb48bd`, no patches; see
third_party/README.md) and the service supervisor
(`crates/service/src/supervisor.rs`) spawns it as a sidecar with the
full `AETHER_*` env, evidence-based readiness probing, log capture
and bounded crash restart. The sidecar's Windows build and runtime
are **not yet verified** — that CI job is the next gate; until
`aether.exe` is present the service honestly reports NotImplemented. Paths below are in the upstream
MSN-GUARD clone (`hidden_files/upstream` at analysis time).

## What the upstream core is

`core/aether` is the Rust engine "aether" v2.3.0 (AGPL-3.0-only,
edition 2021, `rust-version = "1.98"`), built as lib + staticlib +
cdylib + a CLI binary (`core/aether/Cargo.toml`, `src/lib.rs`,
`src/main.rs`). ~32k lines across modules including:

- Transports: `masque.rs`, `masque_h2.rs` (MASQUE over HTTP/2),
  `wireguard.rs`, `quic.rs`, `tor.rs`, `psiphon.rs`, `zerotrust.rs`,
  `bridges.rs`, `upstream.rs` (chaining through an upstream SOCKS).
- Scanning/discovery: `prober.rs`, `wg_prober.rs`, `tunnelping.rs`,
  `exitloc.rs`, `egress.rs`.
- Identity/account: `account.rs`, `config.rs` (persisted WARP
  identity in `aether.toml`), `api.rs`, `https.rs`, `tls.rs`.
- Data plane: `socks.rs` (SOCKS5 server), `netstack.rs` (smoltcp),
  `dns.rs`, `routing.rs`, `sniff.rs`, `stats.rs`.
- Obfuscation: `aethernoize.rs`, `noize.rs`, `fragment.rs`.
- Host interface: `ffi.rs` (C ABI), `cli.rs`, `platform.rs`
  (socket protector hook), `sysprofile.rs`.

The engine owns **no TUN device**. It publishes a local SOCKS5
listener (`src/socks.rs`: `bind_listener`/`serve`); the host bridges
its TUN to that listener (Android: TunEngine/tun2socks variants) or
exposes the listener directly in proxy mode. This matches our Windows
shape: service owns Wintun + packet pump, core owns the tunnel
protocol, SOCKS5 on loopback is the seam
(`minab_fum_core::INTERNAL_SOCKS_PORT` = 1819, chain leg 1820,
mirroring Android `CoreConfig.SOCKS_PORT`/`CHAIN_SOCKS_PORT`).

### Dependencies of note (`core/aether/Cargo.toml`)

- **`quiche = { path = "../quiche/quiche", … }` and
  `octets = { path = "../quiche/octets" }`** — path dependencies into
  a vendored quiche tree (`core/quiche/`). The crate cannot be
  consumed from crates.io or by git dependency alone; integrating it
  means vendoring `core/aether` **and** `core/quiche` together, or
  publishing/pinning a fork. This is the single biggest integration
  constraint.
- `boring`/`tokio-boring` 5.2 + quiche's `boringssl-boring-crate`
  feature: BoringSSL is built from C source — needs a C toolchain +
  CMake/Ninja (and on Windows, MSVC + NASM typically). CI build time
  and toolchain pinning must be budgeted; Android builds already
  solve this for NDK targets, not for `x86_64-pc-windows-msvc`.
- `tokio` (multi-thread runtime), `reqwest` (rustls), `smoltcp`,
  `boringtun`, `ring`, `socket2`, `h2`. All mainstream and
  Windows-capable in principle; none verified by us on Windows yet.
- Optional `tor` feature: `arti-client`/`tor-chanmgr`/`tor-rtcompat`
  0.46, `liblzma` static. Heavy; feature-gate it so non-Tor builds
  stay lean. Note `src/main.rs` already needs
  `#![recursion_limit = "256"]` with the tor feature.
- `rust-version = "1.98"`: our workspace must build with a toolchain
  at least that new wherever aether is compiled; the Tauri app itself
  has no such floor, which argues for isolating aether's build (see
  decision below).

### How Android drives it

- `app/src/main/java/com/msnguard/vpn/NativeCore.kt` loads
  `libaether.so` + `libaether_jni.so` and exposes
  `nativeStart(config, tunFd)`, `nativeStartProxy(config)`,
  `nativeStop`, `nativeIsRunning/IsReady`, `nativeSetEnv/UnsetEnv`,
  log sink and socket-protector registration.
- Configuration is overwhelmingly **environment variables**:
  `CoreConfig.env()` builds the `AETHER_*` map (protocol, SOCKS
  listen, scan mode/IP family, MTU, noize, endpoints, DNS, routes,
  TLS presets, …) and installs it via `nativeSetEnv` before start.
  The JSON config (`CoreConfig.json()`) is a compatibility shim.
  `core/aether/src/cli.rs` maps CLI flags onto the same env keys.
- `core/aether/src/ffi.rs` is a C ABI over job handles:
  `aether_core_start(arguments_json)`, `aether_job_poll/cancel/free`,
  `aether_stats_snapshot`, identity/team functions,
  `aether_set_log_sink`, `aether_set_socket_protector`. Results are
  JSON strings; long operations are jobs the host polls.
- Socket protection: on Android every core socket must be
  `VpnService.protect()`-ed or it loops into the TUN.
  `src/platform.rs` implements this via the registered callback on
  Unix; **`#[cfg(not(unix))]` it is a no-op** — on Windows the
  equivalent is binding core sockets to the physical interface /
  relying on the endpoint bypass routes + kill-switch service permit
  (see service-design.md). This must be verified, not assumed:
  a core socket that follows the `/1` tunnel routes will loop.
- There is also `core/fcae-ffi/` — a larger FFI/runtime layer
  (bridges for hev-socks5-tunnel, tun2socks, zeptun, psiphon;
  `runtime/src/windows_tun.rs`, `windows_dll.rs` already contain
  Windows TUN/Wintun code using `windows-sys`). It is evidence the
  upstream family targets Windows, and a possible source of patterns,
  but it is a big surface with its own build tools
  (`core/fcae-ffi/buildtools`, downloads wintun 0.14.1) and was not
  adopted wholesale in phase 2.

## Decision: sidecar process first, library later if earned

**Run aether as a sidecar executable supervised by the service**
(`aether.exe` next to `minab-fum-service.exe`), configured via
`AETHER_*` environment + CLI args, logs captured from stdout/stderr,
health via its SOCKS listener + stats/log lines, killed on
disconnect. Reasons:

1. **Crash isolation**: a panic/abort in BoringSSL/quiche/Tor code
   must not take down the privileged service that owns routes, DNS
   and the kill switch. The service survives, holds the kill switch,
   and reports `Failed` honestly.
2. **Build isolation**: quiche path deps, BoringSSL C build, and the
   `rust-version = 1.98` floor stay in the sidecar's build; the
   Tauri app + service workspace keeps building fast on stable.
   CI can build the sidecar in a separate job with its toolchain
   (MSVC, CMake, NASM) and cache it.
3. **Config surface already exists**: env + CLI is exactly how
   Android and the aether CLI drive it; `CoreConfig::to_aether_env`
   in `crates/core` already projects our settings onto it.
4. **Licence hygiene**: aether is AGPL-3.0-only, same as this
   project, so linking would be permissible — but process separation
   keeps the boundary obvious while other engines (Psiphon Go core,
   Foxy, SHARD/xray, Lantern) are also sidecars on Android.

Costs, accepted: process supervision code (spawn, env scrubbing,
job-object so the sidecar dies with the service, restart policy),
log parsing for state (mitigated: never trust log lines alone —
`Connected` requires SOCKS-path traffic evidence, e.g. an exit-IP
fetch through the tunnel + byte counters, per Android's
fake-connected lessons), and no in-process TUN fd passing (not
needed: SOCKS seam).

Revisit library integration (`ffi.rs` C ABI or direct Rust dep) only
if sidecar overhead measurably hurts (startup latency, stats
fidelity) — the `Transport` trait in `crates/core` hides the choice
from the service either way.

## Integration plan

1. **Vendor**: copy `core/aether` + `core/quiche` into this repo
   (e.g. `vendor/aether`, `vendor/quiche`) at a pinned upstream
   commit, preserving licences/notices; record provenance in
   `vendor/README`. Keep our patches minimal and listed. (Alternative:
   git submodule — rejected for now: release builds must be
   reproducible from one checkout, and the quiche path dep makes
   partial checkouts fragile.)
2. **Windows build job**: `cargo build --release -p aether` for
   `x86_64-pc-windows-msvc`, first without the `tor` feature.
   Expect work in: BoringSSL build (CMake/NASM on the runner),
   `platform.rs` non-Unix paths, `sysprofile.rs` (fd limits etc.),
   signal handling in tokio setup, path handling for `aether.toml`.
   Verify the CLI runs: `--help`, then a MASQUE-H2 connect in SOCKS
   mode on a test machine, exit IP checked through the listener.
3. **Sidecar transport** in the service implementing
   `minab_fum_core::Transport`: spawn with scrubbed environment
   (only `AETHER_*` keys from `to_aether_env` + `SystemRoot` etc.),
   identity path under `%ProgramData%\MinabFum\identity\`
   (SYSTEM/Admin ACL), stdout/stderr → service log ring, Windows job
   object with kill-on-close, graceful stop then terminate.
   `poll_status` combines process state, SOCKS reachability, exit
   info and byte counters; `Connected` only after traffic evidence.
4. **Packet path**: Wintun session ↔ tun2socks-style pump to
   `127.0.0.1:1819` (TCP+UDP associate), or adopt an existing bridge
   (upstream FCAE hev/zeptun bridges are candidates to evaluate, not
   assume). Route/DNS transaction + kill switch from
   service-design.md wrap the session.
5. **Method rollout**: WireGuard + MASQUE(H2) + WoW first (aether
   native), then chains (Psiphon/Tor over WARP via
   `CHAIN_SOCKS_PORT`), then Psiphon/Tor/Foxy/SHARD engines, Lantern
   last (no upstream engine exists yet — PARITY.md §2.8).

## Entry points to wire

- **Identity**: `AETHER_CONFIG` → `aether.toml` (`src/config.rs`
  load/save, `src/account.rs` provisioning). Fresh-install
  registration may need the upstream-SOCKS path
  (`AETHER_UPSTREAM`, Android `socksProxyForCore`) when
  `api.cloudflareclient.com` is blocked. Identity Vault UI maps to
  file export/import with the service as custodian; the file never
  crosses IPC in cleartext to the unelevated app without an explicit
  export action.
- **Scan**: `AETHER_SCAN` (turbo/balanced/thorough/verified/
  ironclad), `AETHER_IP` (v4/v6/both; MASQUE forced v4),
  `AETHER_SCAN_CIDRS_V4/V6`, `AETHER_WG_PORTS`, `AETHER_PTECH_SCAN`
  for the Warp Setting scanner modes; pinned endpoints via
  `AETHER_PEER`/`AETHER_WG_PEER`, inner peers via
  `AETHER_WIW_INNER_PEER`/`AETHER_MIM_INNER_PEER`. Scanner UI
  (progress, candidate list) needs a stats/progress channel — check
  `src/stats.rs` + `AETHER_STATS` output format before designing it.
- **MTU**: `AETHER_MASQUE_MTU`, `AETHER_WG_MTU` (engine clamps
  576..=1500 in `src/lib.rs`; our settings allow 68..=1500 per
  Android — values below 576 will be clamped by the engine, which
  the MTU screen should reflect). Per-method defaults already in
  `Protocol::default_mtu`.
- **Obfuscation**: `AETHER_NOIZE` (not for MASQUE-H2),
  `AETHER_TLS_GROUPS`/`AETHER_TLS_CIPHERS`,
  `AETHER_MASQUE_H2_FRAGMENT`, `AETHER_WG_NO_DATA_CHECK` (only when
  the user disables the data check — default keeps it on).
- **DNS/routes**: `AETHER_DNS`, `AETHER_ROUTE_BLOCK`,
  `AETHER_ROUTE_DIRECT` for smart-split; system DNS enforcement is
  the service's job (routes.rs), not the core's.
- **Stats/logs**: `AETHER_STATS=1`, `AETHER_LOG_LEVEL`,
  `AETHER_PERF_PROFILE`; sidecar stdout is the log channel, parsed
  conservatively (display + state hints, never sole proof of
  connection).

## Open questions / risks

- BoringSSL/quiche Windows-MSVC build: unverified. Fallback if it
  blocks: build the sidecar with the GNU toolchain, or evaluate
  MASQUE-H2-only build without quiche (H2 path may not need QUIC —
  check feature structure in `src/masque_h2.rs` vs `src/quic.rs`).
- `rust-version = 1.98` vs the toolchain available in CI at build
  time; pin explicitly in the sidecar job.
- Socket egress binding on Windows (loop prevention) — design with
  bypass routes + WFP service permit, verify with packet capture on
  a real machine before claiming leak safety.
- Tor feature size/build time; Psiphon/Foxy/SHARD/Lantern engines
  are separate integrations, each with its own licence check.
- Upstream moves fast (aether 2.3.0, Android settings churn):
  re-syncing the vendor tree needs a documented, repeatable process
  and a settings-inventory diff each time.
