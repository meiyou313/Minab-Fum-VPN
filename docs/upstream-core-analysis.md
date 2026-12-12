# Upstream core analysis (MSN-GUARD `core/`)

Phase 2 research, worker C. All paths below are relative to the upstream clone
root (`hidden_files/upstream/`) unless stated otherwise. Claims are cited to
the file they were read from; anything not directly read is marked
**UNVERIFIED**. No upstream code was built or run for this analysis, so every
build/runtime statement is source- or CI-config-derived, not observed.

## 1. Layout of `core/`

`core/` contains three Rust components plus docs/scripts:

| Path | What it is |
|---|---|
| `core/aether/` | The Aether engine crate (binary + library), v2.3.0 |
| `core/quiche/` | Vendored Cloudflare quiche workspace (QUIC/HTTP-3), quiche crate v0.29.3 |
| `core/fcae-ffi/` | FCAE FFI workspace: C ABI + runtime + backend/TUN bridges wrapping aether |
| `core/Docs/`, `core/README.md`, `core/README.fa.md` | User docs (EN/FA) |
| `core/aether.sh`, `core/build-android.sh`, `core/build-android.ps1` | Termux installer / Android build scripts (not read in depth) |
| `core/LICENSE`, `core/TRADEMARK.md` | AGPL-3.0 text + trademark policy (see §10) |
| `core/.github/workflows/release.yml` | Release CI for the standalone aether repo (see §9) |

Note the nesting: upstream `core/README.md` describes a standalone repo layout
(`aether/` and `quiche/` as siblings at repo root). In MSN-GUARD that whole
repo is vendored under `core/`, so `core/aether/` + `core/quiche/` are the
siblings. Path dependencies assume exactly this sibling layout (see §2).

## 2. The `aether` crate

Source: `core/aether/Cargo.toml`, `core/aether/src/lib.rs`,
`core/aether/src/main.rs`.

- Package `aether` v2.3.0, edition 2021, `rust-version = "1.98"`,
  `license = "AGPL-3.0-only"`, authors CluvexStudio, repository
  `github.com/CluvexStudio/aether` (`core/aether/Cargo.toml`).
- **Both binary and library**: `[[bin]] name = "aether"` (`src/main.rs`, a
  9-line tokio main calling `aether::run()`) and `[lib]` with
  `crate-type = ["lib", "staticlib", "cdylib"]`. So one build produces
  `aether(.exe)`, an rlib for Rust consumers, and `libaether.a`/`.so`/`.dll`
  style artifacts for C consumers. `core/Docs/DOCS.en.md` ("Using Aether as a
  library") confirms this intent.
- Release profile: opt-level 3, fat LTO, codegen-units 1, `panic = "unwind"`,
  stripped. Unwind matters for the FFI panic guard (§5).
- Only one cargo feature: `tor` (default **off**), pulling optional
  `arti-client`, `tor-chanmgr`, `tor-rtcompat`, `tokio-util`, `liblzma`
  (static), `tracing-subscriber`. Default build has no Tor.
- Modules (`core/aether/src/lib.rs`): `account`, `api`, `bridges`, `cli`,
  `config`, `consts`, `dns`, `egress`, `error`, `exitloc`, `ffi`, `fragment`,
  `https`, `lastconn`, `masque`, `masque_h2`, `netstack`, `noize`,
  `aethernoize`, `platform`, `prober`, `psiphon`, `quic`, `routing`, `sniff`,
  `socks`, `stats`, `sysprofile`, `tls`, `tor`, `tunnelping`, `upstream`,
  `wg_prober`, `wireguard`, `zerotrust`. `lib.rs` itself is the orchestrator
  (`run()` / `run_with(args)`), including protocol dispatch, reconnect loops,
  gool/mim handling and identity load-or-provision.

### Dependencies (`core/aether/Cargo.toml`)

Path dependencies (the vendoring constraint):

- `quiche = { path = "../quiche/quiche", default-features = false, features = ["boringssl-boring-crate", "qlog"] }`
- `octets = { path = "../quiche/octets" }`

Crates.io dependencies of note: `boring 5.2` + `tokio-boring 5.2` +
`foreign-types-shared` (BoringSSL bindings — the native-build risk, §11),
`tokio 1.52`, `reqwest 0.12` (rustls, socks, http2), `serde`/`serde_json`/
`toml 1`, `smoltcp 0.14` (user-space TCP/IP stack for the SOCKS data plane),
`boringtun 0.7` (WireGuard Noise implementation), `x25519-dalek`, `ring`,
`h2`, `socket2`, `parking_lot`, `rand 0.10`, `chrono`, `regex`, `ipnet`,
`env_logger`, `anyhow`/`thiserror`, `futures`, `base64`, `hex`, `libc`.

There is **no workspace** at `core/` level joining aether+quiche+fcae-ffi;
each is its own workspace/crate and they reference each other by relative
path. Copying `core/aether` alone will not build — `core/quiche` must come
with it at the same relative position.

## 3. quiche (vendored)

Source: `core/quiche/Cargo.toml`, `core/quiche/quiche/Cargo.toml`,
`core/quiche/COPYING`.

- Full upstream quiche workspace (members: `apps`, `buffer-pool`,
  `datagram-socket`, `h3i`, `netlog`, `octets`, `qlog`, `qlog-dancer`,
  `quiche`, `task-killswitch`, `tokio-quiche`), workspace license
  `BSD-2-Clause`, repository `github.com/cloudflare/quiche`. Whether this copy
  carries local patches vs upstream quiche 0.29.3 is **UNVERIFIED** (no diff
  was performed).
- The `quiche` crate: v0.29.3, `rust-version = "1.88"`,
  `crate-type = ["lib", "staticlib", "cdylib"]`, build script at
  `src/build.rs`. Default feature `boringssl-boring-crate` (BoringSSL via the
  `boring`/`boring-sys` crates; no in-tree BoringSSL submodule). Optional
  features: `ffi`, `qlog`, `gcongestion`, `custom-client-dcid`, `internal`.
  Aether enables only `boringssl-boring-crate` + `qlog`.
- Windows: `[target."cfg(windows)".dependencies] windows-sys 0.59`
  (WinSock + Cryptography) in `core/quiche/quiche/Cargo.toml` — quiche itself
  is Windows-aware.
- `core/quiche/COPYING` is the BSD-2-Clause text, Copyright Cloudflare, Inc.

## 4. `fcae-ffi` workspace

Source: `core/fcae-ffi/Cargo.toml`, `core/fcae-ffi/ffi/Cargo.toml`,
`core/fcae-ffi/bridges/aether/Cargo.toml`, `core/fcae-ffi/include/fcae.h`.

- Isolated workspace, version 2.0.0, `rust-version = "1.91"`,
  workspace license `GPL-3.0`. Members: `abi`, `runtime`, `sponsor`, `ffi`,
  `buildtools`, and bridges `bridges/tun2socks`, `bridges/aether`,
  `bridges/psiphon`, `bridges/zeptun`, `bridges/hev-socks5-tunnel`.
- Workspace dependency `aether-engine = { package = "aether", path = "../aether" }`
  — i.e. fcae-ffi consumes aether as a **library crate**. (Stale comments in
  `core/fcae-ffi/Cargo.toml` mention `core/aether/aether/Cargo.toml` and
  `exclude = ["../aether/aether"]`; the actual manifest is at
  `core/aether/Cargo.toml` and the `../aether` path dep is the live one.
  Treat the comments as leftovers from a previous layout.)
- `ffi` crate (`fcae-ffi`): `crate-type = ["staticlib"]` only — "the only
  crate that exports symbols"; the Android app links `libfcae_ffi.a` via
  CMake. Features: `default = ["tun"]`, `aether`, `psiphon`, `psiphon-live`
  (desktop only; explicitly not for Android), `tun` (tun2socks bridge),
  `zeptun` and `hev` (opt-in, need prebuilt `libzeptun.a` /
  `libhev-socks5-tunnel.a`), `tor` (off by default; comment notes it needs a
  C cross-toolchain on Android and Windows-cross runners).
- Public C ABI in `core/fcae-ffi/include/fcae.h` (generated from
  `abi/src/lib.rs` via cbindgen), `FCAE_ABI_VERSION 19`. Shape:
  `fcae_init` → `fcae_config_default` → set `FcaeConfig` (mode proxy/TUN,
  socks port, protocol, scan mode, TUN engine tun2socks/zeptun/hev, tor,
  …) → `fcae_start` / `fcae_stop` / `fcae_shutdown`, plus
  `fcae_get_telemetry`, `fcae_last_error`, backend/TUN-engine capability
  enumeration. This is a much richer, typed host API than aether's own FFI.
- The aether bridge (`core/fcae-ffi/bridges/aether/src/lib.rs`) is the
  reference for embedding: it applies config as `AETHER_*` environment
  variables (`env_compat::apply`), starts the engine via its job FFI
  (`aether_core_start("[]")`), then **polls the SOCKS listener with a real
  SOCKS greeting** to decide readiness, tracks live jobs so cancelled starts
  cannot leak listeners, reads carrier endpoints from the `lastconn` file to
  install TUN bypass routes, and takes stats from
  `aether_engine::stats::snapshot()` directly (Rust-level, not FFI).
  Its comments also document a key embedding hazard: the engine's tokio
  runtime is process-global and never shut down, so a merely-cancelled job
  keeps its listeners bound until it actually finishes.

Whether the shipped Android app actually links fcae-ffi or only the raw
aether FFI is **UNVERIFIED** from the files read; the JNI bridge (§6) uses
the raw aether FFI, while fcae-ffi exists as the cross-platform layer
(presumably for desktop/other front ends — **UNVERIFIED**).

## 5. Library / FFI surface of aether itself

Three levels, all in `core/aether/src/`:

1. **Rust API** — `api.rs`: typed, cancellable async functions:
   `open_identity` / `provision_identity` / `load_identity` / `save_identity`,
   `scan` (returns `Endpoint { ip, port, rtt_ms }`), `verify_endpoint`,
   `connect` (runs tunnel + SOCKS), Zero Trust team sign-in helpers,
   `Transport::{Masque, WireGuard}`, `ScanRequest`, `TunnelSpec`
   (default socks `127.0.0.1:1819`, keepalive 5 s, verify timeout 10 s),
   `Cancel` token. Note `api::connect` still pokes process environment
   (`AETHER_HTTP_PROXY`) — the API is not fully env-free.
2. **C FFI** — `ffi.rs`: `#[no_mangle] extern "C"` functions returning
   heap JSON strings (freed with `aether_string_free`), panics caught at the
   boundary. Job-shaped: `aether_core_start(json_argv)` runs the whole
   `run_with` pipeline as a job; `aether_job_poll/cancel/free` manage it.
   Finer-grained jobs: `aether_identity_open`, `aether_scan_start`,
   `aether_verify_start`, `aether_tunnel_start`, team sign-in/code
   request/submit, `aether_stats_snapshot`, `aether_version`, plus callbacks
   `aether_set_log_sink` and `aether_set_socket_protector` (Android
   `VpnService.protect`). A process-global multi-thread tokio runtime and
   global job/identity/session registries back this.
3. **Whole-program** — `lib.rs::run()` / `run_with(args)`: CLI parsing, then
   everything (identity, scan, tunnel, SOCKS, reconnect). This is what both
   the binary and `aether_core_start` execute.

Configuration is **environment-variable-centric** at every level: CLI flags
are literally translated into `AETHER_*` env vars (`cli.rs::parse_args` calls
`set("AETHER_…", value)`), and `lib.rs` reads env throughout. Embedding
therefore means owning the process environment — fine in a dedicated service
process, awkward inside a GUI process that also does other things.

## 6. Android integration: JNI bridge and TUN mode

Source: `app/src/main/cpp/aether_jni.cpp` (plus `app/src/main/cpp/CMakeLists.txt`,
not read in detail), `core/aether/src/platform.rs`, `core/aether/src/socks.rs`.

- The JNI bridge (`Java_com_msnguard_vpn_NativeCore_*`) is thin and
  job-shaped: Kotlin sets `AETHER_*` env vars (`nativeSetEnv`/`nativeUnsetEnv`
  → `setenv`/`unsetenv`), then `nativeStart` calls
  `aether_core_start("[]")`, stores the job id, and returns immediately;
  `nativeStop` cancels + polls until done + frees; `nativeIsRunning`,
  `nativeLastError` (with an error cache surviving job reaping),
  `nativeStatsSnapshot`, `nativeVersion` wrap the corresponding FFI calls.
  `nativePrepare`, email-code and last-log entry points are no-op stubs kept
  for call-site compatibility.
- Callbacks: `nativeSetLogSink` routes engine log lines to the service's
  `onEngineLog(String)`; `nativeSetSocketProtector` routes each engine
  socket fd through `protectSocketInt(fd)` → `VpnService.protect(fd)` so the
  engine's own dials bypass the VPN interface it serves. On non-Unix,
  `platform::protect_socket` is a no-op (`core/aether/src/platform.rs`) —
  Windows needs route-based bypass instead (§11).
- **The core owns no TUN.** Explicit comment in `aether_jni.cpp`: "2.3.0 owns
  no TUN: it publishes a SOCKS5 listener (127.0.0.1:1819 by default,
  AETHER_SOCKS to move it) and the host's TunEngine (tun2socks/Hev/Zeptun)
  bridges the Android VPN interface to it". The `tun_fd` argument is unused.
  Vendored TUN engines live in `app/src/main/cpp/badvpn/` (tun2socks),
  `app/src/main/cpp/hev/` (hev-socks5-tunnel), `app/src/main/cpp/zeptun.h`,
  with Java sides under `app/src/main/java/` (`hev/htproxy`, `dev/zeptun`).
  `core/Docs/DOCS.en.md` says the same for the library: "The data path is
  channel based and contains no tun device code".
- SOCKS UDP ASSOCIATE has an Android-specific accommodation:
  `AETHER_LOCAL_UDP_ASSOCIATE=1` relaxes UDP source checking for loopback
  TUN bridges (Hev/Zeptun issue ASSOCIATE from a separate loopback socket)
  (`core/aether/src/socks.rs::handle_udp_associate`).

**Consequence for Windows:** the architecture is already "engine → local
SOCKS5 → host TUN bridge". Minab Fum's Wintun + tun2socks service slots into
exactly the host-bridge role; no TUN code needs to be added to the core.

## 7. SOCKS5 server mode

Source: `core/aether/src/lib.rs` (`run_with`), `core/aether/src/socks.rs`,
`core/aether/src/cli.rs` (usage text).

- Default listen `127.0.0.1:1819`, override `--bind <addr>` /
  `AETHER_SOCKS`. Optional HTTP CONNECT proxy `--http-proxy` /
  `AETHER_HTTP_PROXY` (off by default; example `127.0.0.1:1820`). Both
  listeners are bind-tested up front in `run_with` before scanning, so a port
  conflict fails fast.
- **No authentication.** The handshake always selects method `0x00`
  (no-auth) regardless of offered methods (`socks.rs::handshake`); usage
  text and README warn explicitly. Non-loopback binds log a warning
  (`warn_if_world_reachable`). For Minab Fum: bind loopback only, pick a
  non-default port to avoid clashing with a user's own aether/MSN-GUARD, and
  treat the port as a local trust boundary (any local process can use the
  tunnel — same as Android loopback model).
- Commands: CONNECT and UDP ASSOCIATE (BIND unsupported). Address types:
  IPv4, IPv6, domain (resolved inside the tunnel via its own DNS-over-UDP
  resolver, default `1.1.1.1,1.0.0.1`, `--dns`/`AETHER_DNS`). Routing rules
  (block/direct/proxy, §8) apply to both TCP and UDP; SNI sniffing
  (`AETHER_ROUTE_SNIFF`, on by default) lets domain rules match IP-addressed
  connections from a TUN front end.
- Client cap `AETHER_MAX_CLIENTS` (default by resource tier 512–8192).
- Readiness signal for a host: there is no IPC; hosts poll the SOCKS port
  with a greeting (fcae bridge does this) or watch log lines
  (`[+] socks5 server listening on …`). Note the listener only serves once
  the tunnel + netstack are up; bind-test listeners are dropped before
  scanning, so "port accepts" ≈ "tunnel ready" in practice (**UNVERIFIED**
  timing details per protocol path).

## 8. CLI flags / environment

Source: `core/aether/src/cli.rs` (the `USAGE` text is the authoritative
reference; every flag maps to an `AETHER_*` variable, flag beats variable).

Key groups (flag → env):

- Connection: `--bind`→`AETHER_SOCKS`, `--http-proxy`→`AETHER_HTTP_PROXY`,
  `--upstream`→`AETHER_UPSTREAM` (dial out via existing socks5/http proxy),
  `--mark`→`AETHER_MARK` (SO_MARK, Linux/Android only), `--exit-loc`,
  `--stats`/`--stats-secs`, `--quick-reconnect`/`--no-quick-reconnect`,
  `-4`/`-6`/`--dual`/`--ip`→`AETHER_IP`, `--peer`→`AETHER_PEER`,
  `--wg-peer`→`AETHER_WG_PEER`.
- Protocol: `--masque` (default), `--wg`, `--gool`/`--wiw` (see §9 naming),
  `--gool-classic`, `--mim`/`--masque-in-masque`, `--protocol`,
  `--wiw-outer/inner/peers/scan`, `--mim-outer/inner/peers/scan`,
  `--gool-peer`, `--api-fragment`.
- Scan: `--scan turbo|balanced|thorough|verified|ironclad`→`AETHER_SCAN`
  (plus one-flag aliases; `--stealth` = verified).
- Obfuscation: `--noize off|light|firewall|balanced|gfw|aggressive`
  (default firewall for MASQUE, balanced for WG/gool).
- MASQUE transport: `--h2`/`--h3`, `--no-quic-v2`, `--h2-peer`,
  `--no-data-check`, `--validate-secs`, `--startup-secs`, `--reconnect-secs`,
  `--dns`, `--fragment`/`--no-fragment` + size/delay, `--masque-sni`,
  `--ech`, `--ech-dns`, `--ech-domain`, TLS fingerprint knobs
  (`--tls-ciphers`, `--tls-groups`, `--disable-grease`).
- WireGuard: `--keepalive` (default 5), `--no-profile-retry`.
- Tor (needs `tor` feature) and Psiphon (external `psiphon-tunnel-core`
  binary) chain/reverse/only modes with their own bind ports
  (defaults 1820/1821).
- Zero Trust: `--team`, `--access-id/-secret/-email/-token`, `--gateway`.
- Routing: `--route-block`, `--route-direct`, `--routes <file>`.
- Config/identity: `--config`→`AETHER_CONFIG` (default `aether.toml`),
  `--wg-config`, `--masque-config`, `--register masque|wg|gool|mim|all`
  (register identities and exit, no scan/tunnel), `--enroll-address`.
- Misc: `--perf`, `--log-level`/`--verbose` (`RUST_LOG` overrides),
  `-v/--version`, `-h/--help`.
- Env-only knobs include `AETHER_MASQUE_MTU`, `AETHER_WG_MTU` (§9),
  `AETHER_MAX_CLIENTS`, `AETHER_LOCAL_UDP_ASSOCIATE`,
  `AETHER_REPROVISION`, timeouts/cooldowns, `AETHER_ROUTE_SNIFF(_MS)`.

**Interactive prompts:** with no flags/env for protocol, scan mode, IP
version (and quick-reconnect, Zero Trust enrolment), the binary asks on
stdin (`lib.rs::select_protocol` etc., `cli.rs` usage). A service/sidecar
host **must** set protocol + scan + ip + quick-reconnect explicitly (or
close stdin and hope defaults hold — do not rely on that; **UNVERIFIED**
EOF behaviour per prompt).

## 9. Protocols, scanning, MTU

### Protocol modules

- **MASQUE (default)** — CONNECT-IP (`cf-connect-ip`) over HTTP/3/QUIC or
  HTTP/2/TCP. Capsule/datagram codec in `core/aether/src/masque.rs`; QUIC
  transport in `core/aether/src/quic.rs` (quiche h3, datagram size clamp
  1200–1350); HTTP/2 carrier in `core/aether/src/masque_h2.rs` (BoringSSL
  TLS, ClientHello fragmentation via `fragment.rs`, enlarged h2 windows).
  Constants (SNI, authority, ALPN `h3`, SPKI pins) in `consts.rs`.
- **WireGuard** — `core/aether/src/wireguard.rs` on `boringtun::noise::Tunn`,
  with WARP client-id injection into reserved header bytes and
  `aethernoize.rs` obfuscation. Ports from `wireguard::WG_PORTS`
  (2408 + fallbacks; exact list **UNVERIFIED** — not read).
- **Gool / WARP-in-WARP ("WoW")** — `--gool`: by default a WireGuard tunnel
  carried inside a MASQUE tunnel (own inner identity registered from inside
  WARP); `--gool-classic` is WG-in-WG with two scanned endpoints.
  Orchestration in `lib.rs` (`run_gool`, `run_masque(..., gool_inner)`).
- **MASQUE-in-MASQUE** — `--mim`, two MASQUE hops (`lib.rs::run_mim`).
- Data plane for all: smoltcp user-space stack (`netstack.rs`) presenting
  TCP/UDP sockets to the SOCKS server; packets move over channels to the
  tunnel transports. DNS, routing, exit-location checks, stats in
  `dns.rs`, `routing.rs`, `exitloc.rs`, `stats.rs`.

### Endpoint scanning

- MASQUE: `core/aether/src/prober.rs` — candidate CIDR/gateway lists
  (e.g. `162.159.196.0/24` …, `188.114.96.0/24` …), scan modes
  turbo/balanced/thorough/verified/ironclad, deep CONNECT-IP + data-plane
  verification before a gateway is trusted (`hunt_best_gateway`).
- WireGuard: `core/aether/src/wg_prober.rs` — handshake + data-plane
  verification (`hunt_wg_endpoints`), same mode names with per-mode
  concurrency/timeout/deadline strategies (e.g. balanced: concurrency 8,
  7 s/probe, 80 s budget, target 5 successes).
- Orchestration/caching in `lib.rs`: forced peer skips scan; `lastconn`
  sibling file caches last working gateway(s) for quick-reconnect; failed
  endpoints cool down (`AETHER_WG_ENDPOINT_COOLDOWN_SECS`, default 300);
  gool/mim scan for two distinct edges. `api.rs::scan` exposes the same
  hunters to library hosts.

### MTU

- Tunnel MTU defaults: 1280 (MASQUE/H3 and WG), 1500 for MASQUE/H2,
  inner 1200 (`lib.rs`: `TUNNEL_MTU`, `H2_TUNNEL_MTU`, `INNER_MTU`).
  Overrides `AETHER_MASQUE_MTU` / `AETHER_WG_MTU`, clamped 576–1500; the
  comment in `lib.rs` says these exist so the Android app's "MTU screen"
  rows reach the netstack — i.e. **MTU probing/selection UI lives in the
  Android app, the core only consumes the chosen value**. The app-side
  probing implementation was not located in this pass (**UNVERIFIED** where
  in `app/src/main/java` it sits).
- QUIC path-MTU discovery exists inside quiche (`core/quiche/quiche/src/pmtud.rs`
  per that crate's AGENTS.md listing; contents not read).
- For Windows/Wintun: set the TUN adapter MTU ≤ the tunnel MTU in use
  (1280 safe default) or pass matching `AETHER_*_MTU`; mismatch shows up as
  fragmentation/blackholes, not errors. Exact interaction with the chosen
  tun2socks engine is **UNVERIFIED** until phase 3 testing.

## 10. Identity registration and storage

Source: `core/aether/src/account.rs`, `core/aether/src/config.rs`,
`core/aether/src/consts.rs`, `core/aether/src/lib.rs`.

- Registration against the Cloudflare WARP API
  (`https://api.cloudflareclient.com`, API version `v0a4471`, UA
  "WARP for Android", client version `a-6.35-4471` — `consts.rs`):
  generates an X25519 keypair, POSTs `/{version}/reg` with model/locale
  (defaults `PC` / `en_US`), receives device id, access token, interface
  IPv4/IPv6, peer public key, client_id. MASQUE additionally enrols an
  EC P-256 key/cert (`ensure_masque_enrolled`, self-signed cert generated
  via BoringSSL in `account.rs`). Zero Trust team enrolment in
  `zerotrust.rs`. API calls go through the core's own BoringSSL HTTPS stack
  (`https.rs`) with retries/backoff and optional ECH; `--enroll-address`
  can redirect the connection while keeping SNI/Host.
- Storage format: **TOML** (`config.rs::PersistedIdentity`): `device_id`,
  `access_token`, `cert_pem`, `key_pem`, `cert_issued_at`, `ipv4`, `ipv6`,
  `wg_private_key` / `wg_peer_public_key` / `client_id` (base64),
  `organization`, `gateway_proxy`, `assigned_endpoint`. Plaintext secrets.
- Locations: base path `--config`/`AETHER_CONFIG`, default `aether.toml`
  in the working directory. Derived siblings: WG = base itself,
  MASQUE = `<stem>-masque.toml`, team = `<stem>-team-<team>.toml`,
  gool/mim inner = `-secondary` / `-gool`, last-connection cache =
  `-lastconn.toml` (`lib.rs::derive_sibling_path`, `api.rs::identity_path`).
- Writes are atomic (temp file + rename, fsync) and `0600` on Unix;
  **on Windows there is no ACL tightening in `config.rs`** (`#[cfg(unix)]`
  only) — Minab Fum must place identity files in a directory with
  restrictive ACLs (e.g. `%ProgramData%\MinabFum` with service-only ACL, or
  per-user `%LOCALAPPDATA%`) and never in the install dir. Corrupt files are
  quarantined to `<name>.corrupt` and registration restarts (rate-limit
  risk if this loops; README warns Cloudflare rate-limits fresh-device
  registration per address).
- `--register <which>` pre-registers identities and exits — useful for a
  first-run provisioning step separate from connect.

## 11. Windows support evidence

- `core/.github/workflows/release.yml`: desktop matrix builds
  `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc` on
  `windows-latest`, installing Go 1.22, CMake+Ninja, and NASM (Windows
  only) before `cargo build --release --target …`, packaging `aether.exe`
  into `aether-windows-x86_64.zip` / `aether-windows-arm64.zip`. (The
  release-notes body in that file is stale — it still says v1.0.1 — but the
  build matrix is the evidence that matters.)
- `core/aether/run-aether.bat`: double-click launcher shipped in the Windows
  zip; runs `aether.exe %*` and pauses so errors stay readable.
- `core/README.md`: lists Windows among supported platforms and prebuilt
  downloads; build requirements are Rust + C/C++ compiler + CMake, with
  quiche placed alongside aether.
- Code-level: `socks.rs::bind_hint` has a Windows-specific message about
  Hyper-V/WSL excluded port ranges; keepalive code has `cfg(windows)`
  branches; `platform::protect_socket` is a no-op off Unix; quiche depends
  on `windows-sys` under `cfg(windows)`.
- **Not evidenced:** any Windows service integration, Wintun/TUN code,
  installer, code signing, or a Windows build of fcae-ffi in the files read.
  The core is a console SOCKS5 program on Windows today; everything
  VPN-shaped around it is Minab Fum's job. Whether the current tree
  actually compiles for MSVC today is **UNVERIFIED** (not built here);
  CI config says it is expected to.

## 12. Licensing

- `core/LICENSE` is the full **AGPL-3.0** text; `core/aether/Cargo.toml`
  declares `AGPL-3.0-only`. The repo-root `LICENSE` (MSN-GUARD) is the same
  size and presumably the same text (**UNVERIFIED** byte-identity).
- `core/TRADEMARK.md`: AGPL grants code rights but **not** the "Aether"
  name/logo/branding; derivatives must use a different name and branding
  without prior written permission. "Minab Fum VPN" complies on its face;
  avoid "Aether" in product UI/branding (internal technical references in
  docs/source comments are a different matter — **UNVERIFIED** legally,
  keep them factual and minimal in user-facing text).
- `core/fcae-ffi` declares `GPL-3.0` (workspace license) — if any fcae-ffi
  code is reused, that license applies to it in addition to aether's AGPL
  for the engine parts. quiche is BSD-2-Clause (`core/quiche/COPYING`);
  boringtun/smoltcp/etc. carry their own licenses (**UNVERIFIED** inventory).
- Practical consequence either way (sidecar or library): Minab Fum
  distributes AGPL code, so corresponding source for the distributed core
  (and modifications) must be offered/published, license texts shipped, and
  copyright notices preserved. Sidecar process separation does **not**
  remove AGPL obligations for the binary being shipped; it only keeps the
  boundary cleaner. This is not legal advice; coordinator should confirm
  the project's source-publication plan before release.

## 13. Recommendation: sidecar binary first

**Recommended: run `aether.exe` as a sidecar process owned by the Windows
service** (phase 3), keeping the library-crate route as a later option.

Why sidecar fits this codebase:

1. The engine's native shape is already "process that reads `AETHER_*` env,
   publishes loopback SOCKS5, logs lines" — Android hosts it in-process only
   because Android forbids the alternative, and even there the host
   configures it purely through env vars + job start/stop
   (`app/src/main/cpp/aether_jni.cpp`). A Windows service can do the same
   with a child process and gain crash isolation for free.
2. It keeps BoringSSL/quiche native build complexity in one small binary
   built exactly like upstream CI does (MSVC + Go + CMake/Ninja + NASM),
   instead of linking it into the Tauri app and/or service where every
   rebuild pays that cost and linker/runtime conflicts can spread.
3. Process-global state (env config, never-shutdown tokio runtime, global
   job registry — `ffi.rs`, fcae bridge comments) is contained: restart =
   kill + respawn, which also reliably releases the SOCKS port. In-process,
   a wedged engine wedges the service.
4. AGPL/trademark boundary is clearest: ship the binary + its source +
   license, brand everything else Minab Fum.
5. Upstream updates become "rebuild/replace one exe", testable standalone
   (`aether.exe --help`, SOCKS curl check from README).

Costs to engineer around (all known quantities):

- No structured IPC: readiness = SOCKS greeting probe (copy the fcae
  bridge approach); state/errors = parse log lines (`[+]`/`[-]`/`[*]`
  prefixes, `socks5 server listening`, identity-ready line) + process exit
  code; stats = `--stats --stats-secs N` log lines or measure at the TUN
  bridge instead. **UNVERIFIED** exact stats log format (not read).
- Must pass a fully non-interactive configuration (protocol, scan, ip,
  quick-reconnect, config path, bind) so no stdin prompt can block.
- Port management: choose a fixed loopback port unlikely to collide
  (not 1819 if MSN-GUARD/aether may coexist — coordinator decision),
  handle "still bound by previous instance" on restart, kill orphans on
  service stop (job object / process group).
- Env hygiene: build the child's environment explicitly; don't inherit
  stray `AETHER_*` from the service environment.
- Identity files: point `AETHER_CONFIG` into an ACL-restricted data dir
  (§10); back up/preserve across upgrades to avoid re-registration
  rate limits.

When to reconsider library integration: if log-parsing proves too fragile
for required UI state (scan progress, endpoint, exit location), the typed
Rust API in `api.rs` (scan/verify/connect/stats/log sink) inside the
**service** process (not the Tauri UI process) is the upgrade path — the
fcae-ffi bridge is a worked example of wrapping it, though reusing fcae-ffi
itself brings GPL-3.0 code and a large surface (Psiphon/Tor/TUN bridges)
Minab Fum may not want. Decide after the sidecar spike shows what state
the UI actually needs.

### Concrete phase 3 steps (in order)

1. **Build spike (first thing):** CI job on `windows-latest` mirroring
   `core/.github/workflows/release.yml` desktop leg: checkout core with
   `aether/`+`quiche/` siblings, Rust stable (≥1.98 per manifest — confirm
   availability), Go, CMake+Ninja, NASM; `cargo build --release --target
   x86_64-pc-windows-msvc` in `aether/`. Success = `aether.exe --version`
   and `--help` run. This de-risks BoringSSL/MSVC before any integration
   code. **UNVERIFIED** until run.
2. **Manual smoke:** run the exe with explicit env
   (`AETHER_PROTOCOL=masque AETHER_SCAN=balanced AETHER_IP=v4
   AETHER_QUICK_RECONNECT=0 AETHER_CONFIG=<data>\aether.toml
   AETHER_SOCKS=127.0.0.1:<port>`), verify SOCKS via
   `curl -x socks5h://127.0.0.1:<port> https://www.cloudflare.com/cdn-cgi/trace`
   shows `warp=on`; repeat for `--wg`. Record scan time, log lines,
   identity files created.
3. **Service supervisor:** spawn/kill/restart logic, stdout/stderr capture
   to service log, SOCKS-greeting readiness probe with timeout, orphan
   cleanup, explicit child environment, working directory = data dir.
4. **TUN bridge:** Wintun adapter + tun2socks engine pointed at the SOCKS
   port (with UDP ASSOCIATE; set `AETHER_LOCAL_UDP_ASSOCIATE=1` if the
   engine's UDP source behaviour needs it — test, don't assume), adapter
   MTU 1280 initially, bypass/host routes for the carrier endpoint(s)
   (forced peer or `lastconn` file, as fcae bridge does) and for the WARP
   API during registration; DNS handling so resolution goes through the
   tunnel.
5. **State mapping:** translate log lines + probe results + process state
   into the UI's connecting/connected/failed states; decide then whether
   stats come from `--stats` logs or TUN counters.
6. **Packaging/licensing:** ship `aether.exe` beside the service, include
   AGPL text + source offer for the core as built, no Aether branding in UI
   (TRADEMARK.md), sign binaries (SmartScreen), test install-over-previous
   and identity preservation.

### Risks

- **BoringSSL on MSVC** is the top build risk: `boring`/`boring-sys` builds
  BoringSSL with CMake + NASM + Go (per upstream CI). Version skew between
  the vendored quiche (boring 5.2) and aether's own `boring 5.2` must stay
  aligned; `rust-version = "1.98"` in aether vs `1.91` in fcae-ffi vs
  `1.88` in quiche means the toolchain floor is aether's.
- **Vendored-tree drift:** path deps pin the exact quiche copy; updating
  aether without its matching quiche (or vice versa) can break the build.
  Vendor `core/` as a unit and record the upstream commit.
- **Registration rate limits / identity loss** if config files aren't
  preserved (§10); also first-run registration needs direct API reachability
  or `--enroll-address`/upstream tricks on filtered networks.
- **No-auth SOCKS** on loopback is usable by any local process (§7);
  acceptable parity with Android, but document it; never bind non-loopback.
- **Prompt blocking** if any option is left unset (§8); **port collisions**
  incl. Windows excluded port ranges (`socks.rs` bind hint).
- **AGPL + trademark** obligations (§12) — process separation doesn't
  waive them.
- **UNVERIFIED items:** actual MSVC build success of this tree; quiche
  local patches; WG port list; stats log format; Android MTU-probing
  location; whether Android ships fcae-ffi; prompt EOF behaviour; SOCKS
  readiness timing per protocol.
