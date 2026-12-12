# Tor + Psiphon engines (phase 4a)

Status: transport code implemented in the service
(`crates/service/src/tor_transport.rs`, `psiphon_transport.rs`,
`chain.rs`) with pure config generation in `crates/core/src/tor.rs`
and `crates/core/src/psiphon.rs`. **Nothing has run on Windows yet**;
CI compilation is the first gate, runtime verification needs a real
machine. No public release until full parity + final audit.

## Tor

### Binary source (decision)

Official **Tor Expert Bundle** for Windows, pinned, fetched at CI
packaging — not committed to this repo, not built from source
(upstream Android cross-compiles; Windows has an official bundle).

- Pin: Tor Browser **16.0.4** (2026-12-08), tor **0.4.9.18**.
- URL pattern:
  `https://dist.torproject.org/torbrowser/16.0.4/tor-expert-bundle-windows-x86_64-16.0.4.tar.gz`
  (i686 variant exists; **no Windows ARM64 build**).
- Verification: detached OpenPGP signature `<file>.asc`, key
  *Tor Browser Developers*
  `EF6E286DDA85EA2A4BA7DE684E2C6E8793298290` (WKD:
  `gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org`).
  Verify the signature once at pin time, then pin the tarball
  SHA256 in `scripts/fetch_tor.py` (`PINNED_SHA256`, currently empty
  = fail-closed) and fail CI on mismatch.
- Extract layout to confirm on first fetch: `tor/tor.exe`,
  `tor/pluggable_transports/lyrebird.exe`, `data/geoip[6]`,
  per-component licences under `docs/`. Ship `tor.exe`,
  `lyrebird.exe`, geoip files and licence notices; drop
  `conjure-client.exe` (upstream does not use conjure; its licence
  was not verified).
- Bundle updates ride Tor Browser releases (frequent security
  bumps); schedule pin-bump checks.

Licences: tor **BSD-3-Clause**, lyrebird **BSD-3-Clause** (retain
notices; no Tor branding/endorsement). GeoIP data is
**CC BY-SA 4.0** (IPFire Location DB) — attribution/share-alike for
the data files. See `third_party/tor/LICENSE-notice.md`.

### Behaviour ported from Android

- Modes `auto/direct/obfs4/meek/snowflake/manual`; AUTO ladder
  Direct → Meek → obfs4 → Snowflake; chained (over WARP) Direct →
  Meek only (obfs4 failures unattributable; snowflake cannot ride
  SOCKS5). Pinned mode = one attempt.
- Ports 1821 (front, pending) / 1822 (tor SOCKS) / 1823 (DNSPort).
- torrc mirrors `TorManager.writeTorrc` (see `render_torrc`):
  ClientOnly, SocksPolicy loopback (+LAN ranges when sharing),
  NumEntryGuards 1, CircuitBuildTimeout 60/120, exit country
  all-or-none with GeoIP (`ExitNodes {cc}`, `StrictNodes 0`).
- Built-in bridges: 6× obfs4, 1× meek_lite (CDN77), 1× snowflake
  (Google-free STUN), copied from upstream `TorBridges.kt`.
- Manual bridges: max 8 lines, transports
  obfs4/meek_lite/webtunnel/snowflake + plain IP:port, validation
  and chain-blocker rules ported.
- lyrebird launched manually (managed PT env, CMETHOD parsing, 10 s
  handshake, exactly the rung's transports). Chained PT rungs get
  `TOR_PT_PROXY`; chained direct/plain rungs get torrc
  `Socks5Proxy`. Never both (tor refuses proxy + managed PT).
- Evidence: `Bootstrapped 100%` **and** a data-plane probe through
  SOCKS 1822 before `Connected`. Stall detector 90 s at same %;
  ceilings 150 s direct / 300 s bridge.

### Honest gaps

- SOCKS front on 1821 (UDP ASSOCIATE, udpgw, DNS interception) not
  implemented; UDP/QUIC through Tor is not claimed. DNSPort 1823 is
  configured for the TUN bridge phase.
- Remembered AUTO winner persistence not wired yet.
- Expert Bundle layout/hash not yet verified by an actual fetch.

## Psiphon

### Binary source (decision)

Build **ConsoleClient from the Shirokhorshid fork**
(`github.com/shirokhorshid/psiphon-tunnel-core`) in CI for
windows/amd64 with Go, pinned to a specific commit. Stock
Psiphon-Labs builds silently ignore the CDN-fronting config keys
(`FrontedMeekDialOverrides`, `FrontedMeekCDNScanSpec`, …), making
CDN mode a silent no-op — CI must strings-verify those keys in the
built `.exe`, exactly like upstream's AAR workflow. Do not ship the
unpinned release-candidate binaries from
`psiphon-tunnel-core-binaries`. `scripts/build_psiphon.py` is the
fail-closed CI entry point (fork commit pin still to fill after
verifying the fork's ConsoleClient flags, esp. the embedded-entries
flag and `DataStoreDirectory` vs `DataDirectory` spelling).

Licence: psiphon-tunnel-core is **GPL-3.0**. Shipping the fork
binary triggers GPLv3 for it: corresponding source (fork
modifications + build scripts), licence text, source offer. This
project is AGPL-3.0 (GPLv3-compatible). See
`third_party/psiphon/LICENSE-notice.md`.

### Behaviour ported from Android

- Auto ladder A fronted (60 s) → D direct (45 s) → C in-proxy
  (75 s, dropped when chained); remembered-rung persistence pending.
- CDN Fronting mode: hard `FRONTED-MEEK-CDN-*` limit, Fastly +
  Akamai dial overrides, user edges first then 9 built-ins, custom
  SNI handling, CDN scan spec when user edges exist.
- Preferred-region attempt (25 s, hard `EgressRegion`, protocol
  limits stripped) in front of the ladder.
- Chain over WARP: `UpstreamProxyURL socks5://127.0.0.1:1820`,
  hard TCP-only protocol limit, in-proxy disabled.
- Anti-hijack alternate DNS resolvers, `DeviceRegion IR`,
  diagnostics/bytes notices, LAN sharing HTTP proxy 8080.
- Evidence: `Tunnels count >= 1` notice **and** data-plane probe
  through local SOCKS before `Connected`.

### ⚠️ Network-access gate (decision needed before release)

GPL covers the code; it does **not** license access to Psiphon's
network. Psiphon's terms (updated 2026-11-02) allow connecting only
with client applications published by Psiphon; modified/third-party
clients may be blocked. Upstream Android ships dummy
`PropagationChannelId`/`SponsorId` values plus copied server
entries and keys — AGPL covers copying that material from
MSN-GUARD, but grants no right to use Psiphon's network, and the
dummy IDs make the client trivially identifiable/blockable.

Therefore this repo bundles **no server entries and no keys**. The
transport requires service-owned files
(`%ProgramData%\MinabFum\psiphon\psiphon-material.json` +
`server_entries.txt`; template in
`third_party/psiphon/psiphon-material.example.json`) and reports
`NotImplemented` without them. Before any public release, one of:
(a) Psiphon sponsorship/permission with real IDs/entries,
(b) ship Psiphon mode own-server-only/disabled, or
(c) consciously accept the ToS/blocking risk upstream carries.
That is a product decision, not an engineering one.

## Chains (Psiphon/Tor over WARP)

`chain.rs` starts the aether outer leg on 1820, waits for its
data-plane proof, then starts the inner transport. Outer failure
before inner start fails the session; outer death under a connected
inner reports `Degraded`, never `Connected`. Outer transport
selection: `chain_outer_mode` (Psiphon) / `chain_outer_mode_tor`
(Tor), Auto = WireGuard until remembered-winner persistence lands.
