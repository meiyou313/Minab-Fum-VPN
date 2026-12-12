# Foxy + SHARD engines (phase 4b)

Status: pure protocol logic ported and unit-tested in
`crates/core/src/foxy.rs` and `crates/core/src/shard.rs`; service
transports in `crates/service/src/{foxy,shard}_transport.rs`.
Nothing here has run on Windows yet, and no public release exists.

## Foxy — what it is

A client for Mozilla's Firefox proxy service (Guardian + Fastly
edge), reimplemented from upstream Android `foxy/*` (26 Kotlin
files). Control plane: Firefox Accounts OAuth → Guardian proxy
pass (JWT) → server list from Mozilla Remote Settings. Data
plane: one TLS+ALPN-h2 connection to an edge host, per-flow
HTTP/2 CONNECT with `proxy-authorization: Bearer <pass>`, SOCKS5
front on `127.0.0.1:1830`.

### Ported (pure logic, tested)

- Settings (`foxy_selected_country`, `foxy_tls_split_mode`
  OFF/FIRST_BYTE/SNI, `foxy_multiplex_streams` clamp 1–64,
  upstream-proxy flag) mirroring the UI keys.
- FxA crypto: email normalisation, `authPW` (PBKDF2-HMAC-SHA256
  1000 rounds + HKDF), Hawk header signing, PKCE S256, session
  token validation (64 hex). HKDF verified against RFC 5869,
  PKCE against RFC 7636.
- Guardian pass parsing: 401/403 → activate-then-retry signal,
  429 → quota, quota headers, JWT `exp` for lifetime bookkeeping
  only (signature not verified, same as Android).
- Server-list parsing with Android caps/validation/dedupe and
  exclusions (CatchAll Anycast, REC), `connect` candidate
  extraction, country choice (pinned or min-ping Automatic).
- TLS ClientHello split points (first-byte and SNI modes; bytes
  never modified, only segmented).
- SOCKS-front policy: fake-DNS 100.64.0.0/10 refusal, local
  destination refusal, reply-code mapping, unreachable-target
  TTL (30 s doubling, 600 s cap), health tracker (401/403/407
  latch, 10 distinct silent targets → unhealthy).

### Not yet implemented (honest gaps)

- FxA browser sign-in (WebView2 + `WebChannelMessageToChrome`
  hook, verified poll, PKCE exchange) and DPAPI token storage.
  The transport reports SignedOut/Pending/Active honestly and
  never fakes a sign-in.
- Control-plane HTTP (Guardian mint/activate/status, server-list
  fetch+cache, edge DoH resolution, country TCP ping).
- Data plane: rustls (ALPN h2 only, SNI = edge hostname even when
  dialling a resolved IP) + `h2` CONNECT streams, multiplex cap,
  keepalive ping, GOAWAY handling, redial watchdog, SOCKS front
  with UDP→DoH DNS relay.
- TUN integration needs mapdns/fake-IP semantics (Android uses
  hev-socks5-tunnel); without it DNS behaviour changes.

### Deliberately not ported / decisions needed

- **Fastly bot-challenge solver** (PoW/PAT/fabricated metrics):
  circumvention of Mozilla/Fastly anti-bot controls; isolated
  decision before any port. Captcha-class challenges hard-fail
  upstream already.
- **Third-party relayers + remote config** (`Vauth/FoxyConfig`):
  relayers see Bearer tokens and bodies. Pin/vendor the config
  or drop the relayer; do not ship trusting that repo blindly.
- **Legacy email/password flow**: collects the user's Firefox
  password in-app (unused by upstream UI). Prefer browser flow.
- **Impersonation/ToS**: client_id and `MozillaVPN` user-agent
  mirror upstream; there is no supported third-party API and
  Mozilla can revoke any of it. Never market as Mozilla VPN.
- Bundled GlobalSign roots upstream (`R.raw.globalsign_roots`)
  must be sourced/licensed for the Windows trust store merge.

## SHARD — what it is

A one-button public node pool: fetch a third-party subscription
of share links, race slices of 24 through a local Xray process
with a real HTTP request through each, relaunch Xray with only
the winner on SOCKS `127.0.0.1:1824`. Optional SmartSplit sends
most foreign TLS direct with ClientHello fragmentation and
sanctioned/blocked traffic via the node.

### Ported (pure logic + service race, tested where pure)

- Share-link parsers: VLESS (query required), Trojan (TLS
  default), Shadowsocks SIP002 + legacy + obfs-http plugin,
  SOCKS/SOCKS5 (username kept — Android drops it), Hysteria2
  (network kept as hysteria — Android overwrites to tcp, bug
  fixed deliberately). VMess excluded and WireGuard stub, as
  Android. Whole-body base64 first, reversed line order,
  dedupe by node key.
- Verbatim carry of `fm`/`cs`/`fp`/`extra`/ECH/REALITY fields
  (numerically interlocked upstream; never normalised).
- Health memory + ranking (Android formula), diversification
  round-robin, probe classification ladder
  (cp.cloudflare.com → gstatic → captive.apple.com).
- Xray JSON rendering: outbounds per protocol/transport,
  TLS/REALITY settings, probe config (blackhole first),
  tunnel config (fakedns, dns-out, policy), SmartSplit direct
  legs + probe budget. Mux only for VLESS (Trojan+mux broken).
- Service transport: cache load, rank/diversify, slice racing
  with the real SOCKS5+HTTP probe, winner launch, live-listener
  verification probe before reporting Connected, health
  persistence with hashed keys (Android stores credentials in
  prefs keys; we do not).

### Not yet implemented (honest gaps)

- **Xray sidecar packaging**: upstream uses a pinned fork
  (`finalmask`, `fp=unsafe`, ECH outbound, xmux). Stock Xray
  will not do; fork source/licence (Xray-core is MPL-2.0) must
  be pinned before redistribution. Absent binary →
  `NotImplemented`.
- Subscription/policy/SmartSplit fetchers (ETag, 6 h floor,
  atomic bounded cache — follow `RemotePolicy` hardening for
  all three), seed handling, manual node-list update UI wiring.
- SmartSplit measurement/routing/DNS rule set and trimmed
  geosite/geoip data (tag set documented in parity research;
  dataset licence to verify).
- Parallel racing (currently sequential within the slice
  budget), real-delay tester UI, rotation watchdog, SOCKS
  front UDP/DNS semantics in the TUN bridge (500-byte cap,
  resolver racing, TXID rewrite).
- Edge fan-out exists upstream but is disabled in `start()`;
  not ported until intent is decided. AnyTLS pool paths are
  unreachable upstream (no parser); not ported.

### Ownership / privacy decisions needed before release

- **Nodes are not our servers**: scraped free configs from
  unknown third parties with shared public credentials.
  Operators can log/throttle/revoke; `security=none` nodes
  expose payload on the CDN path. Bundling a seed
  redistributes other people's credentials. Decide: keep,
  replace with first-party nodes, or user-supplied subscription.
- Fetches go direct to GitHub outside the tunnel every ≥6 h
  (carrier/GitHub see timing + source IP). Disclose it.
- SmartSplit sends most traffic direct (carrier-visible) when
  enabled. Disclose it; default stays off.
- LAN sharing exposes unauthenticated SOCKS+HTTP to the local
  network. Keep loopback default and warn in UI.
- Mirrored parser/builder code upstream references v2rayNG
  (GPL-3.0) lineage; this port is written from behaviour, and
  the repo is AGPL-3.0 — verify provenance before release.
