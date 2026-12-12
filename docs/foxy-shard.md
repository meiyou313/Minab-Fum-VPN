# Foxy + SHARD engines (phase 4b)

Status: Foxy control + data plane implemented in
`crates/core/src/foxy.rs`, `crates/service/src/foxy_transport.rs`
and `crates/service/src/foxy_h2.rs`; SHARD in
`crates/core/src/shard.rs` + `crates/service/src/shard_transport.rs`.
Nothing here has run on Windows yet, and no public release exists.

## Foxy — what it is

A client for Mozilla's Firefox proxy service (Guardian + Fastly
edge), reimplemented from upstream Android `foxy/*` (26 Kotlin
files). Control plane: Firefox Accounts OAuth → Guardian proxy
pass (JWT) → server list from Mozilla Remote Settings. Data
plane: one TLS+ALPN-h2 connection to an edge host, per-flow
HTTP/2 CONNECT with `proxy-authorization: Bearer <pass>`, SOCKS5
front on `127.0.0.1:1830`.

### Implemented

- Settings (`foxy_selected_country`, `foxy_tls_split_mode`
  OFF/FIRST_BYTE/SNI, `foxy_multiplex_streams` clamp 1–64,
  upstream-proxy flag) mirroring the UI keys.
- FxA browser sign-in: WebView2 window + `WebChannelMessageToChrome`
  hook, verified poll, PKCE exchange; tokens DPAPI-sealed by the
  service. Expired access tokens refresh via the stored refresh
  token (primary + fallback token endpoint). FxA crypto (email
  normalisation, `authPW`, Hawk, PKCE S256) unit-tested against
  RFC 5869/7636 vectors.
- Guardian pass mint with activate-then-retry (activation failure
  reported, not retried blindly), 429 quota error, quota in the
  connected status, timed re-mint 5 min before pass expiry and
  immediate re-mint when the edge latches 401/403/407.
- Server list fetch + 7-day cache with stale-cache fallback and
  atomic writes; Android caps/validation/dedupe/exclusions
  (CatchAll Anycast, REC). Automatic country = real parallel TCP
  ping of up to 3 candidates per country, minimum wins; pinned
  country is a hard error if stale.
- Edge dial: DoH (validated A+AAAA) per candidate with system-DNS
  fallback, every candidate/address tried until TLS+h2 succeeds;
  SNI/cert name is the edge hostname even when dialling an IP.
  ClientHello fragmentation writer (first-byte/SNI; bytes never
  modified, only segmented, queue-ordered under backpressure).
- h2 CONNECT streams under the multiplex cap; SOCKS front opens
  the edge flow *before* replying, so the SOCKS reply code is the
  edge's real verdict (502/503/504 → host-unreachable, cached
  with doubling TTL; timeout → TTL-expired). Fake-DNS
  100.64.0.0/10, local/literal and `localhost` destinations
  refused; greeting/method and exact-length request parsing.
- Health: 401/403/407 latch → Degraded + pass re-mint; 10 distinct
  silent targets or a dead/GOAWAY session or unanswered keepalive
  PING (15 s / 25 s) → session marked dead and status stops
  claiming Connected. Connected itself is probe-gated through
  the SOCKS front, and the front bind is confirmed before probing
  so a foreign/stale listener cannot fake success.
- Control-plane HTTPS via OS curl with the config (Authorization
  header, OAuth bodies) on stdin — secrets never in argv —
  https-only protocol restriction and interim-1xx handling.

### Not yet implemented (honest gaps)

- TUN integration needs mapdns/fake-IP semantics (Android uses
  hev-socks5-tunnel); without it DNS behaviour changes. SOCKS
  UDP ASSOCIATE is refused (0x07) until that lands.
- No automatic redial watchdog: a dead session is reported
  Failed/Degraded honestly, reconnect is manual.
- `foxy_upstream_proxy_enabled` is settings parity only; no
  upstream-proxy dialling (dead upstream too).
- Live Windows verification of sign-in, Guardian, edge CONNECT
  and probe — none of this has run against the real service.

### Deliberately not ported / decisions needed

- **Fastly bot-challenge solver** (PoW/PAT/fabricated metrics):
  circumvention of Mozilla/Fastly anti-bot controls; isolated
  decision before any port. A 406 challenge surfaces as a refused
  CONNECT. Captcha-class challenges hard-fail upstream already.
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

A one-button node pool: load share links, race slices of 24 in
parallel through a local Xray process with a real HTTP request
through each, relaunch Xray with only the winner on SOCKS
`127.0.0.1:1824`. Optional SmartSplit sends most foreign TLS
direct with ClientHello fragmentation and sanctioned/blocked
traffic via the node. A rotation watchdog re-probes the live
winner every 60 s; three consecutive failures fail the transport
so the supervisor reconnects onto a fresh race.

### Node sources (ownership decision still gated)

Precedence, highest first — a configured user source that is
broken is an error, never a silent fallback to the public pool:

1. **User import file**: `MINAB_FUM_SHARD_NODES_FILE`, else
   `<data dir>/shard-user-nodes.txt` when present. Plain share
   links, whole-body base64, or a JSON array of links; 4 MiB cap;
   unsupported/duplicate lines are counted and reported.
2. **User subscription URL**: `MINAB_FUM_SHARD_SUBSCRIPTION_URL`
   (HTTPS only, no embedded username/password). Fetched with the
   same 6 h floor + ETag policy, cached separately, body must
   parse to at least one node before it may replace the cache.
   The URL travels in a curl config on stdin, never in argv, so
   a provider token is not visible in the process list.
3. **Built-in public pool**: the upstream third-party
   subscription. Whether this ships at all is the open
   node-ownership decision below; paths 1–2 work regardless.

There is no UI for 1–2 yet (env/file only) — wiring them into
settings is follow-up work outside the service.

### Ported / implemented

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
  tunnel config (fakedns, dns-out, policy; LAN/private CIDRs
  routed direct, never via the node), SmartSplit rule table +
  DNS + direct legs. Mux only for VLESS (Trojan+mux broken).
- Service transport: source precedence above, bounded atomic
  validated cache refresh (a captive-portal page cannot evict
  a working cache), parallel slice racing with the real
  SOCKS5+HTTP probe, winner launch with listener-wait +
  verification probe before Connected, health persistence with
  hashed keys, credential-bearing probe/tunnel configs deleted
  after use, rotation watchdog.
- Xray sidecar: pinned patterniha fork v26.12.8 fetched by
  `scripts/fetch_xray.py` (SHA-256 pinned, streamed size-capped
  download, zip member safety, PE check, `LICENSE` staged
  beside the exe for MPL-2.0).

### Not yet implemented (honest gaps)

- Settings UI for the user import file / subscription URL, and
  manual node-list update wiring.
- SmartSplit measurement persistence per network and the
  trimmed geosite/geoip dataset licence check (the rule table
  references geosite/geoip tags; data files ship from the
  Xray zip).
- Real-delay tester service wiring (core constants/plan exist),
  SOCKS front UDP/DNS semantics in the TUN bridge (500-byte
  cap, resolver racing, TXID rewrite).
- Edge fan-out exists upstream but is disabled in `start()`;
  not ported until intent is decided. AnyTLS pool paths are
  unreachable upstream (no parser); not ported.
- Nothing has run on real Windows yet.

### Ownership / privacy decisions needed before release

- **Nodes are not our servers**: the default pool is scraped
  free configs from unknown third parties with shared public
  credentials. Operators can log/throttle/revoke;
  `security=none` nodes expose payload on the CDN path.
  Bundling a seed redistributes other people's credentials.
  Decide: keep, replace with first-party nodes, or
  user-supplied only (paths 1–2 above already support the
  last option end-to-end in the service).
- Fetches go direct outside the tunnel every ≥6 h
  (carrier/host see timing + source IP). Disclose it.
- SmartSplit sends most traffic direct (carrier-visible) when
  enabled. Disclose it; default stays off.
- LAN sharing exposes unauthenticated SOCKS+HTTP to the local
  network. Keep loopback default and warn in UI.
- Mirrored parser/builder code upstream references v2rayNG
  (GPL-3.0) lineage; this port is written from behaviour, and
  the repo is AGPL-3.0 — verify provenance before release.
