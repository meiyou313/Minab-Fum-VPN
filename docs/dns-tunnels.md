# DNS tunnels + Lantern — engines, licences, integration (phase 5)

Upstream MSN-GUARD lists Lantern and 11 DNS-tunnel methods in its
README only; no Android code exists for them (parity-checklist
§2.8–2.9). The user wants them complete anyway. Research checked
2026-12-12 against upstream repos. **No method has a free public
server model**: every DNS tunnel needs an operator-run server — a
domain with a delegated subdomain (NS record + glue A/AAAA) to a
VPS reachable on UDP/53 (some also TCP/53) — plus key material the
operator shares. The app bundles no domains, keys, or resolvers
beyond engine defaults, and the transport refuses to start
without domain + key (honest `NotImplemented`, never fake).

## Three lineages, eleven labels

| Method | Upstream | Licence | Client shape | Credential |
|---|---|---|---|---|
| MasterDNS | github.com/masterking32/MasterDnsVPN | MIT | Go `cmd/client`, TOML + resolvers file, local SOCKS5 :18000 | shared encryption key + method |
| StormDNS | github.com/nullroute1970/StormDNS | MIT lineage (NOASSERTION on GitHub; keep full LICENSE) | Go, TOML, SOCKS5/TCP | shared key |
| CottenDNS | github.com/TaJirax/cottenDNS | MIT lineage | Go, TOML presets, SOCKS5; server also DoT/DoH ingress | shared key |
| Soar | github.com/getlantern/soar (+ soar-rs) | Apache-2.0 | Go client **library** (no upstream client binary) + `soar-server` | server Ed25519 public key |
| DNSTT | bamsoftware.com/software/dnstt (David Fifield) | Public domain / CC0-1.0 | Go `dnstt-client`, TCP forward, no built-in proxy | Noise public key hex |
| VayDNS | github.com/net2share/vaydns | CC0-1.0 | Go client + embeddable library; `-dnstt-compat` | Noise public key hex |
| NoizDNS | ⚠ no standalone repo verified; submodule inside github.com/anonvector/SlipNet | ⚠ unverified standalone (SlipNet AGPL-3.0) | embedded in SlipNet; server via SlipGate | Noise public key hex |
| +SSH variants | pattern, not an engine (SlipNet docs) | SSH library licence | SSH dynamic forward through the tunnel | SSH host/user (+ key) |

Lineage: MasterDnsVPN → StormDNS → CottenDNS (Cotten server stays
compatible with Master/Storm clients). DNSTT → VayDNS (wire
changed, compat mode exists) and DNSTT → NoizDNS (DPI-evading
encoding/stealth, per SlipNet). Soar is original (Lantern team),
multi-resolver, pre-release v0.2.x — protocol may change, client
and server versions must match.

## Integration plan

1. **Master family** (Storm/Master/Cotten): sidecar `.exe` built
   in CI from pinned upstream Go source (Windows is first-class
   upstream), driven by generated `client_config.toml` +
   `client_resolvers.txt` (`crates/core/src/dns_tunnel.rs`),
   local SOCKS5 on 1824 into the TUN bridge. One codebase could
   serve all three labels (Cotten compatibility), but ship each
   label's own pinned engine to avoid silent protocol drift.
2. **dnstt family** (DNSTT/VayDNS/NoizDNS): sidecar argv.
   Verified against upstream docs/source 2026-12-12: stock
   dnstt-client takes exactly one of `-udp ADDR` / `-doh URL` /
   `-dot ADDR` plus `-pubkey HEX DOMAIN LOCALADDR` (64-hex key;
   no `-max-qname-len`/`-record-type`/rate flag — Go exits on
   unknown flags, so those settings are refused for DNSTT and
   only emitted for VayDNS, whose `-record-type` values are
   lowercase `txt/null/cname/a/aaaa/mx/ns/srv/caa` and which adds
   `-rps`). Plain TCP DNS does not exist in this lineage and is
   refused; DoH resolver entries are https URLs, DoT entries
   host[:port] (default 853). These forward TCP only — pair with
   SSH (+SSH variants) or a server-side SOCKS for general use.
   NoizDNS: **do not vendor** until the submodule origin/licence
   is inspected; label exists in UI/settings, transport reports
   the gate honestly.
3. **Soar** (implemented): `third_party/soar-client` wraps the
   Go library pinned at v0.2.6 (commit `2a113bf2…`, Apache-2.0;
   `scripts/build_soar.py` fails closed on pin drift and stages
   the licence). `soar.NewClient(Config{Zone, ServerKey,
   Resolvers, Discovery, TCP})` + `DialContext` behind a
   loopback SOCKS5 front on 1824 (CONNECT = one stream; UDP
   ASSOCIATE serves DNS only via DNS-over-TCP, other UDP dropped
   — Soar is TCP-only). Soar+SSH uses the wrapper's TCP-forward
   mode to the SSH endpoint. Empty resolver list = public seeds
   + resolver discovery; DoH/DoT resolver settings are refused
   (library has UDP/TCP paths only). Server defaults allow only
   public :80/:443; Soar+SSH needs `-allow-ports 22,80,443`
   (plus `-allow-private` for a private SSH host), which exposes
   the server to anyone with the public key — surface that
   trade-off in UI/docs. Not yet live-tested against a real
   soar-server; the data-plane probe gates Connected.
4. **+SSH**: SSH dynamic forward (SOCKS on 1825) through the
   tunnel endpoint; key-based auth only (service-owned
   `dns-tunnel/ssh_key`, refused honestly when absent),
   passwords never stored in settings. Host-key verification is
   real: `ssh-keyscan` through the tunnel, fingerprint checked
   against the settings pin when supplied, otherwise a TOFU pin
   persisted in `dns-tunnel/ssh_host_key.pin` (the tunnel leg is
   already authenticated by the engine server key; later connects
   are strictly verified, mismatch is a hard failure), then
   `ssh.exe -o StrictHostKeyChecking=yes` against a
   service-owned known_hosts. A UI field for the fingerprint
   pin + key provisioning is still missing (settings keys
   `dns_tunnel_ssh_host_key` etc. are not projected yet).
5. **Connected** only after a real data-plane probe through the
   tunnel SOCKS (same rule as every transport).

Security notes: Master-family shared key is one static secret for
all clients of a server (compromise = total; anyone with
domain+key can use the server). DNSTT/VayDNS/Soar public keys
authenticate the server, not the client — anyone with domain+key
can use the server unless SSH auth gates it. WhiteDNS app code is
source-available proprietary and SlipNet is AGPL-3.0: vendor only
upstream engines, keep notices, copy no app code/branding.

## Lantern

Two generations must not be confused (research 2026-12-12):

- **Current (v9+, now v11.x):** Flutter app + Go `lantern-core` +
  **radiance** backend (github.com/getlantern/radiance, GPL-3.0,
  sing-box/lantern-box, TUN). **Pinned 2026-12-12** at
  `1f24956e1f70745b89de8330ddfae1f5b348b2b7` (main, 2026-12-11;
  `scripts/build_lantern.py`). Verified against that tree:
  - No prebuilt releases; build `./cmd/lanternd` + `./cmd/lantern`
    from Go source (go.mod requires Go 1.26.10). Repo root is a
    library, not a binary.
  - SOCKS inbound exists **only** in the `novpn` build tag
    (`vpn/boxoptions_novpn.go`): mixed HTTP/SOCKS at
    `RADIANCE_SOCKS_ADDRESS` replaces the TUN. Default build is
    TUN-only; `RADIANCE_USE_SOCKS_PROXY` is README-only at the pin
    (not read by `common/env`) — the tag is the switch. Daemon tags
    = upstream Makefile TAGS + `novpn`; CLI untagged on Windows.
  - The daemon does not auto-connect. Supervision: `lanternd run
    --data-path <MinabFum\lantern> --log-path …\logs` with complete
    env (`crates/core/src/lantern.rs`: SOCKS address, data/log
    paths, log level, `RADIANCE_ENV=prod`, lowercase
    `RADIANCE_COUNTRY` when chosen; inherited
    disable-fetch/feature-override/version/peer/test keys stripped),
    then `lantern set --smart-routing <bool>`, then
    `lantern connect --name auto`, then the data-plane probe.
  - Exit country only simulates the config-fetch country
    (`RADIANCE_COUNTRY`); server tags are not country codes, so exit
    selection stays auto. Pro sign-in is not wired headless:
    `use_pro_account` refuses honestly instead of silently using
    the free tier.
  - IPC is the fixed pipe `\\.\pipe\Lantern\lantern`: an official
    Lantern daemon would collide (our daemon exits / CLI would talk
    to theirs). Supervisor (batch E2,
    `crates/service/src/lantern_transport.rs`) now preflights the
    pipe directory and refuses to start while the pipe is owned,
    checks the SOCKS port is free for either engine (no
    false-positive probe against someone else's proxy), verifies
    our daemon child is alive before *and after* every CLI step
    (a success after our daemon died may have reached a foreign
    daemon and is not trusted), captures CLI output to
    `lantern-cli.log` with a bounded summary in errors, and only
    IPC-disconnects on stop when our own radiance daemon started
    and is still alive — never for the legacy headless client.
    Full isolation still needs an upstream pipe-name option —
    spike item.
  - Version string: the build stamps `common.Commit` and
    `common.Version=0.0.0-pinned.<short>` (an honest pinned-build
    identifier, not an upstream release) instead of leaving
    upstream's `dev` default; whether the config API accepts it
    is unverified until an opt-in CI build is run on Windows.
  - Build hardening (batch E2): `scripts/build_lantern.py` checks
    the Go toolchain against the go.mod requirement before
    building, verifies the pinned tree beyond file presence
    (common/env keys, CLI `connect`/`smart-routing`, Makefile
    TAGS, GPL-3.0 licence text, go.mod version — all fail-closed
    for re-review), refuses a work dir whose origin is not the
    pinned repo, and writes `radiance-manifest.json` (pin, tags,
    toolchain, SHA-256/size per binary) beside the sidecars.
    `--self-test` runs the pure parsing/gate checks with no
    network and no build; it does not bypass the opt-in gate.
- **Legacy (pre-v9):** flashlight core + lantern-headless-client
  (GPL-3.0) with ready Windows binaries and documented
  `start --http-proxy-addr --socks-proxy-addr` flags; compatibility
  with the current network is **unverified** — test candidate only.
- **Own servers:** lantern-box (GPL-3.0) explicitly encourages
  operators to run their own servers and hand users configs; that
  avoids consuming Lantern's fleet but means we host exits.
- **Licence/ToS gates:** radiance/lantern/lantern-box/headless are
  **GPL-3.0** (publish sidecar corresponding source; separate
  process over SOCKS/CLI is the cleanest structure). Lantern's
  service Terms grant personal, non-commercial use, reserve
  trademarks, and allow discretionary termination; no clause
  expressly authorises third-party clients. Written permission
  from Brave New Software Project is the safe route before
  redistributing a client that uses Lantern's network; otherwise
  user-enabled optional component or own-server mode. No Lantern
  account material bundled; Pro sign-in tokens DPAPI-protected.
- **Bundled by default (2026-12-13):** user explicitly asked for
  Lantern in the standard installer. `scripts/build_lantern.py`
  builds unconditionally (`--opt-in` is a deprecated no-op);
  `scripts/ci_sidecars.py` always builds + requires it
  (`--skip-lantern` is local-smoke only); staging payloads
  `lanternd`/`lantern-cli` are required-by-default. The ToS risk
  above stands and the UI notice (`riskLantern`) remains.
- Settings/supervisor contract: `crates/core/src/lantern.rs`
  (incl. the pure `start_gate` classification: Pro refusal,
  missing engine, and partial radiance installs — daemon without
  CLI or vice versa — are distinct honest gates, and a partial
  install never silently downgrades to the legacy client);
  transport in `crates/service/src/lantern_transport.rs`
  (daemon+CLI supervision; re-exported from
  `dns_tunnel_transport.rs` for existing callers).

## Transport support matrix (verified 2026-12-12)

| Method | UDP | TCP | DoH | DoT | Resolvers required |
|---|---|---|---|---|---|
| MasterDNS / StormDNS | yes | refused | refused | refused | yes (client_resolvers.txt) |
| CottenDNS | `RESOLVER_TRANSPORT` udp/tcp/doh/dot (DoT/DoH need matching server listener + verifiable cert) | | | | yes |
| DNSTT / VayDNS | `-udp` | refused (no such mode) | `-doh URL` | `-dot host:853` | no (default resolver) |
| Soar | yes | yes (`-tcp only`) | refused | refused | no (seeds + discovery) |

Unsupported combinations and VayDNS-only advanced fields
(max QNAME / record type / rate) on other methods are refused
in `validate_for_connect()` instead of being silently ignored
or crashing the engine; the lenient `validate()` stays shape-only
so stale DNS settings cannot block other protocols. Master-lineage
TOML explicitly disables SOCKS auth, the local DNS listener and
(Storm/Cotten) the local HTTP API whose sample default is on
(:9157); `-config` + `-resolvers` pin both generated files
(flags verified in Master/Storm READMEs; Cotten is the Storm
fork). The transport refuses to start if loopback 1824/1825 is
already taken (no false-positive probe), logs engine output to
`dns-tunnel/engine.log`, and Connected still requires the
data-plane probe with both engine and ssh children alive.

Packaging: engine fetch is atomic + PE-magic-checked with
licence notices staged for every engine (including bare-exe
VayDNS and source-built DNSTT); `stage_packaging.py` removes
stale pre-staged payloads when an explicit source is missing
instead of shipping a previous build, and `ci_sidecars.py`
deletes stale optional sidecars before rebuilding them.

## Implemented in phase 5

- `crates/core/src/dns_tunnel.rs`: 11-method enum, settings model,
  domain/resolver validation, Master-lineage TOML + resolvers
  generation, dnstt-lineage argv, prerequisite reporting, tests.
- `crates/core/src/lantern.rs`: settings + headless argv, tests.
- `Protocol::DnsTunnel` + `CoreConfig.dns_tunnel` / `.lantern`.
- Service transports with honest gating (missing material /
  missing engine / supervision-not-built are distinct messages).
- UI: DNS tunnel screen (method picker, domain/key/resolvers,
  transport, encryption for Master family, advanced QNAME/rate/
  record-type, SSH fields for +SSH) + Lantern settings section,
  i18n fa/en/zh/ru, persisted settings.

## Not yet / decisions

- Live Windows/operator-server test of every engine (argv/config
  verified against upstream docs, not yet against real servers;
  Cotten `-resolvers`/`API_ENABLED` and Master unknown-TOML-key
  tolerance assumed from lineage).
- Soar live test against an operator soar-server (wrapper built
  in CI, argv wired); NoizDNS licence inspection.
- SSH key provisioning + fingerprint-pin UI (transport pinning
  implemented; see +SSH above).
- Lantern: CI build (Go 1.26.10; workflow must set up Go) +
  Windows run spike: novpn SOCKS semantics,
  smart-routing, pinned-`Version` config acceptance,
  official-install pipe collision (preflight implemented, live
  behaviour unverified), Pro login. Exit-country selection stays
  auto (config-fetch simulation only) until upstream exposes
  country-tagged server selection.
- Server-material UX: profile import links (`stormdns://` etc.)
  if desired; project-operated servers are a product decision,
  not assumed.
