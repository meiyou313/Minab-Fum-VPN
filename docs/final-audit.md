# Final audit — 2026-12-12 (CI run #26 green)

Method: every one of the 189 parity-checklist items was checked
against the code in this repo. **Done** = code complete (Windows
runtime still unverified — no real Windows 10/11 test yet).
**Partial** = UI/logic present, engine or live behaviour incomplete.
**Missing/blocked** = not implemented, or gated on a decision below.

## Counts by section (done / partial / missing)

| Section | Items | Done | Partial | Missing |
| --- | ---: | ---: | ---: | ---: |
| Discrepancies | 4 | 0 | 4 | 0 |
| 1.1 Launch | 3 | 2 | 1 | 0 |
| 1.2 Home | 12 | 9 | 3 | 0 |
| 1.3 Mode | 2 | 2 | 0 | 0 |
| 1.4 Scanner | 4 | 4 | 0 | 0 |
| 1.5 Settings | 10 | 8 | 2 | 0 |
| 1.6 Tunnel controls | 5 | 4 | 1 | 0 |
| 1.7 Logs | 6 | 3 | 3 | 0 |
| 1.8 Traffic | 1 | 0 | 1 | 0 |
| 1.9 DNS | 4 | 4 | 0 | 0 |
| 1.10 MTU | 3 | 3 | 0 | 0 |
| 1.11 Warp Setting | 3 | 0 | 3 | 0 |
| 1.12 Foxy screen | 6 | 0 | 4 | 2 |
| 1.13 Split | 3 | 2 | 1 | 0 |
| 1.14 Donate | 1 | 1 | 0 | 0 |
| 1.15 System surfaces | 7 | 3 | 3 | 1 |
| 2.1 WireGuard | 5 | 3 | 2 | 0 |
| 2.2 MASQUE | 4 | 3 | 1 | 0 |
| 2.3 WoW | 1 | 1 | 0 | 0 |
| 2.4 Psiphon | 5 | 0 | 4 | 1 |
| 2.5 Tor | 6 | 4 | 2 | 0 |
| 2.6 Foxy | 4 | 0 | 2 | 2 |
| 2.7 SHARD | 6 | 1 | 3 | 2 |
| 2.8 Lantern | 1 | 0 | 1 | 0 |
| 2.9 Auto behaviours | 4 | 2 | 1 | 1 |
| 3 DNS tunnels ×11 | 12 | 3 | 7 | 2 |
| 4 Tunnel/routing core | 14 | 9 | 4 | 1 |
| 5 Profiles/identity | 7 | 5 | 2 | 0 |
| 6 Stats/logs/updater | 4 | 3 | 1 | 0 |
| 7 Appearance/language | 8 | 6 | 2 | 0 |
| 8 Settings schema | 19 | 17 | 2 | 0 |
| 9 Unknowns/risks | 15 | 0 | 8 | 7 |
| **Total** | **189** | **101** | **69** | **19** |

## Audit findings fixed in this pass

1. **Dial did not connect** — UI persisted settings and the service
   accepted `Connect`, but nothing projected settings → `CoreConfig`
   and the dial only showed a toast. Fixed:
   `crates/core/src/settings_projection.rs` (profile-aware, tested),
   `connect_tunnel`/`disconnect_tunnel` app commands, dial wiring,
   2 s live status polling, tray Connect/Disconnect.
2. **Start with Windows** was a dead toggle → HKCU Run key applied
   in `set_setting` (honest error off Windows).
3. **Xray sidecar** had no fetch/pin → `scripts/fetch_xray.py`,
   v26.11.9, SHA-256 verified against the publisher `.dgst`
   (stock build; fork-only fields remain a documented limit).
4. **Psiphon fork** unpinned → commit `520f37c…` pinned after
   verifying CDN-fronting keys + ConsoleClient in the fork source.
5. **Vazirmatn** not vendored → v33.003 woff2 (400/500/700)
   embedded as data URIs in `src/assets/fonts.css` + `OFL.txt`.
6. **Endpoint capture**: scanned endpoints now get a bypass host
   route — the supervisor parses the endpoint IP from engine logs
   (`parse_engine_endpoint`, tested) into `TransportStatus`, and
   the route plan uses it when no manual endpoint is pinned.
7. **MTU auto-scan** had UI but no measurement →
   `crates/core/src/mtu_scan.rs` (binary search, tested), DF-ping
   probe command, per-method scan button.

## Remaining genuine blockers

### Needs real Windows 10/11 testing (cannot be proven here)
- Install/uninstall, service + UAC flow, Wintun adapter, routes/DNS
  rollback, WFP kill switch + split tunnel, sleep/network-change
  recovery, every protocol end-to-end, DNS-leak check, MSI hooks.

### Needs user/product decisions
- **Psiphon**: network terms prohibit third-party clients —
  permission/sponsorship, own-server-only, or accept the risk.
  No server material is bundled.
- **SHARD nodes**: scraped third-party free configs with shared
  credentials — keep, first-party, or user-supplied only.
- **Foxy**: Firefox-account impersonation/ToS; Fastly challenge
  solver deliberately not ported.
- **Lantern**: written permission vs user-enabled optional engine.
- **Code signing**: unsigned installer triggers SmartScreen.
- Donate addresses (removed by decision; shell only), Telegram link.

### Known partials worth naming
- Foxy sign-in (WebView2/WebChannel) + h2 data plane; control
  plane (server list, Guardian mint, DoH edge) and SOCKS front
  skeleton now implemented.
- SHARD subscription/SmartSplit fetchers, measurement and
  real-delay tester implemented; Xray fork + node ownership open.
- DNS-tunnel supervision + SSH chaining implemented (Master
  lineage counted done; dnstt/Vay/Soar argv unverified against
  real engines, NoizDNS licence-gated, engine binaries not yet
  staged in CI). Lantern radiance supervisor + build script
  implemented, pin/permission gated.
- Auto Scan ladder implemented (core state machine + UI).
- IPv6 captured into TUN (::/1 pair, ULA, bridge) and TUN subnet
  collision check ported.
- Per-app split *routing* needs a callout driver (WFP specs only).
- Identity relay/SHARD strategies still missing.

**Release rule stands:** no public release until the blockers above
are resolved and Windows testing passes.

## Post-audit pass (2026-12-12, code-completable work)

101 done / 69 partial / 19 missing (NoizDNS licence gate moved partial→missing). Commits: Auto Scan, SHARD
fetchers/measurement/delay UI, DNS+Lantern supervision, Foxy
control plane, IPv6 capture + TUN collision, packaging manifest
(xray/psiphon/engines) + `scripts/ci_sidecars.py` (workflow step
for parent/browser: replace sidecar steps with that one call).
Rust compile/tests still only proven in Windows CI; no Windows
runtime claim. No release.

## Continuation pass (2026-12-12, CI #41 green)

**105 done / 65 partial / 19 missing.** Landed: Foxy FxA sign-in
window (WebView2 + WebChannel hook, PKCE exchange, service DPAPI
token store IPC) and h2 data plane (rustls ALPN h2, CONNECT
streams, ClientHello fragmentation writer, SOCKS front forwarding,
probe-gated Connected); DNS engine fetch/build scripts pinned and
hash-verified (Master/Storm/Cotten/VayDNS fetched, DNSTT built
from pinned source; Soar library-only, NoizDNS licence-gated);
Psiphon ConsoleClient build completed (ldflags, licence shipping)
and transport flag bugs fixed (`-serverList`, `DataRootDirectory`);
Xray switched to patterniha fork v26.12.8 (hash-verified,
docs/xray-fork-evaluation.md); Identity Relay (configured HTTP
proxy) and SHARD (live carrier + HTTP→SOCKS bridge) strategies;
i18n completeness check script (385 keys × 4 languages, green).
Still partial/missing: live Windows verification of everything
above, Fastly 406 solver (deliberately not ported), per-app split
routing (callout driver), Soar client, NoizDNS licence, and the
user decisions (Psiphon/SHARD/Foxy/Lantern/signing).

## Batch E2 Lantern hardening (2026-12-12)

Lantern stays **partial** (permission decision + opt-in Windows
spike + Pro sign-in outstanding; counts unchanged). Code-completable
partials landed: transport split to
`crates/service/src/lantern_transport.rs` (re-exported for existing
callers) with fixed-IPC-pipe preflight (refuse to drive an official
Lantern daemon), daemon-alive checks before/after every CLI step,
IPC disconnect only for our own live radiance daemon, SOCKS-port
free check for the legacy engine too, double-start refusal, CLI
output captured to `lantern-cli.log` with bounded error summaries;
core `start_gate` classification (Pro / missing engine / partial
radiance install are distinct honest gates, no silent legacy
downgrade) + exit-country normalisation; `scripts/build_lantern.py`
toolchain check, fail-closed pinned-tree verification (env keys,
CLI flags, Makefile TAGS, GPL-3.0 text, go.mod), pinned-build
`common.Version` stamp, SHA-256 provenance manifest, `--self-test`.
Opt-in gate unchanged: default installers contain no Lantern.

## Batch E2-SHARD (2026-12-12, local)

User-supplied node paths implemented end-to-end in the service
(import file + own subscription URL, precedence over the public
pool, no silent fallback — ownership decision itself unchanged
and still gated); parallel slice racing; bounded/atomic/
validated cache refresh; rotation watchdog; LAN/private traffic
kept off the node; credential configs deleted after use;
`fetch_xray.py` hardened (streamed cap, zip safety, PE check,
`LICENSE` now staged under the name packaging expects).
Remaining SHARD partials: settings UI for import/subscription,
real-delay tester wiring, TUN-bridge UDP/DNS semantics, Windows
runtime verification. Counts above not re-audited in this batch.
