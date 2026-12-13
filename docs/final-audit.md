# Final audit — 2026-12-12 (recount after parallel batches A–E)

Method: every one of the 189 parity-checklist items was checked
against the code in this repo. **Done** = code complete (Windows
runtime still unverified — no real Windows 10/11 test yet).
**Partial** = UI/logic present, engine or live behaviour incomplete.
**Missing/blocked** = not implemented, or gated on a decision below.

## Counts by section (done / partial / missing)

| Section | Items | Done | Partial | Missing |
| --- | ---: | ---: | ---: | ---: |
| Discrepancies | 4 | 1 | 2 | 1 |
| 1.1 Launch | 3 | 2 | 1 | 0 |
| 1.2 Home | 12 | 10 | 2 | 0 |
| 1.3 Mode | 2 | 2 | 0 | 0 |
| 1.4 Scanner | 4 | 4 | 0 | 0 |
| 1.5 Settings | 10 | 6 | 4 | 0 |
| 1.6 Tunnel controls | 5 | 2 | 3 | 0 |
| 1.7 Logs | 6 | 2 | 3 | 1 |
| 1.8 Traffic | 1 | 0 | 1 | 0 |
| 1.9 DNS | 4 | 3 | 1 | 0 |
| 1.10 MTU | 3 | 1 | 2 | 0 |
| 1.11 Warp Setting | 3 | 1 | 2 | 0 |
| 1.12 Foxy screen | 6 | 2 | 3 | 1 |
| 1.13 Split | 3 | 2 | 1 | 0 |
| 1.14 Donate | 1 | 0 | 1 | 0 |
| 1.15 System surfaces | 7 | 5 | 1 | 1 |
| 2.1 WireGuard | 5 | 4 | 1 | 0 |
| 2.2 MASQUE | 4 | 3 | 1 | 0 |
| 2.3 WoW | 1 | 1 | 0 | 0 |
| 2.4 Psiphon | 5 | 0 | 4 | 1 |
| 2.5 Tor | 6 | 5 | 1 | 0 |
| 2.6 Foxy | 4 | 2 | 1 | 1 |
| 2.7 SHARD | 6 | 2 | 4 | 0 |
| 2.8 Lantern | 1 | 0 | 1 | 0 |
| 2.9 Auto behaviours | 4 | 2 | 2 | 0 |
| 3 DNS tunnels ×11 | 12 | 5 | 5 | 2 |
| 4 Tunnel/routing core | 14 | 8 | 6 | 0 |
| 5 Profiles/identity | 7 | 4 | 3 | 0 |
| 6 Stats/logs/updater | 4 | 3 | 1 | 0 |
| 7 Appearance/language | 8 | 6 | 2 | 0 |
| 8 Settings schema | 19 | 17 | 2 | 0 |
| 9 Unknowns/risks | 15 | 0 | 13 | 2 |
| **Total** | **189** | **105** | **74** | **10** |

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

### Product decisions — resolved 2026-12-12 (see docs/decisions.md)
The user delegated all decisions; safest defaults are wired in:
- **Psiphon/Foxy/Lantern**: present but optional/user-enabled, with
  honest ToS/risk notices in the UI (fa/en/zh/ru). No bundled
  credentials or Psiphon server entries; Foxy sign-in only with the
  user's own Firefox account; Lantern bundled in the standard
  installer since 2026-12-13 at the user's explicit request
  (docs/decisions.md), ToS notice kept in UI.
- **SHARD nodes**: user-supplied import/subscription by default;
  public pool only behind the explicit `shard_public_pool_opt_in`
  toggle (default off, warning shown, enforced in the service).
- **Code signing**: v0.1.0 ships unsigned with SmartScreen guidance
  in release notes; SignPath.io application prepared in
  docs/signing-options.md for after the first release.
- **Donate/Telegram**: no addresses (user order), neutral shell;
  no Telegram link until the user provides one.
- **TUN engine**: smoltcp default; Zeptun/Hev labelled
  experimental and refused by name. **Backup**: Minab Fum v1,
  Android import best-effort with validation. **Auto-connect**:
  off by default, opt-in. **Brand**: shield/orbit artwork v0.1.0.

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

Lantern stays **partial** (Windows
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
Opt-in gate then unchanged; superseded 2026-12-13: Lantern is
bundled in the standard installer (ci_sidecars always builds +
requires it, staging payloads required-by-default).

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


## Final recount (2026-12-12, after parallel batches A–E)

**105 done / 74 partial / 10 missing** of 189 (table above).
Method stricter than the first audit: an item counts done only if
wired end-to-end — a polished UI row whose setting never reaches
the service is partial. That downgraded several previously-done
items (iran_bypass, TUN-engine picker, advanced obfuscation,
gateway-cache clear, MTU auto-scan-before-connect, warp-exit,
logs Core tab, DNS three-list layout, donate cards, backup secret
keys, restore validation), offsetting real gains from batches A–E
(live home/traffic/logs/scanner, tray/notifications/autostart/
updater, Tor front 1821, chain matrix, Foxy sign-in + h2, SHARD
user nodes + parallel race + watchdog, DNS engine argv + SSH
pinning, Lantern hardening, Wintun Authenticode, DNS cache flush,
NotifyRouteChange2, kill-switch edge cases, identity relay/SHARD,
417 i18n keys × 4). Missing fell 19→10 mainly because §9 risks
are now mitigated-but-open (partial), not resolved. The batch-A
claim of ~112 done is not supported under this standard.

### Remaining partial/missing by blocker

**Code (fixable here, mostly small wiring):** settings projection
gaps (iran_bypass, tun_engine, obfuscation Jc/Jmin/Jmax/I1/I2 +
retries, warp_exit custom-exit execution + chain modes,
mtu_automatic_scan pre-connect); gateway-cache clear misdirected
(app dir vs service `*-lastconn.toml`, unused IPC); logs Core tab
never merged from service ring + no Log Key export (missing);
traffic headline/month single-source; DNS three-list layout;
Foxy screen signed-in/quota/country-ping state; dial connecting %;
SHARD settings UI for user import/subscription + manual update,
AnyTLS, SmartSplit full geo set, real-delay service wiring;
Psiphon live region merge + remembered rung/outer ladder use;
Tor verify budget + non-DNS UDP; Foxy UDP ASSOCIATE, upstream
proxy, redial watchdog, mapdns; Lantern Pro sign-in + exit
country; health probe generate_204 across transports + chain
restart recovery; DNS +SSH key provisioning/fingerprint UI;
Share-over-LAN firewall rule/address; custom DNS DoT/DoH front;
backup secret-key exclusion + restore format validation;
foxy_mtu key + transient-key persistence; AI Mode surface
(missing); legacy Foxy email/code sign-in (missing).

**Windows test:** everything counted done is still runtime-
unverified — install/uninstall/UAC/service, Wintun/routes/DNS
rollback, WFP kill switch + split, sleep/network recovery,
every protocol/chain live, DNS leak, MSI hooks, tray/toasts,
Foxy WebView2 sign-in, MTU DF-ping, LAN firewall behaviour.

**User decision:** Psiphon network terms (permission / own-server
/ accept risk — its 1 missing), SHARD node ownership, Foxy ToS,
code signing (SmartScreen),
donate addresses + Telegram channel, TUN-engine picker honesty
vs parity, backup Android cross-compat, auto-connect adoption,
operator DNS-tunnel servers offered or not, final brand artwork.

**Licence:** NoizDNS + NoizDNS+SSH (2 missing, origin/licence
unverified, deliberately not fetched); Fastly challenge solver
deliberately not ported (1 missing, anti-bot circumvention);
SHARD geo dataset licence; Lantern radiance GPL-3.0 source
offer (bundled since 2026-12-13: licence/SOURCE/manifest ship
beside the binaries); Noto Sans SC subset licence.

**Accepted deviation:** Android TV/leanback entry (1 missing,
no Windows equivalent). §9 still missing: Android source only
sampled, AI Mode unmapped.

Release rule stands: no public release until blockers resolve
and Windows testing passes.

## Wiring-gap pass (2026-12-12, after recount)

Four parallel batches fixed the code-completable wiring gaps and
pushed to main: settings projection (662145d: iran_bypass via
domain:ir routing + named refusal off-WARP, TUN-engine honesty,
obfuscation projection/validation + retries executed, custom Warp
exit socks5/upstream execution + named refusal for xray-chain
modes, DNS 3-list UI, MTU auto-scan pre-connect, foxy_mtu);
gateway-cache clear via service IPC, Core log tab merged from
service ring + Log Key encrypted export, monthly traffic single
source in service, backup secret stripping + restore validation
both layers (1dff036); Foxy quota/sign-in/country-ping status UI,
SHARD user-node import/subscription/update UI + AnyTLS parser,
Psiphon live region merge (996aa8f); Tor non-DNS UDP honest
drop counters + DNS-over-TCP retry, Foxy UDP ASSOCIATE (DNS) +
redial watchdog, generate_204 health-probe ladder all transports,
DNS +SSH key provisioning/fingerprint, LAN-share front +
firewall rule (1d3ac06). Tests: core 139, ipc 7, service 110
passing locally; tsc/i18n/wiring green. Tauri crate + Windows
runtime still CI/real-Windows proof only.

Estimated recount pending full re-audit: ~116 done / 64 partial /
9 missing (Log Key missing→done; warp-exit xray chain,
obfuscation engine-internal params, Tor/Foxy non-DNS UDP remain
partial by design). Release rule stands.
