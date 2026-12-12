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
| 2.7 SHARD | 6 | 0 | 4 | 2 |
| 2.8 Lantern | 1 | 0 | 1 | 0 |
| 2.9 Auto behaviours | 4 | 1 | 2 | 1 |
| 3 DNS tunnels ×11 | 12 | 0 | 11 | 1 |
| 4 Tunnel/routing core | 14 | 7 | 6 | 1 |
| 5 Profiles/identity | 7 | 5 | 2 | 0 |
| 6 Stats/logs/updater | 4 | 3 | 1 | 0 |
| 7 Appearance/language | 8 | 6 | 2 | 0 |
| 8 Settings schema | 19 | 17 | 2 | 0 |
| 9 Unknowns/risks | 15 | 0 | 8 | 7 |
| **Total** | **189** | **94** | **77** | **18** |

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
- Auto Scan ladder (WG→MASQUE→WoW→SHARD on first failure) missing.
- Foxy sign-in/control/data plane, SHARD subscription fetchers +
  SmartSplit measurement, DNS-tunnel engine supervision + SSH
  chaining, Lantern engine, identity relay/SHARD strategies.
- Per-app split *routing* needs a callout driver (WFP specs only).
- IPv6 not captured by TUN (kill switch blocks it when enforced).

**Release rule stands:** no public release until the blockers above
are resolved and Windows testing passes.
