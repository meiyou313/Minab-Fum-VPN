# Android parity checklist — Minab Fum VPN

Target: **complete parity** with MSN-GUARD Android
(`mbm110/MSN-GUARD` @ `bfb48bd`), UI pixel-identical, plus the methods the
upstream README promises. The full itemised checklist has **189 items**
across 15 screens, 7 code-evidenced connection methods (+ chains), 11
DNS-tunnel methods, tunnel/routing core, profiles/identity/storage,
stats/logs/updater, appearance/language, and the full settings inventory.

**Release rule:** no public release until every item is checked *and* a
final full audit passes. CI artifacts are development builds only.

## Status by area

| Area | Items | Status |
| --- | --- | --- |
| Home screen (Orbit dial, exit card, rail, slot card, metrics) | §1.2 | 🟡 Phase 1: static disconnected UI |
| Launch / language picker / splash | §1.1 | ⚪ i18n skeleton only |
| Connection mode, Scanner screens | §1.3–1.4 | ⚪ not started |
| Settings (9 sections) | §1.5 | ⚪ not started |
| Tunnel controls, Logs, Traffic, DNS, MTU screens | §1.6–1.10 | ⚪ not started |
| Warp Setting (exit route, scanner, Identity Vault) | §1.11 | ⚪ not started |
| Foxy account & settings | §1.12 | ⚪ not started |
| Split tunneling, Donate | §1.13–1.14 | ⚪ not started |
| Tray / notifications / navigation | §1.15 | 🟡 tray stub (Open/Quit) |
| WireGuard / MASQUE / WoW (Rust core) | §2.1–2.3 | ⚪ not started |
| Psiphon / Tor | §2.4–2.5 | ⚪ not started |
| Foxy / SHARD | §2.6–2.7 | ⚪ not started |
| Lantern (README only upstream) | §2.8 | ⚪ engine decision needed |
| DNS tunnels ×11 (README only upstream) | §3 | ⚪ engines to source/build |
| Windows service: Wintun, routes, DNS, kill switch, split tunnel | §4 | 🟡 service crate stub |
| Profiles, identity, secure storage, backup | §5 | ⚪ not started |
| Stats, logs, updater | §6 | ⚪ status command stub |
| Appearance (Orbit dark / Porcelain light), 4 languages | §7 | 🟡 dark palette + home strings |
| Settings schema parity | §8 | ⚪ not started |

## Known discrepancies in upstream (decisions recorded)

- **Lantern and the 11 DNS-tunnel methods** appear only in the upstream
  README at the pinned commit; there is no Android code, UI or settings for
  them. They stay in scope (the product promise), but they are new
  development, not a port.
- **Proxy (SOCKS) mode** still exists in Android code despite docs saying it
  was removed — port the code, not the docs.
- **TUN engine picker** (BadVPN/Zeptun/Hev) has no honest 1:1 Windows
  mapping; final approach decided during the service phase.
- Donate addresses / Telegram / source links: replace with this project's
  own before release.

## Phases

1. **Scaffold + Home UI + docs + Windows CI** ← current
2. Windows service, Wintun, routes/DNS/kill switch; WireGuard/MASQUE/WoW core
3. Psiphon, Tor, Foxy, SHARD; chains; scanner/MTU/identity/profiles
4. Lantern + DNS tunnels; remaining screens; 4-language string table
5. Full parity audit, Windows 10/11 testing, installers, first public release
