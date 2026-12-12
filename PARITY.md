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
| Launch / language picker / splash | §1.1 | 🟡 Phase 3a: splash overlay (Android timings) + one-time language picker sheet; logo is shield glyph until brand icon lands |
| Connection mode, Scanner screens | §1.3–1.4 | 🟡 Phase 2: screens + persisted settings |
| Settings (10 sections) | §1.5 | 🟡 Phase 2: all sections, persisted; sub-screens pending |
| Tunnel controls, Logs screens | §1.6–1.7 | 🟡 Phase 2: screens + persisted settings |
| Traffic, DNS, MTU screens | §1.8–1.10 | 🟡 Phase 3a: screens + persisted settings; DNS Test probes real resolvers (UDP/DoT/DoH in Rust), Real fetch test live; traffic counters wait for engine (honest waiting/zero) |
| Warp Setting (exit route, scanner, Identity Vault) | §1.11 | 🟡 Phase 3a: full UI + persisted per-transport exit/scanner/strategy; provisioning engine pending (START says not-yet, no fake key) |
| Foxy account & settings | §1.12 | 🟡 Phase 3a: account/connection/tuning UI + persisted TLS-split & multiplex; sign-in + server list pending engine (honest not-yet) |
| Split tunneling, Donate | §1.13–1.14 | 🟡 Phase 3a: mode + app picker (Start Menu/Program Files scan, .exe browse dialog, path entry, search, persisted); Donate: upstream addresses **removed by product decision 2026-12-12** — screen shell only, neutral 'support options will be added later' in 4 languages, no crypto addresses in repo |
| Tray / notifications / navigation | §1.15 | 🟡 tray Open/Connect/Disconnect/Quit; toast notifications pending |
| WireGuard / MASQUE / WoW (Rust core) | §2.1–2.3 | 🟡 Phase 3b: engine vendored under third_party/ (aether+quiche @ bfb48bd, no patches), service supervisor spawns it with full AETHER_* env, SOCKS+data-plane readiness probe, log capture, crash restart, identity ACL; sidecar Windows build + runtime still unverified (CI job pending) |
| Psiphon / Tor | §2.4–2.5 | 🟡 Phase 4a: Tor transport (Expert Bundle sidecars, AUTO ladder, manual bridges, exit country, chain) + Psiphon transport (fork ConsoleClient, ladder/CDN/region/chain config) implemented in service; binaries fetched/built in CI (pins fail-closed), Psiphon network material NOT bundled (licensing gate, docs/tor-psiphon.md); Windows runtime unverified |
| Foxy / SHARD | §2.6–2.7 | 🟡 Phase 4b: pure protocol logic ported + unit tests (Foxy FxA crypto/Hawk/PKCE, Guardian, server list, TLS split, SOCKS policy/health; SHARD share-link parsers, health ranking, probe ladder, Xray JSON) and service transports (SHARD race+winner launch; Foxy prerequisite gating, no fake sign-in). Pending: Foxy sign-in/control/data plane, Xray fork packaging, subscription fetchers, SmartSplit measurement; ownership/licence decisions in docs/foxy-shard.md |
| Lantern (README only upstream) | §2.8 | 🟡 settings + UI + supervisor complete (lanternd novpn SOCKS 1826 + lantern CLI set/connect, pinned radiance 1f24956); engine OPT-IN only — not in default installer, production-network access is a terms/permission gate (docs/dns-tunnels.md); opt-in CI build + Windows spike pending |
| DNS tunnels ×11 (README only upstream) | §3 | 🟡 Phase 5: engines researched (3 lineages: Master/Storm/Cotten MIT, DNSTT/VayDNS CC0, Soar Apache-2.0; NoizDNS standalone licence unverified — gated); method/settings model + config generation + honest transport gating + DNS tunnel screen (4 languages). Pending: CI engine builds, supervisor spawn/probe, SSH chaining, Soar wrapper. Every method needs an operator-run server (delegated domain + key); none bundled |
| Windows service: Wintun, routes, DNS, kill switch, split tunnel | §4 | 🟡 Phase 6: named-pipe server with same-user ACL + client verification, Wintun dynamic loader + session PacketIo, IP Helper route/DNS executor with crash-recovery persistence, WFP kill-switch session + watchdog + intent re-arm, SCM install/uninstall + dispatcher, app elevation helper, smoltcp TUN bridge skeleton (docs/windows-executors.md). Phase 7: connect orchestration wired (transport proof→adapter/address/MTU→routes/DNS persist+apply→bridge pump→WFP kill switch+split with real TUN LUID→Connected; reverse rollback/disconnect), bridge counters→status IPC, network-change/sleep recovery with Android backoff, split-tunnel WFP specs (per-app routing limits without callout driver documented). Pending: endpoint-capture bypass for scanned endpoints, DLL Authenticode check, real-Windows verification |
| Profiles, identity, secure storage, backup | §5 | 🟡 Phase 2: 4-profile settings store + clipboard backup/restore; Phase 7: identity model (X25519, registration builders, passphrase export bundle), DPAPI vault store, sidecar --register provisioning, IPC+UI vault wiring; relay/SHARD strategies honest NotImplemented |
| Stats, logs, updater | §6 | 🟡 Phase 3a: log buffer + Logs screen + update-check UI (GitHub releases API, Later/Update dialog, browser download); Phase 7: bridge counters feed status IPC (bps from deltas) for traffic monitor |
| Appearance (Orbit dark / Porcelain light), 4 languages | §7 | 🟡 Phase 2: both palettes switchable, 406 i18n keys × 4 languages; Vazirmatn v33.003 embedded (data-URI woff2 + OFL.txt) |
| Settings schema parity | §8 | 🟡 Phase 2: settings.json schema mirrors §8 keys/defaults |

## Known discrepancies in upstream (decisions recorded)

- **Lantern and the 11 DNS-tunnel methods** appear only in the upstream
  README at the pinned commit; there is no Android code, UI or settings for
  them. They stay in scope (the product promise), but they are new
  development, not a port.
- **Proxy (SOCKS) mode** still exists in Android code despite docs saying it
  was removed — port the code, not the docs.
- **TUN engine picker** (BadVPN/Zeptun/Hev) has no honest 1:1 Windows
  mapping; final approach decided during the service phase.
- Donate: upstream author's addresses were **removed** (product
  decision, 2026-12-12). The Donate screen is a shell with a neutral
  'support options will be added later' message; no wallet addresses
  remain in the repo. Telegram link still unset.

## Phases

1. Scaffold + Home UI + docs + Windows CI ✅
2. Service/IPC/core skeleton + Mode/Scanner/Settings/Tunnel-controls/Logs screens ✅
3a. Remaining UI screens (Traffic/DNS/MTU/Warp/Foxy/Split/Donate, splash, language picker, update check) ✅
3b. **Engine vendored + sidecar supervision + tun-bridge skeleton + Wintun licence verified** ← current; next: sidecar Windows CI build spike, Wintun/routes/DNS/kill-switch executors, WireGuard/MASQUE/WoW live
4. **Psiphon + Tor + chains (4a), Foxy + SHARD logic (4b)** ← current; next: engines live (sidecar packaging, sign-in, fetchers), scanner/MTU/identity/profiles
5. **Lantern + DNS tunnels (research, model, UI, gating)** ← current; next: engine CI builds + supervision, SSH chaining, remaining screens
6. **Windows executors (pipe ACL, Wintun loader, IP Helper routes/DNS, WFP kill switch, SCM, smoltcp bridge)** ✅
7. **Connect orchestration + counters + recovery + split WFP + identity/DPAPI + packaging scripts (Wintun/Tor pins, aether build, staging, NSIS hooks)** ← current; next: CI workflow wiring (cargo test, sidecar builds, staging before tauri build), endpoint-capture fix, Windows 10/11 testing
8. **Final audit done 2026-12-12** (docs/final-audit.md): 189 items =
   94 done / 77 partial / 18 missing-or-blocked. Audit fixes landed:
   dial/tray connect wiring via settings projection, autostart Run
   key, pinned Xray fetch + Psiphon fork pin, embedded Vazirmatn,
   endpoint bypass from engine logs, MTU auto-scan. CI run #26 green
   (NSIS 16.08 MiB + MSI 23.82 MiB artifact). Next: Windows 10/11
   testing + decision gates (Psiphon/SHARD/Foxy/Lantern/signing),
   then first public release.
