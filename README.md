# Minab Fum VPN

**Device-wide Windows VPN for difficult networks — a complete Windows port of [MSN-GUARD](https://github.com/mbm110/MSN-GUARD).**

> 🚧 **Status: in development, not yet released.** There is no public release yet.
> Windows CI is green (installers build with service + sidecars) and the final
> parity audit is recorded in [docs/final-audit.md](docs/final-audit.md)
> (189 items: 94 done / 77 partial / 18 missing-or-blocked). The first release
> waits on real Windows 10/11 testing and the decision gates listed there.
> CI artifacts are development builds for testing.

**فارسی:** میناب فام وی‌پی‌ان نسخهٔ ویندوز برنامهٔ MSN-GUARD است و با هدف انتقال کامل
همهٔ قابلیت‌های نسخهٔ اندروید و رابط کاربری موبه‌مو مشابه آن ساخته می‌شود.
هنوز منتشر نشده است؛ نسخهٔ اول فقط پس از کامل‌شدن همهٔ قابلیت‌ها و بررسی نهایی منتشر می‌شود.

## What it will include

Connection methods (same as Android, plus README-promised extras):

- **WireGuard** — direct WARP route
- **MASQUE** — WARP over HTTP/3 (QUIC) or HTTP/2, incl. MASQUE-over-MASQUE
- **WoW** — nested WARP-on-WARP
- **Psiphon** — automatic strategy / CDN fronting, optionally over WARP
- **Tor** — direct, Meek, obfs4, Snowflake and manual bridges, optionally over WARP
- **Foxy** — Firefox-account VPN via Fastly HTTP/2 CONNECT
- **SHARD** — public node pool with Smart Split
- **Lantern** and **DNS tunneling** (StormDNS, MasterDNS, CottenDNS, Soar,
  DNSTT, VayDNS, NoizDNS, each also with SSH where applicable)

Plus: one-click connect with real data-plane verification, endpoint scanning,
automatic MTU, Identity Vault, named profiles, split tunneling, kill switch,
custom DNS (plain/DoT/DoH), SOCKS proxy mode with LAN sharing, live stats and
logs, settings backup/restore, and four languages (English, فارسی, 中文, Русский).

See [PARITY.md](PARITY.md) for the full parity checklist and current status.

## Architecture

- **Tauri 2 + Rust** application, portrait window matching the Android layout,
  WebView2 UI (HTML/CSS/TypeScript, Vite)
- **Rust Windows service** (`crates/service`) owning the Wintun adapter,
  routes, DNS enforcement, kill switch and per-executable split tunneling
- System-tray icon (the Windows equivalent of the Android Quick Settings tile)

## Building

Requirements: Node 22+, Rust stable, WebView2 runtime (Windows 10/11).

```powershell
npm install
python scripts/gen_icons.py
npm run tauri dev     # development
npm run tauri build   # NSIS + MSI installers
```

CI builds on `windows-latest` for every push to `main` and uploads the
installers as workflow artifacts (no releases yet).

## Credits and license

Minab Fum VPN is a derivative work of **MSN-GUARD** by
[mbm110](https://github.com/mbm110/MSN-GUARD), whose Rust core is based on
**Aether** by CluvexStudio. This project is not affiliated with or endorsed by
the original authors, and it does not use the Aether name or logo.

Licensed under the **GNU Affero General Public License v3.0** — see
[LICENSE](LICENSE). Bundled third-party components (quiche, BadVPN/lwIP,
Psiphon, Tor, lyrebird, xray, Wintun, fonts and others) remain under their
own licenses; notices will be collected in the release packages.
