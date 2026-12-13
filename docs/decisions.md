# Product decisions — 2026-12-12

The user delegated all product decisions to the assistant
(«من خیلی حرفه‌ای نیستم که تصمیم خاصی بگیرم. نمیشه خودت تصمیمی
بگیری؟»). The safest defaults below were chosen and wired into
code/UI. They can be revisited any time; nothing here is
irreversible for the user.

## Psiphon / Foxy / Lantern — optional, user-enabled

- All three are present but optional. Each settings surface shows
  an honest terms/risk notice in fa/en/zh/ru
  (`riskPsiphon` / `riskFoxy` / `riskLantern` in `src/i18n.ts`).
- **Psiphon**: terms restrict third-party clients on their network;
  the notice says so. No server entries or credentials are bundled;
  the user supplies their own material
  (`psiphon-material.json` / `server_entries.txt`), otherwise the
  transport refuses honestly.
- **Foxy**: sign-in only with the user's own Firefox account;
  Mozilla's terms apply and access may be limited/blocked. No
  bundled account, no Fastly challenge solver.
- **Lantern**: **bundled in the standard installer** — user
  decision 2026-12-13 («پس میشه اضافش کنی؟»), overriding the
  earlier opt-in default. `scripts/ci_sidecars.py` always builds
  and requires `lanternd`/`lantern-cli` (staging payloads are
  required-by-default); GPL-3.0 licence + SOURCE + provenance
  manifest ship beside the binaries. The honest ToS/risk notice
  (`riskLantern`) stays in the UI: Lantern's terms grant personal,
  non-commercial use with no third-party-client clause, so access
  may be limited by Lantern.

## SHARD — user nodes by default

- Default source is the user's own imported list or subscription.
- The public third-party pool requires the explicit
  `shard_public_pool_opt_in` toggle (default **off**) with a warning
  that public nodes are strangers' servers with shared credentials.
  Enforced in the service (`shard_transport.rs` refuses before
  loading the pool) and projected from settings
  (`settings_projection.rs`).

## Signing — unsigned v0.1.0, SignPath later

- v0.1.0 ships unsigned. Release notes must carry SmartScreen
  guidance ("More info → Run anyway") and checksums.
- SignPath.io (free for open source) is the prepared next step:
  see `docs/signing-options.md` for the application checklist
  (public repo, AGPL-3.0 licence file, reproducible CI build,
  artifact configuration for the NSIS/MSI installers, approval
  policy). Apply after the first public release proves the build.

## Donate / Telegram — none

- No donation addresses anywhere (user's explicit order; upstream
  addresses were removed and verified absent). The Donate screen is
  a neutral "support options will be added later" shell.
- No Telegram channel link until the user provides one; the row
  honestly says "not set yet".

## TUN engine — smoltcp default

- The Rust/smoltcp bridge is the only shipped TUN engine
  (`tun_engine: "rust"` default). Zeptun/Hev are labelled
  experimental/Android-only and a connect with them selected fails
  by name instead of silently substituting.

## Backup format

- Minab Fum backup format v1 (`{format, version: 1, settings}`),
  secrets/transient keys stripped, restore validated in UI and
  Rust. Android-format import is best-effort: legacy flat objects
  are accepted after the same validation; unknown keys and wrong
  types are rejected, never partially applied.

## Auto-connect — off by default

- `auto_connect` defaults to **false**; opt-in toggle in
  Settings ▸ Protection. When enabled, the app connects once after
  launch with the last protocol (never before language choice).

## Brand

- Current shield/orbit artwork ships in v0.1.0. No Aether
  name/logo/branding (trademark restriction). Final artwork can be
  swapped later without code changes.
