# Identity Vault + packaging — phase 7B status

Implemented in code, **not yet run on a real Windows machine**.
First Rust compile is Windows CI; runtime behaviour (DPAPI,
sidecar registration, installer hooks) must be verified on
Windows 10/11 before any of it is claimed working. No fake states:
a green vault card means a usable identity file is on disk, and a
missing sidecar is reported as missing.

## Identity model (what the engine expects)

Read from the vendored engine (`third_party/aether/src/account.rs`,
`config.rs`, `consts.rs`, `lib.rs` at upstream `bfb48bd`):

- WireGuard identity = X25519 keypair (private key clamped),
  registered with `POST https://api.cloudflareclient.com/v0a4471/reg`
  (`User-Agent: WARP for Android`, `CF-Client-Version: a-6.35-4471`).
- MASQUE identity = same device plus a P-256 key enrolled via
  `PATCH /v0a4471/reg/{device_id}` (`key_type: secp256r1`,
  `tunnel_type: masque`, base64 SPKI DER). The engine generates
  that keypair/certificate itself.
- Persisted as flat TOML per method, in the service identity
  directory (`%ProgramData%\MinabFum\identity`, SYSTEM/Administrators
  ACL only):

  | Vault card | Files | Register value |
  |---|---|---|
  | MASQUE | `aether-masque.toml` (+ enrolled cert) | `masque` |
  | MiM | `aether-masque.toml`, `aether-masque-secondary.toml` | `mim` |
  | WireGuard | `aether.toml` | `wg` |
  | WoW | `aether.toml`, `aether-secondary.toml` | `gool` |

`crates/core/src/identity.rs` models all of this purely:
X25519 keypair generation (RFC 7748, caller-supplied entropy),
registration/enable/enroll request builders, registration-response
parser, `aether.toml` render/parse compatible with the engine's
`PersistedIdentity`, and the export bundle (below). The request
shapes mirror upstream but have **not** been live-verified against
Cloudflare from this codebase.

## Provisioning (START — GET IDENTITY)

The service (`crates/service/src/identity.rs::provision_identity`)
runs the engine sidecar in its own register-and-exit mode:

```
AETHER_CONFIG=<identity dir>\aether.toml
AETHER_REGISTER=masque|mim|wg|gool
AETHER_QUICK_RECONNECT=0
(+ AETHER_ECH=auto for the Quantum ECH strategy)
```

with a scrubbed environment (system allowlist only), stdin closed,
300 s timeout with kill, and bounded log tail in error messages.
Existing usable identities are kept, never silently replaced
(engine semantics). Success is only reported after the identity
files are re-read from disk and verified usable for the method.

Strategies: **Native Link** (plain) and **Quantum ECH**
(`AETHER_ECH=auto`) are real. **Relay** and **SHARD** have no
carrier configured in this build and return an honest error
telling the user to pick another strategy or import; Android's
exact Relay/SHARD semantics are still unconfirmed (parity
checklist §9). The UI default strategy is now `plain` (was the
placeholder `relay`).

If `aether.exe` is absent beside the service, provisioning fails
with that exact reason; no identity is fabricated.

## Encrypted-at-rest store (DPAPI)

`identity-store.dpapi` in the identity directory holds every
identity record as JSON, protected with Windows DPAPI
(`CryptProtectData`/`CryptUnprotectData`, loaded dynamically from
System32 `crypt32.dll` — the `Win32_Security_Cryptography`
windows-sys feature is not enabled in the service crate — with a
fixed application entropy string). User scope means the blob is
bound to the LocalSystem service account on that machine; the
passphrase export bundle is the transfer path. The store is
refreshed after provision/import and deleted on reset.

Honest limits:

- The engine's own `aether.toml` files remain **plaintext** under
  the SYSTEM/Administrators ACL because the engine requires that
  form. DPAPI protects the vault copy, not the engine files.
- On non-Windows the store reports itself unavailable rather than
  writing plaintext and calling it encrypted.
- If the service account ever changes, the DPAPI blob will not
  decrypt; identity files + export bundle are the recovery path.

## Export / import / reset

Export bundle = JSON envelope
`{format: "minab-fum-identity-export", version: 1,
kdf: "pbkdf2-hmac-sha256", iterations: 600000, salt, nonce,
ciphertext}` where the plaintext is the identity records keyed by
file name, sealed with ChaCha20-Poly1305 (RFC 8439; AAD = format
string). Salt (16 B) and nonce (12 B) come from the OS RNG
(BCrypt system-preferred RNG on Windows, `/dev/urandom` on Unix).
Import validates format/version/KDF work factor (100k–2M),
decrypts, validates every record and file name, and only then
writes files (atomically) — all-or-nothing. Wrong passphrase and
tampering are hard errors.

Only the encrypted bundle and the passphrase typed for that
explicit action cross IPC; passphrases/bundles are redacted from
`Debug` output. Reset deletes all four identity files plus the
DPAPI store.

IPC surface (one new service match arm):

```rust
Request::Identity { action } =>
    crate::identity::handle_identity_action(action),
```

with `IdentityAction::{Status, Provision{method,strategy},
Export{passphrase}, Import{bundle,passphrase}, Reset}` and
responses `Response::Identity{status}` /
`Response::IdentityExport{bundle}`. The state machine should gate
Provision/Import/Reset with `Busy` while a tunnel is active.
App commands: `identity_status`, `identity_provision`,
`identity_export`, `identity_import`, `identity_reset`
(`src-tauri/src/lib.rs`); UI wiring in the Warp Setting vault box
(`src/main.ts`), helpers in `src/settings.ts`, strings in all four
languages (`src/i18n.ts`).

## Packaging

Staging layout (`scripts/stage_packaging.py` → `staging/`, bundled
by Tauri resources `"../staging/": ""` into the install directory
beside the app exe — where the service resolves sidecars):

```
minab-fum-service.exe  aether.exe  wintun.dll
psiphon-tunnel-core.exe
tor/tor.exe  tor/pluggable_transports/lyrebird.exe  tor/geoip*
xray/xray.exe  THIRD-PARTY-NOTICES.md  PACKAGING-MANIFEST.txt
```

Resources were chosen over Tauri `externalBin`: the service
resolves sidecars relative to its own exe (not via Tauri's shell
sidecar API), and the payload includes a DLL and a directory tree,
which externalBin does not model.

Scripts (all fail-closed):

- `scripts/fetch_wintun.py` — Wintun **0.14.1**,
  `https://www.wintun.net/builds/wintun-0.14.1.zip`,
  SHA-256 `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`
  as listed on the official wintun.net download page (verified
  2026-12-12; corroborated by independent projects pinning the
  same digest). Extracts `wintun/bin/amd64/wintun.dll` + licence
  files. Licence conditions: `docs/wintun-licence.md`.
- `scripts/build_aether.py` — `cargo build --release` of
  `third_party/aether` for `x86_64-pc-windows-msvc`, copies
  `aether.exe` to staging. Enforces the engine's rustc ≥ 1.98
  floor; warns when CMake/Ninja/NASM (BoringSSL build) are absent.
- `scripts/fetch_tor.py` — Tor Expert Bundle 16.0.4
  (tor 0.4.9.18) windows-x86_64, SHA-256
  `a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9`
  from the official `dist.torproject.org`
  `sha256sums-signed-build.txt` (2026-12-12). The sums file's
  OpenPGP signature was **not** independently verified when the
  pin was recorded; verify before first release and on every bump.
- `scripts/build_psiphon.py` — unchanged, still fail-closed on
  the unpinned fork commit (licence gate, `docs/tor-psiphon.md`).
- `scripts/stage_packaging.py` — assembles `staging/`, writes
  `PACKAGING-MANIFEST.txt` (present/missing per payload) and
  `THIRD-PARTY-NOTICES.md` (from `scripts/third-party-notices.md`).
  Core set (service, aether, wintun) missing = packaging aborts;
  `--allow-missing` is for installer-shape smoke builds only.
  Xray is a documented placeholder: no pin/build exists yet, so
  SHARD reports its sidecar absent at runtime.

Installer hooks (`scripts/installer-hooks.nsh`, wired via
`bundle.windows.nsis.installerHooks`): preinstall stops the
service on upgrade; postinstall runs
`minab-fum-service.exe --install` then starts `MinabFumService`
(failure does not abort the install — the app's repair flow offers
the same with a UAC prompt); preuninstall runs `--uninstall`.
Identity data under `%ProgramData%\MinabFum` is kept on uninstall.
MSI (WiX) has no hook file: MSI installs currently rely on the
app's first-run repair flow; a WiX custom-action fragment is the
follow-up if MSI must self-register the service.

## CI wiring still needed (workflow file, via browser)

Before `tauri build`, in order: build service → `build_aether.py`
(needs rustc ≥ 1.98 + CMake/Ninja/NASM) → `fetch_wintun.py` →
`fetch_tor.py` → `stage_packaging.py` with the built/fetched
paths. Without the staging step the installer still builds (the
committed `staging/README.md` keeps the resources path valid) but
ships without service/sidecars — `PACKAGING-MANIFEST.txt` absence
is the tell. `cargo test` should cover the new core/IPC/service
unit tests.

## Verification checklist (real Windows)

- [ ] `cargo test` green incl. identity vectors (X25519 RFC 7748,
      ChaCha20-Poly1305 RFC 8439, PBKDF2, bundle round-trip)
- [ ] Vault status matches files on disk; absent service renders
      honestly in the UI
- [ ] START (Native Link + Quantum ECH) registers each method;
      green only after files verify; Relay/SHARD error honestly
- [ ] DPAPI store decrypts across service restarts; not readable
      by a standard user; export/import round-trip between machines
- [ ] Reset deletes accounts; next connect re-registers
- [ ] NSIS install registers+starts service, upgrade stops it,
      uninstall removes it and keeps identity data
- [ ] Installer contains manifest-listed payloads; notices present
