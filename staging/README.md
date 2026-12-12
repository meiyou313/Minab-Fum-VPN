# Installer staging directory

This directory is **generated build output**, assembled by
`scripts/stage_packaging.py` in CI and bundled into the NSIS/MSI
installers via Tauri resources (`src-tauri/tauri.conf.json`:
`"../staging/": ""`), landing beside the app executable in the
install directory.

Expected contents (see `scripts/stage_packaging.py` for the full
manifest logic):

- `minab-fum-service.exe` — privileged Windows service
- `aether.exe` — vendored engine sidecar (`scripts/build_aether.py`)
- `wintun.dll` — official signed DLL (`scripts/fetch_wintun.py`)
- `psiphon-tunnel-core.exe` — Psiphon sidecar (when built)
- `tor/` — Tor Expert Bundle payload (`scripts/fetch_tor.py`)
- `xray/xray.exe` — SHARD sidecar (not packaged yet)
- `THIRD-PARTY-NOTICES.md`, `PACKAGING-MANIFEST.txt`

**Never commit staged binaries.** Only this README lives in git so
the resources path exists in a fresh checkout; CI must run the
fetch/build/stage scripts before `tauri build` for a real
installer. See `docs/identity-packaging.md`.
