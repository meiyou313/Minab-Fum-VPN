# Third-party notices — Minab Fum VPN

Minab Fum VPN is a Windows port of MSN-GUARD
(https://github.com/mbm110/MSN-GUARD) and is distributed under the
GNU Affero General Public License v3.0 (see the `LICENSE` file in
the source repository). The components below ship alongside the
application in the installer; each remains under its own licence.

## aether engine sidecar (`aether.exe`)

The vendored engine from MSN-GUARD `core/aether` (by CluvexStudio),
AGPL-3.0-only. Corresponding source is published in this project's
repository under `third_party/aether`. The name "Aether" and its
logo are trademarks of their owner and are not used as product
branding for Minab Fum VPN (see `third_party/TRADEMARK.aether.md`
in the source repository).

## quiche (`third_party/quiche`, linked into the engine)

Cloudflare quiche, BSD-2-Clause. Copyright notices and the licence
text are in `third_party/quiche/COPYING` in the source repository.

## Wintun (`wintun.dll`)

The official signed Wintun DLL, redistributed unmodified as
downloaded from https://www.wintun.net/ (pinned version and
SHA-256 in `scripts/fetch_wintun.py`). Wintun source code is
GPLv2; the prebuilt binaries are released under WireGuard LLC's
Prebuilt Binaries License, which permits redistribution alongside
software that uses the DLL only via the documented `wintun.h` API
— which is how Minab Fum VPN uses it. No endorsement by WireGuard
LLC is claimed. The licence text from the official zip is staged
next to the DLL when present; see `docs/wintun-licence.md` in the
source repository for the full conditions.

## Tor (`tor/tor.exe`, `tor/pluggable_transports/lyrebird.exe`)

Tor and Lyrebird from the official Tor Expert Bundle
(https://dist.torproject.org/, pinned in `scripts/fetch_tor.py`).
Tor is distributed under the BSD 3-Clause licence; Lyrebird under
its own licence as included in the bundle. Licence files extracted
from the bundle ship in the `tor/` directory. The Tor Project does
not endorse this product.

## Psiphon (`psiphon-tunnel-core.exe`, when present)

Psiphon tunnel core, GPLv3. Corresponding source and the
network-access terms are documented in `docs/tor-psiphon.md` in the
source repository. This component is only present in builds that
include it; see `PACKAGING-MANIFEST.txt`.

## Xray (`xray/xray.exe`, when present)

Xray-core, MPL-2.0 (https://github.com/XTLS/Xray-core). Only
present in builds that include the SHARD sidecar; see
`PACKAGING-MANIFEST.txt`.

## Soar (`engines/soar-client.exe`, when present)

Soar DNS tunnel client library by the Lantern team
(https://github.com/getlantern/soar), Apache License 2.0, pinned
at v0.2.6. `soar-client.exe` is this project's wrapper
(`third_party/soar-client` in the source repository) linked with
that library; the upstream licence text ships beside it as
`engines/soar-licence.txt`. The Lantern team does not endorse
this product.

## Lantern radiance (`engines/lanternd.exe`, `engines/lantern.exe`)

Lantern radiance, GPL-3.0 (https://github.com/getlantern/radiance,
pinned commit in `engines/radiance-SOURCE.txt`; licence text in
`engines/radiance-licence.txt`; build provenance in
`engines/radiance-manifest.json`). Bundled in the standard
installer since 2026-12-13 at the user's explicit request
(docs/decisions.md); Lantern's service terms still apply to use of
its network. Lantern is a trademark of its owner; no endorsement
is claimed.

## Fonts and other assets

Vazirmatn font, SIL Open Font License 1.1 (when bundled; see
`docs/fonts.md` in the source repository).
