# Wintun licence — verified finding (2026-12-12)

Question: may we ship the official prebuilt `wintun.dll` inside the
Minab Fum VPN installer, and under what conditions?

## Sources checked

- Official Wintun README (git.zx2c4.com/wintun, plain README.md,
  read 2026-12-12): "Install the `wintun.dll` file side-by-side with
  your application. Download the dll from wintun.net" and, under
  License: source code is GPLv2; "Prebuilt binaries from wintun.net
  are released under a more permissive license suitable for more
  forms of software contained inside of the .zip files distributed
  there." Also: "Do not distribute drivers or files named 'Wintun'…
  Instead distribute `wintun.dll` as downloaded from wintun.net."
- The Prebuilt Binaries License text itself (as reproduced in
  third-party licence inventories of the 0.14.1 zip, e.g.
  bananana.dev/licenses.txt, read 2026-12-12): WireGuard LLC grants a
  non-exclusive, non-transferable right to use the precise
  `wintun.dll` contents of the zip downloaded from
  wintun.net/builds, with restrictions: no reverse engineering /
  modification / derivative work except via the `wintun.h` API
  ("Permitted API"); no removing proprietary notices; **no
  redistribution except insofar as the Software is distributed
  alongside other software that uses the Software only via the
  Permitted API**; no endorsement use of WireGuard/Wintun names.

## Conclusion for this project

**Redistribution alongside our app is permitted**, because that is
exactly the exception the licence grants and exactly our design
(service loads the unmodified, signed DLL from its install directory
and uses only the documented `wintun.h` exports — see
service-design.md). Conditions we must honour:

1. Ship the DLL **unmodified, as downloaded** from wintun.net
   (pinned version + SHA-256 recorded; fetch in CI, do not commit
   the binary to git, do not build our own driver and call it
   Wintun).
2. Include the Prebuilt Binaries License text and copyright notices
   in the installer's third-party notices.
3. Use only the Permitted API; no reverse engineering/modification.
4. No endorsement claims using WireGuard LLC / Wintun names.
5. Note the consequence honestly: the Windows distribution then
   contains one non-open-source component (the signed driver DLL)
   inside an otherwise AGPL product — the same arrangement WireGuard
   itself and other AGPL/GPL VPNs ship under. The DLL is a separate
   work used via its API, not linked into our code.

Until the installer phase, **no DLL is vendored in this repo**. When
CI packaging lands: download the pinned official zip, verify
SHA-256, stage `wintun.dll` next to `minab-fum-service.exe`, verify
its Authenticode signature at load time (service-design.md).

This is a licence-reading summary, not legal advice; re-read the
licence text inside the actual zip we ship before first release.
