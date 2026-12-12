# Code signing & SmartScreen options

The installer is currently **unsigned**: Windows SmartScreen will warn
("Windows protected your PC" → More info → Run anyway), and some
antivirus tools may flag the service/Wintun driver install. Options:

1. **Ship unsigned (current).** Free. Users must click through
   SmartScreen; reputation never builds. Acceptable for a first
   open-source release if release notes explain it (they do).
2. **OV code-signing certificate** (e.g. Sectigo/DigiCert resellers,
   ~$200–400/yr). Signs exe/MSI/NSIS; SmartScreen reputation builds
   gradually with downloads. Since June 2023 keys must live on a
   hardware token or cloud HSM — CI signing needs a cloud signing
   service (e.g. Azure Trusted Signing, ~$10/mo, identity validation
   required; or SignPath.io free for open-source projects).
3. **EV certificate** (~$300–600/yr, hardware token). Historically gave
   instant SmartScreen reputation; Microsoft has reduced that advantage,
   and token-based signing in GitHub Actions is awkward.
4. **SignPath.io (recommended to evaluate).** Free code signing for
   qualifying open-source projects, integrates with GitHub Actions.
   The repo is public AGPL-3.0, which fits their model; approval and
   per-release signing policy apply.

Wiring when chosen: add a CI step after `tauri build` signing the app
exe, service exe, NSIS setup and MSI (`signtool sign /fd SHA256 /tr
<timestamp-url> /td SHA256`), with the certificate only in CI secrets /
the signing service — never in the repo. Tauri also supports
`bundle.windows.signCommand` for the app binary.

**Decision (2026-12-12, delegated): ship v0.1.0 unsigned** with
SmartScreen guidance + checksums in the release notes, then apply
to SignPath.io. Application checklist prepared: public repo
(meiyou313/Minab-Fum-VPN), AGPL-3.0 LICENSE in repo root,
reproducible GitHub Actions build (build-windows.yml), artifact
configuration covering `Minab Fum VPN_0.1.0_x64-setup.exe` (NSIS),
the MSI, app exe and service exe, signing policy = manual approval
per release tag, project URL + description from README. Submit at
signpath.io after the first public release; until approval, every
release stays unsigned and says so.
