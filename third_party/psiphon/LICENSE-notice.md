# Psiphon tunnel core — licence notice

The binary is **not** committed to this repository. At CI packaging
`psiphon-tunnel-core.exe` (ConsoleClient) is built from the pinned
Shirokhorshid fork of psiphon-tunnel-core (see
`docs/tor-psiphon.md` and `scripts/build_psiphon.py`); stock builds
lack the CDN-fronting config keys this product uses.

- **psiphon-tunnel-core** — GNU General Public License v3.0.
  Copyright Psiphon Inc. and contributors; fork modifications by
  their respective authors. Distributing the binary requires the
  corresponding source (including fork modifications and build
  scripts), the GPLv3 licence text, and a source offer. This
  product is AGPL-3.0, which is GPLv3-compatible.
- The GPL licenses the **code only**. It does not grant access to
  the Psiphon network; see the network-access gate in
  `docs/tor-psiphon.md`. No server entries, sponsor IDs or network
  keys are bundled in this repository.

This product is not affiliated with or endorsed by Psiphon Inc.
