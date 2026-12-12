# Tor / lyrebird — licence notice

Binaries are **not** committed to this repository. At CI packaging
they are fetched from the official Tor Expert Bundle (pinned
version + SHA256, OpenPGP-verified at pin time; see
`docs/tor-psiphon.md` and `scripts/fetch_tor.py`) and shipped next
to the service executable under `tor/`.

- **tor** — BSD-3-Clause. Copyright The Tor Project, Inc. and
  contributors. Redistribution must retain the copyright notice,
  conditions and disclaimer from the bundle's licence files; the
  name may not be used to endorse this product. This product is not
  affiliated with or endorsed by The Tor Project.
- **lyrebird** (pluggable transports: meek_lite, obfs4, snowflake,
  webtunnel, …) — BSD-3-Clause, same notice requirement.
- **GeoIP data** (`geoip`, `geoip6`) — CC BY-SA 4.0 (IPFire
  Location DB, as bundled by the Tor Project). Attribution and
  share-alike apply to the data files.

The exact licence texts shipped in the bundle under `docs/` must be
copied into the installer alongside the binaries. If they are
missing from the extracted bundle, packaging must fail rather than
ship without notices.
