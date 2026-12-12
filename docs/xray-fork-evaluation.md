# Xray fork evaluation (2026-12-12)

SHARD needs: `finalmask` fragment masks, `fingerprint:"unsafe"` +
`cipherSuites`, `echConfigList`, xmux, and VLESS/Trojan
`security=none` to public IPs (~44% of the measured pool).

Stock XTLS v26.11.9 already contains finalmask (fragment blob
identical to the fork), unsafe fingerprint, cipherSuites,
echConfigList and xmux. The one hard delta: stock rejects
no-TLS VLESS/Trojan to public IPs at config load
(`validateOutboundTransportSecurity`); the patterniha fork
disables that, matching upstream Android's pin.

Decision: fetch the fork release instead of stock.

- `patterniha/Xray-core` v26.12.8, commit `6de03d0`
- `Xray-windows-64.zip` SHA-256
  `c0d2d605b91e4b1ce0c88416303e8725e7bc36caf7309ca23a5ab8ced4e5f639`
  (verified against publisher `.dgst` and the downloaded asset)
- MPL-2.0; `LICENSE` ships from the zip; bundled `wintun.dll`
  is not extracted (own pinned Wintun ships separately)
- `echOutbound` exists in neither build — SHARD emitting it is a
  silent no-op on both; ECH itself (`echConfigList`) works.

Risks: single-maintainer fork trust; version ahead of stock.
Mitigation: hash pin (fail-closed) + SHARD's real-traffic probe
before any node is reported connected.
