# Chains, kill switch, split tunneling, per-app routing (B3)

Service/core only. Implementation: `crates/service/src/chain.rs`,
`killswitch.rs`, `split_tunnel.rs`, state wiring in `state.rs`,
generic chain setting in `crates/core/src/config.rs`
(`chain_outer_protocol`) + `settings_projection.rs`
(`chain_outer_protocol` settings key). No UI surface yet.

## Chain completeness matrix

An outer leg must expose a loopback SOCKS front; an inner
transport must accept an upstream SOCKS proxy. Only Tor
(torrc `Socks5Proxy` / lyrebird `TOR_PT_PROXY`) and Psiphon
(`UpstreamProxyURL`) accept an upstream today.

| outer \ inner | Tor | Psiphon | Foxy | SHARD | Aether (MASQUE/WG/WoW) | Lantern | DNS tunnel |
|---|---|---|---|---|---|---|---|
| Aether (WARP) | ✅ | ✅ | ❌ no upstream dial | ❌ no chained outbound | ❌ engine takes no upstream | ❌ no engine | ❌ needs DNS path |
| Tor | ❌ same-protocol | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Psiphon | ✅ | ❌ same-protocol | ❌ | ❌ | ❌ | ❌ | ❌ |
| Foxy | ✅ | ✅ | ❌ same-protocol/no upstream | ❌ | ❌ | ❌ | ❌ |
| SHARD | ✅ | ✅ | ❌ | ❌ same-protocol/no chained outbound | ❌ | ❌ | ❌ |

- `chain::classify` / `chain::matrix()` are the authority; every
  ❌ returns a named honest error. There is **no silent direct
  fallback**.
- Same-protocol chains are impossible: one instance, one data
  dir, one fixed SOCKS front per protocol.
- Outer fronts: Aether/Psiphon outers listen on
  `CHAIN_SOCKS_PORT` (1820) so the bridge port 1819 stays free
  for the inner front; Tor 1822, Foxy 1830, SHARD 1824.
- The inner starts only after the outer proves its data plane;
  outer death under a connected inner reports `Degraded`.
- Legacy Android form (`chain_psiphon_over_warp` /
  `chain_tor_over_warp` + `chain_outer_mode(_tor)`) still works
  and means Aether outer. Setting both legacy flags and
  `chain_outer_protocol` is rejected in core `validate()`.

## Kill switch edge cases

One dynamic WFP session (provider + sublayer + filters in a
transaction; crash removes filters with the session). Weights,
high → low:

| weight | rule |
|---|---|
| 0x5000 | permit service exe (connect v4+v6) |
| 0x4000 | permit TUN interface (connect+accept, v4+v6) |
| 0x3800 | **block DNS/DoT remote ports 53/853** (connect v4+v6) |
| 0x3000 | permit loopback (all layers) |
| 0x2800 | split-tunnel app rules |
| 0x2000 | permit LAN (opt-in, all layers) |
| 0x1000 | block all (connect+accept, v4+v6) |

- **DNS leak**: the 53/853 block outranks LAN and split-exclude
  permits, so a query to the LAN router resolver or a local stub
  cannot slip past `allow_lan`; TUN/service permits outrank it,
  so in-tunnel resolution and the service's endpoint resolution
  keep working. DoH (443) cannot be port-blocked; it is covered
  by block-all / TUN capture, not by this rule.
- **LAN** (opt-in): RFC1918 + link-local + multicast
  (mDNS/SSDP) + limited broadcast; v6 unique-local, link-local,
  link-local multicast, `::1`. CGNAT 100.64.0.0/10 is excluded
  (ISP space). LAN/loopback permits cover receive-accept too, or
  local SOCKS/IPC listeners and LAN services would be blocked
  inbound by our own block-all.
- **IPv6**: block-all, DNS block, TUN, loopback and LAN sets all
  have v6 forms on the v6 layers; a v4-only set would leak v6.
- **Include-mode partial**: split include suppresses block-all
  (non-listed apps go direct by design) and with it the global
  DNS block (direct apps keep their resolver). Protection is
  `ProtectionLevel::Partial`, logged as such and noted in the
  connect status — never reported as full kill-switch
  protection. Included apps carry per-app DNS blocks
  (app-id AND remote-port 53/853) instead.
- **Exclude mode**: listed apps are permitted past block-all,
  but with the kill switch on their DNS/DoT is still blocked
  off-TUN (names resolve inside the tunnel). With the kill
  switch off, excluded apps resolve direct — noted honestly in
  the connect status.
- **App-id specs**: multi-condition specs (AND semantics) are
  validated before install (`validate_filter_specs`): absolute
  drive/UNC paths only, no wildcards, no `%env%` paths, no
  port 0, prefix/family must match the layer. A malformed app
  fails connect with a named error instead of aborting the WFP
  transaction and dropping the permits with it. File existence
  is checked by `FwpmGetAppIdFromFileName0` at install time.

## Per-app routing: best-effort, honestly

WFP filters without a callout driver cannot *route* per app;
they can only permit/block at ALE auth-connect/accept. What is
enforced:

- Include: listed apps are blocked on every interface except
  the TUN (TUN permit outranks the app block), plus per-app
  DNS blocks. Non-listed apps are not blocked — but the device
  `/1` capture routes still deliver their packets to the TUN,
  so "direct" for them is **not guaranteed**.
- Exclude: listed apps are permitted past the kill-switch
  block-all — but capture routes still deliver their packets
  to the TUN, so bypass is **not guaranteed**.

True per-app routing needs an ALE redirect callout driver
(kernel component, signing/WHQL considerations) and is out of
scope. `split_tunnel::routing_guarantee` is the exact wording
used in logs/status; do not upgrade it without the driver.

## Verification

Unit tests: chain matrix completeness (5×9, 8 supported),
impossible-combo errors, outer-port collisions; DNS-block
v4/v6 + weight ordering, LAN set, include-partial + per-app
DNS, spec validation; split decisions, app-path validation,
guarantee wording. WFP installation itself is Windows-only and
not runtime-verified here; `kill_switch_enforced` is only true
while a session is actually installed.
