# TUN bridge (tun2socks role) — evaluation and plan

Phase 3b. The core sidecar publishes loopback SOCKS5; something must
bridge the Wintun adapter's IP packets to that listener. Android
offers three engines in settings (BadVPN, Zeptun, Hev). This document
records the Windows evaluation; code skeleton is
`crates/service/src/tun_bridge.rs` (interfaces + pure helpers, pump
honestly `NotImplemented`).

## Candidates

| Option | What it is | Windows fit | Cost / risk |
| --- | --- | --- | --- |
| **Rust stack (smoltcp) in the service** | Terminate TCP/UDP in a userspace stack, re-dial each flow via SOCKS5 CONNECT / UDP ASSOCIATE | Pure Rust, same toolchain as the service; smoltcp is already an aether dependency (netstack), so its behaviour under this workload is upstream-proven | We write flow table, DNS interception, ICMP handling, MTU/fragmentation policy. Largest code we own, but no new native build |
| hev-socks5-tunnel (Hev) | C library Android uses; also used by FCAE bridges upstream | Cross-platform C; upstream FCAE already bridges it with Wintun on Windows (`core/fcae-ffi/bridges/hev-socks5-tunnel`) | Native build in CI, C memory-safety surface in a SYSTEM process, licence to verify (MIT-family, UNVERIFIED here), prebuilt `.a` expectations upstream |
| BadVPN tun2socks + lwIP | The original Android engine | Old C codebase, lwIP config burden, UDP via separate udpgw channel | Ageing, hardest to maintain; no advantage over Hev |
| Zeptun | Android engine (`dev.zeptun`, `zeptun.h`) | No Windows source identified in the upstream clone | Cannot port what we cannot see; settings value round-trips only |
| FCAE bridges wholesale | Upstream `core/fcae-ffi` runtime + bridges | Already contains Windows TUN code | GPL-3.0 workspace, large surface (Psiphon/Tor/TUN), build tools download wintun; adopting it re-opens the sidecar-vs-library decision |

## Decision

**Build the Rust stack (smoltcp) in the service.** Reasons: one
language/toolchain in the privileged process, no C parser facing raw
packets as SYSTEM, and the SOCKS seam stays exactly as Android's.
Hev is the documented fallback if smoltcp throughput/latency proves
inadequate on a real machine — measured, not assumed.

The Android TUN-engine picker stays in settings for parity; on
Windows only the Rust engine will exist initially, and selecting
BadVPN/Hev/Zeptun must produce an honest error, never a silent
substitution (encoded in `tun_bridge::TunBridge::run`).

## Pump design (to implement)

1. Wintun session ring ↔ pump threads (receive: OS→flows; send:
   flows→OS), ring capacity per service-design.md.
2. Flow table keyed by (protocol, src, dst, ports); TCP flows get a
   smoltcp socket + SOCKS CONNECT (domain form when SNI/DNS sniffing
   identifies the name, IP form otherwise); UDP flows get one SOCKS
   UDP ASSOCIATE association per flow (header framing already
   implemented/tested in `tun_bridge.rs`), honouring
   `AETHER_LOCAL_UDP_ASSOCIATE=1` which the supervisor sets.
3. DNS: queries to the TUN resolver are answered through the tunnel
   (engine resolver / SmartDns front), never the physical resolver.
4. ICMP echo: answered locally or tunnelled per Android behaviour —
   decide during implementation, document in UI if it differs.
5. MTU: adapter MTU = per-method setting, clamped to the tunnel MTU
   the engine reports; fragmentation blackholes are a test item.
6. Counters: pump byte counts feed Traffic monitor / session stats
   (the honest source, replacing sidecar log parsing).
7. Split-tunnel include mode needs per-flow process attribution —
   the pump is where that decision can live (service-design.md).

## Honest status

Interfaces, packet classification and UDP framing are implemented
and unit-tested. The pump, smoltcp integration and Wintun session
I/O are **not** implemented; `run()` returns an error saying so.
Nothing has been run on Windows.
