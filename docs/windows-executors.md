# Windows executors — phase 6 status

Implemented in code, **not yet run on a real Windows machine**.
First compile is Windows CI (`windows-sys` 0.59 signatures are the
main risk); runtime behaviour must be verified on Windows 10/11
before any of this is claimed working. No fake states anywhere:
`Connected` still requires a transport data-plane proof and
`kill_switch_enforced` is only true while a WFP session is
installed.

## What landed

| Piece | Where | Real / skeleton |
|---|---|---|
| Named-pipe server | `crates/service/src/ipc_server.rs` | Real: `CreateNamedPipeW`, SDDL ACL (SYSTEM + Administrators full, interactive console user read/write via `WTSQueryUserToken`, nobody else), `PIPE_REJECT_REMOTE_CLIENTS`, first-instance anti-squat, ≤4 instances, per-client session + token-SID verification, capped frame reader |
| IPC client | `crates/ipc/src/client.rs`, app `tunnel_status` | Real: app reads service status over the pipe; absent service → honest disconnected + `service_available: false`; `service_version` Ping with protocol-skew check |
| Wintun loader | `crates/service/src/wintun.rs` | Real: `LoadLibraryExW` on `wintun.dll` beside the exe (app-dir + System32 search only), all 14 exports resolved by name, adapter create/open with pinned GUID, LUID, session start/end, read-wait event, `PacketIo` over the session ring. DLL fetched pinned+hashed in CI packaging, never committed |
| Routes | `crates/service/src/routes_win.rs` | Real: `CreateIpForwardEntry2`/`DeleteIpForwardEntry2`, idempotent add/delete; adapter address (`CreateUnicastIpAddressEntry`) + MTU (`SetIpInterfaceEntry`) helpers |
| DNS | `routes_win.rs` | Real: `SetInterfaceDnsSettings` (`DNS_SETTING_NAMESERVER`, +IPv6 flag for v6 resolvers), GUID from interface index; empty previous list restores DHCP |
| Crash recovery | `routes_win.rs`, `main.rs` | Real: plan persisted to `%ProgramData%\MinabFum\state\route-plan.json` before apply (write-then-rename), rolled back on next service start, cleared only after successful rollback. Logic unit-tested with a fake executor |
| Kill switch | `crates/service/src/killswitch.rs`, `state.rs` | Real: WFP provider + sublayer + filters in a dynamic session, one transaction (abort + close on any failure), app-id/interface/loopback/LAN conditions, removal by closing the session. Watchdog decision logic + intent persistence/re-arm on service start, unit-tested. Armed-vs-enforced is explicit in status |
| Service install | `crates/service/src/service_install.rs` | Real: SCM create (auto-start, LocalSystem, quoted path), description, failure actions (restart 5 s ×3, daily reset), idempotent install, stop-then-delete uninstall, SCM dispatcher + control handler, console fallback when not SCM-launched |
| Elevation helper | app `install_service_elevated` / `uninstall_service_elevated` | Real: one UAC `runas` prompt running `minab-fum-service.exe --install/--uninstall` beside the app, exit code checked, decline reported honestly. The app never elevates itself |
| TUN bridge | `crates/service/src/tun_bridge.rs` | Working skeleton: smoltcp 0.14 (same line as vendored aether) packet device + interface, per-flow TCP listen-on-destination relayed via SOCKS5 CONNECT, UDP via SOCKS5 UDP ASSOCIATE, counters. Pure helpers + SOCKS framing unit-tested |

## Honest gaps / next steps

1. **Connect path not wired yet**: adapter creation → address/MTU →
   route plan execute → bridge pump → kill-switch install with the
   real TUN LUID is sequenced in design but not yet orchestrated in
   `state.rs::connect`. Until then the kill switch stays
   armed-pending in VPN mode (installing without the TUN permit
   would block the tunnel itself) and no device-wide traffic flows.
2. **Wintun DLL Authenticode verification** implemented
   (`WinVerifyTrust`, generic verify v2, no UI, offline
   revocation): unsigned/tampered DLLs fail closed before load.
   Publisher-name pinning still open.
3. **Bridge skeleton limits**: SOCKS dials block the pump (5 s
   connect timeout), ICMP is dropped, DNS has no special
   interception, destination IPs accumulate as interface addresses
   for the session, UDP flows never expire.
4. **Split-tunnel enforcement** (WFP app-id rules from
   `split_tunnel.rs`) not installed yet; include-mode still needs
   the per-flow attribution decision (docs/service-design.md).
5. **IPv6 capture/block** decision still open; kill switch blocks
   v6 outside the TUN when enforced, which is the safe pairing.
6. **Network-change watching**: `NotifyRouteChange2` wakeup wired (snapshot within ~250 ms of a route change; 5 s poll + sleep detection remain as fallback).
7. CI still needs: `cargo test` for the workspace crates, Wintun
   DLL fetch+hash in packaging, sidecar builds. Workflow edits go
   through the browser editor (connector lacks workflows
   permission).

## Verification checklist (real Windows)

- [ ] `cargo test` green in CI incl. new pure-logic tests
- [ ] Service installs, starts as LocalSystem, pipe ACL admits only
      the interactive user (test from a second user/session)
- [ ] App status reflects service; absent service renders honestly
- [ ] Adapter appears with pinned name/GUID; address + MTU applied
- [ ] Routes/DNS apply + rollback; kill the service mid-session and
      confirm next start rolls back and re-arms the kill switch
- [ ] Kill switch blocks non-tunnel traffic (v4+v6), tunnel and
      service still pass; crash removes filters (dynamic session)
- [ ] Bridge moves real TCP/UDP through the SOCKS core; counters
      match traffic monitor
- [ ] Uninstall stops, unregisters, leaves no routes/DNS/filters
