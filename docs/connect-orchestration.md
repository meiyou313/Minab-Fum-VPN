# Connect orchestration — phase 7 part A

Implemented in code, **not yet run on a real Windows machine**.
First compile is Windows CI; runtime behaviour must be verified
on Windows 10/11 before any of this is claimed working. No fake
states: `Connected` requires transport data-plane proof **and**
(VPN mode) completed adapter/routes/DNS/bridge/WFP setup.

## Sequence (`state.rs::connect_internal`)

Preflight (VPN mode only, before any engine starts): Windows +
signed `wintun.dll` beside the service exe, else honest
`NotImplemented` and nothing is started. On non-Windows, VPN
mode always fails this way; SOCKS mode remains available.

1. Transport `start` (existing per-protocol engines).
2. Bounded wait for data-plane proof: poll every 500 ms until
   the transport reports `Connected` (its own proof: SOCKS
   handshake + real fetch), `Failed`, or the 180 s timeout
   (`MINAB_FUM_CONNECT_TIMEOUT_SECS` overrides for development).
   Progress is logged every 15 s. **Trade-off:** the Connect IPC
   request blocks for the wait and the state mutex blocks other
   IPC meanwhile. Returning `Connecting` early and wiring the
   TUN from a later poll was rejected: status could then claim
   `Connected` (transport-proven) before routes exist.
3. VPN mode:
   - Wintun adapter create/open (pinned GUID), session start,
     LUID → interface index (`ConvertInterfaceLuidToIndex`).
   - Address `10.0.0.1/8` (Android `selectPrivateAddress`
     first candidate; the local-collision check that picks
     172.16/192.168/169.254 ranges is **not ported yet**) and
     per-method MTU.
   - Route plan persist-then-apply (`execute_persisted`):
     endpoint bypass host route (only when a manual endpoint
     IP is pinned — see limits), `0.0.0.0/1` + `128.0.0.0/1`
     into the TUN, DNS on the TUN interface last. Resolvers:
     plain-IP entries from config; encrypted entries
     (`tls://`/`https://`) cannot be interface name servers
     and are skipped with a logged count; empty → `1.1.1.1`,
     `8.8.8.8` (Android's pair). Previous DNS on the fresh
     adapter is empty, so rollback restores DHCP/automatic.
   - smoltcp bridge pump thread owning the adapter, dialling
     the internal SOCKS port (1819).
   - WFP session: kill switch (if desired) + split-tunnel app
     rules in one dynamic session with the real TUN LUID.
     Install failure **fails the connect** in VPN mode — the
     user asked for protection/routing rules we could not
     install, and claiming Connected without them would lie.
   - Only then: `Connected` with exit IP/country/latency from
     the transport proof. Warning notes (missing bypass, DNS
     skips, split limits) ride in `status.message` and the log.
4. SOCKS mode: no adapter/routes/bridge. Kill switch installs
   as before; failure is noted in `status.message` and
   `kill_switch_enforced` stays false, but the proven proxy
   session is real so connect succeeds. Split tunneling is
   not enforced in SOCKS mode (noted, not faked).

Any failure after transport start rolls back in reverse
(WFP seal restore when the kill switch is desired, bridge
stop+join closing the adapter, route/DNS rollback, address
removal, adapter close), stops the transport, and reports
`Failed` naming the stage.

Disconnect is the same reverse order: WFP seal (desired) or
removal first so the leak window stays shut, watcher stop,
bridge stop (final counters logged), route/DNS rollback,
transport stop. An armed-but-never-connected kill switch does
not suddenly seal on a bare Disconnect.

## Traffic counters

Bridge counters are shared atomics (`tun_bridge::SharedCounters`)
written by the pump thread after every iteration and read by
status IPC. VPN mode reports bridge bytes (device truth:
`bytes_to_os` = download, `bytes_from_os` = upload) with
down/up bps from counter deltas (`orchestration::RateTracker`;
first sample is a baseline, rate 0 — no invented rates).
SOCKS mode reports transport counters. The two are never
summed: they count the same bytes at different layers.

## Network-change / sleep recovery (`netwatch.rs`)

Polling fallback (no `NotifyRouteChange2` yet): a thread
snapshots the physical default route every 5 s
(`GetIpForwardTable2`, lowest-metric `0.0.0.0/0` with a real
gateway; our /1 capture routes never match) and detects
sleep/wake by wall-clock vs monotonic divergence (>30 s).

The thread only queues an event; execution happens in
`state.rs` on the next **GetStatus** poll (the IPC server
owns the state mutex; GetLogs never blocks on recovery).
Meanwhile status is `Degraded`, never `Connected`.

Policy (pure `decide`/`restart_action`, unit-tested, mirroring
Android): gateway changed/restored or wake → re-apply
routes/DNS against the new gateway first (transport keeps
running); re-apply failure, transport `Failed`/`Degraded`,
or bridge-thread death → restart with Android backoff
5/15/30/60/120 s repeating, `Degraded` with next-attempt
message between tries, user Disconnect cancels. Gateway lost
→ `Degraded` wait with backoff until it returns.
`auto_reconnect: false` → no restart, stays `Degraded` for
the user. A disconnected service never resurrects a tunnel
on network change.

## Split tunneling (WFP per-app)

Config: `split_tunnel { mode: all|include|exclude, apps:
[absolute exe paths] }` in `CoreConfig` (relative paths are
rejected — WFP app-id derivation would match nothing).
Include with an empty app list is rejected at connect
(include-nothing must not report Connected). Specs come from
the existing `split_tunnel::app_filter_specs` decision logic
and install in the same WFP session as the kill switch
(weights: block-all `0x1000` < LAN `0x2000` < split `0x2800`
< loopback `0x3000` < TUN `0x4000` < service `0x5000`).

Honest limits — WFP filters without a callout driver cannot
*route* per app:

- **Include:** listed apps get an app-id block that the
  higher-weight TUN permit overrides, so they can only use
  the tunnel. Kill-switch block-all is suppressed so
  non-listed apps may go direct — but the device /1 capture
  routes still deliver non-listed traffic into the TUN, so
  "direct" is **not achieved** by filters alone. The kill
  switch is therefore partial in include mode; this is
  logged and put in `status.message`, and
  `kill_switch_enforced` means "kill-switch filters
  installed", not "block-all present".
- **Exclude:** listed apps are permitted past the kill-switch
  block-all, but capture routes still deliver their packets
  to the TUN. Bypass is **not achieved** by filters alone.
- True per-app routing needs an ALE bind/connect-redirect
  callout driver (kernel component, signing, HLK) — out of
  scope here. Until then split mode changes WFP permission,
  not route selection, and the UI must not claim otherwise.

## Known gaps / risks (verify on Windows)

1. **Endpoint capture loop:** when the engine scans for its
   endpoint, the service does not know the endpoint IP, so no
   bypass host route is pinned and the /1 pair may capture
   the core's own endpoint traffic into the TUN. The vendored
   core has no Windows socket-protect (`IP_UNICAST_IF`) path.
   Whether already-established core sockets survive the route
   change is unverified. Mitigations today: pinned manual
   endpoint gets a bypass route; every such connect logs the
   warning. Real fix options: core socket binding to the
   physical interface, endpoint reporting from the core, or
   an ALE redirect callout.
2. IPv6: no TUN v6 address/routes; kill switch blocks v6
   outside the TUN when enforced. Without the kill switch,
   v6 traffic is **not captured** — not claimed otherwise.
3. WFP session replacement (seal ↔ session filters) closes
   the old dynamic session before installing the new one:
   a brief unfiltered instant. WFP has no atomic session
   swap; a single persistent session with filter add/delete
   would close this.
4. TUN address collision check (Android range selection)
   not ported; `10.0.0.1/8` may collide with a local 10/8
   network.
5. Connect/recovery execution blocks the IPC request (and
   state mutex) for the bounded wait. UI must tolerate a
   long Connect response / status poll during recovery.
6. Bridge skeleton limits from phase 6 remain (blocking
   SOCKS dials in the pump, no ICMP, no DNS interception,
   UDP flows never expire, destination IPs accumulate).
7. `windows-sys` 0.59 signatures for the new calls
   (`GetIpForwardTable2`, `FreeMibTable`,
   `ConvertInterfaceLuidToIndex`, `MIB_IPFORWARD_TABLE2`
   layout) are CI-first-compile risks, like phase 6.

## Verification checklist (real Windows)

- [ ] `cargo check --workspace` + `cargo test` green in CI
- [ ] VPN connect: adapter/address/MTU/routes/DNS applied,
      bridge moves TCP+UDP, counters match traffic monitor,
      exit info shown, kill switch blocks non-tunnel v4/v6
- [ ] Endpoint loop check: scanned-endpoint connect stays up
      after routes land (gap 1) — if it dies, that is the
      expected failure to fix next, not a surprise
- [ ] Failure injection: missing `wintun.dll`, bad DNS,
      kill-switch install failure → rollback leaves no
      routes/DNS/filters, status `Failed` with stage named
- [ ] Disconnect with kill switch on → seal blocks traffic;
      off → filters gone, routes/DNS restored
- [ ] Wi-Fi switch / cable pull / sleep-wake while connected
      → `Degraded`, recovery re-applies or restarts with
      backoff, never fake `Connected`
- [ ] Split include/exclude: filters present in
      `netsh wfp show filters`, limits match the notes above
- [ ] SOCKS mode unchanged; split/kill-switch notes honest
