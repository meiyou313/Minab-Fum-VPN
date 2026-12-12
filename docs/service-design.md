# Windows service design — Minab Fum VPN

Status: phase 2. Implemented code is in `crates/ipc`, `crates/core` and
`crates/service`; this document records the decisions and the parts
that are designed but **not yet implemented**. Nothing in this build
creates a tunnel, an adapter, a route, or a firewall filter, and the
service says so in every response (no fake connected / fake kill
switch states).

## Shape

```
Tauri app (user session, never elevated)
   │  newline-JSON over \\.\pipe\minab-fum-vpn-service
   ▼
minab-fum-service (LocalSystem, Windows service)
   ├── state machine + log ring          (state.rs — implemented)
   ├── IPC server                        (ipc_server.rs — console loop
   │                                      implemented; named-pipe
   │                                      transport NOT yet)
   ├── Wintun adapter lifecycle          (wintun.rs — state machine
   │                                      implemented; DLL calls NOT yet)
   ├── route/DNS transactions            (routes.rs — logic implemented;
   │                                      IP Helper executor NOT yet)
   ├── kill switch (WFP filter specs)    (killswitch.rs — spec
   │                                      generation implemented;
   │                                      Fwpm* install NOT yet)
   ├── split tunnel (per-exe decisions)  (split_tunnel.rs — logic
   │                                      implemented; enforcement NOT yet)
   └── core transport (aether sidecar)   (docs/core-integration.md)
```

The UI never elevates. Everything needing Administrator — adapter,
routes, DNS, WFP — lives in the service. The app only sends intent
(`Connect{config}`, `Disconnect`, `SetKillSwitch`, …) and renders the
status the service reports.

## Wintun vendoring decision

**Decision: load `wintun.dll` dynamically at runtime from the
service's own install directory.** Not linked at build time, not
searched on `PATH`, not downloaded at runtime.

- The loader resolves the exports listed in
  `crates/service/src/wintun.rs` (`REQUIRED_EXPORTS`:
  `WintunCreateAdapter`, `WintunStartSession`, `WintunReceivePacket`,
  …) via `LoadLibraryExW` with `LOAD_LIBRARY_SEARCH_APPLICATION_DIR |
  LOAD_LIBRARY_SEARCH_SYSTEM32`, then `GetProcAddress` per export. A
  missing export is a clean startup error naming the export.
- Before loading, verify the DLL's Authenticode signature chains to
  the expected publisher and pin the expected version; refuse to load
  an unsigned/replaced DLL. (The service runs as LocalSystem — a
  planted DLL next to it would be a privilege-escalation gift, so the
  install directory must also be admin-writable only.)
- The installer ships the DLL next to `minab-fum-service.exe`. The
  adapter is created with a pinned name + GUID so the NLA identity
  and firewall profile are stable across reconnects (upstream's FCAE
  bridges pin a GUID for the same reason:
  `core/fcae-ffi/bridges/hev-socks5-tunnel/src/lib.rs`,
  `WINTUN_ADAPTER_GUID`).
- Session ring capacity: power of two, 128 KiB–64 MiB per the Wintun
  API; default 2 MiB (`DEFAULT_RING_CAPACITY`). Packet buffers sized
  for the 64 KiB max IP packet. Adapter MTU comes from the per-method
  MTU setting (`minab_fum_core::MtuSettings`).

**Licence: UNVERIFIED.** Wintun is a WireGuard LLC / Jason Donenfeld
project. What was verified from the upstream clone in this repo:
`core/fcae-ffi/buildtools/src/wintun.rs` downloads
`https://www.wintun.net/builds/wintun-0.14.1.zip` at build time and
stages `wintun.dll` (or takes `WINTUN_DLL` from the environment);
several FCAE bridges then embed it (`include_bytes!`) or expect it in
the application directory. No Wintun licence text was found in the
upstream clone, and the redistribution terms were **not** verified
against wintun.net during phase 2. Before any public release:
read the current Wintun licence/prebuilt-binary terms, confirm
redistribution inside our installer is permitted (and under what
attribution/signature conditions), record the exact version + SHA-256
we ship, and prefer fetching the pinned official build in CI over
committing the binary to git. Do not ship until this is verified.

## Route / DNS transaction and rollback

Implemented as pure logic in `crates/service/src/routes.rs`
(`RoutePlan`, `RouteTransaction`, `Executor` trait); the Windows
executor (IP Helper `CreateIpForwardEntry2`/`DeleteIpForwardEntry2`,
`SetInterfaceDnsSettings`) is not written yet, and the shipped
`StubExecutor` fails every step so executing a plan changes nothing.

Apply order (leak-safe) and exact-reverse rollback:

1. **Endpoint bypass host routes** (`/32` or `/128` via the physical
   gateway) — first, so core traffic to the VPN endpoint never enters
   the tunnel it is building.
2. **Tunnel routes** `0.0.0.0/1` + `128.0.0.0/1` into the TUN
   instead of replacing the default route: the original default
   survives, rollback is just deleting our two routes, and bypass
   routes keep resolving.
3. **DNS last**: set the TUN interface's resolvers only once tunnel
   routes exist. The pre-change resolver list is snapshotted in the
   plan (`DnsChange.previous`); rollback restores exactly it (empty =
   back to automatic/DHCP).

Failure semantics: the transaction records each applied step; the
first failure rolls back exactly the applied steps in reverse and
reports `ApplyFailed { rolled_back, rollback_failures }`. Rollback
failures are surfaced, never swallowed — leftover routes/DNS are a
user-visible incident, and the log must say what may remain.

Still to design/implement with the executor:

- **IPv6**: capture (`::/1` + `8000::/1`) or block via WFP when the
  tunnel is v4-only. Until decided, the plan must not claim IPv6
  coverage; the kill switch already blocks v6 outside the TUN when
  enabled, which is the safe default pairing.
- **Crash recovery**: persist the applied plan (JSON in
  `%ProgramData%\MinabFum\state\`) before applying; on service start,
  if a persisted plan exists and no session is active, roll it back
  before accepting connects. Same for DNS snapshot.
- **Network change**: gateway/interface changes mid-session (Wi-Fi
  roam, cable pull) invalidate bypass routes; watch
  `NotifyIpInterfaceChange`/`NotifyRouteChange2` and rebuild or
  fail the session honestly (status `Degraded`/`Failed`, never
  silently "connected" over a dead path).

## Kill switch (WFP) and crash safety

Filter-spec generation is implemented in
`crates/service/src/killswitch.rs`; installation is not
(`apply()` returns an honest error, status reports
`kill_switch_enforced: false`).

Policy when enabled (weights: permits above block-all):

| Weight | Action | Match |
|---|---|---|
| 0x5000 | Permit | service/core executable (endpoint traffic) |
| 0x4000 | Permit | TUN interface LUID (all ALE layers, v4+v6) |
| 0x3000 | Permit | loopback |
| 0x2800 | Permit/Block | split-tunnel app rules (see below) |
| 0x2000 | Permit | LAN nets (only if user opted in) |
| 0x1000 | Block | everything, ALE auth-connect + auth-receive, v4+v6 |

Installation plan: one WFP provider + sublayer owned by the service,
filters added inside a **dynamic session**
(`FwpmEngineOpen0` with `FWPM_SESSION_FLAG_DYNAMIC`). If the service
process dies, Windows removes the session's filters automatically —
the machine is not left permanently offline by a crashed service.

That trades against the opposite failure: tunnel drops while the
service lives. Crash-safety therefore needs both halves:

- **Watchdog in the service**: while kill switch is desired, a
  monitor checks tunnel health (core process alive, TUN session up,
  recent byte movement). On tunnel loss it keeps the block-all in
  place (status `Degraded`/`Failed`, UI shows "kill switch holding")
  and only removes filters on explicit disconnect, successful
  reconnect, or user turning the kill switch off.
- **Service restart recovery**: on start, read persisted intent. If
  the previous run died mid-session with kill switch desired,
  re-install block-all *before* reporting ready, then either
  reconnect or wait for the user — never come up unprotected and
  silent. (The dynamic-session gap between crash and restart is
  unavoidable without persistent filters; persistent filters risk a
  permanently offline machine after uninstall, so dynamic +
  fast restart via SCM failure actions is the chosen balance. SCM
  recovery: restart on failure, 5 s delay, reset count daily.)

DNS leak note: block-all covers port 53 to physical resolvers like
any other traffic; DNS only resolves via the TUN resolver (or the
core's encrypted-DNS front). LAN permit, if enabled, re-opens LAN
DNS — the UI must say so.

## Split tunneling (per-executable)

Decision logic in `crates/service/src/split_tunnel.rs`
(`All` / `Include` / `Exclude`, normalised exe paths). Windows has no
per-app routing table, so enforcement is WFP app-id filters
(`FWPM_CONDITION_ALE_APP_ID`, derived from the exe path by the
executor) combined with the route plan:

- **Exclude** (listed apps go direct): permit those app-ids above
  block-all so they may use the physical interface while the `/1`
  routes capture everything else. Caveat, to state in the UI: an
  excluded app still uses the system resolver (TUN DNS), so its DNS
  queries travel through the tunnel even though its data does not.
  WFP cannot pin DNS per-app; full exclusion would need a local DNS
  proxy with per-app policy — future work, not claimed now.
- **Include** (only listed apps use the tunnel) — the hard mode:
  routes alone cannot express it. Plan: keep the physical default
  route for everyone; install block-anywhere app filters for listed
  apps at split weight (0x2800), relying on the higher-weight
  TUN-interface permit (0x4000) to let those apps' tunnel traffic
  through; steer listed apps into the TUN with the `/1` routes.
  Non-listed apps then need their traffic kept *off* the TUN despite
  the `/1` routes — that requires either policy routing by app
  (not available) or blocking non-listed apps on the TUN interface,
  which WFP can only do by enumerating apps (impossible). Honest
  consequence: true include-mode needs the packet path to make the
  decision (TUN packet pump inspecting the owning process per flow,
  e.g. via `GetExtendedTcpTable` attribution), or a SOCKS-mode
  fallback for included apps. This is an open design item; the
  decision logic and spec generation are ready, enforcement is
  **not** claimed. Do not ship an include toggle that silently
  behaves like `All`.
- Interaction with kill switch: in exclude/include modes the
  block-all must not block the apps the user explicitly sent direct.
  The weight bands above encode that ordering; the state machine
  must refuse combinations it cannot honour (e.g. kill switch +
  include-mode before the packet-pump decision lands) with a clear
  error rather than a partial policy.

Child processes: app-id filters match the exact executable; helpers
spawned by a listed app (updaters, renderers with different exe
names) are different app-ids. The UI should warn, matching how other
Windows VPNs behave.

## IPC security

Protocol: `crates/ipc` — newline-delimited JSON, request/response
envelopes with correlation ids, 1 MiB frame cap. No credentials or
identity material cross IPC; `Connect` carries settings only.

Named-pipe server (not yet implemented — see below) must:

- Create the pipe with `CreateNamedPipeW` and an explicit security
  descriptor: `LocalSystem` + `Administrators` full, and the
  interactive user who owns the app session read/write. Nobody else.
  Default pipe ACLs are world-accessible and unacceptable for a
  privileged service.
- Use `PIPE_REJECT_REMOTE_CLIENTS`, message-agnostic byte mode with
  our newline framing, and a bounded instance count.
- Verify the connecting client's session/user
  (`GetNamedPipeClientProcessId` + token check) as defence in depth;
  reject clients from other sessions/users.
- Cap frame size while reading (the current `read_frame` buffers a
  whole line before the length check; the ACL bounds who can connect,
  but the real server should read with a hard cap).
- Treat every request as untrusted input: config validation happens
  in `minab_fum_core::CoreConfig::validate` and again at use sites
  (paths, ports, MTU). The service must never execute a path, load a
  DLL, or write a file named by IPC input.

Why it is not implemented in phase 2: creating a pipe *server* with
an ACL needs Win32 calls; `std::fs::OpenOptions` on `\\.\pipe\...`
can only open an existing pipe as a client and cannot set a security
descriptor. A std-only imitation would either not work or run with
default permissions, so `run_named_pipe_server()` returns a clear
error instead. The `--console` stdin/stdout loop implements the full
protocol today for development and tests. Next step: add
`windows-sys` (target-gated, minimal features:
`Win32_System_Pipes`, `Win32_Security`, `Win32_Storage_FileSystem`)
and implement the server behind `cfg(windows)`, keeping the
non-Windows stub error.

## Service install / elevation flow

Designed, not implemented (`--install`/`--uninstall` exit with an
honest "not implemented" message):

1. Installer (MSI/NSIS, elevated once) copies app + service +
   `wintun.dll` + core sidecar into an admin-writable-only program
   directory, creates `%ProgramData%\MinabFum\` (identity, state,
   logs; ACL: SYSTEM + Administrators + the owning user read for
   logs only — identity file SYSTEM/Administrators only).
2. Register the service: `CreateServiceW`, name `MinabFumService`,
   `SERVICE_AUTO_START` (so kill-switch intent can be re-armed at
   boot), `LocalSystem`, failure actions = restart (see watchdog).
   Binary path quoted; no user-writable directories in the path.
3. First run: the app checks service presence/version over IPC
   (`Ping` → protocol + service version). If missing/outdated, it
   explains and offers repair via the installer — the app itself
   never self-elevates or writes service registration.
4. Uninstall: stop service, roll back routes/DNS, remove WFP session
   (dynamic — closing the engine handle suffices), delete adapter,
   unregister service, then remove files. Persisted kill-switch
   intent must not survive uninstall.
5. Updates: stop service → replace binaries → start → version check
   via `Ping`; refuse to connect on protocol-version mismatch with a
   clear message instead of undefined behaviour.

## What is implemented vs designed (phase 2)

Implemented and unit-tested: IPC types + framing, core config +
validation + `AETHER_*` projection, stub transports, service state
machine + log ring, console IPC loop, route/DNS transaction logic,
kill-switch + split-tunnel spec generation, Wintun state machine,
arg parsing.

Designed only: named-pipe transport + ACL, Wintun DLL loading and
packet pump, IP Helper route/DNS executor, WFP installation +
watchdog, include-mode enforcement, service install/uninstall,
crash-recovery persistence, aether core integration.
