//! Service state machine: handles IPC requests, owns the log ring,
//! the reported [`TunnelStatus`], and (phase 7) the full connect
//! orchestration.
//!
//! Honesty contract: `Connected` is only reported after a transport
//! proves traffic *and* (VPN mode) the adapter/routes/DNS/bridge/
//! WFP sequence completed; `kill_switch_enforced` is only true
//! while a WFP session with kill-switch filters is installed.
//! Any stage failure rolls back in reverse order, stops the
//! transport, and reports `Failed` with the stage that broke.
//! Sequence + rollback + limits: docs/connect-orchestration.md.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use minab_fum_core::logs::{LogFilter, LogLevel, LogRing, SOURCE_CORE, SOURCE_SERVICE};
use minab_fum_core::traffic::{MonthAccumulator, TrafficHistory, TrafficSample};
use minab_fum_core::{
    transport_for, CoreConfig, Protocol, SplitTunnelMode, StatusEvent, Transport,
    TransportError, TransportState, TunnelMode,
};
use minab_fum_ipc::{
    ErrorCode, IdentityAction, LogEntry, Request, Response, ShardNodesAction, TunnelState,
    TunnelStatus, PROTOCOL_VERSION,
};

use crate::chain::{ChainOuter, ChainTransport};
use crate::dns_tunnel_transport::{DnsTunnelPaths, DnsTunnelTransport, LanternTransport};
use crate::foxy_transport::{FoxyPaths, FoxyTransport};
use crate::lan_share::{
    install_firewall_rule, remove_firewall_rule, share_addresses, start_lan_share,
    LanShareFront,
};
use crate::killswitch::{
    generate_wfp_filters, load_intent, save_intent, FilterSpec, KillSwitchIntent,
    KillSwitchSession, WfpPolicy,
};
use crate::netwatch::{decide, restart_action, NetWatcher, RecoveryAction};
use crate::orchestration::{
    bridge_socks_addr, connect_wait_timeout, dns_servers_for, local_ipv4_addrs,
    manual_endpoint_ip, select_tun_ipv4, wait_for_transport,
    wait_for_transport_cancellable_live, BridgeHandle, RateTracker, TUN_IPV6,
};
use crate::psiphon_transport::{PsiphonPaths, PsiphonTransport};
use crate::routes::{RoutePlan, RouteTransaction};
use crate::routes_win::{
    default_ipv4_route, execute_persisted, interface_index_from_luid, platform_executor,
    rollback_persisted, set_adapter_address, set_adapter_mtu, DefaultRoute,
};
use crate::shard_transport::{ShardPaths, ShardTransport};
use crate::split_tunnel::{
    app_filter_specs, dns_leak_note, routing_guarantee, SplitMode, SplitTunnelConfig,
};
use crate::supervisor::{SidecarPaths, SidecarTransport};
use crate::tor_transport::{TorPaths, TorTransport};
use crate::tun_bridge::{BridgeConfig, BridgeEngine};
use crate::wintun::{AdapterConfig, WintunAdapter, DEFAULT_ADAPTER_GUID};

/// Log lines retained in memory for `GetLogs` (matches the
/// app-side buffer so both halves cover the same window).
pub const MAX_LOG_ENTRIES: usize = minab_fum_core::logs::DEFAULT_LOG_CAPACITY;

/// Byte budget for one Logs/Export IPC frame (frame cap is 1 MiB;
/// newest entries win when the ring holds more than fits).
const MAX_LOG_RESPONSE_BYTES: usize = 700_000;

fn unix_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn traffic_month_path() -> std::path::PathBuf {
    crate::routes_win::state_dir().join("traffic-month.json")
}

fn load_month_accumulator() -> MonthAccumulator {
    std::fs::read_to_string(traffic_month_path())
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn save_month_accumulator(month: &MonthAccumulator) {
    let path = traffic_month_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(text) = serde_json::to_string(month) {
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}

/// Everything one established session owns, torn down in reverse
/// connect order on disconnect / failure / restart.
struct ActiveSession {
    mode: TunnelMode,
    route_tx: Option<RouteTransaction>,
    bridge: Option<BridgeHandle>,
    tun_index: Option<u32>,
    endpoint: Option<IpAddr>,
    dns_servers: Vec<IpAddr>,
    physical: Option<DefaultRoute>,
    split: SplitTunnelConfig,
    rate: RateTracker,
    last_sample: Instant,
    started: Instant,
    watcher: Option<NetWatcher>,
    /// Share-over-LAN front + firewall rule port, when enabled.
    lan_share: Option<LanShareFront>,
    lan_firewall_port: Option<u16>,
}

struct PendingRecovery {
    action: RecoveryAction,
    due: Instant,
    reason: String,
}

pub struct ServiceState {
    status: TunnelStatus,
    /// Config of the last connect attempt (recovery reconnects
    /// with exactly this).
    last_config: Option<CoreConfig>,
    transport: Option<Box<dyn Transport>>,
    /// Installed WFP session (kill switch and/or split rules).
    wfp_session: Option<KillSwitchSession>,
    /// Whether the installed session contains kill-switch
    /// filters (a split-only session is not kill-switch
    /// enforcement).
    wfp_has_kill_switch: bool,
    tun_luid: Option<u64>,
    session: Option<ActiveSession>,
    pending_recovery: Option<PendingRecovery>,
    reconnect_attempt: u32,
    logs: LogRing,
    /// Traffic-monitor history + peaks for the current session.
    traffic_history: TrafficHistory,
    /// This-month total, persisted across service restarts.
    traffic_month: MonthAccumulator,
    last_month_save: Option<Instant>,
    /// Cumulative-counter baseline for lifetime totals.
    last_counter_down: u64,
    last_counter_up: u64,
    counters_primed: bool,
    connect_generation: u64,
    connect_cancel: Option<Arc<AtomicBool>>,
}

impl Default for ServiceState {
    fn default() -> Self {
        Self::new()
    }
}


/// Loopback SOCKS the LAN-share front relays to, per protocol.
/// VPN mode: the bridge address (Tor front 1821, else internal
/// 1819). SOCKS mode: each transport's own listener.
fn lan_upstream_addr(config: &CoreConfig) -> std::net::SocketAddr {
    use minab_fum_core::Protocol as P;
    if config.tunnel_mode == TunnelMode::Vpn {
        return bridge_socks_addr(config);
    }
    let port = match config.protocol {
        P::Tor => minab_fum_core::tor::TOR_FRONT_PORT,
        P::Foxy => minab_fum_core::foxy::FOXY_SOCKS_PORT,
        P::Shard => minab_fum_core::shard::SHARD_SOCKS_PORT,
        P::Lantern => minab_fum_core::lantern::LANTERN_SOCKS_PORT,
        P::DnsTunnel => {
            if config.dns_tunnel.method.uses_ssh() {
                minab_fum_core::dns_tunnel::DNS_TUNNEL_SSH_SOCKS_PORT
            } else {
                minab_fum_core::dns_tunnel::DNS_TUNNEL_SOCKS_PORT
            }
        }
        _ => config.socks_port,
    };
    std::net::SocketAddr::from(([127, 0, 0, 1], port))
}

impl ServiceState {
    pub fn new() -> Self {
        let mut state = ServiceState {
            status: TunnelStatus::default(),
            last_config: None,
            transport: None,
            wfp_session: None,
            wfp_has_kill_switch: false,
            tun_luid: None,
            session: None,
            pending_recovery: None,
            reconnect_attempt: 0,
            logs: LogRing::new(MAX_LOG_ENTRIES),
            traffic_history: TrafficHistory::default(),
            traffic_month: load_month_accumulator(),
            last_month_save: None,
            last_counter_down: 0,
            last_counter_up: 0,
            counters_primed: false,
            connect_generation: 0,
            connect_cancel: None,
        };
        // Restore persisted kill-switch intent (desired only;
        // enforcement re-arms via recover_kill_switch in service
        // mode, so constructing state never blocks traffic).
        state.status.kill_switch_desired = load_intent().desired;
        state.status.traffic_month_bytes =
            state.traffic_month.total_at(unix_ms_now());
        state.status.traffic_month_key = state.traffic_month.month_key.clone();
        state.log(
            "info",
            format!(
                "minab-fum-service {} started (phase 7: connect orchestration, \
                 bridge counters, network-change recovery, split-tunnel WFP)",
                env!("CARGO_PKG_VERSION")
            ),
        );
        state
    }

    pub fn status(&self) -> TunnelStatus {
        self.status.clone()
    }

    /// Service/orchestration log line.
    pub fn log(&mut self, level: &str, message: String) {
        self.log_source(level, SOURCE_SERVICE, message);
    }

    /// Engine/transport log line (Logs screen "Core" tab).
    pub fn log_core(&mut self, level: &str, message: String) {
        self.log_source(level, SOURCE_CORE, message);
    }

    pub fn log_source(&mut self, level: &str, source: &str, message: String) {
        self.logs.push(unix_ms_now(), level, source, message);
    }

    fn log_entries(
        &self,
        since: u64,
        filter: &LogFilter,
        limit: usize,
    ) -> Vec<LogEntry> {
        let lines = self.logs.query(since, filter, limit);
        // Keep the newest entries that fit one IPC frame.
        let mut budget = MAX_LOG_RESPONSE_BYTES;
        let mut keep_from = lines.len();
        for (index, line) in lines.iter().enumerate().rev() {
            let cost = line.message.len() + 96;
            if cost > budget {
                break;
            }
            budget -= cost;
            keep_from = index;
        }
        lines[keep_from..]
            .iter()
            .map(|line| LogEntry {
                seq: line.seq,
                unix_ms: line.unix_ms,
                level: line.level.clone(),
                source: line.source.clone(),
                message: line.message.clone(),
            })
            .collect()
    }

    fn logs_response(&self, since: u64, filter: &LogFilter, limit: usize) -> Response {
        Response::Logs {
            entries: self.log_entries(since, filter, limit),
            next_seq: self.logs.next_seq(),
            dropped: self.logs.dropped(),
            oldest_seq: self.logs.oldest_seq(),
        }
    }

    pub fn handle(&mut self, request: Request) -> Response {
        match request {
            Request::Ping => Response::Pong {
                protocol_version: PROTOCOL_VERSION,
                service_version: env!("CARGO_PKG_VERSION").to_string(),
            },
            Request::GetStatus => {
                self.refresh_transport_status(true);
                Response::Status {
                    status: self.status.clone(),
                }
            }
            Request::Connect { config } => self.connect(config),
            Request::Disconnect => self.disconnect(),
            Request::GetLogs { since } => {
                // No recovery execution on the logs path: it can
                // block for a reconnect, and log readers must
                // stay responsive. Status polls drive recovery.
                self.refresh_transport_status(false);
                self.logs_response(since, &LogFilter::default(), 0)
            }
            Request::GetLogsFiltered {
                since,
                min_level,
                source,
                query,
                limit,
            } => {
                self.refresh_transport_status(false);
                let filter = LogFilter {
                    min_level: min_level
                        .as_deref()
                        .and_then(LogLevel::parse),
                    source,
                    query,
                };
                self.logs_response(since, &filter, limit as usize)
            }
            Request::ClearLogs => {
                let removed = self.logs.clear();
                self.log("info", format!("log cleared ({removed} lines removed)"));
                self.logs_response(0, &LogFilter::default(), 0)
            }
            Request::ExportLogs {
                min_level,
                source,
                query,
            } => {
                self.refresh_transport_status(false);
                let filter = LogFilter {
                    min_level: min_level
                        .as_deref()
                        .and_then(LogLevel::parse),
                    source,
                    query,
                };
                let lines = self.logs.query(0, &filter, 0);
                // Newest lines that fit one frame; say so if cut.
                let mut budget = MAX_LOG_RESPONSE_BYTES;
                let mut keep_from = lines.len();
                for (index, line) in lines.iter().enumerate().rev() {
                    let cost = line.message.len() + 64;
                    if cost > budget {
                        break;
                    }
                    budget -= cost;
                    keep_from = index;
                }
                let kept = &lines[keep_from..];
                let mut text =
                    minab_fum_core::logs::format_log_export(kept, self.logs.dropped());
                if keep_from > 0 {
                    text = format!(
                        "export truncated to newest {} of {} matching lines\n{text}",
                        kept.len(),
                        lines.len()
                    );
                }
                Response::LogExport {
                    entries: kept.len() as u64,
                    dropped: self.logs.dropped(),
                    text,
                }
            }
            Request::GetTrafficHistory { limit } => {
                self.refresh_transport_status(false);
                let (average_down_bps, average_up_bps) =
                    self.traffic_history.average_bps();
                Response::TrafficHistory {
                    samples: self.traffic_history.samples(limit as usize),
                    peak_down_bps: self.traffic_history.peak_down_bps(),
                    peak_up_bps: self.traffic_history.peak_up_bps(),
                    average_down_bps,
                    average_up_bps,
                    traffic_month_bytes: self.status.traffic_month_bytes,
                    traffic_month_key: self.status.traffic_month_key.clone(),
                }
            }
            Request::ClearGatewayCache => {
                if self.session.is_some() || self.transport.is_some() {
                    Response::error(
                        ErrorCode::Busy,
                        "disconnect before clearing saved gateways",
                    )
                } else {
                    let dir = SidecarPaths::resolve().data_dir;
                    match crate::supervisor::clear_gateway_cache_in(&dir) {
                        Ok(removed) => {
                            self.log(
                                "info",
                                format!(
                                    "gateway cache cleared ({removed} file(s) removed)"
                                ),
                            );
                            Response::GatewayCacheCleared { removed }
                        }
                        Err(message) => {
                            self.log("error", message.clone());
                            Response::error(ErrorCode::Internal, message)
                        }
                    }
                }
            }
            Request::SetKillSwitch { enabled } => self.set_kill_switch(enabled),
            Request::Identity { action } => {
                // Mutating identity while a tunnel runs could swap
                // the account under a live session; refuse honestly.
                // Status/Export are read-only and always allowed.
                // Provision may block up to 300 s in the sidecar;
                // that stalls this request only (documented in
                // docs/identity-packaging.md).
                let mutating = matches!(
                    action,
                    IdentityAction::Provision { .. }
                        | IdentityAction::Import { .. }
                        | IdentityAction::Reset
                );
                if mutating && self.transport.is_some() {
                    self.log(
                        "warn",
                        "identity change refused: tunnel session active".to_string(),
                    );
                    Response::error(
                        ErrorCode::Busy,
                        "disconnect before changing the WARP identity".to_string(),
                    )
                } else {
                    crate::identity::handle_identity_action(action)
                }
            }
            Request::FoxyStoreTokens {
                access_token,
                refresh_token,
                expires_in_secs,
            } => {
                let foxy = crate::foxy_transport::FoxyTransport::new(
                    crate::foxy_transport::FoxyPaths::resolve(),
                );
                match foxy.store_tokens(
                    &access_token,
                    refresh_token.as_deref(),
                    expires_in_secs,
                ) {
                    Ok(()) => {
                        self.log("info", "Foxy sign-in stored".to_string());
                        Response::Ack
                    }
                    Err(e) => Response::error(ErrorCode::Internal, e),
                }
            }
            Request::FoxySignOut => {
                let foxy = crate::foxy_transport::FoxyTransport::new(
                    crate::foxy_transport::FoxyPaths::resolve(),
                );
                match foxy.sign_out() {
                    Ok(()) => Response::Ack,
                    Err(e) => Response::error(ErrorCode::Internal, e),
                }
            }
            Request::FoxyStatus => {
                // Network-blocking (Guardian mint + country ping);
                // the app calls it from a blocking task, never the
                // 2 s status poll.
                let foxy = crate::foxy_transport::FoxyTransport::new(
                    crate::foxy_transport::FoxyPaths::resolve(),
                );
                Response::Foxy {
                    status: foxy.account_status(),
                }
            }
            Request::ShardNodes { action } => {
                let mutating = matches!(
                    action,
                    ShardNodesAction::Import { .. }
                        | ShardNodesAction::ClearImport
                        | ShardNodesAction::SetSubscription { .. }
                );
                if mutating && self.transport.is_some() {
                    Response::error(
                        ErrorCode::Busy,
                        "disconnect before changing SHARD user nodes",
                    )
                } else {
                    let mut paths = ShardPaths::resolve();
                    let result = match action {
                        ShardNodesAction::Status => Ok(paths.user_nodes_status()),
                        ShardNodesAction::Import { text } => {
                            paths.import_user_nodes(&text)
                        }
                        ShardNodesAction::ClearImport => paths.clear_user_import(),
                        ShardNodesAction::SetSubscription { url } => {
                            paths.set_user_subscription(url)
                        }
                        ShardNodesAction::Update => paths.manual_update(),
                    };
                    match result {
                        Ok(status) => {
                            self.log(
                                "info",
                                format!(
                                    "SHARD node source {} ({} nodes)",
                                    status.source, status.node_count
                                ),
                            );
                            Response::ShardNodes { status }
                        }
                        Err(e) => Response::error(ErrorCode::InvalidConfig, e),
                    }
                }
            }
            Request::PsiphonRegions => {
                let (regions, live) = PsiphonPaths::resolve().merged_regions();
                Response::PsiphonRegions { regions, live }
            }
        }
    }

    fn make_transport(config: &CoreConfig) -> Box<dyn Transport> {
        // Generic chain (chain matrix in chain.rs): outer leg from
        // config, inner is the selected protocol. Impossible
        // combinations fail in ChainTransport::start with the
        // matrix reason; core validate() rejects them earlier.
        if let Some(outer_protocol) = config.chain_outer_protocol {
            if let Some(outer) = ChainOuter::from_protocol(outer_protocol) {
                return Box::new(ChainTransport::with_outer(outer, config.protocol));
            }
        }
        match config.protocol {
            protocol if protocol.is_warp_family() => Box::new(SidecarTransport::new(
                protocol,
                SidecarPaths::resolve(),
            )),
            Protocol::Tor if config.chain_tor_over_warp => {
                Box::new(ChainTransport::new(Protocol::Tor))
            }
            Protocol::Tor => Box::new(TorTransport::new(TorPaths::resolve(), None)),
            Protocol::Psiphon if config.chain_psiphon_over_warp => {
                Box::new(ChainTransport::new(Protocol::Psiphon))
            }
            Protocol::Psiphon => {
                Box::new(PsiphonTransport::new(PsiphonPaths::resolve(), None))
            }
            Protocol::Foxy => Box::new(FoxyTransport::new(FoxyPaths::resolve())),
            Protocol::Shard => Box::new(ShardTransport::new(ShardPaths::resolve())),
            Protocol::DnsTunnel => {
                Box::new(DnsTunnelTransport::new(DnsTunnelPaths::resolve()))
            }
            Protocol::Lantern => Box::new(LanternTransport::new()),
            protocol => transport_for(protocol),
        }
    }

    pub fn start_connect_async(
        state: &Arc<Mutex<Self>>,
        config: CoreConfig,
    ) -> Response {
        let (gen, cancel, initial_status) = {
            let Ok(mut guard) = state.lock() else {
                return Response::error(
                    ErrorCode::Internal,
                    "service state poisoned".to_string(),
                );
            };
            if let Err(message) = config.validate() {
                guard.log("warn", format!("connect rejected: {message}"));
                return Response::error(ErrorCode::InvalidConfig, message);
            }
            if let Err(message) =
                SplitTunnelConfig::from_core(&config.split_tunnel).validate()
            {
                guard.log("warn", format!("connect rejected: {message}"));
                return Response::error(ErrorCode::InvalidConfig, message);
            }
            guard.connect_generation = guard.connect_generation.wrapping_add(1);
            if let Some(prev_cancel) = guard.connect_cancel.take() {
                prev_cancel.store(true, Ordering::SeqCst);
            }
            if guard.session.is_some() || guard.transport.is_some() {
                guard.log(
                    "info",
                    "connect requested while a session exists; tearing it down first"
                        .to_string(),
                );
                guard.teardown_session();
            }
            guard.pending_recovery = None;
            guard.reconnect_attempt = 0;

            guard.status.protocol = config.effective_wire_protocol().to_string();
            guard.status.kill_switch_desired = config.kill_switch;
            save_intent(KillSwitchIntent {
                desired: config.kill_switch,
                allow_lan: config.allow_lan,
            });
            guard.log(
                "info",
                format!(
                    "connect requested: protocol={} tunnel_mode={:?} mtu={} \
                     kill_switch={} split={:?}({} apps) auto_reconnect={}",
                    config.effective_wire_protocol(),
                    config.tunnel_mode,
                    config.mtu.get(config.protocol),
                    config.kill_switch,
                    config.split_tunnel.mode,
                    config.split_tunnel.apps.len(),
                    config.auto_reconnect,
                ),
            );
            if let Ok(plan) = minab_fum_core::plan_scan(&config) {
                guard.log(
                    "info",
                    format!(
                        "{} scan_mode={}",
                        plan.describe(),
                        config.scan_mode.wire_name()
                    ),
                );
            }
            guard.traffic_history.reset();
            guard.status.peak_down_bps = 0;
            guard.status.peak_up_bps = 0;
            if config.tunnel_mode == TunnelMode::Vpn {
                if let Err(message) = vpn_preflight() {
                    guard.status.state = TunnelState::Disconnected;
                    guard.status.message = Some(message.clone());
                    guard.last_config = Some(config);
                    guard.log("error", format!("connect failed: {message}"));
                    return Response::error(ErrorCode::NotImplemented, message);
                }
            }
            let cancel = Arc::new(AtomicBool::new(false));
            guard.connect_cancel = Some(Arc::clone(&cancel));
            guard.status.state = TunnelState::Connecting;
            guard.status.message = None;
            guard.last_config = Some(config.clone());
            (guard.connect_generation, cancel, guard.status.clone())
        };

        let bg_state = Arc::clone(state);
        let spawn_res = std::thread::Builder::new()
            .name("minab-fum-connect".to_string())
            .spawn(move || {
                Self::run_connect_background(bg_state, config, gen, cancel);
            });
        if let Err(e) = spawn_res {
            if let Ok(mut guard) = state.lock() {
                if guard.connect_generation == gen {
                    guard.connect_cancel = None;
                    guard.status.state = TunnelState::Failed;
                    let msg = format!("could not spawn connect worker: {e}");
                    guard.status.message = Some(msg.clone());
                    guard.log("error", format!("connect failed: {msg}"));
                    return Response::error(ErrorCode::Internal, msg);
                }
            }
        }
        Response::Status {
            status: initial_status,
        }
    }

    fn split_connect_notes(config: &CoreConfig, split: &SplitTunnelConfig) -> Vec<String> {
        let mut notes: Vec<String> = Vec::new();
        if config.tunnel_mode == TunnelMode::Socks && split.mode != SplitMode::All {
            notes.push(
                "split tunneling is not enforced in SOCKS mode (no TUN/WFP app rules)"
                    .to_string(),
            );
        }
        if split.mode == SplitMode::Exclude && split.apps.is_empty() {
            notes.push("split exclude list is empty; all apps use the tunnel".to_string());
        }
        if split.is_active() && config.tunnel_mode == TunnelMode::Vpn {
            notes.push(format!(
                "split tunneling: {}",
                routing_guarantee(split.mode)
            ));
            if let Some(note) = dns_leak_note(split.mode, config.kill_switch) {
                notes.push(note.to_string());
            }
            if split.mode == SplitMode::Include && config.kill_switch {
                notes.push(
                    "kill switch protection is PARTIAL in split include mode: \
                     block-all is suppressed so non-listed apps can go direct"
                        .to_string(),
                );
            }
        }
        notes
    }

    fn run_connect_background(
        state: Arc<Mutex<Self>>,
        config: CoreConfig,
        gen: u64,
        cancel: Arc<AtomicBool>,
    ) {
        let split = SplitTunnelConfig::from_core(&config.split_tunnel);
        let mut notes = Self::split_connect_notes(&config, &split);
        if let Ok(mut guard) = state.lock() {
            if guard.connect_generation != gen || cancel.load(Ordering::SeqCst) {
                return;
            }
            guard.log(
                "info",
                format!("connect: starting {} transport...", config.effective_wire_protocol()),
            );
        }
        let mut transport = Self::make_transport(&config);
        if let Err(error) = transport.start(&config) {
            let events = transport.drain_events();
            let (next_state, message) = match error {
                TransportError::NotImplemented(message) => {
                    (TunnelState::Disconnected, message)
                }
                TransportError::InvalidConfig(message) => {
                    (TunnelState::Disconnected, message)
                }
                TransportError::Failed(message) => (TunnelState::Failed, message),
            };
            if let Ok(mut guard) = state.lock() {
                for event in events {
                    if let StatusEvent::Log { level, message } = event {
                        guard.log_core(&level, message);
                    }
                }
                if guard.connect_generation == gen && !cancel.load(Ordering::SeqCst) {
                    guard.connect_cancel = None;
                    guard.status.state = next_state;
                    guard.status.message = Some(message.clone());
                    guard.log("error", format!("connect failed: {message}"));
                }
            }
            return;
        }
        if cancel.load(Ordering::SeqCst) {
            let _ = transport.stop();
            return;
        }
        let start_events = transport.drain_events();
        if let Ok(mut guard) = state.lock() {
            for event in start_events {
                if let StatusEvent::Log { level, message } = event {
                    guard.log_core(&level, message);
                }
            }
            if guard.connect_generation != gen {
                drop(guard);
                let _ = transport.stop();
                return;
            }
            guard.log(
                "info",
                "connect: transport started; waiting for data-plane proof".to_string(),
            );
        }

        let wait_result = wait_for_transport_cancellable_live(
            transport.as_mut(),
            connect_wait_timeout(),
            Duration::from_millis(500),
            &cancel,
            &mut |level, message| {
                if let Ok(mut guard) = state.lock() {
                    if guard.connect_generation == gen {
                        guard.log(level, message);
                    }
                }
            },
            &mut |level, message| {
                if let Ok(mut guard) = state.lock() {
                    if guard.connect_generation == gen {
                        guard.log_core(level, message);
                    }
                }
            },
        );
        let proven = match wait_result {
            Ok(status) => status,
            Err(crate::orchestration::WaitError::Failed(message)) => {
                let _ = transport.stop();
                let tail_events = transport.drain_events();
                if let Ok(mut guard) = state.lock() {
                    for event in tail_events {
                        if let StatusEvent::Log { level, message } = event {
                            guard.log_core(&level, message);
                        }
                    }
                    if guard.connect_generation == gen && !cancel.load(Ordering::SeqCst) {
                        guard.connect_cancel = None;
                        guard.status.state = TunnelState::Failed;
                        guard.status.message = Some(message.clone());
                        guard.log("error", format!("connect failed: {message}"));
                    }
                }
                return;
            }
        };

        let Ok(mut guard) = state.lock() else {
            let _ = transport.stop();
            return;
        };
        if guard.connect_generation != gen || cancel.load(Ordering::SeqCst) {
            drop(guard);
            let _ = transport.stop();
            return;
        }
        guard.connect_cancel = None;
        guard.log(
            "info",
            format!(
                "connect: transport proved data plane (exit={:?} country={:?} latency={:?}ms)",
                proven.exit_ip, proven.exit_country, proven.latency_ms
            ),
        );
        guard.transport = Some(transport);
        guard.last_config = Some(config.clone());

        let session_result = match config.tunnel_mode {
            TunnelMode::Vpn => guard.build_vpn_session(
                &config,
                &split,
                proven.endpoint_ip.as_deref(),
                &mut notes,
            ),
            TunnelMode::Socks => guard.build_socks_session(&config, &split, &mut notes),
        };
        let mut session = match session_result {
            Ok(session) => session,
            Err(message) => {
                if let Some(mut transport) = guard.transport.take() {
                    let _ = transport.stop();
                }
                guard.tun_luid = None;
                guard.status.state = TunnelState::Failed;
                guard.status.message = Some(message.clone());
                guard.status.kill_switch_enforced =
                    guard.wfp_session.is_some() && guard.wfp_has_kill_switch;
                guard.log("error", format!("connect failed: {message}"));
                return;
            }
        };
        if config.lan_sharing {
            guard.setup_lan_share(&config, &mut session, &mut notes);
        }
        guard.session = Some(session);
        guard.status.state = TunnelState::Connected;
        guard.status.exit_ip = proven.exit_ip;
        guard.status.exit_country = proven.exit_country;
        guard.status.latency_ms = proven.latency_ms;
        guard.status.session_secs = 0;
        guard.status.down_bps = 0;
        guard.status.up_bps = 0;
        guard.status.session_down_bytes = proven.session_down_bytes;
        guard.status.session_up_bytes = proven.session_up_bytes;
        guard.status.kill_switch_enforced =
            guard.wfp_session.is_some() && guard.wfp_has_kill_switch;
        for note in &notes {
            guard.log("warn", note.clone());
        }
        guard.status.message = if notes.is_empty() {
            None
        } else {
            Some(notes.join("; "))
        };
        let connected_msg = format!(
            "connected: protocol={} mode={:?} exit={:?} kill_switch_enforced={}",
            guard.status.protocol,
            config.tunnel_mode,
            guard.status.exit_ip,
            guard.status.kill_switch_enforced
        );
        guard.log("info", connected_msg);
    }

    fn connect(&mut self, config: CoreConfig) -> Response {
        if let Err(message) = config.validate() {
            self.log("warn", format!("connect rejected: {message}"));
            return Response::error(ErrorCode::InvalidConfig, message);
        }
        // Include-nothing would report Connected while no app is
        // tunnelled, and a malformed app-id would abort the WFP
        // transaction mid-connect: reject both up front, named.
        if let Err(message) =
            SplitTunnelConfig::from_core(&config.split_tunnel).validate()
        {
            self.log("warn", format!("connect rejected: {message}"));
            return Response::error(ErrorCode::InvalidConfig, message);
        }
        if self.session.is_some() || self.transport.is_some() {
            self.log(
                "info",
                "connect requested while a session exists; tearing it down first"
                    .to_string(),
            );
            self.teardown_session();
        }
        self.pending_recovery = None;
        self.reconnect_attempt = 0;
        match self.connect_internal(config) {
            Ok(()) => Response::Status {
                status: self.status.clone(),
            },
            Err((code, message)) => Response::error(code, message),
        }
    }

    /// Full sequence: transport start -> bounded wait for
    /// data-plane proof -> VPN: adapter+session, address/MTU,
    /// route plan persist+apply (incl. DNS), bridge pump, WFP
    /// (kill switch + split) with the real TUN LUID -> Connected.
    /// SOCKS: no TUN/routes; WFP as before. Any failure rolls
    /// back in reverse and stops the transport.
    fn connect_internal(
        &mut self,
        config: CoreConfig,
    ) -> Result<(), (ErrorCode, String)> {
        self.status.protocol = config.effective_wire_protocol().to_string();
        self.status.kill_switch_desired = config.kill_switch;
        save_intent(KillSwitchIntent {
            desired: config.kill_switch,
            allow_lan: config.allow_lan,
        });
        self.log(
            "info",
            format!(
                "connect requested: protocol={} tunnel_mode={:?} mtu={} \
                 kill_switch={} split={:?}({} apps) auto_reconnect={}",
                config.effective_wire_protocol(),
                config.tunnel_mode,
                config.mtu.get(config.protocol),
                config.kill_switch,
                config.split_tunnel.mode,
                config.split_tunnel.apps.len(),
                config.auto_reconnect,
            ),
        );

        if let Ok(plan) = minab_fum_core::plan_scan(&config) {
            self.log(
                "info",
                format!(
                    "{} scan_mode={}",
                    plan.describe(),
                    config.scan_mode.wire_name()
                ),
            );
        }
        self.traffic_history.reset();
        self.status.peak_down_bps = 0;
        self.status.peak_up_bps = 0;

        // Preflight VPN mode before starting any engine: fail
        // honestly and cheaply instead of proving a tunnel we
        // then cannot capture.
        if config.tunnel_mode == TunnelMode::Vpn {
            if let Err(message) = vpn_preflight() {
                self.status.state = TunnelState::Disconnected;
                self.status.message = Some(message.clone());
                self.last_config = Some(config);
                self.log("error", format!("connect failed: {message}"));
                return Err((ErrorCode::NotImplemented, message));
            }
        }

        let mut notes: Vec<String> = Vec::new();
        let split = SplitTunnelConfig::from_core(&config.split_tunnel);
        if config.tunnel_mode == TunnelMode::Socks && split.mode != SplitMode::All {
            notes.push(
                "split tunneling is not enforced in SOCKS mode (no TUN/WFP app rules)"
                    .to_string(),
            );
        }
        if split.mode == SplitMode::Exclude && split.apps.is_empty() {
            notes.push("split exclude list is empty; all apps use the tunnel".to_string());
        }
        if split.is_active() && config.tunnel_mode == TunnelMode::Vpn {
            notes.push(format!(
                "split tunneling: {}",
                routing_guarantee(split.mode)
            ));
            if let Some(note) = dns_leak_note(split.mode, config.kill_switch) {
                notes.push(note.to_string());
            }
            if split.mode == SplitMode::Include && config.kill_switch {
                notes.push(
                    "kill switch protection is PARTIAL in split include mode:                      block-all is suppressed so non-listed apps can go direct"
                        .to_string(),
                );
            }
        }

        let mut transport = Self::make_transport(&config);
        if let Err(error) = transport.start(&config) {
            let (code, message) = match error {
                TransportError::NotImplemented(message) => {
                    self.status.state = TunnelState::Disconnected;
                    (ErrorCode::NotImplemented, message)
                }
                TransportError::InvalidConfig(message) => {
                    self.status.state = TunnelState::Disconnected;
                    (ErrorCode::InvalidConfig, message)
                }
                TransportError::Failed(message) => {
                    self.status.state = TunnelState::Failed;
                    (ErrorCode::Internal, message)
                }
            };
            self.status.message = Some(message.clone());
            self.last_config = Some(config);
            self.log("error", format!("connect failed: {message}"));
            return Err((code, message));
        }
        self.status.state = TunnelState::Connecting;
        self.status.message = None;
        self.log(
            "info",
            "connect: transport started; waiting for data-plane proof".to_string(),
        );

        // Bounded wait. Log lines from the transport are folded
        // in afterwards; progress lines go through the closure
        // into a buffer (the log ring is behind &mut self).
        let mut progress: Vec<(String, String)> = Vec::new();
        let wait_result = wait_for_transport(
            transport.as_mut(),
            connect_wait_timeout(),
            Duration::from_millis(500),
            &mut |level, message| progress.push((level.to_string(), message)),
        );
        for (level, message) in progress {
            self.log(&level, message);
        }
        let proven = match wait_result {
            Ok((status, events)) => {
                for event in events {
                    if let StatusEvent::Log { level, message } = event {
                        self.log_core(&level, message);
                    }
                }
                status
            }
            Err(crate::orchestration::WaitError::Failed(message)) => {
                let _ = transport.stop();
                self.status.state = TunnelState::Failed;
                self.status.message = Some(message.clone());
                self.last_config = Some(config);
                self.log("error", format!("connect failed: {message}"));
                return Err((ErrorCode::Internal, message));
            }
        };
        self.log(
            "info",
            format!(
                "connect: transport proved data plane (exit={:?} country={:?} latency={:?}ms)",
                proven.exit_ip, proven.exit_country, proven.latency_ms
            ),
        );
        self.transport = Some(transport);
        self.last_config = Some(config.clone());

        let session_result = match config.tunnel_mode {
            TunnelMode::Vpn => self.build_vpn_session(&config, &split, proven.endpoint_ip.as_deref(), &mut notes),
            TunnelMode::Socks => self.build_socks_session(&config, &split, &mut notes),
        };
        let session = match session_result {
            Ok(session) => session,
            Err(message) => {
                // build_* already rolled back its own partial
                // work; stop the transport and report Failed.
                if let Some(mut transport) = self.transport.take() {
                    let _ = transport.stop();
                }
                self.tun_luid = None;
                self.status.state = TunnelState::Failed;
                self.status.message = Some(message.clone());
                self.status.kill_switch_enforced =
                    self.wfp_session.is_some() && self.wfp_has_kill_switch;
                self.log("error", format!("connect failed: {message}"));
                return Err((ErrorCode::Internal, message));
            }
        };

        let mut session = session;
        if config.lan_sharing {
            self.setup_lan_share(&config, &mut session, &mut notes);
        }
        self.session = Some(session);
        self.status.state = TunnelState::Connected;
        self.status.exit_ip = proven.exit_ip;
        self.status.exit_country = proven.exit_country;
        self.status.latency_ms = proven.latency_ms;
        self.status.session_secs = 0;
        self.status.down_bps = 0;
        self.status.up_bps = 0;
        self.status.session_down_bytes = proven.session_down_bytes;
        self.status.session_up_bytes = proven.session_up_bytes;
        self.status.kill_switch_enforced =
            self.wfp_session.is_some() && self.wfp_has_kill_switch;
        for note in &notes {
            self.log("warn", note.clone());
        }
        self.status.message = if notes.is_empty() {
            None
        } else {
            Some(notes.join("; "))
        };
        self.log(
            "info",
            format!(
                "connected: protocol={} mode={:?} exit={:?} kill_switch_enforced={}",
                self.status.protocol,
                config.tunnel_mode,
                self.status.exit_ip,
                self.status.kill_switch_enforced
            ),
        );
        Ok(())
    }

    /// Share-over-LAN: front on the user SOCKS port relaying to
    /// the transport's loopback SOCKS (loopback-only transports
    /// and VPN mode included), Windows Firewall rule scoped to
    /// LocalSubnet, and the concrete LAN address(es) in notes.
    /// Failure is a loud note, never a silent no-op.
    fn setup_lan_share(
        &mut self,
        config: &CoreConfig,
        session: &mut ActiveSession,
        notes: &mut Vec<String>,
    ) {
        let upstream = lan_upstream_addr(config);
        match start_lan_share(config.socks_port, upstream) {
            Ok(front) => {
                self.log(
                    "info",
                    format!(
                        "LAN share front listening on {} -> {upstream}",
                        front.addr()
                    ),
                );
                session.lan_share = Some(front);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                notes.push(format!(
                    "LAN share: port {} already published by the transport",
                    config.socks_port
                ));
            }
            Err(e) => {
                notes.push(format!(
                    "LAN share NOT active: could not bind 0.0.0.0:{}: {e}",
                    config.socks_port
                ));
                return;
            }
        }
        match install_firewall_rule(config.socks_port) {
            Ok(()) => {
                session.lan_firewall_port = Some(config.socks_port);
            }
            Err(e) => notes.push(format!(
                "LAN share firewall rule NOT installed ({e}); other \
                 devices may be blocked by Windows Firewall"
            )),
        }
        let addresses = share_addresses(&local_ipv4_addrs(), config.socks_port);
        if addresses.is_empty() {
            notes.push(
                "LAN share active but no private LAN address found on \
                 this machine; check the network connection"
                    .to_string(),
            );
        } else {
            notes.push(format!(
                "LAN share: other devices use {} (SOCKS5, no auth, \
                 LAN only; shared UDP not claimed)",
                addresses.join(", ")
            ));
        }
    }

    /// SOCKS mode: no adapter/routes/bridge. WFP kill switch
    /// installs as before; failure is reported in notes and
    /// `kill_switch_enforced` stays false, but the proven
    /// proxy session itself is real, so connect succeeds.
    fn build_socks_session(
        &mut self,
        config: &CoreConfig,
        split: &SplitTunnelConfig,
        notes: &mut Vec<String>,
    ) -> Result<ActiveSession, String> {
        if config.kill_switch {
            match self.install_wfp(&[], true, None) {
                Ok(count) => self.log(
                    "info",
                    format!("kill switch enforced: {count} WFP filters installed"),
                ),
                Err(message) => {
                    notes.push(format!(
                        "kill switch NOT enforced: {message}; traffic is NOT being blocked"
                    ));
                }
            }
        } else if self.wfp_session.is_some() {
            // Stale seal from a previous desired session must
            // not block a session the user configured without
            // the kill switch.
            self.remove_wfp();
        }
        let physical = default_ipv4_route().ok().flatten();
        Ok(ActiveSession {
            mode: TunnelMode::Socks,
            route_tx: None,
            bridge: None,
            tun_index: None,
            endpoint: None,
            dns_servers: Vec::new(),
            physical,
            split: split.clone(),
            rate: RateTracker::new(),
            last_sample: Instant::now(),
            started: Instant::now(),
            watcher: Some(NetWatcher::start(physical)),
            lan_share: None,
            lan_firewall_port: None,
        })
    }

    /// VPN mode sequence after transport proof. On any error,
    /// everything built so far is rolled back in reverse
    /// (WFP seal restore, bridge stop, route rollback, adapter
    /// close) before returning.
    fn build_vpn_session(
        &mut self,
        config: &CoreConfig,
        split: &SplitTunnelConfig,
        engine_endpoint: Option<&str>,
        notes: &mut Vec<String>,
    ) -> Result<ActiveSession, String> {
        let mtu = config.mtu.get(config.protocol);
        // TUN subnet collision check (Android selectPrivateAddress).
        let tun_ipv4 = select_tun_ipv4(&local_ipv4_addrs());
        notes.push(format!("TUN address plan: {}/{} + {}/{} (IPv6 captured)",
            tun_ipv4.0, tun_ipv4.1, TUN_IPV6.0, TUN_IPV6.1));
        // 1. Adapter + session.
        let mut adapter = WintunAdapter::new(AdapterConfig {
            guid: Some(DEFAULT_ADAPTER_GUID.to_string()),
            mtu,
            ipv4: Some(tun_ipv4),
            ipv6: Some(TUN_IPV6),
            ..AdapterConfig::default()
        });
        adapter
            .open()
            .map_err(|e| format!("Wintun adapter: {e}"))?;
        let luid = adapter
            .luid()
            .ok_or_else(|| "Wintun adapter opened without a LUID".to_string())?;
        let tun_index = match interface_index_from_luid(luid) {
            Ok(index) => index,
            Err(e) => {
                adapter.close();
                return Err(format!("TUN interface index: {e}"));
            }
        };
        if let Err(e) = adapter.start_session() {
            adapter.close();
            return Err(format!("Wintun session: {e}"));
        }
        self.tun_luid = Some(luid);
        self.log(
            "info",
            format!(
                "connect: Wintun adapter up (luid={luid:#x} index={tun_index} mtu={mtu})"
            ),
        );

        // From here on, failures go through rollback_vpn_partial.
        let mut route_tx: Option<RouteTransaction> = None;
        let mut bridge: Option<BridgeHandle> = None;
        let mut adapter_slot: Option<WintunAdapter> = Some(adapter);
        let result = (|| -> Result<ActiveSession, String> {
            // 2. Address + MTU.
            set_adapter_address(luid, IpAddr::V4(tun_ipv4.0), tun_ipv4.1, true)
                .map_err(|e| format!("TUN address: {e}"))?;
            set_adapter_address(luid, IpAddr::V6(TUN_IPV6.0), TUN_IPV6.1, true)
                .map_err(|e| format!("TUN IPv6 address: {e}"))?;
            set_adapter_mtu(luid, false, mtu as u32)
                .map_err(|e| format!("TUN MTU: {e}"))?;
            set_adapter_mtu(luid, true, mtu as u32)
                .map_err(|e| format!("TUN IPv6 MTU: {e}"))?;

            // 3. Route plan: persist, then apply (bypass,
            //    tunnel /1 pair, DNS last).
            let physical = match default_ipv4_route() {
                Ok(route) => route,
                Err(e) => {
                    notes.push(format!("default-route discovery failed: {e}"));
                    None
                }
            };
            let endpoint = manual_endpoint_ip(config).or_else(|| engine_endpoint.and_then(|e| e.parse().ok()));
            let bypass = match (endpoint, physical) {
                (Some(endpoint), Some(physical)) => {
                    Some((endpoint, physical.gateway, physical.interface_index))
                }
                (Some(_), None) => {
                    notes.push(
                        "endpoint bypass route not installed: no physical default route found"
                            .to_string(),
                    );
                    None
                }
                (None, _) => {
                    notes.push(
                        "endpoint bypass route not pinned: engine endpoint IP unknown \
                         (no manual endpoint and no endpoint line in engine logs), so \
                         core endpoint traffic may be captured by the TUN routes"
                            .to_string(),
                    );
                    None
                }
            };
            let (dns_servers, skipped_dns) = dns_servers_for(config);
            if skipped_dns > 0 {
                notes.push(format!(
                    "{skipped_dns} encrypted-DNS entr{} cannot be set on the TUN interface and {} skipped",
                    if skipped_dns == 1 { "y" } else { "ies" },
                    if skipped_dns == 1 { "was" } else { "were" }
                ));
            }
            let plan = RoutePlan::full_tunnel_v4_optional_bypass(
                tun_index,
                bypass,
                dns_servers.clone(),
                Vec::new(),
            )
            .map_err(|e| format!("route plan: {e}"))?;
            let mut executor = platform_executor();
            route_tx = Some(
                execute_persisted(plan, executor.as_mut())
                    .map_err(|e| format!("route/DNS apply: {e}"))?,
            );
            self.log(
                "info",
                format!(
                    "connect: routes + DNS applied (dns={dns_servers:?} bypass={})",
                    bypass.is_some()
                ),
            );

            // 4. Bridge pump thread (owns the adapter).
            let bridge_config = BridgeConfig {
                engine: BridgeEngine::RustStack,
                socks_addr: bridge_socks_addr(config),
                mtu,
                tun_ipv4: Some(tun_ipv4),
                tun_ipv6: Some(TUN_IPV6),
            };
            let adapter = adapter_slot.take().unwrap();
            bridge = Some(
                BridgeHandle::spawn(adapter, bridge_config)
                    .map_err(|e| format!("TUN bridge: {e}"))?,
            );
            self.log("info", "connect: TUN bridge pump running".to_string());

            // 5. WFP: kill switch (if desired) + split rules,
            //    with the real TUN LUID. Failure here fails
            //    the connect: the user asked for protection /
            //    routing rules we cannot install, and claiming
            //    Connected without them would be a lie.
            let split_specs = if split.is_active() {
                app_filter_specs(split, Some(luid))
            } else {
                Vec::new()
            };
            // Split guarantee / partial-protection notes are added
            // once in connect_internal (routing_guarantee etc.).
            if config.kill_switch || !split_specs.is_empty() {
                let block_all = split.mode != SplitMode::Include;
                let count = self
                    .install_wfp(&split_specs, block_all, Some(luid))
                    .map_err(|e| format!("WFP filters: {e}"))?;
                self.log(
                    "info",
                    format!(
                        "connect: WFP installed ({count} filters, kill_switch={} split_apps={})",
                        config.kill_switch,
                        split.apps.len()
                    ),
                );
            } else if self.wfp_session.is_some() {
                self.remove_wfp();
            }

            Ok(ActiveSession {
                mode: TunnelMode::Vpn,
                route_tx: route_tx.take(),
                bridge: bridge.take(),
                tun_index: Some(tun_index),
                endpoint,
                dns_servers,
                physical,
                split: split.clone(),
                rate: RateTracker::new(),
                last_sample: Instant::now(),
                started: Instant::now(),
                watcher: Some(NetWatcher::start(physical)),
                lan_share: None,
                lan_firewall_port: None,
            })
        })();

        match result {
            Ok(session) => Ok(session),
            Err(message) => {
                // Reverse-order rollback of partial work.
                if let Some(bridge) = bridge.take() {
                    let _ = bridge.stop();
                }
                if let Some(mut tx) = route_tx.take() {
                    let mut executor = platform_executor();
                    if let Err(e) = rollback_persisted(&mut tx, executor.as_mut()) {
                        self.log("error", format!("route rollback incomplete: {e}"));
                    }
                }
                if let Some(mut adapter) = adapter_slot.take() {
                    let _ = set_adapter_address(
                        luid,
                        IpAddr::V4(tun_ipv4.0),
                        tun_ipv4.1,
                        false,
                    );
                    let _ = set_adapter_address(
                        luid,
                        IpAddr::V6(TUN_IPV6.0),
                        TUN_IPV6.1,
                        false,
                    );
                    adapter.close();
                }
                // If the kill switch is desired, restore the
                // seal (block-all without TUN permit) so a
                // failed connect does not leave traffic open.
                if config.kill_switch {
                    match self.install_wfp(&[], true, None) {
                        Ok(_) => self.log(
                            "warn",
                            "kill switch seal restored after failed connect".to_string(),
                        ),
                        Err(e) => self.log(
                            "error",
                            format!(
                                "kill switch seal could NOT be restored: {e}; \
                                 traffic is NOT being blocked"
                            ),
                        ),
                    }
                }
                Err(message)
            }
        }
    }

    fn disconnect(&mut self) -> Response {
        // Cancel any in-flight background connect attempt immediately.
        self.connect_generation = self.connect_generation.wrapping_add(1);
        if let Some(cancel) = self.connect_cancel.take() {
            cancel.store(true, Ordering::SeqCst);
        }
        // Final counter fold so bytes since the last status poll
        // still land in the month/lifetime totals.
        self.refresh_transport_status(false);
        let was = self.status.state;
        self.pending_recovery = None;
        self.reconnect_attempt = 0;
        self.teardown_session();
        save_month_accumulator(&self.traffic_month);
        self.status = TunnelStatus {
            protocol: self.status.protocol.clone(),
            kill_switch_desired: self.status.kill_switch_desired,
            kill_switch_enforced: self.wfp_session.is_some() && self.wfp_has_kill_switch,
            traffic_month_bytes: self.status.traffic_month_bytes,
            traffic_month_key: self.status.traffic_month_key.clone(),
            total_down_bytes: self.status.total_down_bytes,
            total_up_bytes: self.status.total_up_bytes,
            ..TunnelStatus::default()
        };
        self.log(
            "info",
            format!("disconnect requested (previous state: {was:?}); now disconnected"),
        );
        Response::Status {
            status: self.status.clone(),
        }
    }

    /// Reverse-order teardown shared by disconnect, reconnect,
    /// and recovery restart: WFP seal/remove first (so the
    /// leak window stays shut when the kill switch is
    /// desired), then watcher, bridge (closes adapter),
    /// routes/DNS rollback, transport stop.
    fn teardown_session(&mut self) {
        // Seal only when a session/WFP filters actually
        // existed: an armed-but-never-connected kill switch
        // must not suddenly block traffic on a bare Disconnect.
        let had_session = self.session.is_some() || self.wfp_session.is_some();
        if self.status.kill_switch_desired && had_session {
            // Replace session filters (split/TUN permit) with
            // the seal. If that fails, say so loudly.
            match self.install_wfp(&[], true, None) {
                Ok(_) => {}
                Err(e) => self.log(
                    "error",
                    format!(
                        "kill switch seal could NOT be installed on teardown: {e}; \
                         traffic is NOT being blocked"
                    ),
                ),
            }
        } else if !self.status.kill_switch_desired {
            self.remove_wfp();
        }
        if let Some(mut session) = self.session.take() {
            if let Some(mut front) = session.lan_share.take() {
                front.stop();
            }
            if let Some(port) = session.lan_firewall_port.take() {
                if let Err(e) = remove_firewall_rule(port) {
                    self.log(
                        "warn",
                        format!("LAN share firewall rule removal failed: {e}"),
                    );
                }
            }
            if let Some(watcher) = session.watcher.take() {
                watcher.stop();
            }
            if let Some(bridge) = session.bridge.take() {
                let counters = bridge.stop();
                self.log(
                    "info",
                    format!(
                        "bridge stopped: up={}B down={}B tcp_flows={} udp_flows={} failed={}",
                        counters.bytes_from_os,
                        counters.bytes_to_os,
                        counters.tcp_flows_opened,
                        counters.udp_flows_opened,
                        counters.flows_failed
                    ),
                );
            }
            if let Some(mut tx) = session.route_tx.take() {
                let mut executor = platform_executor();
                if let Err(e) = rollback_persisted(&mut tx, executor.as_mut()) {
                    self.log("error", format!("route/DNS rollback incomplete: {e}"));
                }
            }
        }
        self.tun_luid = None;
        if let Some(mut transport) = self.transport.take() {
            let _ = transport.stop();
        }
        self.status.kill_switch_enforced =
            self.wfp_session.is_some() && self.wfp_has_kill_switch;
    }

    fn set_kill_switch(&mut self, enabled: bool) -> Response {
        self.status.kill_switch_desired = enabled;
        save_intent(KillSwitchIntent {
            desired: enabled,
            allow_lan: self
                .last_config
                .as_ref()
                .map(|c| c.allow_lan)
                .unwrap_or_else(|| load_intent().allow_lan),
        });
        if !enabled {
            // Keep split-only filters if a split session is up.
            let split_specs = self.session_split_specs();
            if split_specs.is_empty() {
                self.remove_wfp();
            } else if let Err(message) =
                self.install_wfp(&split_specs, false, self.tun_luid)
            {
                self.log("error", message.clone());
                return Response::error(ErrorCode::Internal, message);
            }
            self.status.kill_switch_enforced = false;
            self.log("info", "kill switch off; WFP kill-switch filters removed".to_string());
            return Response::Status {
                status: self.status.clone(),
            };
        }
        if self.session.is_some() {
            let split_specs = self.session_split_specs();
            let block_all = self
                .session
                .as_ref()
                .map(|s| s.split.mode != SplitMode::Include)
                .unwrap_or(true);
            match self.install_wfp(&split_specs, block_all, self.tun_luid) {
                Ok(count) => {
                    self.log(
                        "info",
                        format!("kill switch enforced: {count} WFP filters installed"),
                    );
                    Response::Status {
                        status: self.status.clone(),
                    }
                }
                Err(message) => {
                    self.log("error", message.clone());
                    Response::error(ErrorCode::Internal, message)
                }
            }
        } else {
            // Armed: intent persisted, filters install on
            // connect / service-start recovery. Enforced stays
            // honestly false unless a seal is already up.
            self.status.kill_switch_enforced =
                self.wfp_session.is_some() && self.wfp_has_kill_switch;
            let message = "kill switch armed: intent saved; WFP filters \
                           install when the tunnel is up (traffic is not \
                           being blocked yet)"
                .to_string();
            self.log("info", message.clone());
            self.status.message = Some(message);
            Response::Status {
                status: self.status.clone(),
            }
        }
    }

    fn session_split_specs(&self) -> Vec<FilterSpec> {
        match self.session.as_ref() {
            Some(session) if session.split.is_active() => {
                app_filter_specs(&session.split, self.tun_luid)
            }
            _ => Vec::new(),
        }
    }

    /// Install/replace the WFP session from current desired
    /// state + split specs. Empty filter set removes the
    /// session. `kill_switch_enforced` is updated honestly.
    fn install_wfp(
        &mut self,
        split: &[FilterSpec],
        block_all: bool,
        tun_luid: Option<u64>,
    ) -> Result<usize, String> {
        let service_exe = std::env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| "minab-fum-service.exe".to_string());
        let policy = WfpPolicy {
            kill_switch: self.status.kill_switch_desired,
            allow_lan: self
                .last_config
                .as_ref()
                .map(|c| c.allow_lan)
                .unwrap_or_else(|| load_intent().allow_lan),
            block_all,
            block_dns_leak: true,
        };
        let protection = policy.protection_level(!split.is_empty());
        let filters = generate_wfp_filters(&policy, &service_exe, tun_luid, split);
        if filters.is_empty() {
            self.remove_wfp();
            return Ok(0);
        }
        // Replace: closing the old dynamic session removes its
        // filters; there is a brief unfiltered instant between
        // close and install (documented; WFP has no atomic
        // session swap).
        self.remove_wfp();
        match KillSwitchSession::install(&filters) {
            Ok(session) => {
                let count = session.filter_count();
                self.log(
                    "info",
                    format!("WFP protection level: {protection:?} ({count} filters)"),
                );
                self.wfp_session = Some(session);
                self.wfp_has_kill_switch = policy.kill_switch;
                self.status.kill_switch_enforced = policy.kill_switch;
                Ok(count)
            }
            Err(message) => {
                self.wfp_has_kill_switch = false;
                self.status.kill_switch_enforced = false;
                Err(format!(
                    "kill switch could not be enforced: {message}; \
                     traffic is NOT being blocked"
                ))
            }
        }
    }

    fn remove_wfp(&mut self) {
        if let Some(session) = self.wfp_session.take() {
            session.remove();
        }
        self.wfp_has_kill_switch = false;
        self.status.kill_switch_enforced = false;
    }

    /// Service-start recovery: re-arm persisted kill-switch
    /// intent (seal) before accepting connects. Called only in
    /// service mode, never from `new()`/console/tests.
    pub fn recover_kill_switch(&mut self) {
        let intent = load_intent();
        self.status.kill_switch_desired = intent.desired;
        if intent.desired && self.wfp_session.is_none() {
            match self.install_wfp(&[], true, None) {
                Ok(_) => self.log(
                    "warn",
                    "kill switch re-armed from persisted intent after restart"
                        .to_string(),
                ),
                Err(message) => self.log("error", message),
            }
        }
    }

    /// Fold transport status, bridge counters, and recovery
    /// state into the reported status. With
    /// `execute_recovery`, due recovery actions run here
    /// (status polls drive recovery; see netwatch docs).
    fn refresh_transport_status(&mut self, execute_recovery: bool) {
        let events = match self.transport.as_mut() {
            Some(transport) => transport.drain_events(),
            None => Vec::new(),
        };
        for event in events {
            if let StatusEvent::Log { level, message } = event {
                self.log_core(&level, message);
            }
        }

        let mut transport_state: Option<TransportState> = None;
        if let Some(transport) = self.transport.as_mut() {
            let polled = transport.poll_status();
            transport_state = Some(polled.state);
            self.status.exit_ip = polled.exit_ip;
            self.status.exit_country = polled.exit_country;
            self.status.latency_ms = polled.latency_ms;
            if polled.session_secs > 0 {
                self.status.session_secs = polled.session_secs;
            }
            // SOCKS mode (no bridge): transport counters are
            // the traffic truth. VPN mode overrides below with
            // bridge counters (summing both would double-count
            // the same bytes at two layers).
            self.status.down_bps = polled.down_bps;
            self.status.up_bps = polled.up_bps;
            self.status.session_down_bytes = polled.session_down_bytes;
            self.status.session_up_bytes = polled.session_up_bytes;
            if polled.message.is_some() {
                self.status.message = polled.message;
            }
            self.status.state = match polled.state {
                TransportState::Disconnected => TunnelState::Disconnected,
                TransportState::Connecting => TunnelState::Connecting,
                TransportState::Connected => TunnelState::Connected,
                TransportState::Degraded => TunnelState::Degraded,
                TransportState::Failed => TunnelState::Failed,
            };
        }

        if self.session.is_some() {
            self.refresh_session_counters();
            self.check_bridge_alive();
            self.check_netwatch();
            // Transport died/degraded under an established
            // session: escalate to recovery instead of sitting
            // on Failed/Degraded forever.
            if self.pending_recovery.is_none()
                && matches!(
                    transport_state,
                    Some(TransportState::Failed) | Some(TransportState::Degraded)
                )
            {
                let auto = self
                    .last_config
                    .as_ref()
                    .map(|c| c.auto_reconnect)
                    .unwrap_or(true);
                let action = restart_action(auto, self.reconnect_attempt);
                let delay = match action {
                    RecoveryAction::RestartTransport { delay } => delay,
                    RecoveryAction::DegradedWait { delay } => delay,
                    _ => Duration::ZERO,
                };
                self.schedule_recovery(
                    action,
                    delay,
                    format!("transport reported {transport_state:?}"),
                );
            }
            // Transport recovered on its own before a scheduled
            // restart came due: cancel the restart (but never
            // cancel a route re-apply, and never when the
            // bridge is the thing that died).
            let bridge_ok = self
                .session
                .as_ref()
                .and_then(|s| s.bridge.as_ref())
                .map(|bridge| bridge.is_alive())
                .unwrap_or(true);
            if transport_state == Some(TransportState::Connected)
                && bridge_ok
                && matches!(
                    self.pending_recovery.as_ref().map(|p| p.action),
                    Some(RecoveryAction::RestartTransport { .. })
                )
            {
                self.pending_recovery = None;
                self.reconnect_attempt = 0;
                self.log(
                    "info",
                    "recovery: transport recovered; scheduled restart cancelled"
                        .to_string(),
                );
            }
            if self.pending_recovery.is_some()
                && self.status.state == TunnelState::Connected
            {
                // Recovery pending: never claim Connected.
                self.status.state = TunnelState::Degraded;
            }
            if execute_recovery {
                self.execute_due_recovery();
            }
        }
        self.observe_traffic();
    }

    /// Fold current counters into history/peaks/month/lifetime
    /// totals. Called on every status refresh; the history
    /// coalesces fast polls and month persistence is throttled.
    fn observe_traffic(&mut self) {
        if self.session.is_none() && self.transport.is_none() {
            return;
        }
        let now_ms = unix_ms_now();
        let down = self.status.session_down_bytes;
        let up = self.status.session_up_bytes;
        let month_bytes = self.traffic_month.observe(now_ms, down, up);
        self.status.traffic_month_bytes = month_bytes;
        self.status.traffic_month_key = self.traffic_month.month_key.clone();
        if !self.counters_primed {
            self.counters_primed = true;
        } else {
            let delta = |current: u64, last: u64| {
                if current >= last {
                    current - last
                } else {
                    current
                }
            };
            self.status.total_down_bytes = self
                .status
                .total_down_bytes
                .saturating_add(delta(down, self.last_counter_down));
            self.status.total_up_bytes = self
                .status
                .total_up_bytes
                .saturating_add(delta(up, self.last_counter_up));
        }
        self.last_counter_down = down;
        self.last_counter_up = up;
        if self.session.is_some() {
            self.traffic_history.push(TrafficSample {
                unix_ms: now_ms,
                down_bps: self.status.down_bps,
                up_bps: self.status.up_bps,
                session_down_bytes: down,
                session_up_bytes: up,
            });
            self.status.peak_down_bps = self.traffic_history.peak_down_bps();
            self.status.peak_up_bps = self.traffic_history.peak_up_bps();
        }
        let save_due = self
            .last_month_save
            .map(|at| at.elapsed() >= Duration::from_secs(30))
            .unwrap_or(true);
        if save_due {
            save_month_accumulator(&self.traffic_month);
            self.last_month_save = Some(Instant::now());
        }
    }

    fn refresh_session_counters(&mut self) {
        let Some(session) = self.session.as_mut() else {
            return;
        };
        self.status.session_secs = session.started.elapsed().as_secs();
        if let Some(bridge) = session.bridge.as_ref() {
            let counters = bridge.snapshot();
            let elapsed = session.last_sample.elapsed();
            session.last_sample = Instant::now();
            let (down_bps, up_bps) = session.rate.update(
                counters.bytes_to_os,
                counters.bytes_from_os,
                elapsed,
            );
            self.status.session_down_bytes = counters.bytes_to_os;
            self.status.session_up_bytes = counters.bytes_from_os;
            self.status.down_bps = down_bps;
            self.status.up_bps = up_bps;
        }
    }

    fn check_bridge_alive(&mut self) {
        let dead = match self.session.as_ref().and_then(|s| s.bridge.as_ref()) {
            Some(bridge) if !bridge.is_alive() => {
                Some(bridge.error().unwrap_or_else(|| "pump thread exited".to_string()))
            }
            _ => None,
        };
        if let Some(error) = dead {
            if self.pending_recovery.is_none() {
                let auto = self
                    .last_config
                    .as_ref()
                    .map(|c| c.auto_reconnect)
                    .unwrap_or(true);
                let action = restart_action(auto, self.reconnect_attempt);
                let delay = match action {
                    RecoveryAction::RestartTransport { delay } => delay,
                    RecoveryAction::DegradedWait { delay } => delay,
                    _ => Duration::ZERO,
                };
                self.schedule_recovery(
                    action,
                    delay,
                    format!("TUN bridge died: {error}"),
                );
            }
            self.status.state = TunnelState::Degraded;
            self.status.message = Some(format!(
                "TUN bridge stopped ({error}); traffic is not flowing through the tunnel"
            ));
        }
    }

    fn check_netwatch(&mut self) {
        let event = self
            .session
            .as_ref()
            .and_then(|s| s.watcher.as_ref())
            .and_then(|watcher| watcher.take_pending());
        if let Some(event) = event {
            let action = decide(&event, self.session.is_some());
            self.log(
                "warn",
                format!("network change detected: {}", event.describe()),
            );
            if action != RecoveryAction::None && self.pending_recovery.is_none() {
                let delay = match action {
                    RecoveryAction::DegradedWait { delay } => delay,
                    _ => Duration::ZERO,
                };
                self.schedule_recovery(action, delay, event.describe());
                self.status.state = TunnelState::Degraded;
                self.status.message = Some(format!(
                    "{}; recovering, tunnel not claimed connected",
                    event.describe()
                ));
            }
        }
    }

    fn schedule_recovery(
        &mut self,
        action: RecoveryAction,
        delay: Duration,
        reason: String,
    ) {
        self.log(
            "warn",
            format!(
                "recovery scheduled: {action:?} in {}s ({reason})",
                delay.as_secs()
            ),
        );
        self.pending_recovery = Some(PendingRecovery {
            action,
            due: Instant::now() + delay,
            reason,
        });
    }

    fn execute_due_recovery(&mut self) {
        let due = self
            .pending_recovery
            .as_ref()
            .map(|pending| Instant::now() >= pending.due)
            .unwrap_or(false);
        if !due {
            return;
        }
        let pending = self.pending_recovery.take().unwrap();
        match pending.action {
            RecoveryAction::None => {}
            RecoveryAction::ReapplyRoutesDns => match self.reapply_routes_dns() {
                Ok(()) => {
                    self.reconnect_attempt = 0;
                    self.log(
                        "info",
                        format!("recovery: routes/DNS re-applied ({})", pending.reason),
                    );
                    // Next refresh re-derives Connected from
                    // the transport poll; until then Degraded
                    // is the honest report.
                    self.status.state = TunnelState::Degraded;
                    self.status.message =
                        Some("routes/DNS re-applied; verifying tunnel".to_string());
                }
                Err(message) => {
                    self.reconnect_attempt += 1;
                    let auto = self
                        .last_config
                        .as_ref()
                        .map(|c| c.auto_reconnect)
                        .unwrap_or(true);
                    let action = restart_action(auto, self.reconnect_attempt);
                    let delay = match action {
                        RecoveryAction::RestartTransport { delay } => delay,
                        RecoveryAction::DegradedWait { delay } => delay,
                        _ => Duration::ZERO,
                    };
                    self.status.state = TunnelState::Degraded;
                    self.status.message = Some(format!(
                        "route/DNS re-apply failed ({message}); escalating to recovery"
                    ));
                    self.schedule_recovery(action, delay, message);
                }
            },
            RecoveryAction::RestartTransport { .. } => {
                self.execute_restart(&pending.reason)
            }
            RecoveryAction::DegradedWait { .. } => {
                // Re-check the network: if a gateway is back,
                // re-apply immediately; otherwise keep waiting
                // with backoff. Auto-reconnect off also lands
                // here and simply stays Degraded.
                let gateway_back = default_ipv4_route().ok().flatten().is_some();
                if gateway_back && self.session.is_some() {
                    self.schedule_recovery(
                        RecoveryAction::ReapplyRoutesDns,
                        Duration::ZERO,
                        "gateway restored".to_string(),
                    );
                    self.execute_due_recovery();
                } else {
                    self.reconnect_attempt += 1;
                    let action = RecoveryAction::DegradedWait {
                        delay: crate::netwatch::backoff_for_attempt(
                            self.reconnect_attempt,
                        ),
                    };
                    let delay = match action {
                        RecoveryAction::DegradedWait { delay } => delay,
                        _ => Duration::ZERO,
                    };
                    self.status.state = TunnelState::Degraded;
                    self.schedule_recovery(action, delay, pending.reason);
                }
            }
        }
    }

    /// Rebuild the route/DNS plan against the current physical
    /// gateway. SOCKS mode has nothing to re-apply.
    fn reapply_routes_dns(&mut self) -> Result<(), String> {
        let Some(session) = self.session.as_mut() else {
            return Err("no session".to_string());
        };
        if session.mode == TunnelMode::Socks {
            return Ok(());
        }
        let tun_index = session
            .tun_index
            .ok_or_else(|| "session has no TUN index".to_string())?;
        let physical = default_ipv4_route()
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "no physical default route".to_string())?;
        if let Some(mut tx) = session.route_tx.take() {
            let mut executor = platform_executor();
            rollback_persisted(&mut tx, executor.as_mut())
                .map_err(|e| format!("old plan rollback: {e}"))?;
        }
        let bypass = session
            .endpoint
            .map(|endpoint| (endpoint, physical.gateway, physical.interface_index));
        let plan = RoutePlan::full_tunnel_v4_optional_bypass(
            tun_index,
            bypass,
            session.dns_servers.clone(),
            Vec::new(),
        )
        .map_err(|e| e.to_string())?;
        let mut executor = platform_executor();
        let tx = execute_persisted(plan, executor.as_mut())
            .map_err(|e| format!("route/DNS re-apply: {e}"))?;
        if let Some(session) = self.session.as_mut() {
            session.route_tx = Some(tx);
            session.physical = Some(physical);
        }
        Ok(())
    }

    /// Full restart with the last config. Failure schedules
    /// the next backoff rung and reports Degraded (Android
    /// repeats forever at 120 s; user disconnect cancels).
    fn execute_restart(&mut self, reason: &str) {
        let Some(config) = self.last_config.clone() else {
            self.status.state = TunnelState::Failed;
            self.status.message =
                Some("auto-reconnect: no stored config; giving up".to_string());
            return;
        };
        self.log(
            "warn",
            format!(
                "auto-reconnect attempt {} ({reason})",
                self.reconnect_attempt + 1
            ),
        );
        self.teardown_session();
        match self.connect_internal(config) {
            Ok(()) => {
                self.reconnect_attempt = 0;
                self.log("info", "auto-reconnect succeeded".to_string());
            }
            Err((_, message)) => {
                self.reconnect_attempt += 1;
                let auto = self
                    .last_config
                    .as_ref()
                    .map(|c| c.auto_reconnect)
                    .unwrap_or(true);
                let action = restart_action(auto, self.reconnect_attempt);
                let delay = match action {
                    RecoveryAction::RestartTransport { delay } => delay,
                    RecoveryAction::DegradedWait { delay } => delay,
                    _ => Duration::ZERO,
                };
                self.status.state = TunnelState::Degraded;
                self.status.message = Some(format!(
                    "reconnect failed ({message}); next attempt in {}s",
                    delay.as_secs()
                ));
                self.schedule_recovery(action, delay, message);
            }
        }
    }
}

/// VPN-mode preflight: Wintun exists only on Windows with the
/// signed DLL beside the service exe. Fail before starting an
/// engine we cannot capture traffic for.
fn vpn_preflight() -> Result<(), String> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe()
            .map_err(|e| format!("current_exe: {e}"))?;
        let dll = exe
            .parent()
            .map(|dir| dir.join("wintun.dll"))
            .ok_or_else(|| "service exe has no directory".to_string())?;
        if dll.is_file() {
            Ok(())
        } else {
            Err(format!(
                "{} not found; VPN mode needs the signed wintun.dll beside the \
                 service (fetched pinned in CI packaging) — no tunnel was started",
                dll.display()
            ))
        }
    }
    #[cfg(not(windows))]
    {
        Err(
            "VPN mode (Wintun adapter + routes) is Windows-only; \
             no tunnel was started. SOCKS mode is available on this platform."
                .to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_and_status() {
        let mut state = ServiceState::new();
        match state.handle(Request::Ping) {
            Response::Pong {
                protocol_version, ..
            } => assert_eq!(protocol_version, PROTOCOL_VERSION),
            other => panic!("expected Pong, got {other:?}"),
        }
        match state.handle(Request::GetStatus) {
            Response::Status { status } => {
                assert_eq!(status.state, TunnelState::Disconnected)
            }
            other => panic!("expected Status, got {other:?}"),
        }
    }

    #[test]
    fn connect_is_honest_not_implemented() {
        let mut state = ServiceState::new();
        let response = state.handle(Request::Connect {
            config: CoreConfig {
                protocol: Protocol::Masque,
                ..CoreConfig::default()
            },
        });
        match response {
            Response::Error { code, .. } => assert_eq!(code, ErrorCode::NotImplemented),
            other => panic!("expected NotImplemented error, got {other:?}"),
        }
        // Status must not claim connecting/connected afterwards.
        assert_eq!(state.status().state, TunnelState::Disconnected);
        assert_eq!(state.status().protocol, "masque");
    }

    #[test]
    fn connect_rejects_invalid_config() {
        let mut state = ServiceState::new();
        let mut config = CoreConfig::default();
        config.mtu.wireguard = Some(9000);
        match state.handle(Request::Connect { config }) {
            Response::Error { code, .. } => assert_eq!(code, ErrorCode::InvalidConfig),
            other => panic!("expected InvalidConfig, got {other:?}"),
        }
    }

    #[test]
    fn connect_rejects_empty_split_include() {
        let mut state = ServiceState::new();
        let mut config = CoreConfig {
            tunnel_mode: TunnelMode::Socks,
            ..CoreConfig::default()
        };
        config.split_tunnel.mode = SplitTunnelMode::Include;
        match state.handle(Request::Connect { config }) {
            Response::Error { code, .. } => assert_eq!(code, ErrorCode::InvalidConfig),
            other => panic!("expected InvalidConfig, got {other:?}"),
        }
        assert_eq!(state.status().state, TunnelState::Disconnected);
    }

    #[test]
    fn kill_switch_is_not_faked() {
        // Point intent persistence at a temp dir so the test does
        // not touch real state.
        // Poison-tolerant: one panicking test must not cascade into
        // every other test sharing this lock.
        let _guard = crate::routes_win::STATE_DIR_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "minab-fum-state-test-{}",
            std::process::id()
        ));
        std::env::set_var("MINAB_FUM_STATE_DIR", &dir);
        let mut state = ServiceState::new();
        let response = state.handle(Request::SetKillSwitch { enabled: true });
        // Armed while disconnected: desired + persisted, but never
        // claimed enforced without installed WFP filters.
        assert!(!response.is_error());
        assert!(state.status().kill_switch_desired);
        assert!(!state.status().kill_switch_enforced);
        assert!(load_intent().desired);
        let response = state.handle(Request::SetKillSwitch { enabled: false });
        assert!(!response.is_error());
        assert!(!state.status().kill_switch_desired);
        assert!(!load_intent().desired);
        std::env::remove_var("MINAB_FUM_STATE_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn logs_are_sequenced_and_filterable() {
        let mut state = ServiceState::new();
        let _ = state.handle(Request::Disconnect);
        match state.handle(Request::GetLogs { since: 0 }) {
            Response::Logs {
                entries, next_seq, ..
            } => {
                assert!(entries.len() >= 2);
                assert!(entries.windows(2).all(|w| w[0].seq < w[1].seq));
                assert_eq!(next_seq, entries.last().unwrap().seq + 1);
                let last = entries.last().unwrap().seq;
                match state.handle(Request::GetLogs { since: last }) {
                    Response::Logs { entries, .. } => assert!(entries.is_empty()),
                    other => panic!("expected Logs, got {other:?}"),
                }
            }
            other => panic!("expected Logs, got {other:?}"),
        }
    }

    #[test]
    fn log_filter_export_clear_and_traffic_history() {
        let mut state = ServiceState::new();
        state.log_core("error", "core boom token=secret".to_string());
        state.log("info", "service note".to_string());
        match state.handle(Request::GetLogsFiltered {
            since: 0,
            min_level: Some("warn".to_string()),
            source: Some("core".to_string()),
            query: None,
            limit: 0,
        }) {
            Response::Logs { entries, .. } => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].source, "core");
            }
            other => panic!("expected Logs, got {other:?}"),
        }
        match state.handle(Request::ExportLogs {
            min_level: None,
            source: None,
            query: Some("boom".to_string()),
        }) {
            Response::LogExport { text, entries, .. } => {
                assert_eq!(entries, 1);
                assert!(text.contains("token=<redacted>"));
                assert!(!text.contains("token=secret"));
            }
            other => panic!("expected LogExport, got {other:?}"),
        }
        match state.handle(Request::GetTrafficHistory { limit: 10 }) {
            Response::TrafficHistory { samples, .. } => {
                assert!(samples.is_empty())
            }
            other => panic!("expected TrafficHistory, got {other:?}"),
        }
        // Clear keeps sequence numbers rising.
        let before = state.logs.next_seq();
        let _ = state.handle(Request::ClearLogs);
        assert!(state.logs.next_seq() > before);
        match state.handle(Request::GetLogs { since: 0 }) {
            Response::Logs { entries, .. } => {
                assert_eq!(entries.len(), 1);
                assert!(entries[0].message.contains("log cleared"));
            }
            other => panic!("expected Logs, got {other:?}"),
        }
    }

    #[test]
    fn disconnect_is_idempotent() {
        let mut state = ServiceState::new();
        for _ in 0..2 {
            match state.handle(Request::Disconnect) {
                Response::Status { status } => {
                    assert_eq!(status.state, TunnelState::Disconnected)
                }
                other => panic!("expected Status, got {other:?}"),
            }
        }
    }
}
