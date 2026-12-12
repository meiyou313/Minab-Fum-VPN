//! Service state machine: handles IPC requests, owns the log ring and
//! the reported [`TunnelStatus`].
//!
//! Honesty contract: `Connected` is only reported after a transport
//! proves traffic, and `kill_switch_enforced` is only true while a
//! WFP session is actually installed (phase 6). Toggling the kill
//! switch while disconnected records + persists the intent (armed);
//! filters install when a tunnel is up (or on service-start
//! recovery), never as a fake claim.

use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

use minab_fum_core::{
    transport_for, CoreConfig, StatusEvent, Transport, TransportError, TunnelMode,
};

use crate::chain::ChainTransport;
use crate::killswitch::{
    generate_filters, load_intent, save_intent, watchdog_decide, KillSwitchConfig,
    KillSwitchIntent, KillSwitchSession, WatchdogAction,
};
use crate::dns_tunnel_transport::{DnsTunnelPaths, DnsTunnelTransport, LanternTransport};
use crate::foxy_transport::{FoxyPaths, FoxyTransport};
use crate::shard_transport::{ShardPaths, ShardTransport};
use crate::psiphon_transport::{PsiphonPaths, PsiphonTransport};
use crate::supervisor::{SidecarPaths, SidecarTransport};
use crate::tor_transport::{TorPaths, TorTransport};
use minab_fum_core::Protocol;
use minab_fum_ipc::{
    ErrorCode, LogEntry, Request, Response, TunnelState, TunnelStatus, PROTOCOL_VERSION,
};

/// Log lines retained in memory for `GetLogs`.
pub const MAX_LOG_ENTRIES: usize = 1000;

pub struct ServiceState {
    status: TunnelStatus,
    /// Config of the last connect attempt (kept for diagnostics and
    /// for the future reconnect path).
    #[allow(dead_code)]
    last_config: Option<CoreConfig>,
    transport: Option<Box<dyn Transport>>,
    /// Installed WFP session, when the kill switch is enforced.
    kill_switch_session: Option<KillSwitchSession>,
    /// Wintun adapter LUID once the connect path creates it; the
    /// kill-switch TUN permit keys on it.
    tun_luid: Option<u64>,
    logs: VecDeque<LogEntry>,
    next_seq: u64,
}

impl Default for ServiceState {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceState {
    pub fn new() -> Self {
        let mut state = ServiceState {
            status: TunnelStatus::default(),
            last_config: None,
            transport: None,
            kill_switch_session: None,
            tun_luid: None,
            logs: VecDeque::new(),
            next_seq: 1,
        };
        // Restore persisted kill-switch intent (desired only;
        // enforcement re-arms via recover_kill_switch in service
        // mode, so constructing state never blocks traffic).
        state.status.kill_switch_desired = load_intent().desired;
        state.log(
            "info",
            format!(
                "minab-fum-service {} started (phase 6: named-pipe IPC, Wintun/routes/DNS/WFP executors)",
                env!("CARGO_PKG_VERSION")
            ),
        );
        state
    }

    pub fn status(&self) -> TunnelStatus {
        self.status.clone()
    }

    pub fn log(&mut self, level: &str, message: String) {
        let unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let entry = LogEntry {
            seq: self.next_seq,
            unix_ms,
            level: level.to_string(),
            message,
        };
        self.next_seq += 1;
        if self.logs.len() >= MAX_LOG_ENTRIES {
            self.logs.pop_front();
        }
        self.logs.push_back(entry);
    }

    /// Handle one IPC request and produce its response. Pure with
    /// respect to the outside world (no sockets, no OS calls), so the
    /// whole protocol surface is unit-testable.
    pub fn handle(&mut self, request: Request) -> Response {
        match request {
            Request::Ping => Response::Pong {
                protocol_version: PROTOCOL_VERSION,
                service_version: env!("CARGO_PKG_VERSION").to_string(),
            },
            Request::GetStatus => {
                self.refresh_transport_status();
                Response::Status {
                    status: self.status.clone(),
                }
            }
            Request::Connect { config } => self.connect(config),
            Request::Disconnect => self.disconnect(),
            Request::GetLogs { since } => {
                self.refresh_transport_status();
                let entries: Vec<LogEntry> = self
                    .logs
                    .iter()
                    .filter(|entry| entry.seq > since)
                    .cloned()
                    .collect();
                Response::Logs {
                    entries,
                    next_seq: self.next_seq,
                }
            }
            Request::SetKillSwitch { enabled } => self.set_kill_switch(enabled),
        }
    }

    fn connect(&mut self, config: CoreConfig) -> Response {
        if let Err(message) = config.validate() {
            self.log("warn", format!("connect rejected: {message}"));
            return Response::error(ErrorCode::InvalidConfig, message);
        }
        self.status.protocol = config.effective_wire_protocol().to_string();
        self.status.kill_switch_desired = config.kill_switch;
        self.log(
            "info",
            format!(
                "connect requested: protocol={} tunnel_mode={:?} mtu={}",
                config.effective_wire_protocol(),
                config.tunnel_mode,
                config.mtu.get(config.protocol)
            ),
        );
        // WARP-family methods run the vendored core as a supervised
        // sidecar (docs/core-integration.md); it honestly returns
        // NotImplemented when aether.exe is absent. Other methods keep
        // their stubs until their engines land.
        let mut transport: Box<dyn Transport> = match config.protocol {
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
        };
        let result = transport.start(&config);
        self.last_config = Some(config);
        match result {
            Ok(()) => {
                // A real engine started the attempt. State stays
                // Connecting until poll_status proves traffic; the
                // stub transport never reaches this branch.
                self.transport = Some(transport);
                self.status.state = TunnelState::Connecting;
                self.status.message = None;
                if self.status.kill_switch_desired {
                    save_intent(KillSwitchIntent {
                        desired: true,
                        allow_lan: load_intent().allow_lan,
                    });
                    // Install now only when the TUN permit can be
                    // included (adapter known) or in SOCKS mode
                    // (no TUN to permit). Otherwise filters would
                    // block the tunnel itself; stay armed-pending
                    // and say so.
                    let socks_mode = self
                        .last_config
                        .as_ref()
                        .map(|c| c.tunnel_mode == TunnelMode::Socks)
                        .unwrap_or(false);
                    if self.tun_luid.is_some() || socks_mode {
                        if let Err(message) = self.install_kill_switch() {
                            self.log("error", message);
                        }
                    } else {
                        self.log(
                            "warn",
                            "kill switch armed but not enforced yet:                              Wintun adapter LUID unknown (connect path                              wiring pending); traffic is NOT being blocked"
                                .to_string(),
                        );
                    }
                }
                Response::Status {
                    status: self.status.clone(),
                }
            }
            Err(TransportError::NotImplemented(message)) => {
                self.status.state = TunnelState::Disconnected;
                self.status.message = Some(message.clone());
                self.log("error", format!("connect failed: {message}"));
                Response::error(ErrorCode::NotImplemented, message)
            }
            Err(TransportError::InvalidConfig(message)) => {
                self.status.state = TunnelState::Disconnected;
                Response::error(ErrorCode::InvalidConfig, message)
            }
            Err(TransportError::Failed(message)) => {
                self.status.state = TunnelState::Failed;
                self.status.message = Some(message.clone());
                self.log("error", format!("connect failed: {message}"));
                Response::error(ErrorCode::Internal, message)
            }
        }
    }

    fn disconnect(&mut self) -> Response {
        if let Some(mut transport) = self.transport.take() {
            let _ = transport.stop();
        }
        // Watchdog: filters come down only when the user does not
        // want the kill switch; desired + disconnect stays armed.
        let action = watchdog_decide(
            self.status.kill_switch_desired,
            self.kill_switch_session.is_some(),
            false,
            true,
        );
        if action == WatchdogAction::Remove {
            self.remove_kill_switch();
        }
        let was = self.status.state;
        self.status = TunnelStatus {
            protocol: self.status.protocol.clone(),
            kill_switch_desired: self.status.kill_switch_desired,
            kill_switch_enforced: self.kill_switch_session.is_some(),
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

    fn set_kill_switch(&mut self, enabled: bool) -> Response {
        self.status.kill_switch_desired = enabled;
        save_intent(KillSwitchIntent {
            desired: enabled,
            allow_lan: load_intent().allow_lan,
        });
        if !enabled {
            self.remove_kill_switch();
            self.log("info", "kill switch off; WFP filters removed".to_string());
            return Response::Status {
                status: self.status.clone(),
            };
        }
        let tunnel_up = matches!(
            self.status.state,
            TunnelState::Connecting | TunnelState::Connected | TunnelState::Degraded
        );
        if tunnel_up && self.tun_luid.is_some() {
            match self.install_kill_switch() {
                Ok(()) => Response::Status {
                    status: self.status.clone(),
                },
                Err(message) => {
                    self.log("error", message.clone());
                    Response::error(ErrorCode::Internal, message)
                }
            }
        } else {
            // Armed: intent persisted, filters install on connect /
            // service-start recovery. Enforced stays honestly false.
            self.status.kill_switch_enforced =
                self.kill_switch_session.is_some();
            let message = "kill switch armed: intent saved; WFP filters                            install when the tunnel is up (traffic is not                            being blocked yet)"
                .to_string();
            self.log("info", message.clone());
            self.status.message = Some(message);
            Response::Status {
                status: self.status.clone(),
            }
        }
    }

    /// Record the Wintun adapter LUID from the connect path.
    pub fn set_tun_luid(&mut self, luid: Option<u64>) {
        self.tun_luid = luid;
    }

    fn install_kill_switch(&mut self) -> Result<(), String> {
        if self.kill_switch_session.is_some() {
            self.status.kill_switch_enforced = true;
            return Ok(());
        }
        let service_exe = std::env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| "minab-fum-service.exe".to_string());
        let config = KillSwitchConfig {
            enabled: true,
            allow_lan: load_intent().allow_lan,
        };
        let filters = generate_filters(&config, &service_exe, self.tun_luid);
        match KillSwitchSession::install(&filters) {
            Ok(session) => {
                let count = session.filter_count();
                self.kill_switch_session = Some(session);
                self.status.kill_switch_enforced = true;
                self.log(
                    "info",
                    format!("kill switch enforced: {count} WFP filters installed"),
                );
                Ok(())
            }
            Err(message) => {
                self.status.kill_switch_enforced = false;
                Err(format!(
                    "kill switch could not be enforced: {message};                      traffic is NOT being blocked"
                ))
            }
        }
    }

    fn remove_kill_switch(&mut self) {
        if let Some(session) = self.kill_switch_session.take() {
            session.remove();
        }
        self.status.kill_switch_enforced = false;
    }

    /// Service-start recovery: re-arm persisted kill-switch intent
    /// before accepting connects (docs/service-design.md). Called
    /// only in service mode, never from `new()`/console/tests, so
    /// merely constructing state cannot block a developer machine.
    pub fn recover_kill_switch(&mut self) {
        let intent = load_intent();
        self.status.kill_switch_desired = intent.desired;
        if intent.desired && self.kill_switch_session.is_none() {
            match self.install_kill_switch() {
                Ok(()) => self.log(
                    "warn",
                    "kill switch re-armed from persisted intent after restart"
                        .to_string(),
                ),
                Err(message) => self.log("error", message),
            }
        }
    }

    /// Fold the transport's polled status into the reported status.
    /// With stub transports this is a no-op in practice.
    fn refresh_transport_status(&mut self) {
        // Drain sidecar log lines / events into the log ring first, so
        // GetLogs shows engine output without a separate channel.
        let events = match self.transport.as_mut() {
            Some(transport) => transport.drain_events(),
            None => Vec::new(),
        };
        for event in events {
            if let StatusEvent::Log { level, message } = event {
                self.log(&level, message);
            }
        }
        if let Some(transport) = self.transport.as_mut() {
            let polled = transport.poll_status();
            self.status.state = match polled.state {
                minab_fum_core::TransportState::Disconnected => TunnelState::Disconnected,
                minab_fum_core::TransportState::Connecting => TunnelState::Connecting,
                minab_fum_core::TransportState::Connected => TunnelState::Connected,
                minab_fum_core::TransportState::Degraded => TunnelState::Degraded,
                minab_fum_core::TransportState::Failed => TunnelState::Failed,
            };
            self.status.exit_ip = polled.exit_ip;
            self.status.exit_country = polled.exit_country;
            self.status.latency_ms = polled.latency_ms;
            self.status.session_secs = polled.session_secs;
            self.status.down_bps = polled.down_bps;
            self.status.up_bps = polled.up_bps;
            self.status.session_down_bytes = polled.session_down_bytes;
            self.status.session_up_bytes = polled.session_up_bytes;
            if polled.message.is_some() {
                self.status.message = polled.message;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use minab_fum_core::Protocol;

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
    fn kill_switch_is_not_faked() {
        // Point intent persistence at a temp dir so the test does
        // not touch real state.
        let _guard = crate::routes_win::STATE_DIR_LOCK.lock().unwrap();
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
            Response::Logs { entries, next_seq } => {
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
