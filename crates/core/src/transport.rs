//! Transport trait surface (std-only, no async runtime imposed).
//!
//! The aether engine is async/tokio internally; whatever integration
//! lands (library or sidecar, see `docs/core-integration.md`) will run
//! that runtime on its own thread/process and expose this blocking
//! surface to the service. Keeping the trait sync means the service
//! state machine stays testable without a runtime.
//!
//! Honesty rule, inherited from Android's fake-connected bugs: a
//! transport may only report [`TransportState::Connected`] after it
//! has evidence real bytes moved through the tunnel (handshake alone
//! is not evidence). Stubs return [`TransportError::NotImplemented`]
//! and stay `Disconnected`.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::config::{CoreConfig, Protocol};

/// Lifecycle state of one transport session. Mirrors the IPC
/// `TunnelState` values; the service maps between them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TransportState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Degraded,
    Failed,
}

/// Point-in-time snapshot a transport reports via
/// [`Transport::poll_status`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TransportStatus {
    pub state: TransportState,
    pub exit_ip: Option<String>,
    pub exit_country: Option<String>,
    pub latency_ms: Option<u32>,
    pub session_secs: u64,
    pub down_bps: u64,
    pub up_bps: u64,
    pub session_down_bytes: u64,
    pub session_up_bytes: u64,
    /// Human-readable detail for `Degraded`/`Failed`, shown in logs/UI.
    pub message: Option<String>,
    /// Engine endpoint IP when known (parsed from engine logs);
    /// used for the TUN bypass host route so scanned endpoints are
    /// not captured by the tunnel routes.
    pub endpoint_ip: Option<String>,
}

/// Events a transport can surface between polls. The service drains
/// these into its log ring and status; polling remains the source of
/// truth so a missed event can never fake a state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum StatusEvent {
    StateChanged { state: TransportState },
    ExitInfo { ip: String, country: Option<String> },
    Latency { latency_ms: u32 },
    Log { level: String, message: String },
    Failed { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// The engine for this method is not integrated yet. This is the
    /// only error stub transports produce.
    NotImplemented(String),
    InvalidConfig(String),
    /// The transport ran and failed (network, handshake, ...).
    Failed(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::NotImplemented(what) => {
                write!(f, "not implemented yet: {what}")
            }
            TransportError::InvalidConfig(what) => write!(f, "invalid config: {what}"),
            TransportError::Failed(what) => write!(f, "transport failed: {what}"),
        }
    }
}

impl std::error::Error for TransportError {}

pub type TransportResult<T> = Result<T, TransportError>;

/// One connection method's engine, as the service drives it.
///
/// Implementations must be usable from a single service thread;
/// internal concurrency (tokio runtime, sidecar process, packet
/// pumps) is the implementation's business.
// Send: the service state (holding Box<dyn Transport>) is shared
// across named-pipe worker threads behind Arc<Mutex<..>>.
pub trait Transport: Send {
    fn protocol(&self) -> Protocol;

    /// Begin connecting with `config`. Returning `Ok` means the
    /// attempt started, **not** that the tunnel is up — only
    /// [`Transport::poll_status`] reporting
    /// [`TransportState::Connected`] (after real traffic) means that.
    fn start(&mut self, config: &CoreConfig) -> TransportResult<()>;

    /// Stop the session and release sockets/processes. Idempotent:
    /// stopping a stopped transport succeeds.
    fn stop(&mut self) -> TransportResult<()>;

    fn poll_status(&mut self) -> TransportStatus;

    /// Drain pending events. Default: none (poll-only transport).
    fn drain_events(&mut self) -> Vec<StatusEvent> {
        Vec::new()
    }
}

/// Placeholder transport used until a real engine is integrated.
/// `start` always fails with `NotImplemented`; status is always
/// `Disconnected`. It exists so the service/UI plumbing can be built
/// and tested without ever faking a connection.
#[derive(Debug, Clone)]
pub struct StubTransport {
    protocol: Protocol,
}

impl StubTransport {
    pub fn new(protocol: Protocol) -> Self {
        StubTransport { protocol }
    }
}

impl Transport for StubTransport {
    fn protocol(&self) -> Protocol {
        self.protocol
    }

    fn start(&mut self, config: &CoreConfig) -> TransportResult<()> {
        config
            .validate()
            .map_err(TransportError::InvalidConfig)?;
        Err(TransportError::NotImplemented(format!(
            "{} engine is not integrated in this build; no tunnel was started",
            self.protocol.wire_name()
        )))
    }

    fn stop(&mut self) -> TransportResult<()> {
        Ok(())
    }

    fn poll_status(&mut self) -> TransportStatus {
        TransportStatus::default()
    }
}

/// Legacy stub factory kept for tests/plumbing only. The service
/// drives real per-method transports (supervisor, Tor, Psiphon,
/// Foxy, SHARD, DNS tunnels, Lantern); nothing in production
/// routes through this stub.
pub fn transport_for(protocol: Protocol) -> Box<dyn Transport> {
    Box::new(StubTransport::new(protocol))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_never_connects() {
        for protocol in Protocol::ALL {
            let mut transport = transport_for(protocol);
            let cfg = CoreConfig {
                protocol,
                ..CoreConfig::default()
            };
            let err = transport.start(&cfg).unwrap_err();
            assert!(matches!(err, TransportError::NotImplemented(_)));
            assert_eq!(
                transport.poll_status().state,
                TransportState::Disconnected
            );
            assert!(transport.stop().is_ok());
        }
    }

    #[test]
    fn stub_rejects_invalid_config_first() {
        let mut transport = StubTransport::new(Protocol::WireGuard);
        let mut cfg = CoreConfig::default();
        cfg.mtu.wireguard = Some(10);
        assert!(matches!(
            transport.start(&cfg),
            Err(TransportError::InvalidConfig(_))
        ));
    }
}
