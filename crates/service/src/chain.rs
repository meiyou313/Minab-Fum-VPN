//! Chained sessions: Psiphon/Tor inside a WARP outer leg.
//!
//! The outer leg is the aether sidecar listening on
//! `CHAIN_SOCKS_PORT` (1820); the inner transport dials through it
//! (Tor: torrc `Socks5Proxy` / lyrebird `TOR_PT_PROXY`; Psiphon:
//! `UpstreamProxyURL`). The inner attempt only starts after the
//! outer leg has *proven* its data plane — starting both at once
//! would attribute outer failures to the inner method (upstream
//! Android lesson). Status reported is the inner transport's once it
//! exists; before that the session is honestly `Connecting`.

use minab_fum_core::{
    CoreConfig, Protocol, StatusEvent, Transport, TransportError, TransportResult,
    TransportState, TransportStatus, CHAIN_SOCKS_PORT,
};

use crate::psiphon_transport::{PsiphonPaths, PsiphonTransport};
use crate::supervisor::{SidecarPaths, SidecarTransport};
use crate::tor_transport::{TorPaths, TorTransport};

pub struct ChainTransport {
    inner_protocol: Protocol,
    outer: SidecarTransport,
    inner: Option<Box<dyn Transport>>,
    config: Option<CoreConfig>,
    state: TransportState,
    message: Option<String>,
    events: Vec<StatusEvent>,
}

impl ChainTransport {
    pub fn new(inner_protocol: Protocol) -> ChainTransport {
        ChainTransport {
            inner_protocol,
            outer: SidecarTransport::new(Protocol::WireGuard, SidecarPaths::resolve()),
            inner: None,
            config: None,
            state: TransportState::Disconnected,
            message: None,
            events: Vec::new(),
        }
    }

    fn make_inner(&self) -> Box<dyn Transport> {
        match self.inner_protocol {
            Protocol::Tor => Box::new(TorTransport::new(
                TorPaths::resolve(),
                Some(format!("127.0.0.1:{CHAIN_SOCKS_PORT}")),
            )),
            _ => Box::new(PsiphonTransport::new(
                PsiphonPaths::resolve(),
                Some(format!("socks5://127.0.0.1:{CHAIN_SOCKS_PORT}")),
            )),
        }
    }

    fn set_state(&mut self, state: TransportState, message: Option<String>) {
        if self.state != state {
            self.state = state;
            self.events.push(StatusEvent::StateChanged { state });
        }
        if message.is_some() {
            self.message = message;
        }
    }
}

impl Transport for ChainTransport {
    fn protocol(&self) -> Protocol {
        self.inner_protocol
    }

    fn start(&mut self, config: &CoreConfig) -> TransportResult<()> {
        config.validate().map_err(TransportError::InvalidConfig)?;
        self.stop()?;
        let outer_protocol = match self.inner_protocol {
            Protocol::Tor => config.chain_outer_mode_tor.resolve(None),
            _ => config.chain_outer_mode.resolve(None),
        };
        let mut outer_config = config.clone();
        outer_config.protocol = outer_protocol;
        outer_config.chain_psiphon_over_warp = false;
        outer_config.chain_tor_over_warp = false;
        self.outer = SidecarTransport::new(outer_protocol, SidecarPaths::resolve())
            .with_socks_port(CHAIN_SOCKS_PORT);
        self.config = Some(config.clone());
        self.message = None;
        self.outer.start(&outer_config)?;
        self.set_state(
            TransportState::Connecting,
            Some(format!(
                "starting {} outer leg for {} chain",
                outer_protocol.wire_name(),
                self.inner_protocol.wire_name()
            )),
        );
        Ok(())
    }

    fn stop(&mut self) -> TransportResult<()> {
        if let Some(mut inner) = self.inner.take() {
            let _ = inner.stop();
        }
        let _ = self.outer.stop();
        self.set_state(TransportState::Disconnected, None);
        Ok(())
    }

    fn poll_status(&mut self) -> TransportStatus {
        let outer_status = self.outer.poll_status();
        if self.inner.is_none() {
            match outer_status.state {
                TransportState::Connected => {
                    let config = match self.config.clone() {
                        Some(config) => config,
                        None => {
                            return TransportStatus {
                                state: self.state,
                                message: self.message.clone(),
                                ..TransportStatus::default()
                            }
                        }
                    };
                    let mut inner = self.make_inner();
                    match inner.start(&config) {
                        Ok(()) => {
                            self.inner = Some(inner);
                            self.set_state(
                                TransportState::Connecting,
                                Some("outer leg proven; inner starting".to_string()),
                            );
                        }
                        Err(error) => {
                            let _ = self.outer.stop();
                            self.events.push(StatusEvent::Failed {
                                reason: error.to_string(),
                            });
                            self.set_state(
                                TransportState::Failed,
                                Some(error.to_string()),
                            );
                        }
                    }
                }
                TransportState::Failed => {
                    let reason = outer_status
                        .message
                        .clone()
                        .unwrap_or_else(|| "outer WARP leg failed".to_string());
                    self.events.push(StatusEvent::Failed {
                        reason: reason.clone(),
                    });
                    self.set_state(TransportState::Failed, Some(reason));
                }
                _ => {}
            }
            return TransportStatus {
                state: self.state,
                message: self.message.clone(),
                ..TransportStatus::default()
            };
        }
        // Inner exists: its status is the session status. If the
        // outer leg dies underneath, report Degraded, never Connected.
        let mut status = self.inner.as_mut().unwrap().poll_status();
        if outer_status.state == TransportState::Failed
            && status.state == TransportState::Connected
        {
            status.state = TransportState::Degraded;
            status.message = Some("outer WARP leg failed under the chain".to_string());
        }
        self.state = status.state;
        status
    }

    fn drain_events(&mut self) -> Vec<StatusEvent> {
        let mut events = std::mem::take(&mut self.events);
        events.extend(self.outer.drain_events());
        if let Some(inner) = self.inner.as_mut() {
            events.extend(inner.drain_events());
        }
        events
    }
}

impl Drop for ChainTransport {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
