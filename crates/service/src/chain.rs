//! Chained sessions: an inner transport dialled through an outer
//! leg's loopback SOCKS front.
//!
//! Completeness matrix (outer × inner). An outer leg must expose a
//! SOCKS front the inner can dial through; an inner transport must
//! accept an upstream SOCKS proxy. Today only Tor and Psiphon
//! accept an upstream (torrc `Socks5Proxy` / lyrebird
//! `TOR_PT_PROXY`; Psiphon `UpstreamProxyURL`), so:
//!
//! | outer \ inner | Tor | Psiphon | Foxy | SHARD | Aether | Lantern/DNS |
//! |---------------|-----|---------|------|-------|--------|-------------|
//! | Aether (WARP) | yes | yes     | no   | no    | no     | no          |
//! | Tor           | no* | yes     | no   | no    | no     | no          |
//! | Psiphon       | yes | no*     | no   | no    | no     | no          |
//! | Foxy          | yes | yes     | no   | no    | no     | no          |
//! | SHARD         | yes | yes     | no   | no    | no     | no          |
//!
//! `no*` = same-protocol chains are impossible here: one instance,
//! one data dir, one fixed front port per protocol, so the inner
//! would collide with / dial itself. Foxy/SHARD/Aether as *inner*
//! have no upstream-SOCKS dial support in their transports (Foxy
//! dials its Guardian/h2 edge direct, SHARD's xray config has no
//! chained outbound wired, aether takes no upstream proxy), and
//! Lantern/DNS-tunnel have no SOCKS-dialling inner at all.
//! [`classify`] returns these as honest errors, never a silent
//! direct connection.
//!
//! The inner attempt only starts after the outer leg has *proven*
//! its data plane — starting both at once would attribute outer
//! failures to the inner method (upstream Android lesson). Status
//! reported is the inner transport's once it exists; before that
//! the session is honestly `Connecting`. If the outer leg dies
//! under a connected inner, status degrades, never stays Connected.

use minab_fum_core::{
    CoreConfig, Protocol, StatusEvent, Transport, TransportError, TransportResult,
    TransportState, TransportStatus, CHAIN_SOCKS_PORT,
};

use crate::foxy_transport::{FoxyPaths, FoxyTransport};
use crate::psiphon_transport::{PsiphonPaths, PsiphonTransport};
use crate::shard_transport::{ShardPaths, ShardTransport};
use crate::supervisor::{SidecarPaths, SidecarTransport};
use crate::tor_transport::{TorPaths, TorTransport};

/// Outer leg of a chain. Aether carries the concrete WARP-family
/// protocol (MASQUE / WireGuard / WoW).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainOuter {
    Aether(Protocol),
    Tor,
    Psiphon,
    Foxy,
    Shard,
}

impl ChainOuter {
    /// Every outer kind, for matrix enumeration/tests. Aether is
    /// represented by WireGuard (the Auto default); the other
    /// WARP-family protocols behave identically as outers.
    pub const ALL: [ChainOuter; 5] = [
        ChainOuter::Aether(Protocol::WireGuard),
        ChainOuter::Tor,
        ChainOuter::Psiphon,
        ChainOuter::Foxy,
        ChainOuter::Shard,
    ];

    pub fn from_protocol(protocol: Protocol) -> Option<ChainOuter> {
        match protocol {
            Protocol::Masque | Protocol::WireGuard | Protocol::Wow => {
                Some(ChainOuter::Aether(protocol))
            }
            Protocol::Tor => Some(ChainOuter::Tor),
            Protocol::Psiphon => Some(ChainOuter::Psiphon),
            Protocol::Foxy => Some(ChainOuter::Foxy),
            Protocol::Shard => Some(ChainOuter::Shard),
            Protocol::Lantern | Protocol::DnsTunnel => None,
        }
    }

    pub fn protocol(&self) -> Protocol {
        match self {
            ChainOuter::Aether(p) => *p,
            ChainOuter::Tor => Protocol::Tor,
            ChainOuter::Psiphon => Protocol::Psiphon,
            ChainOuter::Foxy => Protocol::Foxy,
            ChainOuter::Shard => Protocol::Shard,
        }
    }

    pub fn wire_name(&self) -> &'static str {
        match self {
            ChainOuter::Aether(p) => p.wire_name(),
            ChainOuter::Tor => "tor",
            ChainOuter::Psiphon => "psiphon",
            ChainOuter::Foxy => "foxy",
            ChainOuter::Shard => "shard",
        }
    }

    /// Loopback SOCKS port the outer front listens on. Aether and
    /// Psiphon outers are moved to `CHAIN_SOCKS_PORT` so the bridge
    /// port (1819) stays free for the inner front; Tor/Foxy/SHARD
    /// fronts already live on their own fixed ports.
    pub fn socks_port(&self) -> u16 {
        match self {
            ChainOuter::Aether(_) | ChainOuter::Psiphon => CHAIN_SOCKS_PORT,
            ChainOuter::Tor => minab_fum_core::tor::TOR_SOCKS_PORT,
            ChainOuter::Foxy => minab_fum_core::foxy::FOXY_SOCKS_PORT,
            ChainOuter::Shard => minab_fum_core::shard::SHARD_SOCKS_PORT,
        }
    }
}

/// A validated chain combination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainPlan {
    pub outer: ChainOuter,
    pub inner: Protocol,
}

impl ChainPlan {
    pub fn describe(&self) -> String {
        format!(
            "{} over {}",
            self.inner.wire_name(),
            self.outer.wire_name()
        )
    }
}

/// Classify one outer×inner combination. `Err` is a user/log-ready
/// honest reason; callers must surface it, not fall back to direct.
pub fn classify(outer: ChainOuter, inner: Protocol) -> Result<ChainPlan, String> {
    if outer.protocol() == inner {
        return Err(format!(
            "{} over {} is not supported: a single {} instance owns one \
             data directory and one fixed SOCKS front, so the inner leg \
             would collide with the outer; pick a different outer or inner",
            inner.wire_name(),
            outer.wire_name(),
            inner.wire_name()
        ));
    }
    match inner {
        Protocol::Tor | Protocol::Psiphon => Ok(ChainPlan { outer, inner }),
        Protocol::Foxy => Err(
            "Foxy cannot be the inner leg of a chain: its transport dials \
             the Guardian/h2 edge directly and has no upstream-SOCKS \
             support; Foxy can be the outer leg for Tor/Psiphon"
                .to_string(),
        ),
        Protocol::Shard => Err(
            "SHARD cannot be the inner leg of a chain: its xray config \
             has no chained (dialerProxy) outbound wired to an upstream \
             SOCKS; SHARD can be the outer leg for Tor/Psiphon"
                .to_string(),
        ),
        Protocol::Masque | Protocol::WireGuard | Protocol::Wow => Err(format!(
            "{} (Aether) cannot be the inner leg of a chain: the aether \
             engine takes no upstream SOCKS proxy; Aether/WARP can be \
             the outer leg for Tor/Psiphon",
            inner.wire_name()
        )),
        Protocol::Lantern => Err(
            "Lantern cannot be chained: no Lantern engine is integrated \
             yet, as inner or outer leg"
                .to_string(),
        ),
        Protocol::DnsTunnel => Err(
            "DNS tunnels cannot be chained over SOCKS: they need a DNS \
             resolver path, not a SOCKS front, as inner or outer leg"
                .to_string(),
        ),
    }
}

/// The full matrix: every outer kind × every protocol, classified.
/// Used by tests (and available for a future settings surface) so
/// no combination is silently unconsidered.
pub fn matrix() -> Vec<(ChainOuter, Protocol, Result<ChainPlan, String>)> {
    let mut out = Vec::new();
    for outer in ChainOuter::ALL {
        for inner in Protocol::ALL {
            out.push((outer, inner, classify(outer, inner)));
        }
    }
    out
}

pub struct ChainTransport {
    plan: ChainPlan,
    outer: Option<Box<dyn Transport>>,
    inner: Option<Box<dyn Transport>>,
    config: Option<CoreConfig>,
    state: TransportState,
    message: Option<String>,
    events: Vec<StatusEvent>,
}

impl ChainTransport {
    /// Legacy Android chain: Tor/Psiphon over a WARP outer whose
    /// concrete protocol comes from `chain_outer_mode(_tor)` at
    /// start time.
    pub fn new(inner_protocol: Protocol) -> ChainTransport {
        ChainTransport::with_plan(ChainPlan {
            outer: ChainOuter::Aether(Protocol::WireGuard),
            inner: inner_protocol,
        })
    }

    /// Generic chain. Validation happens in `start` via
    /// [`classify`] so an impossible combination fails honestly
    /// there even if construction was unchecked.
    pub fn with_outer(outer: ChainOuter, inner_protocol: Protocol) -> ChainTransport {
        ChainTransport::with_plan(ChainPlan {
            outer,
            inner: inner_protocol,
        })
    }

    fn with_plan(plan: ChainPlan) -> ChainTransport {
        ChainTransport {
            plan,
            outer: None,
            inner: None,
            config: None,
            state: TransportState::Disconnected,
            message: None,
            events: Vec::new(),
        }
    }

    fn make_outer(&self, outer: ChainOuter) -> Box<dyn Transport> {
        match outer {
            ChainOuter::Aether(protocol) => Box::new(
                SidecarTransport::new(protocol, SidecarPaths::resolve())
                    .with_socks_port(CHAIN_SOCKS_PORT),
            ),
            ChainOuter::Tor => {
                Box::new(TorTransport::new(TorPaths::resolve(), None))
            }
            ChainOuter::Psiphon => Box::new(
                PsiphonTransport::new(PsiphonPaths::resolve(), None)
                    .with_socks_port(CHAIN_SOCKS_PORT),
            ),
            ChainOuter::Foxy => {
                Box::new(FoxyTransport::new(FoxyPaths::resolve()))
            }
            ChainOuter::Shard => {
                Box::new(ShardTransport::new(ShardPaths::resolve()))
            }
        }
    }

    fn make_inner(&self, outer: ChainOuter) -> Box<dyn Transport> {
        let port = outer.socks_port();
        match self.plan.inner {
            Protocol::Tor => Box::new(TorTransport::new(
                TorPaths::resolve(),
                Some(format!("127.0.0.1:{port}")),
            )),
            _ => Box::new(PsiphonTransport::new(
                PsiphonPaths::resolve(),
                Some(format!("socks5://127.0.0.1:{port}")),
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
        self.plan.inner
    }

    fn start(&mut self, config: &CoreConfig) -> TransportResult<()> {
        config.validate().map_err(TransportError::InvalidConfig)?;
        // Resolve the legacy Aether outer mode; generic outers are
        // already concrete.
        let outer = match self.plan.outer {
            ChainOuter::Aether(_) => {
                let protocol = match self.plan.inner {
                    Protocol::Tor => config.chain_outer_mode_tor.resolve(None),
                    _ => config.chain_outer_mode.resolve(None),
                };
                ChainOuter::Aether(protocol)
            }
            other => other,
        };
        let plan = classify(outer, self.plan.inner)
            .map_err(TransportError::NotImplemented)?;
        self.stop()?;
        self.plan = plan;

        let mut outer_config = config.clone();
        outer_config.protocol = outer.protocol();
        outer_config.chain_psiphon_over_warp = false;
        outer_config.chain_tor_over_warp = false;
        outer_config.chain_outer_protocol = None;
        // The outer leg is an internal SOCKS front, never the
        // user-facing proxy surface.
        outer_config.lan_sharing = false;
        if outer_config.mim && outer.protocol() != Protocol::Masque {
            outer_config.mim = false;
        }
        outer_config
            .validate()
            .map_err(TransportError::InvalidConfig)?;

        let mut outer_transport = self.make_outer(outer);
        self.config = Some(config.clone());
        self.message = None;
        outer_transport.start(&outer_config)?;
        self.outer = Some(outer_transport);
        self.set_state(
            TransportState::Connecting,
            Some(format!("starting {} outer leg", plan.describe())),
        );
        Ok(())
    }

    fn stop(&mut self) -> TransportResult<()> {
        if let Some(mut inner) = self.inner.take() {
            let _ = inner.stop();
        }
        if let Some(mut outer) = self.outer.take() {
            let _ = outer.stop();
        }
        self.set_state(TransportState::Disconnected, None);
        Ok(())
    }

    fn poll_status(&mut self) -> TransportStatus {
        let outer_status = match self.outer.as_mut() {
            Some(outer) => outer.poll_status(),
            None => {
                return TransportStatus {
                    state: self.state,
                    message: self.message.clone(),
                    ..TransportStatus::default()
                }
            }
        };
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
                    let mut inner = self.make_inner(self.plan.outer);
                    match inner.start(&config) {
                        Ok(()) => {
                            self.inner = Some(inner);
                            self.set_state(
                                TransportState::Connecting,
                                Some(format!(
                                    "{} outer leg proven; inner starting",
                                    self.plan.describe()
                                )),
                            );
                        }
                        Err(error) => {
                            if let Some(mut outer) = self.outer.take() {
                                let _ = outer.stop();
                            }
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
                    let reason = outer_status.message.clone().unwrap_or_else(|| {
                        format!("{} outer leg failed", self.plan.describe())
                    });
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
            status.message = Some(format!(
                "{} outer leg failed under the chain",
                self.plan.describe()
            ));
        }
        self.state = status.state;
        status
    }

    fn drain_events(&mut self) -> Vec<StatusEvent> {
        let mut events = std::mem::take(&mut self.events);
        if let Some(outer) = self.outer.as_mut() {
            events.extend(outer.drain_events());
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matrix_is_complete_and_honest() {
        let rows = matrix();
        assert_eq!(rows.len(), 5 * Protocol::ALL.len());
        let supported: Vec<_> = rows
            .iter()
            .filter(|(_, _, r)| r.is_ok())
            .map(|(o, i, _)| (o.wire_name(), i.wire_name()))
            .collect();
        // Tor/Psiphon inner over every outer except themselves.
        assert_eq!(supported.len(), 8, "{supported:?}");
        for expected in [
            ("wireguard", "tor"),
            ("wireguard", "psiphon"),
            ("tor", "psiphon"),
            ("psiphon", "tor"),
            ("foxy", "tor"),
            ("foxy", "psiphon"),
            ("shard", "tor"),
            ("shard", "psiphon"),
        ] {
            assert!(supported.contains(&expected), "{expected:?}");
        }
        // Every refusal carries a reason naming the limitation.
        for (outer, inner, result) in &rows {
            if let Err(reason) = result {
                assert!(reason.len() > 40, "{outer:?}/{inner:?}: {reason}");
            }
        }
    }

    #[test]
    fn impossible_combos_error_not_fallback() {
        // Same-protocol.
        assert!(classify(ChainOuter::Tor, Protocol::Tor).is_err());
        assert!(classify(ChainOuter::Psiphon, Protocol::Psiphon).is_err());
        // No upstream-SOCKS inner support.
        for inner in [Protocol::Foxy, Protocol::Shard, Protocol::Masque, Protocol::Wow] {
            assert!(classify(ChainOuter::Foxy, inner).is_err(), "{inner:?}");
        }
        // No engine / no SOCKS path.
        assert!(classify(ChainOuter::Shard, Protocol::Lantern).is_err());
        assert!(classify(ChainOuter::Shard, Protocol::DnsTunnel).is_err());
        // Lantern/DNS cannot even be outers.
        assert!(ChainOuter::from_protocol(Protocol::Lantern).is_none());
        assert!(ChainOuter::from_protocol(Protocol::DnsTunnel).is_none());
        // All WARP-family protocols are Aether outers.
        for p in [Protocol::Masque, Protocol::WireGuard, Protocol::Wow] {
            assert_eq!(ChainOuter::from_protocol(p), Some(ChainOuter::Aether(p)));
            assert!(classify(ChainOuter::Aether(p), Protocol::Tor).is_ok());
        }
    }

    #[test]
    fn outer_ports_do_not_collide_with_inner_fronts() {
        // Bridge/inner Psiphon front is 1819; no outer may sit on it.
        for outer in ChainOuter::ALL {
            assert_ne!(outer.socks_port(), 1819, "{outer:?}");
        }
        assert_eq!(ChainOuter::Psiphon.socks_port(), CHAIN_SOCKS_PORT);
        assert_eq!(
            ChainOuter::Aether(Protocol::Masque).socks_port(),
            CHAIN_SOCKS_PORT
        );
        // Tor outer (1822) vs Psiphon inner (1819) and vice versa.
        assert_ne!(ChainOuter::Tor.socks_port(), CHAIN_SOCKS_PORT);
    }

    #[test]
    fn start_rejects_impossible_combo_honestly() {
        let mut transport =
            ChainTransport::with_outer(ChainOuter::Tor, Protocol::Tor);
        let mut config = CoreConfig::default();
        config.protocol = Protocol::Tor;
        let err = transport.start(&config).unwrap_err();
        assert!(matches!(err, TransportError::NotImplemented(_)), "{err}");
        assert_eq!(transport.poll_status().state, TransportState::Disconnected);
    }
}
