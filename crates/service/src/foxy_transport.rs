//! Foxy transport: Mozilla Guardian/Fastly HTTP/2 CONNECT client
//! (Android `FoxyTunnel` + `H2UpstreamSession`).
//!
//! Implemented here: prerequisite gating and the connect state
//! machine shape. NOT implemented yet: the FxA browser sign-in
//! (WebView2 + WebChannel hook), Guardian pass minting over the
//! control plane, the rustls+h2 data plane and the SOCKS front.
//! Until those land, `start` reports exactly which prerequisite
//! is missing and never fakes a sign-in or a tunnel. Pure
//! protocol logic lives in `minab_fum_core::foxy` (docs/foxy-shard.md).

use std::path::PathBuf;
use std::time::Instant;

use minab_fum_core::{
    CoreConfig, Protocol, StatusEvent, Transport, TransportError, TransportResult,
    TransportState, TransportStatus,
};

#[derive(Debug, Clone)]
pub struct FoxyPaths {
    pub data_dir: PathBuf,
}

impl FoxyPaths {
    pub fn resolve() -> FoxyPaths {
        let data_dir = std::env::var_os("MINAB_FUM_DATA_DIR")
            .map(|d| PathBuf::from(d).join("foxy"))
            .unwrap_or_else(|| {
                let base = std::env::var_os("ProgramData")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
                base.join("MinabFum").join("foxy")
            });
        FoxyPaths { data_dir }
    }

    /// DPAPI-protected token blob (written by the sign-in flow
    /// when it lands; plaintext tokens are never accepted).
    fn token_blob(&self) -> PathBuf {
        self.data_dir.join("tokens.dpapi")
    }
}

/// Sign-in state mirroring Android precedence: pending beats
/// active, active means any stored access token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoxySignIn {
    SignedOut,
    Pending,
    Active,
}

pub struct FoxyTransport {
    paths: FoxyPaths,
    state: TransportState,
    message: Option<String>,
    connected_at: Option<Instant>,
    events: Vec<StatusEvent>,
}

impl FoxyTransport {
    pub fn new(paths: FoxyPaths) -> FoxyTransport {
        FoxyTransport {
            paths,
            state: TransportState::Disconnected,
            message: None,
            connected_at: None,
            events: Vec::new(),
        }
    }

    pub fn sign_in_state(&self) -> FoxySignIn {
        if self.paths.data_dir.join("pending.dpapi").is_file() {
            FoxySignIn::Pending
        } else if self.paths.token_blob().is_file() {
            FoxySignIn::Active
        } else {
            FoxySignIn::SignedOut
        }
    }
}

impl Transport for FoxyTransport {
    fn protocol(&self) -> Protocol {
        Protocol::Foxy
    }

    fn start(&mut self, config: &CoreConfig) -> TransportResult<()> {
        config.validate().map_err(TransportError::InvalidConfig)?;
        match self.sign_in_state() {
            FoxySignIn::SignedOut => Err(TransportError::NotImplemented(
                "Foxy needs a Firefox account sign-in first; no tunnel was started"
                    .to_string(),
            )),
            FoxySignIn::Pending => Err(TransportError::NotImplemented(
                "Foxy sign-in is pending verification; no tunnel was started".to_string(),
            )),
            FoxySignIn::Active => Err(TransportError::NotImplemented(
                "Foxy HTTP/2 data plane is not integrated in this build; no tunnel was started"
                    .to_string(),
            )),
        }
    }

    fn stop(&mut self) -> TransportResult<()> {
        self.state = TransportState::Disconnected;
        self.connected_at = None;
        Ok(())
    }

    fn poll_status(&mut self) -> TransportStatus {
        TransportStatus {
            state: self.state,
            session_secs: self
                .connected_at
                .map(|at| at.elapsed().as_secs())
                .unwrap_or(0),
            message: self.message.clone(),
            ..TransportStatus::default()
        }
    }

    fn drain_events(&mut self) -> Vec<StatusEvent> {
        std::mem::take(&mut self.events)
    }
}
