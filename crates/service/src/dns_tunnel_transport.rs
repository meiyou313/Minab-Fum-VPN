//! DNS-tunnel + Lantern service transports (phase 5 skeleton).
//!
//! Implemented: prerequisite gating with exact missing-material
//! messages, config-file generation into the ACL-restricted data
//! dir (Master-lineage TOML + resolvers), argv construction for
//! dnstt-lineage and Lantern headless. NOT implemented yet:
//! spawning/supervising the engine sidecars, SSH dynamic-forward
//! chaining, Soar library embedding, data-plane probe wiring.
//! Until those land `start` never fakes a tunnel: with material
//! present it still returns `NotImplemented` naming the missing
//! engine step. See docs/dns-tunnels.md.

use std::path::PathBuf;
use std::time::Instant;

use minab_fum_core::dns_tunnel::{DnsTunnelMethod, EngineFamily, DNS_TUNNEL_SOCKS_PORT};
use minab_fum_core::{
    CoreConfig, Protocol, StatusEvent, Transport, TransportError, TransportResult,
    TransportState, TransportStatus,
};

fn data_base() -> PathBuf {
    std::env::var_os("MINAB_FUM_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let base = std::env::var_os("ProgramData")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
            base.join("MinabFum")
        })
}

#[derive(Debug, Clone)]
pub struct DnsTunnelPaths {
    pub data_dir: PathBuf,
    pub bin_dir: PathBuf,
}

impl DnsTunnelPaths {
    pub fn resolve() -> DnsTunnelPaths {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        DnsTunnelPaths {
            data_dir: data_base().join("dns-tunnel"),
            bin_dir: exe_dir.join("engines"),
        }
    }

    pub fn engine_binary(&self, method: DnsTunnelMethod) -> PathBuf {
        self.bin_dir.join(method.client_binary())
    }
}

pub struct DnsTunnelTransport {
    paths: DnsTunnelPaths,
    state: TransportState,
    message: Option<String>,
    connected_at: Option<Instant>,
    events: Vec<StatusEvent>,
}

impl DnsTunnelTransport {
    pub fn new(paths: DnsTunnelPaths) -> DnsTunnelTransport {
        DnsTunnelTransport {
            paths,
            state: TransportState::Disconnected,
            message: None,
            connected_at: None,
            events: Vec::new(),
        }
    }

    /// Write generated client config for Master-lineage engines.
    /// Returns the config path. Key material lands only here.
    fn write_master_config(&self, config: &CoreConfig) -> Result<PathBuf, String> {
        std::fs::create_dir_all(&self.paths.data_dir)
            .map_err(|e| format!("create dns-tunnel data dir: {e}"))?;
        let cfg = self.paths.data_dir.join("client_config.toml");
        std::fs::write(
            &cfg,
            config.dns_tunnel.master_lineage_toml(DNS_TUNNEL_SOCKS_PORT),
        )
        .map_err(|e| format!("write client_config.toml: {e}"))?;
        std::fs::write(
            self.paths.data_dir.join("client_resolvers.txt"),
            config.dns_tunnel.resolvers_file(),
        )
        .map_err(|e| format!("write client_resolvers.txt: {e}"))?;
        Ok(cfg)
    }
}

impl Transport for DnsTunnelTransport {
    fn protocol(&self) -> Protocol {
        Protocol::DnsTunnel
    }

    fn start(&mut self, config: &CoreConfig) -> TransportResult<()> {
        config.validate().map_err(TransportError::InvalidConfig)?;
        let settings = &config.dns_tunnel;
        let missing = settings.missing_prerequisites();
        if !missing.is_empty() {
            return Err(TransportError::NotImplemented(format!(
                "{} needs server material first (missing: {}). \
                 A delegated domain and key from a server you operate \
                 are required; see docs/dns-tunnels.md",
                settings.method.display_name(),
                missing.join(", ")
            )));
        }
        let binary = self.paths.engine_binary(settings.method);
        if !binary.is_file() {
            return Err(TransportError::NotImplemented(format!(
                "{} engine binary {} is not installed yet",
                settings.method.display_name(),
                binary.display()
            )));
        }
        // Material + binary present: generate config, then stop
        // honestly at the supervisor step that is not built yet.
        if settings.method.family() == EngineFamily::MasterLineage {
            self.write_master_config(config)
                .map_err(TransportError::Failed)?;
        }
        Err(TransportError::NotImplemented(format!(
            "{} sidecar supervision is not implemented yet",
            settings.method.display_name()
        )))
    }

    fn stop(&mut self) -> TransportResult<()> {
        self.state = TransportState::Disconnected;
        self.connected_at = None;
        Ok(())
    }

    fn poll_status(&mut self) -> TransportStatus {
        TransportStatus {
            state: self.state,
            message: self.message.clone(),
            session_secs: self
                .connected_at
                .map(|t| t.elapsed().as_secs())
                .unwrap_or(0),
            ..Default::default()
        }
    }

    fn drain_events(&mut self) -> Vec<StatusEvent> {
        std::mem::take(&mut self.events)
    }
}

pub struct LanternTransport {
    bin_dir: PathBuf,
    state: TransportState,
    message: Option<String>,
    events: Vec<StatusEvent>,
}

impl LanternTransport {
    pub fn new() -> LanternTransport {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        LanternTransport {
            bin_dir: exe_dir.join("engines"),
            state: TransportState::Disconnected,
            message: None,
            events: Vec::new(),
        }
    }
}

impl Default for LanternTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl Transport for LanternTransport {
    fn protocol(&self) -> Protocol {
        Protocol::Lantern
    }

    fn start(&mut self, config: &CoreConfig) -> TransportResult<()> {
        config.validate().map_err(TransportError::InvalidConfig)?;
        let binary = self.bin_dir.join("lantern-headless.exe");
        if !binary.is_file() {
            return Err(TransportError::NotImplemented(
                "Lantern engine is not installed yet; integration is \
                 gated on the Lantern network-access decision \
                 (docs/dns-tunnels.md)"
                    .to_string(),
            ));
        }
        Err(TransportError::NotImplemented(
            "Lantern sidecar supervision is not implemented yet".to_string(),
        ))
    }

    fn stop(&mut self) -> TransportResult<()> {
        self.state = TransportState::Disconnected;
        Ok(())
    }

    fn poll_status(&mut self) -> TransportStatus {
        TransportStatus {
            state: self.state,
            message: self.message.clone(),
            ..Default::default()
        }
    }

    fn drain_events(&mut self) -> Vec<StatusEvent> {
        std::mem::take(&mut self.events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_tunnel_without_material_is_honest() {
        let mut t = DnsTunnelTransport::new(DnsTunnelPaths {
            data_dir: PathBuf::from("nonexistent-test-dir"),
            bin_dir: PathBuf::from("nonexistent-test-dir"),
        });
        let config = CoreConfig {
            protocol: Protocol::DnsTunnel,
            ..CoreConfig::default()
        };
        match t.start(&config) {
            Err(TransportError::NotImplemented(msg)) => {
                assert!(msg.contains("missing: domain, key"), "{msg}");
            }
            other => panic!("expected NotImplemented, got {other:?}"),
        }
        assert_eq!(t.poll_status().state, TransportState::Disconnected);
    }

    #[test]
    fn lantern_without_engine_is_honest() {
        let mut t = LanternTransport {
            bin_dir: PathBuf::from("nonexistent-test-dir"),
            state: TransportState::Disconnected,
            message: None,
            events: Vec::new(),
        };
        let config = CoreConfig {
            protocol: Protocol::Lantern,
            ..CoreConfig::default()
        };
        assert!(matches!(
            t.start(&config),
            Err(TransportError::NotImplemented(_))
        ));
    }
}
