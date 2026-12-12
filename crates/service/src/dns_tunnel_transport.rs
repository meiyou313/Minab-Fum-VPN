//! DNS-tunnel + Lantern service transports.
//!
//! Supervision: spawn the staged engine sidecar (Master/Storm/
//! Cotten with generated TOML, dnstt/VayDNS/NoizDNS with argv,
//! Soar client), wait for its loopback SOCKS, and report Connected
//! only after the shared data-plane probe returns real bytes.
//! +SSH variants layer Windows OpenSSH dynamic forwarding over the
//! tunnel's TCP forward. Lantern: radiance daemon (SOCKS env) or
//! legacy headless argv, same probe gate. Missing material/engine
//! stays honest NotImplemented. See docs/dns-tunnels.md.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use minab_fum_core::dns_tunnel::{
    DnsTunnelMethod, EngineFamily, ResolverTransport, DNS_TUNNEL_SOCKS_PORT,
    DNS_TUNNEL_SSH_SOCKS_PORT,
};
use minab_fum_core::lantern::{
    LANTERN_CLI_EXE, LANTERN_SOCKS_PORT, LANTERND_EXE, RADIANCE_ENV_REMOVE,
};

use crate::supervisor::{probe_data_plane, ProbeOutcome};

/// Wait until the sidecar SOCKS proves the data plane, the child
/// dies, or the budget expires. Connected requires real bytes.
fn await_data_plane(
    child: &mut Child,
    port: u16,
    budget: Duration,
) -> Result<(Option<String>, Option<String>, u32), String> {
    let deadline = Instant::now() + budget;
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("engine exited early ({status})"));
        }
        match probe_data_plane(addr, Duration::from_secs(8)) {
            ProbeOutcome::DataPlaneOk { exit_ip, exit_country, latency_ms } => {
                return Ok((exit_ip, exit_country, latency_ms));
            }
            _ if Instant::now() >= deadline => {
                return Err("engine SOCKS never proved the data plane".to_string());
            }
            _ => std::thread::sleep(Duration::from_secs(2)),
        }
    }
}

fn spawn_engine(binary: &PathBuf, args: &[String], cwd: &PathBuf) -> Result<Child, String> {
    Command::new(binary)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", binary.display()))
}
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
    child: Option<Child>,
    ssh_child: Option<Child>,
    exit_ip: Option<String>,
    exit_country: Option<String>,
    latency_ms: Option<u32>,
}

impl DnsTunnelTransport {
    pub fn new(paths: DnsTunnelPaths) -> DnsTunnelTransport {
        DnsTunnelTransport {
            paths,
            state: TransportState::Disconnected,
            message: None,
            connected_at: None,
            events: Vec::new(),
            child: None,
            ssh_child: None,
            exit_ip: None,
            exit_country: None,
            latency_ms: None,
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
        if settings.method == DnsTunnelMethod::NoizDns
            || settings.method == DnsTunnelMethod::NoizDnsSsh
        {
            return Err(TransportError::NotImplemented(
                "NoizDNS engine licence/origin is unverified; not shipped".to_string(),
            ));
        }
        self.state = TransportState::Connecting;
        let args: Vec<String> = match settings.method.family() {
            EngineFamily::MasterLineage => {
                let cfg = self.write_master_config(config).map_err(TransportError::Failed)?;
                vec!["-config".to_string(), cfg.to_string_lossy().into_owned()]
            }
            EngineFamily::DnsttLineage => {
                // TCP forward target: SSH server for +SSH, else the
                // SOCKS port is served by a server-side SOCKS.
                settings.dnstt_argv(DNS_TUNNEL_SOCKS_PORT)
            }
            EngineFamily::Soar => {
                // Our wrapper over the getlantern/soar library
                // (third_party/soar-client): SOCKS5 front, or a
                // TCP forward to the SSH endpoint for Soar + SSH.
                // The library has UDP/TCP resolver paths only, so
                // DoH/DoT settings are refused, never silently
                // downgraded to plain DNS.
                if matches!(
                    settings.resolver_transport,
                    ResolverTransport::Doh | ResolverTransport::Dot
                ) {
                    self.state = TransportState::Disconnected;
                    return Err(TransportError::NotImplemented(
                        "Soar does not support DoH/DoT resolvers; \
                         choose UDP or TCP resolver transport"
                            .to_string(),
                    ));
                }
                settings.soar_argv(DNS_TUNNEL_SOCKS_PORT)
            }
        };
        let mut child = spawn_engine(&binary, &args, &self.paths.data_dir)
            .map_err(TransportError::Failed)?;
        // +SSH: OpenSSH dynamic forward over the tunnel TCP forward.
        let probe_port = if settings.method.uses_ssh() {
            let ssh = &settings.ssh;
            if ssh.host.trim().is_empty() || ssh.user.trim().is_empty() {
                let _ = child.kill();
                return Err(TransportError::InvalidConfig(
                    "SSH host/user required for +SSH method".to_string(),
                ));
            }
            let key = self.paths.data_dir.join("ssh_key");
            let mut cmd = Command::new("ssh.exe");
            cmd.args([
                "-N", "-T",
                "-D", &format!("127.0.0.1:{DNS_TUNNEL_SSH_SOCKS_PORT}"),
                "-p", &DNS_TUNNEL_SOCKS_PORT.to_string(),
                "-o", "BatchMode=yes",
                "-o", "ExitOnForwardFailure=yes",
                "-o", "ServerAliveInterval=15",
            ]);
            if key.is_file() {
                cmd.args(["-i", &key.to_string_lossy()]);
            }
            if !ssh.host_key_fingerprint.trim().is_empty() {
                cmd.args(["-o", &format!("HostKeyAlgorithms=ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512")]);
            }
            cmd.arg(format!("{}@127.0.0.1", ssh.user.trim()));
            cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
            match cmd.spawn() {
                Ok(c) => { self.ssh_child = Some(c); }
                Err(e) => {
                    let _ = child.kill();
                    return Err(TransportError::Failed(format!("spawn ssh.exe: {e}")));
                }
            }
            DNS_TUNNEL_SSH_SOCKS_PORT
        } else {
            DNS_TUNNEL_SOCKS_PORT
        };
        // Probe the outermost SOCKS (SSH leg when chained). The
        // engine child is the liveness anchor for the wait.
        let mut probe_child = self.ssh_child.take();
        let anchor = probe_child.as_mut().unwrap_or(&mut child);
        let result = await_data_plane(anchor, probe_port, Duration::from_secs(180));
        self.ssh_child = probe_child;
        match result {
            Ok((ip, country, latency)) => {
                self.child = Some(child);
                self.exit_ip = ip;
                self.exit_country = country;
                self.latency_ms = Some(latency);
                self.state = TransportState::Connected;
                self.connected_at = Some(Instant::now());
                Ok(())
            }
            Err(e) => {
                let _ = child.kill();
                if let Some(mut c) = self.ssh_child.take() { let _ = c.kill(); }
                self.state = TransportState::Failed;
                Err(TransportError::Failed(format!(
                    "{}: {e}", settings.method.display_name()
                )))
            }
        }
    }

    fn stop(&mut self) -> TransportResult<()> {
        if let Some(mut c) = self.ssh_child.take() { let _ = c.kill(); let _ = c.wait(); }
        if let Some(mut c) = self.child.take() { let _ = c.kill(); let _ = c.wait(); }
        self.state = TransportState::Disconnected;
        self.connected_at = None;
        Ok(())
    }

    fn poll_status(&mut self) -> TransportStatus {
        if self.state == TransportState::Connected {
            let dead = self.child.as_mut()
                .map(|c| matches!(c.try_wait(), Ok(Some(_))))
                .unwrap_or(false);
            if dead {
                self.state = TransportState::Degraded;
                self.message = Some("DNS tunnel engine exited".to_string());
            }
        }
        TransportStatus {
            state: self.state,
            message: self.message.clone(),
            exit_ip: self.exit_ip.clone(),
            exit_country: self.exit_country.clone(),
            latency_ms: self.latency_ms,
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
    data_dir: PathBuf,
    state: TransportState,
    message: Option<String>,
    events: Vec<StatusEvent>,
    child: Option<Child>,
    connected_at: Option<Instant>,
    exit_ip: Option<String>,
    exit_country: Option<String>,
    latency_ms: Option<u32>,
}

impl LanternTransport {
    pub fn new() -> LanternTransport {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        LanternTransport {
            bin_dir: exe_dir.join("engines"),
            // Isolated from any official Lantern install
            // (%ProgramData%\Lantern): our daemon's account/config
            // state lives under MinabFum like every other engine.
            data_dir: data_base().join("lantern"),
            state: TransportState::Disconnected,
            message: None,
            events: Vec::new(),
            child: None,
            connected_at: None,
            exit_ip: None,
            exit_country: None,
            latency_ms: None,
        }
    }

    fn log_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }

    /// Run the radiance CLI once with a hard timeout; Ok on exit 0.
    fn run_cli(&self, cli: &PathBuf, args: &[String], budget: Duration) -> Result<(), String> {
        let mut child = Command::new(cli)
            .args(args)
            .current_dir(&self.data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn lantern cli: {e}"))?;
        let deadline = Instant::now() + budget;
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => return Ok(()),
                Ok(Some(status)) => {
                    return Err(format!("lantern {} exited {status}", args.join(" ")))
                }
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("lantern {} timed out", args.join(" ")));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(250)),
                Err(e) => return Err(format!("lantern cli wait: {e}")),
            }
        }
    }

    /// Drive daemon IPC until connected: apply smart-routing, then
    /// connect. The daemon needs time to fetch config first, and
    /// its IPC pipe is fixed (\\.\pipe\Lantern\lantern), so retry
    /// while our daemon child is alive; a dead daemon (e.g. pipe
    /// already owned by an official Lantern install) fails fast
    /// instead of talking to someone else's daemon.
    fn cli_connect(
        &self,
        cli: &PathBuf,
        daemon: &mut Child,
        config: &CoreConfig,
    ) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(150);
        let mut last = String::from("daemon IPC never answered");
        loop {
            if let Ok(Some(status)) = daemon.try_wait() {
                return Err(format!(
                    "lanternd exited early ({status}); if official Lantern                      is installed its daemon owns the fixed IPC pipe"
                ));
            }
            match self.run_cli(cli, &config.lantern.cli_set_argv(), Duration::from_secs(20)) {
                Ok(()) => {
                    match self.run_cli(
                        cli,
                        &config.lantern.cli_connect_argv(),
                        Duration::from_secs(90),
                    ) {
                        Ok(()) => return Ok(()),
                        Err(e) => last = e,
                    }
                }
                Err(e) => last = e,
            }
            if Instant::now() >= deadline {
                return Err(last);
            }
            std::thread::sleep(Duration::from_secs(3));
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
        if config.lantern.use_pro_account {
            // Never silently fall back to the free tier.
            return Err(TransportError::NotImplemented(
                "Lantern Pro sign-in is not wired headless yet;                  disable the Pro account option to use the free tier"
                    .to_string(),
            ));
        }
        // Opt-in engine (permission gate, docs/dns-tunnels.md):
        // default installers ship no Lantern binaries at all.
        let daemon = self.bin_dir.join(LANTERND_EXE);
        let cli = self.bin_dir.join(LANTERN_CLI_EXE);
        let headless = self.bin_dir.join("lantern-headless.exe");
        self.state = TransportState::Connecting;
        let mut child;
        if daemon.is_file() && cli.is_file() {
            // Refuse a false-positive probe: the SOCKS port must be
            // free before our daemon claims it.
            if std::net::TcpListener::bind(("127.0.0.1", LANTERN_SOCKS_PORT)).is_err() {
                self.state = TransportState::Failed;
                return Err(TransportError::Failed(format!(
                    "Lantern SOCKS port {LANTERN_SOCKS_PORT} already in use"
                )));
            }
            let log_dir = self.log_dir();
            for dir in [&self.data_dir, &log_dir] {
                std::fs::create_dir_all(dir).map_err(|e| {
                    TransportError::Failed(format!("create lantern dir {}: {e}", dir.display()))
                })?;
            }
            let data = self.data_dir.to_string_lossy().to_string();
            let logs = log_dir.to_string_lossy().to_string();
            let mut cmd = Command::new(&daemon);
            cmd.args(config.lantern.daemon_argv(&data, &logs))
                .current_dir(&self.data_dir);
            for key in RADIANCE_ENV_REMOVE {
                cmd.env_remove(key);
            }
            for (k, v) in config.lantern.radiance_env(&data, &logs) {
                cmd.env(k, v);
            }
            cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
            child = cmd.spawn()
                .map_err(|e| TransportError::Failed(format!("spawn lanternd: {e}")))?;
            if let Err(e) = self.cli_connect(&cli, &mut child, config) {
                let _ = child.kill();
                let _ = child.wait();
                self.state = TransportState::Failed;
                return Err(TransportError::Failed(format!("Lantern: {e}")));
            }
        } else if headless.is_file() {
            // Legacy flashlight headless client (unverified against
            // today's network; test candidate only).
            let mut cmd = Command::new(&headless);
            cmd.args(config.lantern.headless_argv());
            cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
            child = cmd.spawn()
                .map_err(|e| TransportError::Failed(format!("spawn lantern: {e}")))?;
        } else {
            self.state = TransportState::Disconnected;
            return Err(TransportError::NotImplemented(
                "Lantern engine is not installed: it is opt-in only,                  gated on the Lantern network-access permission                  decision (docs/dns-tunnels.md)"
                    .to_string(),
            ));
        }
        match await_data_plane(&mut child, LANTERN_SOCKS_PORT, Duration::from_secs(180)) {
            Ok((ip, country, latency)) => {
                self.child = Some(child);
                self.exit_ip = ip;
                self.exit_country = country;
                self.latency_ms = Some(latency);
                self.state = TransportState::Connected;
                self.connected_at = Some(Instant::now());
                Ok(())
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                self.state = TransportState::Failed;
                Err(TransportError::Failed(format!("Lantern: {e}")))
            }
        }
    }

    fn stop(&mut self) -> TransportResult<()> {
        if self.child.is_some() {
            // Best-effort graceful disconnect over IPC first; the
            // daemon's babysitter then shuts its child down when
            // killed (child stdin pipe closes).
            let cli = self.bin_dir.join(LANTERN_CLI_EXE);
            if cli.is_file() && self.data_dir.is_dir() {
                let _ = self.run_cli(
                    &cli,
                    &minab_fum_core::lantern::LanternSettings::default()
                        .cli_disconnect_argv(),
                    Duration::from_secs(10),
                );
            }
        }
        if let Some(mut c) = self.child.take() { let _ = c.kill(); let _ = c.wait(); }
        self.state = TransportState::Disconnected;
        self.connected_at = None;
        Ok(())
    }

    fn poll_status(&mut self) -> TransportStatus {
        if self.state == TransportState::Connected {
            let dead = self.child.as_mut()
                .map(|c| matches!(c.try_wait(), Ok(Some(_))))
                .unwrap_or(true);
            if dead {
                self.state = TransportState::Degraded;
                self.message = Some("Lantern daemon exited".to_string());
            }
        }
        TransportStatus {
            state: self.state,
            message: self.message.clone(),
            exit_ip: self.exit_ip.clone(),
            exit_country: self.exit_country.clone(),
            latency_ms: self.latency_ms,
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
            data_dir: PathBuf::from("nonexistent-test-dir"),
            state: TransportState::Disconnected,
            message: None,
            events: Vec::new(),
            child: None,
            connected_at: None,
            exit_ip: None,
            exit_country: None,
            latency_ms: None,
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
