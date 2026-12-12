//! DNS-tunnel service transports (Lantern lives in
//! lantern_transport.rs and is re-exported below for callers).
//!
//! Supervision: spawn the staged engine sidecar (Master/Storm/
//! Cotten with generated TOML, dnstt/VayDNS/NoizDNS with argv,
//! Soar client), wait for its loopback SOCKS, and report Connected
//! only after the shared data-plane probe returns real bytes.
//! +SSH variants layer Windows OpenSSH dynamic forwarding over the
//! tunnel's TCP forward. The service provisions its own ed25519
//! client keypair on first +SSH use (ssh-keygen) and surfaces the
//! public key + fingerprint for the server's authorized_keys;
//! the host key is pinned/verified by fingerprint through the
//! tunnel. Missing material/engine stays honest
//! NotImplemented. See docs/dns-tunnels.md.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use minab_fum_core::dns_tunnel::{
    parse_ssh_keyscan_line, ssh_fingerprint_matches, ssh_host_key_fingerprint,
    DnsTunnelMethod, EngineFamily, DNS_TUNNEL_SOCKS_PORT,
    DNS_TUNNEL_SSH_SOCKS_PORT,
};

use crate::supervisor::{probe_data_plane, ProbeOutcome};

pub use crate::lantern_transport::LanternTransport;

/// Wait until the sidecar SOCKS proves the data plane, the child
/// dies, or the budget expires. Connected requires real bytes.
pub(crate) fn await_data_plane(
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

fn child_exited(child: &mut Child) -> Option<String> {
    match child.try_wait() {
        Ok(Some(status)) => Some(status.to_string()),
        _ => None,
    }
}

/// await_data_plane with a second liveness anchor (the ssh leg in
/// +SSH variants): either child dying fails fast instead of
/// burning the whole probe budget. The 3-arg form above stays for
/// the Lantern transport.
fn await_data_plane_pair(
    child: &mut Child,
    second: Option<&mut Child>,
    port: u16,
    budget: Duration,
) -> Result<(Option<String>, Option<String>, u32), String> {
    let deadline = Instant::now() + budget;
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let mut second = second;
    loop {
        if let Some(status) = child_exited(child) {
            return Err(format!("engine exited early ({status})"));
        }
        if let Some(ssh) = second.as_deref_mut() {
            if let Some(status) = child_exited(ssh) {
                return Err(format!("ssh leg exited early ({status})"));
            }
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
    // Engine output goes to a log in the service data dir instead
    // of /dev/null: a failed resolver scan or bad config is
    // otherwise undiagnosable. (Master-lineage key material lives
    // in client_config.toml, not in argv/logs by design.)
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(cwd.join("engine.log"))
        .ok();
    let (stdout, stderr) = match log {
        Some(file) => match file.try_clone() {
            Ok(clone) => (Stdio::from(file), Stdio::from(clone)),
            Err(_) => (Stdio::null(), Stdio::null()),
        },
        None => (Stdio::null(), Stdio::null()),
    };
    Command::new(binary)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", binary.display()))
}

/// Refuse to start when our loopback port is already taken: the
/// probe could otherwise prove someone else's SOCKS and report a
/// fake Connected, and the engine would fail to bind obscurely.
fn ensure_port_free(port: u16) -> Result<(), String> {
    std::net::TcpListener::bind(("127.0.0.1", port))
        .map(|_| ())
        .map_err(|_| format!("loopback port {port} already in use"))
}

/// Wait for the engine's loopback listener before layering ssh
/// over it (ssh would otherwise race the bind and exit refused).
fn wait_for_listen(child: &mut Child, port: u16, budget: Duration) -> Result<(), String> {
    let deadline = Instant::now() + budget;
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    loop {
        if let Some(status) = child_exited(child) {
            return Err(format!("engine exited early ({status})"));
        }
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("engine never listened on 127.0.0.1:{port}"));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Pick the SSH host key to pin from ssh-keyscan output.
/// A user-supplied fingerprint must match a scanned key; a stored
/// TOFU pin must still match; with neither, the strongest scanned
/// key becomes the TOFU pin (returned for persisting). The tunnel
/// leg itself is already authenticated by the engine's server
/// key, so first-use pinning here is defence in depth, and every
/// later connect is strictly verified against the pin.
fn select_host_key(
    keyscan_output: &str,
    supplied_pin: &str,
    tofu_pin: Option<&str>,
) -> Result<(String, String, Option<String>), String> {
    let mut keys: Vec<(String, String, String)> = Vec::new(); // type, blob, fingerprint
    for line in keyscan_output.lines() {
        if let Some((_host, key_type, blob)) = parse_ssh_keyscan_line(line) {
            if let Some(fp) = ssh_host_key_fingerprint(&blob) {
                keys.push((key_type, blob, fp));
            }
        }
    }
    if keys.is_empty() {
        return Err("ssh-keyscan returned no host keys".to_string());
    }
    let pin = if !supplied_pin.trim().is_empty() {
        Some(supplied_pin.trim())
    } else {
        tofu_pin
    };
    if let Some(pin) = pin {
        for (key_type, blob, fp) in &keys {
            if ssh_fingerprint_matches(pin, fp) {
                return Ok((key_type.clone(), blob.clone(), None));
            }
        }
        return Err(format!(
            "SSH host key fingerprint mismatch: pinned {pin}, server presented {}",
            keys.iter()
                .map(|k| k.2.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    for preferred in ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "ssh-rsa"] {
        if let Some((key_type, blob, fp)) = keys.iter().find(|k| k.0 == preferred) {
            return Ok((key_type.clone(), blob.clone(), Some(fp.clone())));
        }
    }
    let (key_type, blob, fp) = &keys[0];
    Ok((key_type.clone(), blob.clone(), Some(fp.clone())))
}
use minab_fum_core::{
    CoreConfig, Protocol, StatusEvent, Transport, TransportError, TransportResult,
    TransportState, TransportStatus,
};

pub(crate) fn data_base() -> PathBuf {
    std::env::var_os("MINAB_FUM_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let base = std::env::var_os("ProgramData")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
            base.join("MinabFum")
        })
}

/// Provisioned SSH client key material for +SSH variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKeyProvision {
    pub private_key: PathBuf,
    pub public_key: String,
    /// `SHA256:...` fingerprint of the public key.
    pub fingerprint: String,
    /// True when this call generated the keypair: the server
    /// cannot accept it yet, so the caller must surface the
    /// public key instead of attempting a doomed login.
    pub newly_generated: bool,
}

fn ssh_keygen() -> &'static str {
    if cfg!(windows) {
        "ssh-keygen.exe"
    } else {
        "ssh-keygen"
    }
}

/// Fingerprint a public-key line (`ssh-ed25519 AAAA... comment`)
/// with the same SHA256 scheme as host keys. Pure, tested.
pub fn public_key_fingerprint(public_key: &str) -> Option<String> {
    let blob = public_key.split_whitespace().nth(1)?;
    ssh_host_key_fingerprint(blob)
}

/// Ensure the service-owned SSH client keypair exists in
/// `data_dir` (`ssh_key` / `ssh_key.pub`), generating an
/// ed25519 pair with ssh-keygen when absent. An existing
/// private key is never overwritten; a missing `.pub` is
/// re-derived (`ssh-keygen -y`). A corrupt/unreadable existing
/// key is an honest error naming the file.
pub fn provision_ssh_key(data_dir: &PathBuf) -> Result<SshKeyProvision, String> {
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("create dns-tunnel data dir: {e}"))?;
    let private_key = data_dir.join("ssh_key");
    let public_path = data_dir.join("ssh_key.pub");
    let mut newly_generated = false;
    if !private_key.is_file() {
        // A stray .pub without its private half cannot log in;
        // remove it so ssh-keygen does not prompt/refuse.
        let _ = std::fs::remove_file(&public_path);
        let out = Command::new(ssh_keygen())
            .args([
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "minab-fum-dns-tunnel",
                "-f",
            ])
            .arg(&private_key)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("spawn {}: {e}", ssh_keygen()))?;
        if !out.status.success() || !private_key.is_file() {
            return Err(format!(
                "ssh-keygen failed to provision {}: {}",
                private_key.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        newly_generated = true;
    }
    if !public_path.is_file() {
        let out = Command::new(ssh_keygen())
            .arg("-y")
            .arg("-f")
            .arg(&private_key)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("spawn {}: {e}", ssh_keygen()))?;
        if !out.status.success() {
            return Err(format!(
                "existing SSH private key {} is unreadable/corrupt \
                 (ssh-keygen -y failed); replace or remove it",
                private_key.display()
            ));
        }
        let derived = String::from_utf8_lossy(&out.stdout).trim().to_string();
        std::fs::write(&public_path, format!("{derived} minab-fum-dns-tunnel\n"))
            .map_err(|e| format!("write ssh_key.pub: {e}"))?;
    }
    let public_key = std::fs::read_to_string(&public_path)
        .map_err(|e| format!("read ssh_key.pub: {e}"))?
        .trim()
        .to_string();
    let fingerprint = public_key_fingerprint(&public_key).ok_or_else(|| {
        format!(
            "ssh_key.pub in {} is not a valid OpenSSH public key",
            data_dir.display()
        )
    })?;
    Ok(SshKeyProvision {
        private_key,
        public_key,
        fingerprint,
        newly_generated,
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
    ssh_client_fingerprint: Option<String>,
    ssh_host_fingerprint: Option<String>,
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
            ssh_client_fingerprint: None,
            ssh_host_fingerprint: None,
        }
    }

    /// Layer ssh -D over the engine's TCP forward: wait for the
    /// forward to listen, pin/verify the SSH host key through the
    /// tunnel (ssh-keyscan), then spawn ssh with strict checking
    /// against a service-owned known_hosts. Previously the
    /// fingerprint setting was read but never verified and
    /// BatchMode ssh died on the unknown host key.
    fn start_ssh_leg(
        &mut self,
        engine: &mut Child,
        config: &CoreConfig,
        ssh_key: &PathBuf,
    ) -> Result<String, String> {
        let settings = &config.dns_tunnel;
        let ssh = &settings.ssh;
        wait_for_listen(engine, DNS_TUNNEL_SOCKS_PORT, Duration::from_secs(60))?;
        // The DNS tunnel session itself may take a while to come
        // up; retry keyscan while the engine stays alive.
        let pin_file = self.paths.data_dir.join("ssh_host_key.pin");
        let tofu = std::fs::read_to_string(&pin_file)
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        let deadline = Instant::now() + Duration::from_secs(150);
        let (key_type, blob, new_tofu) = loop {
            if let Some(status) = child_exited(engine) {
                return Err(format!("engine exited early ({status})"));
            }
            let scan = Command::new("ssh-keyscan.exe")
                .args([
                    "-p",
                    &DNS_TUNNEL_SOCKS_PORT.to_string(),
                    "-T",
                    "10",
                    "-t",
                    "ed25519,ecdsa,rsa",
                    "127.0.0.1",
                ])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output();
            match scan {
                Ok(out) if out.status.success() || !out.stdout.is_empty() => {
                    let text = String::from_utf8_lossy(&out.stdout);
                    match select_host_key(
                        &text,
                        &ssh.host_key_fingerprint,
                        tofu.as_deref(),
                    ) {
                        Ok(selected) => break selected,
                        // A fingerprint mismatch is final, not a
                        // retryable "tunnel not up yet".
                        Err(e) if e.contains("mismatch") => return Err(e),
                        Err(_) if Instant::now() < deadline => {
                            std::thread::sleep(Duration::from_secs(3));
                        }
                        Err(e) => return Err(e),
                    }
                }
                Ok(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_secs(3));
                }
                Ok(out) => {
                    return Err(format!(
                        "ssh-keyscan through the tunnel failed ({})",
                        out.status
                    ))
                }
                Err(e) => return Err(format!("spawn ssh-keyscan.exe: {e}")),
            }
        };
        if let Some(fp) = new_tofu {
            std::fs::write(&pin_file, format!("{fp}\n"))
                .map_err(|e| format!("write ssh host-key pin: {e}"))?;
        }
        let known_hosts = self.paths.data_dir.join("ssh_known_hosts");
        std::fs::write(
            &known_hosts,
            format!("[127.0.0.1]:{DNS_TUNNEL_SOCKS_PORT} {key_type} {blob}\n"),
        )
        .map_err(|e| format!("write ssh known_hosts: {e}"))?;
        let mut cmd = Command::new("ssh.exe");
        cmd.args([
            "-N",
            "-T",
            "-D",
            &format!("127.0.0.1:{DNS_TUNNEL_SSH_SOCKS_PORT}"),
            "-p",
            &DNS_TUNNEL_SOCKS_PORT.to_string(),
            "-i",
            &ssh_key.to_string_lossy(),
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            &format!("UserKnownHostsFile={}", known_hosts.display()),
            "-o",
            "GlobalKnownHostsFile=none",
            "-o",
            &format!("HostKeyAlgorithms={key_type}"),
            "-o",
            "ConnectTimeout=30",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
        ]);
        cmd.arg(format!("{}@127.0.0.1", ssh.user.trim()));
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        self.ssh_child = Some(
            cmd.spawn()
                .map_err(|e| format!("spawn ssh.exe: {e}"))?,
        );
        // The verified host-key fingerprint, for status/logs.
        Ok(ssh_host_key_fingerprint(&blob)
            .unwrap_or_else(|| "SHA256:unknown".to_string()))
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
        // Never leak a previous engine/ssh child on re-connect.
        let _ = self.stop();
        config.validate().map_err(TransportError::InvalidConfig)?;
        let settings = &config.dns_tunnel;
        // Licence gate first: NoizDNS must report the gate, not
        // "binary not installed", and a planted binary must not
        // bypass it.
        if matches!(
            settings.method,
            DnsTunnelMethod::NoizDns | DnsTunnelMethod::NoizDnsSsh
        ) {
            return Err(TransportError::NotImplemented(
                "NoizDNS engine licence/origin is unverified; not shipped".to_string(),
            ));
        }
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
        settings
            .validate_for_connect()
            .map_err(TransportError::InvalidConfig)?;
        let binary = self.paths.engine_binary(settings.method);
        if !binary.is_file() {
            return Err(TransportError::NotImplemented(format!(
                "{} engine binary {} is not installed yet",
                settings.method.display_name(),
                binary.display()
            )));
        }
        // +SSH: provision the service-owned client keypair.
        // A freshly generated key cannot be authorised on the
        // server yet, so surface the public key + fingerprint
        // and stop honestly instead of a doomed BatchMode login.
        let ssh_key = self.paths.data_dir.join("ssh_key");
        if settings.method.uses_ssh() {
            let provision = provision_ssh_key(&self.paths.data_dir)
                .map_err(TransportError::Failed)?;
            self.ssh_client_fingerprint = Some(provision.fingerprint.clone());
            if provision.newly_generated {
                self.state = TransportState::Disconnected;
                self.message = Some(format!(
                    "SSH client key provisioned ({}); add this public key \
                     to the SSH server's authorized_keys, then reconnect: {}",
                    provision.fingerprint, provision.public_key
                ));
                return Err(TransportError::NotImplemented(
                    self.message.clone().unwrap_or_default(),
                ));
            }
        }
        ensure_port_free(DNS_TUNNEL_SOCKS_PORT).map_err(TransportError::Failed)?;
        if settings.method.uses_ssh() {
            ensure_port_free(DNS_TUNNEL_SSH_SOCKS_PORT).map_err(TransportError::Failed)?;
        }
        std::fs::create_dir_all(&self.paths.data_dir).map_err(|e| {
            TransportError::Failed(format!("create dns-tunnel data dir: {e}"))
        })?;
        self.state = TransportState::Connecting;
        self.message = None;
        let args: Vec<String> = match settings.method.family() {
            EngineFamily::MasterLineage => {
                let cfg = self.write_master_config(config).map_err(TransportError::Failed)?;
                // -resolvers pins the file we just wrote instead of
                // relying on the engine's cwd-relative default.
                let resolvers = self.paths.data_dir.join("client_resolvers.txt");
                vec![
                    "-config".to_string(),
                    cfg.to_string_lossy().into_owned(),
                    "-resolvers".to_string(),
                    resolvers.to_string_lossy().into_owned(),
                ]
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
                // DoH/DoT refusal lives in validate_for_connect.
                settings.soar_argv(DNS_TUNNEL_SOCKS_PORT)
            }
        };
        let mut child = spawn_engine(&binary, &args, &self.paths.data_dir)
            .map_err(TransportError::Failed)?;
        // +SSH: OpenSSH dynamic forward over the tunnel TCP forward.
        let probe_port = if settings.method.uses_ssh() {
            match self.start_ssh_leg(&mut child, config, &ssh_key) {
                Ok(host_fp) => {
                    self.ssh_host_fingerprint = Some(host_fp);
                    DNS_TUNNEL_SSH_SOCKS_PORT
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    self.state = TransportState::Failed;
                    return Err(TransportError::Failed(format!(
                        "{}: {e}",
                        settings.method.display_name()
                    )));
                }
            }
        } else {
            DNS_TUNNEL_SOCKS_PORT
        };
        // Probe the outermost SOCKS (SSH leg when chained), with
        // both children as liveness anchors.
        let mut ssh_child = self.ssh_child.take();
        let result = await_data_plane_pair(
            &mut child,
            ssh_child.as_mut(),
            probe_port,
            Duration::from_secs(180),
        );
        self.ssh_child = ssh_child;
        match result {
            Ok((ip, country, latency)) => {
                self.child = Some(child);
                self.exit_ip = ip;
                self.exit_country = country;
                self.latency_ms = Some(latency);
                self.state = TransportState::Connected;
                self.connected_at = Some(Instant::now());
                if let (Some(client), Some(host)) = (
                    &self.ssh_client_fingerprint,
                    &self.ssh_host_fingerprint,
                ) {
                    self.message = Some(format!(
                        "SSH client key {client}; verified host key {host}"
                    ));
                }
                Ok(())
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(mut c) = self.ssh_child.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
                self.state = TransportState::Failed;
                self.message = Some(e.clone());
                Err(TransportError::Failed(format!(
                    "{}: {e}",
                    settings.method.display_name()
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
            let engine_dead = self.child.as_mut()
                .map(|c| matches!(c.try_wait(), Ok(Some(_))))
                .unwrap_or(true);
            let ssh_dead = self.ssh_child.as_mut()
                .map(|c| matches!(c.try_wait(), Ok(Some(_))))
                .unwrap_or(false);
            if engine_dead || ssh_dead {
                self.state = TransportState::Degraded;
                self.message = Some(
                    if ssh_dead && !engine_dead {
                        "DNS tunnel ssh leg exited"
                    } else {
                        "DNS tunnel engine exited"
                    }
                    .to_string(),
                );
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
    fn noizdns_licence_gate_comes_first() {
        // Even with full material and no binary, the answer is the
        // licence gate, not "not installed".
        let mut t = DnsTunnelTransport::new(DnsTunnelPaths {
            data_dir: PathBuf::from("nonexistent-test-dir"),
            bin_dir: PathBuf::from("nonexistent-test-dir"),
        });
        let mut config = CoreConfig {
            protocol: Protocol::DnsTunnel,
            ..CoreConfig::default()
        };
        config.dns_tunnel.method = DnsTunnelMethod::NoizDns;
        config.dns_tunnel.domain = "t.example.com".into();
        config.dns_tunnel.key =
            "0000111122223333444455556666777788889999aaaabbbbccccddddeeeeffff".into();
        match t.start(&config) {
            Err(TransportError::NotImplemented(msg)) => {
                assert!(msg.contains("licence"), "{msg}");
            }
            other => panic!("expected licence gate, got {other:?}"),
        }
    }

    #[test]
    fn public_key_fingerprint_matches_host_scheme() {
        let blob = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let line = format!("ssh-ed25519 {blob} minab-fum-dns-tunnel");
        assert_eq!(
            public_key_fingerprint(&line),
            ssh_host_key_fingerprint(blob)
        );
        assert!(public_key_fingerprint("nonsense").is_none());
    }

    #[test]
    fn host_key_selection_tofu_pin_and_mismatch() {
        let blob = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let scan = format!("# comment\n[127.0.0.1]:1824 ssh-ed25519 {blob}\n");
        // First use: strongest key becomes the TOFU pin.
        let (key_type, _, tofu) = select_host_key(&scan, "", None).unwrap();
        assert_eq!(key_type, "ssh-ed25519");
        let tofu = tofu.expect("tofu pin returned");
        // Stored pin still matches: no new pin.
        let (_, _, new) = select_host_key(&scan, "", Some(&tofu)).unwrap();
        assert!(new.is_none());
        // Supplied pin matches; wrong pin is a hard mismatch.
        assert!(select_host_key(&scan, &tofu, None).is_ok());
        let err = select_host_key(&scan, "SHA256:AAAA", None).unwrap_err();
        assert!(err.contains("mismatch"), "{err}");
        assert!(select_host_key("", "", None).is_err());
    }

    #[test]
    fn ssh_variant_provisions_key_and_surfaces_public_key() {
        let base = std::env::temp_dir().join(format!(
            "minab-fum-dns-test-{}",
            std::process::id()
        ));
        let bin = base.join("engines");
        let data = base.join("data");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(bin.join("vaydns-client.exe"), b"fake").unwrap();
        let mut t = DnsTunnelTransport::new(DnsTunnelPaths {
            data_dir: data.clone(),
            bin_dir: bin,
        });
        let mut config = CoreConfig {
            protocol: Protocol::DnsTunnel,
            ..CoreConfig::default()
        };
        config.dns_tunnel.method = DnsTunnelMethod::VayDnsSsh;
        config.dns_tunnel.domain = "t.example.com".into();
        config.dns_tunnel.key =
            "0000111122223333444455556666777788889999aaaabbbbccccddddeeeeffff".into();
        config.dns_tunnel.ssh.host = "203.0.113.10".into();
        config.dns_tunnel.ssh.user = "tunnel".into();
        let result = t.start(&config);
        // Keypair was provisioned on disk before the honest stop.
        assert!(data.join("ssh_key").is_file());
        assert!(data.join("ssh_key.pub").is_file());
        let _ = std::fs::remove_dir_all(&base);
        match result {
            Err(TransportError::NotImplemented(msg)) => {
                assert!(msg.contains("authorized_keys"), "{msg}");
                assert!(msg.contains("SHA256:"), "{msg}");
                assert!(msg.contains("ssh-ed25519"), "{msg}");
            }
            other => panic!("expected provisioning gate, got {other:?}"),
        }
    }
}
