//! Lantern service transport (radiance daemon + IPC CLI, or the
//! legacy headless client), split out of dns_tunnel_transport.rs so
//! the Lantern supervision contract can evolve without touching the
//! DNS-tunnel transports. `dns_tunnel_transport` re-exports
//! [`LanternTransport`] for existing callers.
//!
//! Supervision runs in a background thread so `start()` returns
//! `Connecting` immediately (cancellable via `stop()`), streams
//! `lanternd` stdout/stderr + CLI progress into `drain_events()`,
//! sets `_LANTERND_CHILD=1` and `RADIANCE_LOG_TO_STDOUT=true` so no
//! babysitter child is orphaned on Windows, and kills `lanternd`
//! cleanly on stop.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use minab_fum_core::lantern::{
    summarize_cli_output, LanternEngine, LanternEnginePresence, LANTERN_CLI_EXE,
    LANTERN_HEADLESS_EXE, LANTERN_SOCKS_PORT, LANTERND_EXE, RADIANCE_ENV_REMOVE,
};
use minab_fum_core::{
    CoreConfig, Protocol, StatusEvent, Transport, TransportError, TransportResult,
    TransportState, TransportStatus,
};

use crate::dns_tunnel_transport::data_base;
use crate::supervisor::{probe_data_plane, ProbeOutcome};
use crate::win_util::no_window;

const MAX_LOG_LINES: usize = 400;

/// Does a `\\.\pipe\` directory entry name denote the radiance IPC
/// pipe? Pipe names may contain backslashes, so the listing shows
/// `Lantern\lantern`; match that exactly (case-insensitive), never
/// a suffix another app could own.
#[cfg(any(windows, test))]
fn pipe_name_matches(name: &str) -> bool {
    name.eq_ignore_ascii_case(r"Lantern\lantern")
}

/// Is the fixed radiance IPC pipe already owned (official Lantern
/// install, or an orphaned daemon of ours)?
fn ipc_pipe_in_use() -> bool {
    #[cfg(windows)]
    {
        match std::fs::read_dir(r"\\.\pipe\") {
            Ok(entries) => entries
                .flatten()
                .any(|entry| pipe_name_matches(&entry.file_name().to_string_lossy())),
            Err(_) => false,
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[derive(Debug, Clone)]
struct LanternLiveState {
    state: TransportState,
    message: Option<String>,
    connected_at: Option<Instant>,
    exit_ip: Option<String>,
    exit_country: Option<String>,
    latency_ms: Option<u32>,
}

impl Default for LanternLiveState {
    fn default() -> Self {
        Self {
            state: TransportState::Disconnected,
            message: None,
            connected_at: None,
            exit_ip: None,
            exit_country: None,
            latency_ms: None,
        }
    }
}

type LogQueue = Arc<Mutex<VecDeque<(String, String)>>>;

fn push_log(queue: &LogQueue, level: &str, message: impl Into<String>) {
    if let Ok(mut guard) = queue.lock() {
        if guard.len() >= MAX_LOG_LINES {
            guard.pop_front();
        }
        guard.push_back((level.to_string(), message.into()));
    }
}

fn spawn_log_reader<R: std::io::Read + Send + 'static>(
    reader: R,
    queue: LogQueue,
    stream: &'static str,
) {
    std::thread::spawn(move || {
        let mut buf = BufReader::new(reader);
        let mut line = String::new();
        loop {
            line.clear();
            match buf.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let low = trimmed.to_ascii_lowercase();
                    let level = if stream == "stderr" || low.contains("level=error") || low.contains(" error") {
                        "error"
                    } else if low.contains("level=warn") || low.contains(" warn") {
                        "warn"
                    } else {
                        "info"
                    };
                    push_log(&queue, level, format!("[core:lantern:{stream}] {trimmed}"));
                }
            }
        }
    });
}

fn run_cli_cancellable(
    cli: &PathBuf,
    data_dir: &PathBuf,
    args: &[String],
    budget: Duration,
    stop: &AtomicBool,
) -> Result<(), String> {
    let log_path = data_dir.join("lantern-cli.log");
    let stdout = std::fs::File::create(&log_path)
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());
    let stderr = std::fs::OpenOptions::new()
        .append(true)
        .open(&log_path)
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());
    let mut cmd = Command::new(cli);
    no_window(&mut cmd);
    cmd.args(args)
        .current_dir(data_dir)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr);
    let mut child = cmd.spawn().map_err(|e| format!("spawn lantern cli: {e}"))?;
    let deadline = Instant::now() + budget;
    let outcome = loop {
        if stop.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("connection cancelled".to_string());
        }
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break Ok(()),
            Ok(Some(status)) => break Err(format!("lantern {} exited {status}", args.join(" "))),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("lantern {} timed out", args.join(" ")));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(200)),
            Err(e) => break Err(format!("lantern cli wait: {e}")),
        }
    };
    match outcome {
        Ok(()) => Ok(()),
        Err(message) => {
            let summary = std::fs::read_to_string(&log_path)
                .map(|text| summarize_cli_output(&text))
                .unwrap_or_default();
            if summary.is_empty() {
                Err(message)
            } else {
                Err(format!("{message}: {summary}"))
            }
        }
    }
}

fn ensure_daemon_alive(daemon: &mut Child) -> Result<(), String> {
    match daemon.try_wait() {
        Ok(Some(status)) => Err(format!(
            "lanternd exited early ({status}); if official Lantern \
             is installed its daemon owns the fixed IPC pipe"
        )),
        Ok(None) => Ok(()),
        Err(e) => Err(format!("lanternd wait: {e}")),
    }
}

fn sleep_cancellable(duration: Duration, stop: &AtomicBool) -> bool {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    !stop.load(Ordering::SeqCst)
}

fn shutdown_daemon(
    daemon: &mut Child,
    daemon_stdin: Option<std::process::ChildStdin>,
    engine: LanternEngine,
    cli: Option<&PathBuf>,
    data_dir: &PathBuf,
    disconnect_argv: &[String],
) {
    let alive = matches!(daemon.try_wait(), Ok(None));
    if alive && engine.uses_ipc() {
        if let Some(cli) = cli {
            if cli.is_file() && data_dir.is_dir() {
                let never = AtomicBool::new(false);
                let _ = run_cli_cancellable(
                    cli,
                    data_dir,
                    disconnect_argv,
                    Duration::from_secs(5),
                    &never,
                );
            }
        }
    }
    // Dropping stdin closes the pipe, triggering lanternd's graceful shutdown.
    drop(daemon_stdin);
    let wait_until = Instant::now() + Duration::from_secs(2);
    while Instant::now() < wait_until {
        if !matches!(daemon.try_wait(), Ok(None)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = daemon.kill();
    let _ = daemon.wait();
}

pub struct LanternTransport {
    bin_dir: PathBuf,
    data_dir: PathBuf,
    state: TransportState,
    message: Option<String>,
    events: Vec<StatusEvent>,
    logs: LogQueue,
    shared: Arc<Mutex<LanternLiveState>>,
    stop_flag: Option<Arc<AtomicBool>>,
    worker: Option<JoinHandle<()>>,
    /// Kept for unit-test compatibility (`double_start_is_refused_and_stop_clears_engine`).
    child: Option<Child>,
    /// Engine that actually started; gates the IPC disconnect on
    /// stop. `None` whenever no engine is running.
    engine: Option<LanternEngine>,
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
            logs: Arc::new(Mutex::new(VecDeque::new())),
            shared: Arc::new(Mutex::new(LanternLiveState::default())),
            stop_flag: None,
            worker: None,
            child: None,
            engine: None,
            connected_at: None,
            exit_ip: None,
            exit_country: None,
            latency_ms: None,
        }
    }

    fn log_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }

    fn presence(&self) -> LanternEnginePresence {
        LanternEnginePresence {
            daemon: self.bin_dir.join(LANTERND_EXE).is_file(),
            cli: self.bin_dir.join(LANTERN_CLI_EXE).is_file(),
            headless: self.bin_dir.join(LANTERN_HEADLESS_EXE).is_file(),
        }
    }

    fn sync_from_shared(&mut self) {
        if self.worker.is_none() {
            return;
        }
        if let Ok(guard) = self.shared.lock() {
            self.state = guard.state;
            self.message = guard.message.clone();
            self.connected_at = guard.connected_at;
            self.exit_ip = guard.exit_ip.clone();
            self.exit_country = guard.exit_country.clone();
            self.latency_ms = guard.latency_ms;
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
        if self.child.is_some() || self.worker.is_some() {
            return Err(TransportError::Failed(
                "Lantern engine already running; stop it before starting again"
                    .to_string(),
            ));
        }
        config.validate().map_err(TransportError::InvalidConfig)?;
        let engine = match config.lantern.start_gate(self.presence()) {
            Ok(engine) => engine,
            Err(gate) => {
                self.state = TransportState::Disconnected;
                return Err(TransportError::NotImplemented(gate.message()));
            }
        };
        if std::net::TcpListener::bind(("127.0.0.1", LANTERN_SOCKS_PORT)).is_err() {
            self.state = TransportState::Failed;
            return Err(TransportError::Failed(format!(
                "Lantern SOCKS port {LANTERN_SOCKS_PORT} already in use"
            )));
        }
        if engine == LanternEngine::Radiance && ipc_pipe_in_use() {
            self.state = TransportState::Failed;
            return Err(TransportError::Failed(
                "another Lantern daemon already owns the fixed IPC \
                 pipe (official Lantern install or an orphaned \
                 daemon); close it and retry — Minab Fum will not \
                 drive someone else's Lantern"
                    .to_string(),
            ));
        }

        if let Ok(mut q) = self.logs.lock() {
            q.clear();
        }
        self.events.clear();
        self.state = TransportState::Connecting;
        self.message = None;
        self.exit_ip = None;
        self.exit_country = None;
        self.latency_ms = None;
        self.connected_at = None;
        if let Ok(mut guard) = self.shared.lock() {
            *guard = LanternLiveState {
                state: TransportState::Connecting,
                ..Default::default()
            };
        }

        let mut daemon = match engine {
            LanternEngine::Radiance => {
                let log_dir = self.log_dir();
                for dir in [&self.data_dir, &log_dir] {
                    std::fs::create_dir_all(dir).map_err(|e| {
                        self.state = TransportState::Failed;
                        TransportError::Failed(format!(
                            "create lantern dir {}: {e}",
                            dir.display()
                        ))
                    })?;
                }
                let data = self.data_dir.to_string_lossy().to_string();
                let logs = log_dir.to_string_lossy().to_string();
                let mut cmd = Command::new(self.bin_dir.join(LANTERND_EXE));
                no_window(&mut cmd);
                cmd.args(config.lantern.daemon_argv(&data, &logs))
                    .current_dir(&self.data_dir);
                for key in RADIANCE_ENV_REMOVE {
                    cmd.env_remove(key);
                }
                for (k, v) in config.lantern.radiance_env(&data, &logs) {
                    cmd.env(k, v);
                }
                // Run the daemon directly (no babysitter child that could orphan)
                // and stream logs on stdout/stderr into the service log ring.
                cmd.env("_LANTERND_CHILD", "1");
                cmd.env("RADIANCE_LOG_TO_STDOUT", "true");
                cmd.stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                cmd.spawn().map_err(|e| {
                    self.state = TransportState::Failed;
                    TransportError::Failed(format!("spawn lanternd: {e}"))
                })?
            }
            LanternEngine::LegacyHeadless => {
                let mut cmd = Command::new(self.bin_dir.join(LANTERN_HEADLESS_EXE));
                no_window(&mut cmd);
                cmd.args(config.lantern.headless_argv())
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                cmd.spawn().map_err(|e| {
                    self.state = TransportState::Failed;
                    TransportError::Failed(format!("spawn lantern: {e}"))
                })?
            }
        };

        let daemon_stdin = daemon.stdin.take();
        if let Some(stdout) = daemon.stdout.take() {
            spawn_log_reader(stdout, Arc::clone(&self.logs), "stdout");
        }
        if let Some(stderr) = daemon.stderr.take() {
            spawn_log_reader(stderr, Arc::clone(&self.logs), "stderr");
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop_flag);
        let worker_shared = Arc::clone(&self.shared);
        let worker_logs = Arc::clone(&self.logs);
        let cli_path = self.bin_dir.join(LANTERN_CLI_EXE);
        let data_dir = self.data_dir.clone();
        let cli_set_argv = config.lantern.cli_set_argv();
        let cli_connect_argv = config.lantern.cli_connect_argv();
        let cli_disconnect_argv = config.lantern.cli_disconnect_argv();

        let join = std::thread::Builder::new()
            .name("minab-fum-lantern".to_string())
            .spawn(move || {
                let set_failed = |msg: String| {
                    push_log(&worker_logs, "error", format!("[core:lantern] {msg}"));
                    if let Ok(mut guard) = worker_shared.lock() {
                        guard.state = TransportState::Failed;
                        guard.message = Some(msg);
                    }
                };

                if engine == LanternEngine::Radiance {
                    push_log(
                        &worker_logs,
                        "info",
                        "[core:lantern] lanternd started; configuring smart-routing and connecting...",
                    );
                    let cli_deadline = Instant::now() + Duration::from_secs(150);
                    let mut last_cli_err = String::new();
                    let mut cli_ok = false;
                    loop {
                        if worker_stop.load(Ordering::SeqCst) {
                            shutdown_daemon(
                                &mut daemon,
                                daemon_stdin,
                                engine,
                                Some(&cli_path),
                                &data_dir,
                                &cli_disconnect_argv,
                            );
                            return;
                        }
                        if let Err(e) = ensure_daemon_alive(&mut daemon) {
                            set_failed(e);
                            return;
                        }
                        match run_cli_cancellable(
                            &cli_path,
                            &data_dir,
                            &cli_set_argv,
                            Duration::from_secs(20),
                            &worker_stop,
                        ) {
                            Ok(()) => {
                                if let Err(e) = ensure_daemon_alive(&mut daemon) {
                                    set_failed(e);
                                    return;
                                }
                                match run_cli_cancellable(
                                    &cli_path,
                                    &data_dir,
                                    &cli_connect_argv,
                                    Duration::from_secs(90),
                                    &worker_stop,
                                ) {
                                    Ok(()) => {
                                        if let Err(e) = ensure_daemon_alive(&mut daemon) {
                                            set_failed(e);
                                            return;
                                        }
                                        cli_ok = true;
                                        break;
                                    }
                                    Err(e) => {
                                        push_log(
                                            &worker_logs,
                                            "warn",
                                            format!("[core:lantern] connect attempt failed: {e}"),
                                        );
                                        last_cli_err = e;
                                    }
                                }
                            }
                            Err(e) => {
                                push_log(
                                    &worker_logs,
                                    "warn",
                                    format!("[core:lantern] waiting for daemon IPC: {e}"),
                                );
                                last_cli_err = e;
                            }
                        }
                        if Instant::now() >= cli_deadline {
                            break;
                        }
                        if !sleep_cancellable(Duration::from_secs(3), &worker_stop) {
                            shutdown_daemon(
                                &mut daemon,
                                daemon_stdin,
                                engine,
                                Some(&cli_path),
                                &data_dir,
                                &cli_disconnect_argv,
                            );
                            return;
                        }
                    }
                    if !cli_ok {
                        shutdown_daemon(
                            &mut daemon,
                            daemon_stdin,
                            engine,
                            Some(&cli_path),
                            &data_dir,
                            &cli_disconnect_argv,
                        );
                        if !worker_stop.load(Ordering::SeqCst) {
                            set_failed(format!("Lantern: {last_cli_err}"));
                        }
                        return;
                    }
                    push_log(
                        &worker_logs,
                        "info",
                        "[core:lantern] IPC connect accepted; probing SOCKS data plane...",
                    );
                }

                let probe_deadline = Instant::now() + Duration::from_secs(180);
                let socks_addr: SocketAddr = ([127, 0, 0, 1], LANTERN_SOCKS_PORT).into();
                let mut proven: Option<(Option<String>, Option<String>, u32)> = None;
                loop {
                    if worker_stop.load(Ordering::SeqCst) {
                        shutdown_daemon(
                            &mut daemon,
                            daemon_stdin,
                            engine,
                            Some(&cli_path),
                            &data_dir,
                            &cli_disconnect_argv,
                        );
                        return;
                    }
                    if let Err(e) = ensure_daemon_alive(&mut daemon) {
                        set_failed(e);
                        return;
                    }
                    match probe_data_plane(socks_addr, Duration::from_secs(8)) {
                        ProbeOutcome::DataPlaneOk {
                            exit_ip,
                            exit_country,
                            latency_ms,
                        } => {
                            proven = Some((exit_ip, exit_country, latency_ms));
                            break;
                        }
                        _ if Instant::now() >= probe_deadline => break,
                        _ => {
                            if !sleep_cancellable(Duration::from_secs(2), &worker_stop) {
                                shutdown_daemon(
                                    &mut daemon,
                                    daemon_stdin,
                                    engine,
                                    Some(&cli_path),
                                    &data_dir,
                                    &cli_disconnect_argv,
                                );
                                return;
                            }
                        }
                    }
                }

                let Some((ip, country, latency)) = proven else {
                    shutdown_daemon(
                        &mut daemon,
                        daemon_stdin,
                        engine,
                        Some(&cli_path),
                        &data_dir,
                        &cli_disconnect_argv,
                    );
                    if !worker_stop.load(Ordering::SeqCst) {
                        set_failed(
                            "Lantern: engine SOCKS never proved the data plane".to_string(),
                        );
                    }
                    return;
                };

                push_log(
                    &worker_logs,
                    "info",
                    format!(
                        "[core:lantern] data plane proven (exit={ip:?} country={country:?} latency={latency}ms)"
                    ),
                );
                if let Ok(mut guard) = worker_shared.lock() {
                    guard.state = TransportState::Connected;
                    guard.message = None;
                    guard.exit_ip = ip;
                    guard.exit_country = country;
                    guard.latency_ms = Some(latency);
                    guard.connected_at = Some(Instant::now());
                }

                loop {
                    if worker_stop.load(Ordering::SeqCst) {
                        shutdown_daemon(
                            &mut daemon,
                            daemon_stdin,
                            engine,
                            Some(&cli_path),
                            &data_dir,
                            &cli_disconnect_argv,
                        );
                        return;
                    }
                    if let Ok(Some(status)) = daemon.try_wait() {
                        push_log(
                            &worker_logs,
                            "error",
                            format!("[core:lantern] daemon exited ({status})"),
                        );
                        if let Ok(mut guard) = worker_shared.lock() {
                            guard.state = TransportState::Degraded;
                            guard.message = Some("Lantern daemon exited".to_string());
                        }
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
            })
            .map_err(|e| {
                let _ = daemon.kill();
                let _ = daemon.wait();
                self.state = TransportState::Failed;
                TransportError::Failed(format!("spawn lantern supervisor: {e}"))
            })?;

        self.stop_flag = Some(stop_flag);
        self.worker = Some(join);
        self.engine = Some(engine);
        Ok(())
    }

    fn stop(&mut self) -> TransportResult<()> {
        if let Some(flag) = self.stop_flag.take() {
            flag.store(true, Ordering::SeqCst);
        }
        if let Some(join) = self.worker.take() {
            let _ = join.join();
        }
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Ok(mut guard) = self.shared.lock() {
            *guard = LanternLiveState::default();
        }
        self.engine = None;
        self.state = TransportState::Disconnected;
        self.message = None;
        self.exit_ip = None;
        self.exit_country = None;
        self.latency_ms = None;
        self.connected_at = None;
        Ok(())
    }

    fn poll_status(&mut self) -> TransportStatus {
        self.sync_from_shared();
        if self.state == TransportState::Connected && self.worker.is_none() {
            let dead = self
                .child
                .as_mut()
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
        let mut out = std::mem::take(&mut self.events);
        if let Ok(mut q) = self.logs.lock() {
            while let Some((level, message)) = q.pop_front() {
                out.push(StatusEvent::Log { level, message });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transport() -> LanternTransport {
        LanternTransport {
            bin_dir: PathBuf::from("nonexistent-test-dir"),
            data_dir: PathBuf::from("nonexistent-test-dir"),
            state: TransportState::Disconnected,
            message: None,
            events: Vec::new(),
            logs: Arc::new(Mutex::new(VecDeque::new())),
            shared: Arc::new(Mutex::new(LanternLiveState::default())),
            stop_flag: None,
            worker: None,
            child: None,
            engine: None,
            connected_at: None,
            exit_ip: None,
            exit_country: None,
            latency_ms: None,
        }
    }

    fn lantern_config() -> CoreConfig {
        CoreConfig {
            protocol: Protocol::Lantern,
            ..CoreConfig::default()
        }
    }

    #[test]
    fn lantern_without_engine_is_honest() {
        let mut t = transport();
        match t.start(&lantern_config()) {
            Err(TransportError::NotImplemented(msg)) => {
                assert!(msg.contains("opt-in only"), "{msg}");
            }
            other => panic!("expected NotImplemented, got {other:?}"),
        }
        assert_eq!(t.poll_status().state, TransportState::Disconnected);
        assert_eq!(t.engine, None);
    }

    #[test]
    fn lantern_pro_gate_is_honest() {
        let mut t = transport();
        let mut config = lantern_config();
        config.lantern.use_pro_account = true;
        match t.start(&config) {
            Err(TransportError::NotImplemented(msg)) => {
                assert!(msg.contains("Pro sign-in is not wired"), "{msg}");
            }
            other => panic!("expected NotImplemented, got {other:?}"),
        }
    }

    #[test]
    fn pipe_name_matching_is_exact() {
        assert!(pipe_name_matches(r"Lantern\lantern"));
        assert!(pipe_name_matches(r"lantern\LANTERN"));
        assert!(!pipe_name_matches("lantern"));
        assert!(!pipe_name_matches(r"Other\Lantern\lantern"));
        assert!(!pipe_name_matches(r"Lantern\lantern2"));
    }

    #[test]
    fn double_start_is_refused_and_stop_clears_engine() {
        let mut t = transport();
        // Any child proves the guard; the test binary with --list
        // exits immediately and is never driven as an engine.
        t.child = Some(
            Command::new(std::env::current_exe().expect("test exe"))
                .arg("--list")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn placeholder child"),
        );
        t.engine = Some(LanternEngine::LegacyHeadless);
        t.state = TransportState::Connected;
        match t.start(&lantern_config()) {
            Err(TransportError::Failed(msg)) => {
                assert!(msg.contains("already running"), "{msg}");
            }
            other => panic!("expected already-running refusal, got {other:?}"),
        }
        // Legacy engine: stop is kill-only, no IPC disconnect, and
        // session state is cleared.
        t.stop().expect("stop");
        assert_eq!(t.engine, None);
        assert_eq!(t.poll_status().state, TransportState::Disconnected);
        assert_eq!(t.poll_status().session_secs, 0);
    }
}
