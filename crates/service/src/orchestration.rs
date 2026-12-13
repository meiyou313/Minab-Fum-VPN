//! Connect-orchestration helpers (phase 7): bounded wait for
//! transport data-plane proof, DNS/endpoint parsing from config,
//! traffic-rate computation, and the bridge pump thread handle.
//!
//! The sequencing itself lives in `state.rs::connect`; this
//! module holds the pieces that are pure or thread-owning so
//! they can be unit-tested without Windows. Full sequence and
//! rollback order: docs/connect-orchestration.md.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use minab_fum_core::{
    CoreConfig, Protocol, StatusEvent, Transport, TransportState, TransportStatus, TunnelMode,
    INTERNAL_SOCKS_PORT,
};

/// Tor SOCKS front port (Android `TOR_FRONT_PORT`); tor's own
/// SOCKS is 1822 and DNSPort 1823 (see tor_transport.rs).
pub const TOR_FRONT_PORT: u16 = 1821;

use crate::tun_bridge::{BridgeConfig, BridgeCounters, BridgeEngine, PacketIo, SharedCounters, TunBridge};
use crate::wintun::WintunAdapter;

/// TUN adapter IPv4 first candidate (Android
/// `Tun2SocksManager.selectPrivateAddress`).
pub const TUN_IPV4: (Ipv4Addr, u8) = (Ipv4Addr::new(10, 0, 0, 1), 8);

/// TUN IPv6 (ULA): IPv6 is captured into the tunnel, not leaked
/// and not merely blocked (routes.rs /1 pair + bridge tun_ipv6).
pub const TUN_IPV6: (Ipv6Addr, u8) =
    (Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1), 64);

/// Android candidate ranges in order; a range is dropped when a
/// local interface already uses it (collision check).
pub const TUN_CANDIDATES: [(Ipv4Addr, u8); 4] = [
    (Ipv4Addr::new(10, 0, 0, 1), 8),
    (Ipv4Addr::new(172, 16, 0, 1), 12),
    (Ipv4Addr::new(192, 168, 0, 1), 16),
    (Ipv4Addr::new(169, 254, 1, 1), 24),
];

pub fn select_tun_ipv4(local: &[Ipv4Addr]) -> (Ipv4Addr, u8) {
    let used = |first: u8, second: Option<(u8, u8)>| {
        local.iter().any(|ip| {
            let o = ip.octets();
            o[0] == first && second.map(|(lo, hi)| o[1] >= lo && o[1] <= hi).unwrap_or(true)
        })
    };
    let taken = [
        used(10, None),
        used(172, Some((16, 31))),
        used(192, Some((168, 168))),
        false,
    ];
    for (i, cand) in TUN_CANDIDATES.iter().enumerate() {
        if !taken[i] {
            return *cand;
        }
    }
    TUN_IPV4
}

/// Local IPv4 addresses via `ipconfig` on Windows (std has no
/// interface enumeration); empty elsewhere/failure = first
/// candidate, same as Android when enumeration throws.
pub fn local_ipv4_addrs() -> Vec<Ipv4Addr> {
    #[cfg(windows)]
    {
        let mut cmd = std::process::Command::new("ipconfig");
        crate::win_util::no_window(&mut cmd);
        if let Ok(out) = cmd.output() {
            let text = String::from_utf8_lossy(&out.stdout);
            return text
                .split_whitespace()
                .filter_map(|w| w.trim_end_matches(':').parse::<Ipv4Addr>().ok())
                .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
                .collect();
        }
    }
    Vec::new()
}

/// Default resolvers when the user configured none (or only
/// encrypted-DNS entries the OS interface cannot take): the
/// same pair Android publishes on the TUN.
pub const DEFAULT_DNS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
];

/// Bounded wait for transport proof. Matches the supervisor's
/// 180 s readiness deadline; override for development with
/// `MINAB_FUM_CONNECT_TIMEOUT_SECS`.
pub fn connect_wait_timeout() -> Duration {
    std::env::var("MINAB_FUM_CONNECT_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|secs| *secs > 0)
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(180))
}

/// Plain-IP resolvers for the TUN interface from config.
/// Encrypted entries (`tls://`, `https://`, `doh:`) cannot be
/// set as interface name servers; they are counted as skipped
/// so the caller can log honestly instead of silently dropping
/// them. Empty result falls back to [`DEFAULT_DNS`].
pub fn dns_servers_for(config: &CoreConfig) -> (Vec<IpAddr>, usize) {
    let mut servers: Vec<IpAddr> = Vec::new();
    let mut skipped = 0usize;
    for entry in &config.dns_resolvers {
        match entry.trim().parse::<IpAddr>() {
            Ok(ip) => {
                if !servers.contains(&ip) {
                    servers.push(ip);
                }
            }
            Err(_) => skipped += 1,
        }
    }
    if servers.is_empty() {
        servers = DEFAULT_DNS.to_vec();
    }
    (servers, skipped)
}

/// Endpoint IP for the bypass host route, when the user pinned
/// a manual endpoint that is a literal IP (`1.2.3.4`,
/// `1.2.3.4:2408`, `[2606::1]:2408`). Hostnames and scanned
/// endpoints return `None` — the service does not know the
/// endpoint the engine picked, and resolving a hostname here
/// could pin the wrong address.
pub fn manual_endpoint_ip(config: &CoreConfig) -> Option<IpAddr> {
    let raw = config.manual_endpoint.as_ref()?.trim();
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Some(addr.ip());
    }
    None
}

/// Loopback SOCKS address the bridge dials in VPN mode. Every
/// transport publishes its listener on the internal port in
/// VPN mode (config `socks_listen_addr`), except Tor, whose
/// front (CONNECT relay + DNS-UDP interception) owns 1821 as on
/// Android; anything else is a wiring bug, so fall back to the
/// internal port explicitly.
pub fn bridge_socks_addr(config: &CoreConfig) -> SocketAddr {
    debug_assert_eq!(config.tunnel_mode, TunnelMode::Vpn);
    let port = match config.protocol {
        Protocol::Tor => TOR_FRONT_PORT,
        Protocol::Foxy => minab_fum_core::foxy::FOXY_SOCKS_PORT,
        Protocol::Shard => minab_fum_core::shard::SHARD_SOCKS_PORT,
        Protocol::Lantern => minab_fum_core::lantern::LANTERN_SOCKS_PORT,
        Protocol::DnsTunnel => {
            if config.dns_tunnel.method.uses_ssh() {
                minab_fum_core::dns_tunnel::DNS_TUNNEL_SSH_SOCKS_PORT
            } else {
                minab_fum_core::dns_tunnel::DNS_TUNNEL_SOCKS_PORT
            }
        }
        _ => {
            return config
                .socks_listen_addr()
                .parse::<SocketAddr>()
                .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], INTERNAL_SOCKS_PORT)));
        }
    };
    SocketAddr::from(([127, 0, 0, 1], port))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitError {
    /// Transport reported Failed/Disconnected, or the bounded
    /// wait expired. Message is user/log ready.
    Failed(String),
}

/// Poll `transport` until it proves the data plane
/// (`Connected`), reports failure, or `timeout` expires.
/// Events drained along the way are returned for the log ring;
/// `log` is called with progress lines (never more often than
/// every 15 s) so a long scan is visible, not silent.
///
/// This blocks the calling IPC request for up to `timeout` —
/// bounded, and the state mutex means other IPC waits too.
/// That trade-off is documented in
/// docs/connect-orchestration.md; the alternative (returning
/// Connecting and wiring the TUN from a later poll) would let
/// status claim Connected before routes exist.
pub fn wait_for_transport(
    transport: &mut dyn Transport,
    timeout: Duration,
    poll_interval: Duration,
    log: &mut dyn FnMut(&str, String),
) -> Result<(TransportStatus, Vec<StatusEvent>), WaitError> {
    let never = AtomicBool::new(false);
    wait_for_transport_cancellable(transport, timeout, poll_interval, &never, log)
}

pub fn wait_for_transport_cancellable(
    transport: &mut dyn Transport,
    timeout: Duration,
    poll_interval: Duration,
    cancel: &AtomicBool,
    log: &mut dyn FnMut(&str, String),
) -> Result<(TransportStatus, Vec<StatusEvent>), WaitError> {
    let mut collected: Vec<StatusEvent> = Vec::new();
    let status = wait_for_transport_cancellable_live(
        transport,
        timeout,
        poll_interval,
        cancel,
        log,
        &mut |level, message| {
            collected.push(StatusEvent::Log {
                level: level.to_string(),
                message,
            });
        },
    )?;
    Ok((status, collected))
}

pub fn wait_for_transport_cancellable_live(
    transport: &mut dyn Transport,
    timeout: Duration,
    poll_interval: Duration,
    cancel: &AtomicBool,
    log_service: &mut dyn FnMut(&str, String),
    log_core: &mut dyn FnMut(&str, String),
) -> Result<TransportStatus, WaitError> {
    let started = Instant::now();
    let mut last_log = Instant::now();
    let mut drain_core = |t: &mut dyn Transport| {
        for event in t.drain_events() {
            if let StatusEvent::Log { level, message } = event {
                log_core(&level, message);
            }
        }
    };
    loop {
        drain_core(transport);
        if cancel.load(Ordering::SeqCst) {
            return Err(WaitError::Failed("connection cancelled".to_string()));
        }
        let status = transport.poll_status();
        match status.state {
            TransportState::Connected => {
                drain_core(transport);
                return Ok(status);
            }
            TransportState::Failed => {
                drain_core(transport);
                let reason = status
                    .message
                    .clone()
                    .unwrap_or_else(|| "transport failed".to_string());
                return Err(WaitError::Failed(reason));
            }
            TransportState::Disconnected => {
                drain_core(transport);
                return Err(WaitError::Failed(
                    status
                        .message
                        .clone()
                        .unwrap_or_else(|| "transport stopped before connecting".to_string()),
                ));
            }
            TransportState::Connecting | TransportState::Degraded => {}
        }
        if started.elapsed() >= timeout {
            drain_core(transport);
            return Err(WaitError::Failed(format!(
                "transport did not prove a working tunnel within {}s; \
                 no connection is claimed",
                timeout.as_secs()
            )));
        }
        if last_log.elapsed() >= Duration::from_secs(15) {
            last_log = Instant::now();
            log_service(
                "info",
                format!(
                    "connect: still waiting for transport data-plane proof ({}s elapsed)",
                    started.elapsed().as_secs()
                ),
            );
        }
        std::thread::sleep(poll_interval);
    }
}

/// Traffic rates from counter deltas. Pure: caller supplies
/// the elapsed time since the previous sample.
#[derive(Debug, Clone, Copy, Default)]
pub struct RateTracker {
    last_down: u64,
    last_up: u64,
    sampled: bool,
    pub down_bps: u64,
    pub up_bps: u64,
}

impl RateTracker {
    pub fn new() -> RateTracker {
        RateTracker::default()
    }

    /// Feed absolute session counters; returns (down_bps,
    /// up_bps). First sample only establishes the baseline
    /// (rate 0 — inventing a rate from session start would be
    /// fake). A counter going backwards (new session) is
    /// treated as a reset: delta is the current value.
    pub fn update(&mut self, down: u64, up: u64, elapsed: Duration) -> (u64, u64) {
        if !self.sampled {
            self.sampled = true;
            self.last_down = down;
            self.last_up = up;
            return (0, 0);
        }
        let secs = elapsed.as_secs_f64();
        if secs <= 0.0 {
            return (self.down_bps, self.up_bps);
        }
        let delta = |current: u64, last: u64| -> u64 {
            if current >= last {
                current - last
            } else {
                current
            }
        };
        self.down_bps = (delta(down, self.last_down) as f64 * 8.0 / secs) as u64;
        self.up_bps = (delta(up, self.last_up) as f64 * 8.0 / secs) as u64;
        self.last_down = down;
        self.last_up = up;
        (self.down_bps, self.up_bps)
    }
}

/// The bridge pump thread plus its shared counters and error
/// slot. Dropping without `stop` still signals stop; `stop`
/// joins so the adapter is provably closed before routes are
/// rolled back / the transport stops.
pub struct BridgeHandle {
    stop: Arc<AtomicBool>,
    alive: Arc<AtomicBool>,
    error: Arc<Mutex<Option<String>>>,
    pub counters: Arc<SharedCounters>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl BridgeHandle {
    /// Spawn the pump owning `adapter` (session already
    /// started). The thread closes the adapter when it exits.
    pub fn spawn(mut adapter: WintunAdapter, config: BridgeConfig) -> Result<BridgeHandle, String> {
        let mut bridge = TunBridge::new(config)?;
        if bridge.config().engine != BridgeEngine::RustStack {
            return Err(
                "this TUN engine is not available on Windows in this build; \
                 no packets are being bridged"
                    .to_string(),
            );
        }
        let stop = Arc::new(AtomicBool::new(false));
        let alive = Arc::new(AtomicBool::new(true));
        let error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let counters = SharedCounters::new();
        let thread_stop = Arc::clone(&stop);
        let thread_alive = Arc::clone(&alive);
        let thread_error = Arc::clone(&error);
        let thread_counters = Arc::clone(&counters);
        let join = std::thread::Builder::new()
            .name("minab-fum-tun-bridge".to_string())
            .spawn(move || {
                let result = bridge.run_until_shared(
                    &mut adapter as &mut dyn PacketIo,
                    &thread_stop,
                    &thread_counters,
                );
                if let Err(message) = result {
                    if let Ok(mut slot) = thread_error.lock() {
                        *slot = Some(message);
                    }
                }
                adapter.close();
                thread_alive.store(false, Ordering::SeqCst);
            })
            .map_err(|e| format!("could not spawn bridge pump thread: {e}"))?;
        Ok(BridgeHandle {
            stop,
            alive,
            error,
            counters,
            join: Some(join),
        })
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    /// Pump error, if the thread ended with one.
    pub fn error(&self) -> Option<String> {
        self.error.lock().ok().and_then(|slot| slot.clone())
    }

    pub fn snapshot(&self) -> BridgeCounters {
        self.counters.snapshot()
    }

    /// Signal stop and join. Returns final counters.
    pub fn stop(mut self) -> BridgeCounters {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        self.counters.snapshot()
    }
}

impl Drop for BridgeHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use minab_fum_core::{Protocol, TransportError, TransportResult};

    struct FakeTransport {
        states: Vec<TransportState>,
        polls: usize,
    }

    impl Transport for FakeTransport {
        fn protocol(&self) -> Protocol {
            Protocol::WireGuard
        }
        fn start(&mut self, _config: &CoreConfig) -> TransportResult<()> {
            Ok(())
        }
        fn stop(&mut self) -> TransportResult<()> {
            Ok(())
        }
        fn poll_status(&mut self) -> TransportStatus {
            let state = self
                .states
                .get(self.polls)
                .copied()
                .unwrap_or(TransportState::Connecting);
            self.polls += 1;
            TransportStatus {
                state,
                exit_ip: Some("203.0.113.7".to_string()),
                message: if state == TransportState::Failed {
                    Some("handshake failed".to_string())
                } else {
                    None
                },
                ..TransportStatus::default()
            }
        }
    }

    #[test]
    fn wait_succeeds_only_on_connected() {
        let mut transport = FakeTransport {
            states: vec![
                TransportState::Connecting,
                TransportState::Connecting,
                TransportState::Connected,
            ],
            polls: 0,
        };
        let mut logs = Vec::new();
        let (status, _) = wait_for_transport(
            &mut transport,
            Duration::from_secs(5),
            Duration::from_millis(1),
            &mut |level, message| logs.push((level.to_string(), message)),
        )
        .unwrap();
        assert_eq!(status.state, TransportState::Connected);
        assert_eq!(status.exit_ip.as_deref(), Some("203.0.113.7"));
    }

    #[test]
    fn wait_fails_on_failed_and_on_timeout() {
        let mut transport = FakeTransport {
            states: vec![TransportState::Connecting, TransportState::Failed],
            polls: 0,
        };
        let err = wait_for_transport(
            &mut transport,
            Duration::from_secs(5),
            Duration::from_millis(1),
            &mut |_, _| {},
        )
        .unwrap_err();
        assert_eq!(err, WaitError::Failed("handshake failed".to_string()));

        let mut transport = FakeTransport {
            states: vec![],
            polls: 0,
        };
        let err = wait_for_transport(
            &mut transport,
            Duration::from_millis(20),
            Duration::from_millis(5),
            &mut |_, _| {},
        )
        .unwrap_err();
        match err {
            WaitError::Failed(message) => assert!(message.contains("did not prove")),
        }
        let _ = TransportError::Failed("x".to_string());
    }

    #[test]
    fn dns_parsing_skips_encrypted_and_defaults() {
        let mut config = CoreConfig::default();
        let (servers, skipped) = dns_servers_for(&config);
        assert_eq!(servers, DEFAULT_DNS.to_vec());
        assert_eq!(skipped, 0);

        config.dns_resolvers = vec![
            "9.9.9.9".to_string(),
            "tls://dns.google".to_string(),
            "9.9.9.9".to_string(),
        ];
        let (servers, skipped) = dns_servers_for(&config);
        assert_eq!(servers, vec!["9.9.9.9".parse::<IpAddr>().unwrap()]);
        assert_eq!(skipped, 1);

        config.dns_resolvers = vec!["https://dns.example/dns-query".to_string()];
        let (servers, skipped) = dns_servers_for(&config);
        assert_eq!(servers, DEFAULT_DNS.to_vec());
        assert_eq!(skipped, 1);
    }

    #[test]
    fn manual_endpoint_ip_parsing() {
        let mut config = CoreConfig::default();
        assert_eq!(manual_endpoint_ip(&config), None);
        config.manual_endpoint = Some("162.159.192.1:2408".to_string());
        assert_eq!(
            manual_endpoint_ip(&config),
            Some("162.159.192.1".parse().unwrap())
        );
        config.manual_endpoint = Some("engage.cloudflareclient.com:2408".to_string());
        assert_eq!(manual_endpoint_ip(&config), None);
        config.manual_endpoint = Some("[2606:4700:d0::a29f:c001]:2408".to_string());
        assert_eq!(
            manual_endpoint_ip(&config),
            Some("2606:4700:d0::a29f:c001".parse().unwrap())
        );
    }

    #[test]
    fn rate_tracker_deltas_and_reset() {
        let mut tracker = RateTracker::new();
        // Baseline sample: no invented rate.
        assert_eq!(tracker.update(1000, 500, Duration::from_secs(1)), (0, 0));
        // +8000 down / +4000 up over 2 s -> 32000 / 16000 bps.
        assert_eq!(
            tracker.update(9000, 4500, Duration::from_secs(2)),
            (32_000, 16_000)
        );
        // Counter reset (new session): delta is current value.
        assert_eq!(tracker.update(800, 0, Duration::from_secs(1)), (6_400, 0));
        // Zero elapsed keeps last rates.
        assert_eq!(tracker.update(800, 0, Duration::ZERO), (6_400, 0));
    }

    #[test]
    fn bridge_socks_addr_matches_all_protocols() {
        let mut cfg = CoreConfig::default();
        assert_eq!(bridge_socks_addr(&cfg), SocketAddr::from(([127, 0, 0, 1], INTERNAL_SOCKS_PORT)));
        cfg.protocol = Protocol::Tor;
        assert_eq!(bridge_socks_addr(&cfg), SocketAddr::from(([127, 0, 0, 1], TOR_FRONT_PORT)));
        cfg.protocol = Protocol::Foxy;
        assert_eq!(bridge_socks_addr(&cfg), SocketAddr::from(([127, 0, 0, 1], minab_fum_core::foxy::FOXY_SOCKS_PORT)));
        cfg.protocol = Protocol::Shard;
        assert_eq!(bridge_socks_addr(&cfg), SocketAddr::from(([127, 0, 0, 1], minab_fum_core::shard::SHARD_SOCKS_PORT)));
        cfg.protocol = Protocol::Lantern;
        assert_eq!(bridge_socks_addr(&cfg), SocketAddr::from(([127, 0, 0, 1], minab_fum_core::lantern::LANTERN_SOCKS_PORT)));
        cfg.protocol = Protocol::DnsTunnel;
        cfg.dns_tunnel.method = minab_fum_core::dns_tunnel::DnsTunnelMethod::Dnstt;
        assert_eq!(bridge_socks_addr(&cfg), SocketAddr::from(([127, 0, 0, 1], minab_fum_core::dns_tunnel::DNS_TUNNEL_SOCKS_PORT)));
        cfg.dns_tunnel.method = minab_fum_core::dns_tunnel::DnsTunnelMethod::DnsttSsh;
        assert_eq!(bridge_socks_addr(&cfg), SocketAddr::from(([127, 0, 0, 1], minab_fum_core::dns_tunnel::DNS_TUNNEL_SSH_SOCKS_PORT)));
    }
}

#[cfg(test)]
mod tun_select_tests {
    use super::*;

    #[test]
    fn collision_check_matches_android() {
        assert_eq!(select_tun_ipv4(&[]), TUN_CANDIDATES[0]);
        assert_eq!(
            select_tun_ipv4(&[Ipv4Addr::new(10, 5, 0, 2)]),
            TUN_CANDIDATES[1]
        );
        assert_eq!(
            select_tun_ipv4(&[
                Ipv4Addr::new(10, 0, 0, 2),
                Ipv4Addr::new(172, 20, 0, 2),
                Ipv4Addr::new(192, 168, 1, 2),
            ]),
            TUN_CANDIDATES[3]
        );
        // 172.32 is outside 172.16/12: no collision.
        assert_eq!(
            select_tun_ipv4(&[Ipv4Addr::new(172, 32, 0, 2)]),
            TUN_CANDIDATES[0]
        );
    }
}
