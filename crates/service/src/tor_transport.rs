//! Tor transport: supervises `tor.exe` (+ `lyrebird.exe` for
//! pluggable transports) from the official Tor Expert Bundle.
//!
//! Phase 4a. Mirrors upstream Android `TorManager`:
//! - AUTO ladder Direct -> Meek -> obfs4 -> Snowflake (chained over
//!   WARP: Direct -> Meek only), pinned mode = one attempt.
//! - lyrebird is launched manually (managed PT env + CMETHOD parsing),
//!   never via torrc `exec`, preserving `TOR_PT_PROXY` chain behaviour
//!   and avoiding the snowflake/proxy interaction.
//! - Success evidence is `Bootstrapped 100%` **and** a real data-plane
//!   probe through tor's SOCKS port; anything less escalates/fails.
//! - Stall detector: 90 s at the same bootstrap % escalates; absolute
//!   ceilings 150 s (direct) / 300 s (bridge rungs).
//!
//! SOCKS front on 1821 (Android `TOR_FRONT_PORT`): tor's own SOCKS
//! has no UDP ASSOCIATE, so the front terminates CONNECT (relayed
//! through tor's SOCKS 1822, domain names preserved for tor-side
//! resolution) and UDP ASSOCIATE. UDP datagrams to port 53 are
//! intercepted and answered via tor's DNSPort 1823; non-DNS UDP is
//! dropped, never sent direct — there is no udpgw server to carry
//! it through Tor, so UDP/QUIC through Tor is still not claimed,
//! but it cannot leak either. The TUN bridge must dial 1821 for
//! Tor (standalone and chained-inner), as on Android.
//!
//! Binaries are fetched and hash-verified at CI packaging
//! (docs/tor-psiphon.md); absent binaries report `NotImplemented`,
//! never a fake tunnel. Nothing here has run on Windows yet.

use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use minab_fum_core::tor::{
    chain_blocker, ladder_for, parse_bootstrap_percent, render_torrc, required_pt_transports,
    TorMode, TorrcParams, BOOTSTRAP_STALL_SECS, PT_HANDSHAKE_SECS, TOR_DNS_PORT, TOR_FRONT_PORT,
    TOR_PROBE_SECS, TOR_SOCKS_PORT,
};
use minab_fum_core::{
    CoreConfig, Protocol, StatusEvent, Transport, TransportError, TransportResult,
    TransportState, TransportStatus, TunnelMode,
};

use crate::supervisor::{
    classify_log_line, probe_data_plane, spawn_log_reader, LogQueue, ProbeOutcome,
    SYSTEM_ENV_ALLOWLIST,
};

pub const TOR_EXE_NAME: &str = "tor.exe";
pub const LYREBIRD_EXE_NAME: &str = "lyrebird.exe";

/// Where tor/lyrebird and tor state live. Service-resolved only.
#[derive(Debug, Clone)]
pub struct TorPaths {
    pub tor_exe: PathBuf,
    pub lyrebird_exe: PathBuf,
    pub data_dir: PathBuf,
    pub geoip_file: Option<PathBuf>,
    pub geoip6_file: Option<PathBuf>,
}

impl TorPaths {
    pub fn resolve() -> TorPaths {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        let tor_dir = exe_dir.join("tor");
        let data_dir = std::env::var_os("MINAB_FUM_DATA_DIR")
            .map(|d| PathBuf::from(d).join("tor_data"))
            .unwrap_or_else(|| {
                let base = std::env::var_os("ProgramData")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
                base.join("MinabFum").join("tor_data")
            });
        let geoip = tor_dir.join("geoip");
        let geoip6 = tor_dir.join("geoip6");
        TorPaths {
            tor_exe: std::env::var_os("MINAB_FUM_TOR_EXE")
                .map(PathBuf::from)
                .unwrap_or_else(|| tor_dir.join(TOR_EXE_NAME)),
            lyrebird_exe: std::env::var_os("MINAB_FUM_LYREBIRD_EXE")
                .map(PathBuf::from)
                .unwrap_or_else(|| tor_dir.join("pluggable_transports").join(LYREBIRD_EXE_NAME)),
            data_dir,
            geoip_file: geoip.is_file().then_some(geoip),
            geoip6_file: geoip6.is_file().then_some(geoip6),
        }
    }
}

/// Parse one lyrebird CMETHOD line:
/// `CMETHOD obfs4 socks5 127.0.0.1:49152`. Pure, tested.
pub fn parse_cmethod(line: &str) -> Option<(String, String)> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() >= 4 && fields[0] == "CMETHOD" && fields[2] == "socks5" {
        Some((fields[1].to_string(), fields[3].to_string()))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// SOCKS front (1821): CONNECT relay + UDP ASSOCIATE with DNS interception.
// ---------------------------------------------------------------------------

/// A SOCKS5 address as it appeared on the wire. Domain names are kept
/// verbatim so tor resolves them at the exit (no local DNS leak).
#[derive(Debug, Clone, PartialEq, Eq)]
enum FrontAddr {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
    Domain(String),
}

impl FrontAddr {
    /// Encode as SOCKS5 ATYP + address (no port).
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            FrontAddr::V4(ip) => {
                out.push(0x01);
                out.extend_from_slice(&ip.octets());
            }
            FrontAddr::V6(ip) => {
                out.push(0x04);
                out.extend_from_slice(&ip.octets());
            }
            FrontAddr::Domain(name) => {
                out.push(0x03);
                out.push(name.len().min(255) as u8);
                out.extend_from_slice(&name.as_bytes()[..name.len().min(255)]);
            }
        }
    }
}

/// Parse ATYP + address + port at `offset`; returns the address, the
/// port and the offset just past the port. Pure, tested.
fn parse_front_addr(bytes: &[u8], offset: usize) -> Option<(FrontAddr, u16, usize)> {
    let atyp = *bytes.get(offset)?;
    let (addr, next) = match atyp {
        0x01 => {
            let octets: [u8; 4] = bytes.get(offset + 1..offset + 5)?.try_into().ok()?;
            (FrontAddr::V4(Ipv4Addr::from(octets)), offset + 5)
        }
        0x04 => {
            let octets: [u8; 16] = bytes.get(offset + 1..offset + 17)?.try_into().ok()?;
            (FrontAddr::V6(Ipv6Addr::from(octets)), offset + 17)
        }
        0x03 => {
            let len = *bytes.get(offset + 1)? as usize;
            if len == 0 {
                return None;
            }
            let raw = bytes.get(offset + 2..offset + 2 + len)?;
            let name = std::str::from_utf8(raw).ok()?.to_string();
            (FrontAddr::Domain(name), offset + 2 + len)
        }
        _ => return None,
    };
    let port_bytes: [u8; 2] = bytes.get(next..next + 2)?.try_into().ok()?;
    Some((addr, u16::from_be_bytes(port_bytes), next + 2))
}

/// Parse one SOCKS5 UDP-associate datagram: RSV(2) FRAG(1) ATYP…
/// Fragmented datagrams (FRAG != 0) are refused — the TUN bridge
/// never fragments, and reassembly state is a leak/DoS surface.
/// Returns (destination, port, payload). Pure, tested.
fn parse_udp_datagram(bytes: &[u8]) -> Option<(FrontAddr, u16, &[u8])> {
    if bytes.len() < 4 || bytes[0] != 0 || bytes[1] != 0 || bytes[2] != 0 {
        return None;
    }
    let (addr, port, next) = parse_front_addr(bytes, 3)?;
    Some((addr, port, &bytes[next..]))
}

/// Wrap a payload as a SOCKS5 UDP-associate datagram from `addr:port`.
fn encode_udp_datagram(addr: &FrontAddr, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 0, 0];
    addr.encode(&mut out);
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// What the front does with one UDP datagram. Tor carries TCP
/// streams only: there is no UDP carrier (no udpgw endpoint is
/// bundled or configured), so non-DNS UDP is dropped — counted
/// and surfaced in status/logs, never silently and never direct.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpDisposition {
    /// Port 53: answered via tor DNSPort (TCP retry on truncation).
    DnsRelay,
    /// Non-DNS UDP (QUIC, games, VoIP...): dropped, app must
    /// fall back to TCP. Counted for honest status reporting.
    DropNonDns,
    DropEmpty,
}

fn udp_disposition(port: u16, payload_len: usize) -> UdpDisposition {
    if payload_len == 0 {
        UdpDisposition::DropEmpty
    } else if port == 53 {
        UdpDisposition::DnsRelay
    } else {
        UdpDisposition::DropNonDns
    }
}

/// Front UDP counters, shared with relay threads.
#[derive(Debug, Default)]
pub struct TorUdpStats {
    pub dns_relayed: AtomicU64,
    pub non_dns_dropped: AtomicU64,
}

/// The running front. Dropping (or `stop`) ends the accept loop;
/// per-connection threads are detached and bounded by socket
/// timeouts, and they only ever talk to loopback tor ports.
pub struct TorFront {
    stop: Arc<AtomicBool>,
    addr: SocketAddr,
    stats: Arc<TorUdpStats>,
}

impl TorFront {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn udp_stats(&self) -> (u64, u64) {
        (
            self.stats.dns_relayed.load(Ordering::Relaxed),
            self.stats.non_dns_dropped.load(Ordering::Relaxed),
        )
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Drop for TorFront {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Bind the front on `listen` (loopback only — it is unauthenticated)
/// relaying CONNECT to `tor_socks` and DNS to `tor_dns`.
fn start_tor_front(
    listen: SocketAddr,
    tor_socks: SocketAddr,
    tor_dns: SocketAddr,
) -> io::Result<TorFront> {
    if !listen.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tor SOCKS front must bind loopback only",
        ));
    }
    let listener = TcpListener::bind(listen)?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(TorUdpStats::default());
    let accept_stats = Arc::clone(&stats);
    let accept_stop = Arc::clone(&stop);
    std::thread::spawn(move || {
        while !accept_stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, peer)) => {
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    let conn_stop = Arc::clone(&accept_stop);
                    let conn_stats = Arc::clone(&accept_stats);
                    std::thread::spawn(move || {
                        let _ = handle_front_conn(
                            stream, tor_socks, tor_dns, &conn_stop, &conn_stats,
                        );
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    });
    Ok(TorFront { stop, addr, stats })
}

fn read_exact_vec(stream: &mut TcpStream, buf: &mut [u8]) -> io::Result<()> {
    stream.read_exact(buf)
}

/// Read one SOCKS5 request address from a stream (ATYP first byte
/// already consumed is *not* assumed; reads ATYP itself).
fn read_front_addr(stream: &mut TcpStream) -> io::Result<(FrontAddr, u16)> {
    let mut atyp = [0u8; 1];
    read_exact_vec(stream, &mut atyp)?;
    let addr = match atyp[0] {
        0x01 => {
            let mut octets = [0u8; 4];
            read_exact_vec(stream, &mut octets)?;
            FrontAddr::V4(Ipv4Addr::from(octets))
        }
        0x04 => {
            let mut octets = [0u8; 16];
            read_exact_vec(stream, &mut octets)?;
            FrontAddr::V6(Ipv6Addr::from(octets))
        }
        0x03 => {
            let mut len = [0u8; 1];
            read_exact_vec(stream, &mut len)?;
            if len[0] == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty domain"));
            }
            let mut raw = vec![0u8; len[0] as usize];
            read_exact_vec(stream, &mut raw)?;
            FrontAddr::Domain(
                String::from_utf8(raw)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad domain"))?,
            )
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown SOCKS address type",
            ))
        }
    };
    let mut port = [0u8; 2];
    read_exact_vec(stream, &mut port)?;
    Ok((addr, u16::from_be_bytes(port)))
}

fn socks_reply(stream: &mut TcpStream, code: u8, bound: SocketAddr) -> io::Result<()> {
    let mut out = vec![0x05, code, 0x00];
    match bound.ip() {
        IpAddr::V4(ip) => FrontAddr::V4(ip).encode(&mut out),
        IpAddr::V6(ip) => FrontAddr::V6(ip).encode(&mut out),
    }
    out.extend_from_slice(&bound.port().to_be_bytes());
    stream.write_all(&out)
}

/// Dial `addr:port` through tor's SOCKS. Returns the connected
/// stream, or the SOCKS reply code tor sent (for pass-through).
fn dial_via_tor(
    tor_socks: SocketAddr,
    addr: &FrontAddr,
    port: u16,
) -> Result<TcpStream, u8> {
    let mut stream =
        TcpStream::connect_timeout(&tor_socks, Duration::from_secs(10)).map_err(|_| 0x01u8)?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    stream.write_all(&[0x05, 0x01, 0x00]).map_err(|_| 0x01u8)?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).map_err(|_| 0x01u8)?;
    if greeting != [0x05, 0x00] {
        return Err(0x01);
    }
    let mut request = vec![0x05, 0x01, 0x00];
    addr.encode(&mut request);
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).map_err(|_| 0x01u8)?;
    let mut head = [0u8; 3];
    stream.read_exact(&mut head).map_err(|_| 0x01u8)?;
    if head[0] != 0x05 {
        return Err(0x01);
    }
    // Consume the bound address whatever the reply code.
    let _ = read_front_addr(&mut stream);
    if head[1] != 0x00 {
        return Err(head[1]);
    }
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    Ok(stream)
}

fn handle_front_conn(
    mut client: TcpStream,
    tor_socks: SocketAddr,
    tor_dns: SocketAddr,
    stop: &AtomicBool,
    stats: &Arc<TorUdpStats>,
) -> io::Result<()> {
    // Accepted sockets can inherit the listener's nonblocking flag
    // on Windows; this handler is written for blocking I/O.
    let _ = client.set_nonblocking(false);
    let _ = client.set_nodelay(true);
    let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
    let mut head = [0u8; 2];
    read_exact_vec(&mut client, &mut head)?;
    if head[0] != 0x05 || head[1] == 0 {
        return Ok(());
    }
    let mut methods = vec![0u8; head[1] as usize];
    read_exact_vec(&mut client, &mut methods)?;
    if !methods.contains(&0x00) {
        client.write_all(&[0x05, 0xFF])?;
        return Ok(());
    }
    client.write_all(&[0x05, 0x00])?;
    let mut request = [0u8; 3];
    read_exact_vec(&mut client, &mut request)?;
    if request[0] != 0x05 {
        return Ok(());
    }
    let (addr, port) = read_front_addr(&mut client)?;
    match request[1] {
        0x01 => {
            // CONNECT: relay through tor, preserving domain names.
            match dial_via_tor(tor_socks, &addr, port) {
                Ok(mut upstream) => {
                    socks_reply(
                        &mut client,
                        0x00,
                        SocketAddr::from(([127, 0, 0, 1], 0)),
                    )?;
                    let _ = client.set_read_timeout(None);
                    let mut client_clone = client.try_clone()?;
                    let mut upstream_clone = upstream.try_clone()?;
                    let pump = std::thread::spawn(move || {
                        let _ = io::copy(&mut client_clone, &mut upstream_clone);
                        let _ = upstream_clone.shutdown(std::net::Shutdown::Write);
                    });
                    let _ = io::copy(&mut upstream, &mut client);
                    // Both, not just Write: the pump thread may be
                    // blocked reading the client, and join must not
                    // hang on a client that keeps its side open.
                    let _ = client.shutdown(std::net::Shutdown::Both);
                    let _ = pump.join();
                    Ok(())
                }
                Err(code) => socks_reply(
                    &mut client,
                    code,
                    SocketAddr::from(([127, 0, 0, 1], 0)),
                ),
            }
        }
        0x03 => {
            // UDP ASSOCIATE: DNS interception only (see module docs).
            let relay = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
            let bound = relay.local_addr()?;
            socks_reply(&mut client, 0x00, bound)?;
            let alive = Arc::new(AtomicBool::new(true));
            let relay_alive = Arc::clone(&alive);
            let relay_stats = Arc::clone(stats);
            let client_ip = client.peer_addr().map(|a| a.ip()).ok();
            std::thread::spawn(move || {
                run_udp_relay(
                    relay, tor_socks, tor_dns, client_ip, &relay_alive, &relay_stats,
                );
            });
            // Hold the association open until the client goes away.
            let _ = client.set_read_timeout(Some(Duration::from_millis(500)));
            let mut sink = [0u8; 64];
            while !stop.load(Ordering::SeqCst) {
                match client.read(&mut sink) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            || error.kind() == io::ErrorKind::TimedOut =>
                    {
                        continue
                    }
                    Err(_) => break,
                }
            }
            alive.store(false, Ordering::SeqCst);
            Ok(())
        }
        _ => socks_reply(&mut client, 0x07, SocketAddr::from(([127, 0, 0, 1], 0))),
    }
}

/// DNS-over-TCP through tor's SOCKS to `addr:port`
/// (length-prefixed, RFC 1035 §4.2.2). `None` on any failure.
fn dns_over_tcp_via_tor(
    tor_socks: SocketAddr,
    addr: &FrontAddr,
    port: u16,
    query: &[u8],
) -> Option<Vec<u8>> {
    if query.len() > u16::MAX as usize {
        return None;
    }
    let mut stream = dial_via_tor(tor_socks, addr, port).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .ok()?;
    stream.write_all(query).ok()?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).ok()?;
    let mut answer = vec![0u8; u16::from_be_bytes(len) as usize];
    if answer.is_empty() {
        return None;
    }
    stream.read_exact(&mut answer).ok()?;
    Some(answer)
}

/// UDP relay for one association. Only DNS (destination port 53) is
/// carried, via tor's DNSPort; everything else is dropped so it can
/// never leave outside Tor. Replies are wrapped with the original
/// destination as source, as SOCKS5 UDP requires.
fn run_udp_relay(
    relay: UdpSocket,
    tor_socks: SocketAddr,
    tor_dns: SocketAddr,
    client_ip: Option<IpAddr>,
    alive: &AtomicBool,
    stats: &Arc<TorUdpStats>,
) {
    let _ = relay.set_read_timeout(Some(Duration::from_millis(500)));
    let mut buf = [0u8; 65535];
    while alive.load(Ordering::SeqCst) {
        let (len, peer) = match relay.recv_from(&mut buf) {
            Ok(pair) => pair,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                continue
            }
            Err(_) => break,
        };
        if !peer.ip().is_loopback() {
            continue;
        }
        if let Some(expected) = client_ip {
            if peer.ip() != expected {
                continue;
            }
        }
        let Some((addr, port, payload)) = parse_udp_datagram(&buf[..len]) else {
            continue;
        };
        match udp_disposition(port, payload.len()) {
            UdpDisposition::DnsRelay => {}
            UdpDisposition::DropNonDns => {
                // No UDP carrier through Tor: drop (never direct),
                // count it so status/logs say so honestly.
                stats.non_dns_dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            UdpDisposition::DropEmpty => continue,
        }
        // One thread per query: a slow DNSPort answer must not stall
        // other datagrams on the same association.
        let query = payload.to_vec();
        let Ok(relay_clone) = relay.try_clone() else {
            continue;
        };
        let thread_stats = Arc::clone(stats);
        std::thread::spawn(move || {
            let Ok(dns_socket) = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            else {
                return;
            };
            let _ = dns_socket.set_read_timeout(Some(Duration::from_secs(10)));
            if dns_socket.send_to(&query, tor_dns).is_err() {
                return;
            }
            let mut answer = [0u8; 65535];
            if let Ok((answer_len, _)) = dns_socket.recv_from(&mut answer) {
                // TC bit set: the UDP answer is truncated. Retry
                // the same query as DNS-over-TCP through tor to
                // the resolver the client asked for; on any
                // failure return the truncated answer unchanged
                // (the client's own TCP retry then goes through
                // the CONNECT relay, still inside Tor).
                let truncated = answer_len >= 3 && answer[2] & 0x02 != 0;
                let tcp_answer = if truncated {
                    dns_over_tcp_via_tor(tor_socks, &addr, port, &query)
                } else {
                    None
                };
                let final_answer: &[u8] = match &tcp_answer {
                    Some(full) => full,
                    None => &answer[..answer_len],
                };
                thread_stats.dns_relayed.fetch_add(1, Ordering::Relaxed);
                let wrapped = encode_udp_datagram(&addr, port, final_answer);
                let _ = relay_clone.send_to(&wrapped, peer);
            }
        });
    }
}

pub struct TorTransport {
    paths: TorPaths,
    /// `127.0.0.1:1820` when chained over WARP.
    upstream_socks: Option<String>,
    config: Option<CoreConfig>,
    rungs: VecDeque<TorMode>,
    current_rung: Option<TorMode>,
    tor_child: Option<Child>,
    pt_child: Option<Child>,
    /// SOCKS front on 1821; lives across rungs, stops with the session.
    front: Option<TorFront>,
    /// Consecutive data-plane probe failures while Connected.
    probe_failures: u32,
    state: TransportState,
    message: Option<String>,
    bootstrap_percent: u32,
    bootstrap_changed_at: Option<Instant>,
    rung_started_at: Option<Instant>,
    connected_at: Option<Instant>,
    exit_ip: Option<String>,
    exit_country: Option<String>,
    latency_ms: Option<u32>,
    last_probe: Option<Instant>,
    logs: LogQueue,
    events: Vec<StatusEvent>,
    udp_drop_notified: bool,
}

impl TorTransport {
    pub fn new(paths: TorPaths, upstream_socks: Option<String>) -> TorTransport {
        TorTransport {
            paths,
            upstream_socks,
            config: None,
            rungs: VecDeque::new(),
            current_rung: None,
            tor_child: None,
            pt_child: None,
            front: None,
            probe_failures: 0,
            state: TransportState::Disconnected,
            message: None,
            bootstrap_percent: 0,
            bootstrap_changed_at: None,
            rung_started_at: None,
            connected_at: None,
            exit_ip: None,
            exit_country: None,
            latency_ms: None,
            last_probe: None,
            logs: Arc::new(Mutex::new(VecDeque::new())),
            events: Vec::new(),
            udp_drop_notified: false,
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

    fn log(&mut self, level: &str, message: String) {
        self.events.push(StatusEvent::Log {
            level: level.to_string(),
            message,
        });
    }

    /// Remembered AUTO winner (Android learned state): the rung that
    /// last reached Connected, persisted in the service-owned data
    /// dir so the next AUTO connect starts there. Best-effort: a
    /// missing/garbled file just means the stock ladder order, and
    /// `ladder_for` ignores a winner outside the (chained) ladder.
    fn remembered_winner(&self) -> Option<TorMode> {
        let text = std::fs::read_to_string(self.paths.data_dir.join("auto_winner")).ok()?;
        TorMode::from_wire_name(&text)
    }

    fn remember_winner(&self, rung: TorMode) {
        if std::fs::create_dir_all(&self.paths.data_dir).is_ok() {
            let _ = std::fs::write(
                self.paths.data_dir.join("auto_winner"),
                rung.wire_name(),
            );
        }
    }

    fn stop_front(&mut self) {
        if let Some(mut front) = self.front.take() {
            front.stop();
        }
    }

    fn kill_children(&mut self) {
        if let Some(mut child) = self.tor_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(mut child) = self.pt_child.take() {
            // lyrebird exits on stdin close; kill is the backstop.
            drop(child.stdin.take());
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Launch lyrebird for the transports this rung needs and wait
    /// (bounded) for every CMETHOD registration.
    fn start_pt(&mut self, transports: &[String]) -> TransportResult<Vec<(String, String)>> {
        if transports.is_empty() {
            return Ok(Vec::new());
        }
        if !self.paths.lyrebird_exe.is_file() {
            return Err(TransportError::NotImplemented(format!(
                "lyrebird {} is not present in this build; no tunnel was started",
                self.paths.lyrebird_exe.display()
            )));
        }
        let pt_state = self.paths.data_dir.join("pt_state");
        std::fs::create_dir_all(&pt_state).map_err(|e| {
            TransportError::Failed(format!("could not create PT state dir: {e}"))
        })?;
        let mut command = Command::new(&self.paths.lyrebird_exe);
        command
            .current_dir(&self.paths.data_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear()
            .env("TOR_PT_MANAGED_TRANSPORT_VER", "1")
            .env("TOR_PT_CLIENT_TRANSPORTS", transports.join(","))
            .env("TOR_PT_STATE_LOCATION", &pt_state)
            .env("TOR_PT_EXIT_ON_STDIN_CLOSE", "1")
            .env("HOME", &self.paths.data_dir);
        if let Some(upstream) = &self.upstream_socks {
            command.env("TOR_PT_PROXY", format!("socks5://{upstream}"));
        }
        for key in SYSTEM_ENV_ALLOWLIST {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        let mut child = command.spawn().map_err(|e| {
            TransportError::Failed(format!("could not start lyrebird: {e}"))
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            TransportError::Failed("lyrebird stdout unavailable".to_string())
        })?;
        if let Some(stderr) = child.stderr.take() {
            spawn_log_reader(stderr, Arc::clone(&self.logs), "lyrebird");
        }
        // Read CMETHOD lines on a thread; bounded wait below.
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                match line {
                    Ok(line) => {
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        let deadline = Instant::now() + Duration::from_secs(PT_HANDSHAKE_SECS);
        let mut listeners: Vec<(String, String)> = Vec::new();
        let mut done = false;
        while Instant::now() < deadline && !done {
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(line) => {
                    if let Some(pair) = parse_cmethod(&line) {
                        listeners.push(pair);
                    } else if line.starts_with("CMETHODS DONE") {
                        done = true;
                    } else if line.starts_with("CMETHOD-ERROR") || line.starts_with("VERSION-ERROR") {
                        let _ = child.kill();
                        return Err(TransportError::Failed(format!(
                            "lyrebird registration failed: {line}"
                        )));
                    }
                    self.log(classify_log_line(&line), format!("[tor:lyrebird] {line}"));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        let missing: Vec<&String> = transports
            .iter()
            .filter(|t| !listeners.iter().any(|(name, _)| name == *t))
            .collect();
        if !done || !missing.is_empty() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(TransportError::Failed(format!(
                "lyrebird did not register all transports {transports:?} within {PT_HANDSHAKE_SECS}s"
            )));
        }
        self.pt_child = Some(child);
        Ok(listeners)
    }

    fn start_rung(&mut self, rung: TorMode) -> TransportResult<()> {
        let config = self
            .config
            .clone()
            .ok_or_else(|| TransportError::Failed("no config recorded".to_string()))?;
        std::fs::create_dir_all(&self.paths.data_dir).map_err(|e| {
            TransportError::Failed(format!("could not create tor data dir: {e}"))
        })?;
        // Stale lock from a crashed tor blocks bootstrap (Android).
        let _ = std::fs::remove_file(self.paths.data_dir.join("lock"));
        if rung == TorMode::Direct {
            // Fresh guard draw for Direct; caches stay warm.
            let state_file = self.paths.data_dir.join("state");
            if let Ok(text) = std::fs::read_to_string(&state_file) {
                let kept: Vec<&str> = text
                    .lines()
                    .filter(|line| !line.starts_with("Guard "))
                    .collect();
                let _ = std::fs::write(&state_file, kept.join("\n"));
            }
        }
        let transports = required_pt_transports(rung, &config.tor)
            .map_err(TransportError::InvalidConfig)?;
        let listeners = self.start_pt(&transports)?;
        let params = TorrcParams {
            data_dir: self.paths.data_dir.to_string_lossy().to_string(),
            geoip_file: self
                .paths
                .geoip_file
                .as_ref()
                .map(|p| p.to_string_lossy().to_string()),
            geoip6_file: self
                .paths
                .geoip6_file
                .as_ref()
                .map(|p| p.to_string_lossy().to_string()),
            lan_sharing: config.lan_sharing,
            upstream_socks: self.upstream_socks.clone(),
        };
        let torrc = render_torrc(rung, &config.tor, &params, &listeners)
            .map_err(TransportError::InvalidConfig)?;
        let torrc_path = self.paths.data_dir.join("torrc");
        std::fs::write(&torrc_path, torrc).map_err(|e| {
            TransportError::Failed(format!("could not write torrc: {e}"))
        })?;
        let mut command = Command::new(&self.paths.tor_exe);
        command
            .arg("-f")
            .arg(&torrc_path)
            .current_dir(&self.paths.data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear();
        for key in SYSTEM_ENV_ALLOWLIST {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        let mut child = command.spawn().map_err(|e| {
            TransportError::Failed(format!(
                "could not start tor {}: {e}",
                self.paths.tor_exe.display()
            ))
        })?;
        if let Some(stdout) = child.stdout.take() {
            spawn_log_reader(stdout, Arc::clone(&self.logs), "tor");
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_log_reader(stderr, Arc::clone(&self.logs), "tor");
        }
        self.tor_child = Some(child);
        self.current_rung = Some(rung);
        self.bootstrap_percent = 0;
        self.bootstrap_changed_at = Some(Instant::now());
        self.rung_started_at = Some(Instant::now());
        self.last_probe = None;
        self.probe_failures = 0;
        self.log(
            "info",
            format!("tor rung {} started", rung.wire_name()),
        );
        Ok(())
    }

    /// Current rung failed: escalate or fail honestly.
    fn escalate(&mut self, reason: String) {
        self.kill_children();
        self.connected_at = None;
        match self.rungs.pop_front() {
            Some(next) => {
                self.log(
                    "warn",
                    format!("tor rung failed ({reason}); trying {}", next.wire_name()),
                );
                self.set_state(TransportState::Connecting, Some(reason));
                if let Err(error) = self.start_rung(next) {
                    self.escalate(error.to_string());
                }
            }
            None => {
                self.stop_front();
                self.events.push(StatusEvent::Failed {
                    reason: reason.clone(),
                });
                self.set_state(TransportState::Failed, Some(reason));
            }
        }
    }

    fn supervise(&mut self) {
        if matches!(
            self.state,
            TransportState::Disconnected | TransportState::Failed
        ) {
            return;
        }
        // Drain engine logs, watching for bootstrap evidence.
        let lines: Vec<(String, String)> = match self.logs.lock() {
            Ok(mut guard) => guard.drain(..).collect(),
            Err(_) => Vec::new(),
        };
        for (level, message) in lines {
            if let Some(percent) = parse_bootstrap_percent(&message) {
                if percent != self.bootstrap_percent {
                    self.bootstrap_percent = percent;
                    self.bootstrap_changed_at = Some(Instant::now());
                }
            }
            self.events.push(StatusEvent::Log { level, message });
        }

        let exited = match self.tor_child.as_mut() {
            Some(child) => match child.try_wait() {
                Ok(Some(status)) => Some(status.to_string()),
                Ok(None) => None,
                Err(error) => Some(format!("wait failed: {error}")),
            },
            None => None,
        };
        if let Some(status) = exited {
            self.escalate(format!("tor exited ({status})"));
            return;
        }
        // lyrebird death leaves tor alive but every bridge dial
        // failing until the ceiling; escalate as soon as it is seen.
        let pt_exited = match self.pt_child.as_mut() {
            Some(child) => match child.try_wait() {
                Ok(Some(status)) => Some(status.to_string()),
                Ok(None) => None,
                Err(error) => Some(format!("wait failed: {error}")),
            },
            None => None,
        };
        if let Some(status) = pt_exited {
            self.escalate(format!("lyrebird exited ({status})"));
            return;
        }

        if self.state == TransportState::Connecting {
            let rung = self.current_rung.unwrap_or(TorMode::Direct);
            if let Some(started) = self.rung_started_at {
                if started.elapsed() > Duration::from_secs(rung.ceiling_secs()) {
                    self.escalate(format!(
                        "tor {} did not bootstrap within {}s",
                        rung.wire_name(),
                        rung.ceiling_secs()
                    ));
                    return;
                }
            }
            if self.bootstrap_percent < 100 {
                if let Some(changed) = self.bootstrap_changed_at {
                    if changed.elapsed() > Duration::from_secs(BOOTSTRAP_STALL_SECS) {
                        self.escalate(format!(
                            "tor {} bootstrap stalled at {}%",
                            rung.wire_name(),
                            self.bootstrap_percent
                        ));
                        return;
                    }
                }
                return; // still bootstrapping; no probe yet
            }
            // Bootstrapped 100%: still need data-plane evidence.
        }

        let due = self
            .last_probe
            .map(|at| at.elapsed() >= Duration::from_secs(5))
            .unwrap_or(true);
        if !due {
            return;
        }
        self.last_probe = Some(Instant::now());
        let addr = SocketAddr::from(([127, 0, 0, 1], TOR_SOCKS_PORT));
        match probe_data_plane(addr, Duration::from_secs(TOR_PROBE_SECS)) {
            ProbeOutcome::DataPlaneOk {
                exit_ip,
                exit_country,
                latency_ms,
            } => {
                self.latency_ms = Some(latency_ms);
                if exit_ip != self.exit_ip {
                    if let Some(ip) = &exit_ip {
                        self.events.push(StatusEvent::ExitInfo {
                            ip: ip.clone(),
                            country: exit_country.clone(),
                        });
                    }
                }
                self.exit_ip = exit_ip;
                self.exit_country = exit_country;
                self.probe_failures = 0;
                if self.connected_at.is_none() {
                    self.connected_at = Some(Instant::now());
                    let auto = self
                        .config
                        .as_ref()
                        .map(|c| c.tor.mode == TorMode::Auto)
                        .unwrap_or(false);
                    if auto {
                        if let Some(rung) = self.current_rung {
                            self.remember_winner(rung);
                        }
                    }
                }
                self.set_state(TransportState::Connected, None);
            }
            ProbeOutcome::ListenerOnly | ProbeOutcome::Unreachable(_) => {
                if matches!(
                    self.state,
                    TransportState::Connected | TransportState::Degraded
                ) {
                    self.probe_failures += 1;
                    // ~6 probes at 5 s spacing (plus probe timeouts):
                    // long enough to ride out a transient exit hiccup,
                    // short enough not to sit Degraded forever. AUTO
                    // escalates to the next rung; a pinned mode fails
                    // honestly instead of claiming a dead tunnel.
                    if self.probe_failures >= 6 {
                        self.escalate(
                            "tor stopped answering data-plane probes".to_string(),
                        );
                        return;
                    }
                    self.set_state(
                        TransportState::Degraded,
                        Some(
                            "tor stopped answering data-plane probes; \
                             traffic may not be flowing"
                                .to_string(),
                        ),
                    );
                }
                // Connecting + bootstrapped but unproven: ceiling in
                // the Connecting branch above bounds the attempt.
            }
        }
    }
}

impl Transport for TorTransport {
    fn protocol(&self) -> Protocol {
        Protocol::Tor
    }

    fn start(&mut self, config: &CoreConfig) -> TransportResult<()> {
        config.validate().map_err(TransportError::InvalidConfig)?;
        // Android guard, enforced here as well as in config
        // validation: Tor owns its SOCKS surface (front 1821), so it
        // cannot run in SOCKS-proxy tunnel type.
        if config.tunnel_mode == TunnelMode::Socks {
            return Err(TransportError::InvalidConfig(
                "Tor cannot run in SOCKS proxy tunnel mode; use VPN mode".to_string(),
            ));
        }
        // Chain exclusions apply whenever an upstream proxy is
        // present (legacy Tor-over-WARP and generic-chain inner leg
        // alike): pinned obfs4/Snowflake and blocked manual sets are
        // refused, never silently substituted or run anyway.
        if self.upstream_socks.is_some() {
            if let Some(blocker) =
                chain_blocker(&config.tor).map_err(TransportError::InvalidConfig)?
            {
                return Err(TransportError::InvalidConfig(blocker));
            }
        }
        if !self.paths.tor_exe.is_file() {
            return Err(TransportError::NotImplemented(format!(
                "tor binary {} is not present in this build; no tunnel was started",
                self.paths.tor_exe.display()
            )));
        }
        self.stop()?;
        // Front first: if 1821 is taken (stale front/tor), fail
        // before spawning anything rather than report a tunnel the
        // TUN bridge cannot dial.
        self.front = Some(
            start_tor_front(
                SocketAddr::from(([127, 0, 0, 1], TOR_FRONT_PORT)),
                SocketAddr::from(([127, 0, 0, 1], TOR_SOCKS_PORT)),
                SocketAddr::from(([127, 0, 0, 1], TOR_DNS_PORT)),
            )
            .map_err(|e| {
                TransportError::Failed(format!(
                    "could not bind tor SOCKS front 127.0.0.1:{TOR_FRONT_PORT}: {e}"
                ))
            })?,
        );
        if let Some(front) = &self.front {
            self.log(
                "info",
                format!("tor SOCKS front listening on {}", front.addr()),
            );
        }
        self.udp_drop_notified = false;
        self.log(
            "warn",
            "Tor carries TCP only: DNS UDP is relayed via tor,              non-DNS UDP (QUIC etc.) is dropped, never sent direct"
                .to_string(),
        );
        self.config = Some(config.clone());
        self.exit_ip = None;
        self.exit_country = None;
        self.latency_ms = None;
        self.connected_at = None;
        self.message = None;
        let chained = self.upstream_socks.is_some();
        let remembered = if config.tor.mode == TorMode::Auto {
            self.remembered_winner()
        } else {
            None
        };
        let mut rungs: VecDeque<TorMode> =
            ladder_for(config.tor.mode, chained, remembered).into();
        let first = rungs
            .pop_front()
            .ok_or_else(|| TransportError::Failed("empty tor ladder".to_string()))?;
        self.rungs = rungs;
        self.set_state(TransportState::Connecting, None);
        if let Err(error) = self.start_rung(first) {
            // First-rung spawn failure escalates like a rung failure,
            // unless nothing can run at all (missing lyrebird).
            if matches!(error, TransportError::NotImplemented(_)) {
                self.stop_front();
                self.set_state(TransportState::Disconnected, None);
                return Err(error);
            }
            self.escalate(error.to_string());
        }
        Ok(())
    }

    fn stop(&mut self) -> TransportResult<()> {
        self.stop_front();
        self.kill_children();
        self.probe_failures = 0;
        self.rungs.clear();
        self.current_rung = None;
        self.connected_at = None;
        self.set_state(TransportState::Disconnected, None);
        Ok(())
    }

    fn poll_status(&mut self) -> TransportStatus {
        self.supervise();
        let (dns_relayed, udp_dropped) = self
            .front
            .as_ref()
            .map(|f| f.udp_stats())
            .unwrap_or((0, 0));
        if udp_dropped > 0 && !self.udp_drop_notified {
            self.udp_drop_notified = true;
            self.events.push(StatusEvent::Log {
                level: "warn".to_string(),
                message: format!(
                    "Tor: non-DNS UDP is being dropped ({udp_dropped} so far,                      {dns_relayed} DNS relayed); Tor has no UDP carrier,                      affected apps must fall back to TCP"
                ),
            });
        }
        let message = match (&self.message, udp_dropped) {
            (Some(base), dropped) if dropped > 0 => Some(format!(
                "{base}; non-DNS UDP dropped: {dropped} (Tor is TCP-only)"
            )),
            (None, dropped) if dropped > 0 && self.state == TransportState::Connected => {
                Some(format!(
                    "Tor connected (TCP + DNS only); non-DNS UDP dropped: {dropped}"
                ))
            }
            (base, _) => base.clone(),
        };
        TransportStatus {
            state: self.state,
            exit_ip: self.exit_ip.clone(),
            exit_country: self.exit_country.clone(),
            latency_ms: self.latency_ms,
            session_secs: self
                .connected_at
                .map(|at| at.elapsed().as_secs())
                .unwrap_or(0),
            down_bps: 0,
            up_bps: 0,
            session_down_bytes: 0,
            session_up_bytes: 0,
            message,
            endpoint_ip: None,
        }
    }

    fn drain_events(&mut self) -> Vec<StatusEvent> {
        // supervise() already folds engine logs into events.
        std::mem::take(&mut self.events)
    }
}

impl Drop for TorTransport {
    fn drop(&mut self) {
        self.kill_children();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_disposition_is_honest() {
        assert_eq!(udp_disposition(53, 29), UdpDisposition::DnsRelay);
        assert_eq!(udp_disposition(443, 100), UdpDisposition::DropNonDns);
        assert_eq!(udp_disposition(53, 0), UdpDisposition::DropEmpty);
    }

    #[test]
    fn cmethod_parsing() {
        assert_eq!(
            parse_cmethod("CMETHOD obfs4 socks5 127.0.0.1:49152"),
            Some(("obfs4".to_string(), "127.0.0.1:49152".to_string()))
        );
        assert_eq!(parse_cmethod("CMETHODS DONE"), None);
    }

    #[test]
    fn missing_tor_is_honest_not_implemented() {
        let paths = TorPaths {
            tor_exe: PathBuf::from("definitely-not-present-tor.exe"),
            lyrebird_exe: PathBuf::from("lyrebird.exe"),
            data_dir: PathBuf::from("unused"),
            geoip_file: None,
            geoip6_file: None,
        };
        let mut transport = TorTransport::new(paths, None);
        let config = CoreConfig {
            protocol: Protocol::Tor,
            ..CoreConfig::default()
        };
        assert!(matches!(
            transport.start(&config),
            Err(TransportError::NotImplemented(_))
        ));
        assert_eq!(
            transport.poll_status().state,
            TransportState::Disconnected
        );
    }
    fn missing_paths() -> TorPaths {
        TorPaths {
            tor_exe: PathBuf::from("definitely-not-present-tor.exe"),
            lyrebird_exe: PathBuf::from("lyrebird.exe"),
            data_dir: PathBuf::from("unused"),
            geoip_file: None,
            geoip6_file: None,
        }
    }

    #[test]
    fn chained_pinned_obfs4_and_snowflake_are_refused() {
        for mode in [TorMode::Obfs4, TorMode::Snowflake] {
            let mut transport =
                TorTransport::new(missing_paths(), Some("127.0.0.1:1820".to_string()));
            let mut config = CoreConfig {
                protocol: Protocol::Tor,
                ..CoreConfig::default()
            };
            config.tor.mode = mode;
            // Guard fires before the missing-binary check: the mode
            // itself is invalid inside a chain.
            match transport.start(&config) {
                Err(TransportError::InvalidConfig(message)) => {
                    assert!(message.contains(mode.wire_name()), "{message}");
                }
                other => panic!("expected InvalidConfig for {mode:?}, got {other:?}"),
            }
        }
        // Manual snowflake inside a chain is refused too; Meek is
        // allowed through to the (missing) binary check.
        let mut transport =
            TorTransport::new(missing_paths(), Some("127.0.0.1:1820".to_string()));
        let mut config = CoreConfig {
            protocol: Protocol::Tor,
            ..CoreConfig::default()
        };
        config.tor.mode = TorMode::Manual;
        config.tor.manual_bridges =
            "snowflake 192.0.2.3:80 url=https://example.org/".to_string();
        assert!(matches!(
            transport.start(&config),
            Err(TransportError::InvalidConfig(_))
        ));
        config.tor.mode = TorMode::Meek;
        assert!(matches!(
            transport.start(&config),
            Err(TransportError::NotImplemented(_))
        ));
        // Unchained pinned Snowflake passes the guard.
        let mut transport = TorTransport::new(missing_paths(), None);
        config.tor.mode = TorMode::Snowflake;
        assert!(matches!(
            transport.start(&config),
            Err(TransportError::NotImplemented(_))
        ));
    }

    #[test]
    fn tor_in_socks_tunnel_mode_is_refused() {
        let mut transport = TorTransport::new(missing_paths(), None);
        let mut config = CoreConfig {
            protocol: Protocol::Tor,
            ..CoreConfig::default()
        };
        config.tunnel_mode = TunnelMode::Socks;
        match transport.start(&config) {
            Err(TransportError::InvalidConfig(message)) => {
                assert!(message.contains("SOCKS proxy tunnel mode"), "{message}");
            }
            other => panic!("expected InvalidConfig, got {other:?}"),
        }
        assert_eq!(
            transport.poll_status().state,
            TransportState::Disconnected
        );
    }

    #[test]
    fn front_udp_datagram_codec() {
        let domain = FrontAddr::Domain("example.com".to_string());
        let wrapped = encode_udp_datagram(&domain, 53, b"query");
        let (addr, port, payload) = parse_udp_datagram(&wrapped).unwrap();
        assert_eq!(addr, domain);
        assert_eq!(port, 53);
        assert_eq!(payload, b"query");
        // Fragmented and truncated datagrams are refused.
        let mut fragmented = wrapped.clone();
        fragmented[2] = 1;
        assert!(parse_udp_datagram(&fragmented).is_none());
        assert!(parse_udp_datagram(&wrapped[..5]).is_none());
        assert!(parse_udp_datagram(&[]).is_none());
        let v6 = FrontAddr::V6(Ipv6Addr::LOCALHOST);
        let wrapped = encode_udp_datagram(&v6, 443, b"x");
        assert_eq!(parse_udp_datagram(&wrapped).unwrap().0, v6);
    }

    /// Fake tor SOCKS: greeting + CONNECT reply, then echo.
    fn fake_tor_socks() -> SocketAddr {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                std::thread::spawn(move || {
                    let mut head = [0u8; 2];
                    if stream.read_exact(&mut head).is_err() {
                        return;
                    }
                    let mut methods = vec![0u8; head[1] as usize];
                    if stream.read_exact(&mut methods).is_err() {
                        return;
                    }
                    let _ = stream.write_all(&[0x05, 0x00]);
                    let mut request = [0u8; 3];
                    if stream.read_exact(&mut request).is_err() {
                        return;
                    }
                    if read_front_addr(&mut stream).is_err() {
                        return;
                    }
                    let _ = socks_reply(
                        &mut stream,
                        0x00,
                        SocketAddr::from(([127, 0, 0, 1], 0)),
                    );
                    let mut buf = [0u8; 64];
                    if let Ok(n) = stream.read(&mut buf) {
                        let _ = stream.write_all(&buf[..n]);
                    }
                });
            }
        });
        addr
    }

    /// Fake tor DNSPort: echoes the query back as the answer.
    fn fake_tor_dns() -> SocketAddr {
        let socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let addr = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while let Ok((len, peer)) = socket.recv_from(&mut buf) {
                let _ = socket.send_to(&buf[..len], peer);
            }
        });
        addr
    }

    fn front_client(front: SocketAddr, cmd: u8) -> (TcpStream, FrontAddr, u16) {
        let mut client = TcpStream::connect(front).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut greeting = [0u8; 2];
        client.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [0x05, 0x00]);
        let mut request = vec![0x05, cmd, 0x00];
        if cmd == 0x01 {
            FrontAddr::Domain("example.com".to_string()).encode(&mut request);
            request.extend_from_slice(&443u16.to_be_bytes());
        } else {
            FrontAddr::V4(Ipv4Addr::UNSPECIFIED).encode(&mut request);
            request.extend_from_slice(&0u16.to_be_bytes());
        }
        client.write_all(&request).unwrap();
        let mut head = [0u8; 3];
        client.read_exact(&mut head).unwrap();
        assert_eq!(head, [0x05, 0x00, 0x00]);
        let (bound, port) = read_front_addr(&mut client).unwrap();
        (client, bound, port)
    }

    #[test]
    fn front_relays_connect_and_intercepts_dns_udp() {
        let tor_socks = fake_tor_socks();
        let tor_dns = fake_tor_dns();
        let mut front = start_tor_front(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            tor_socks,
            tor_dns,
        )
        .unwrap();
        let front_addr = front.addr();

        // CONNECT by domain name, relayed through (fake) tor.
        let (mut client, _, _) = front_client(front_addr, 0x01);
        client.write_all(b"ping").unwrap();
        let mut echo = [0u8; 4];
        client.read_exact(&mut echo).unwrap();
        assert_eq!(&echo, b"ping");
        drop(client);

        // UDP ASSOCIATE: DNS to 8.8.8.8:53 is answered via DNSPort,
        // wrapped with the original destination as source.
        let (_control, bound, relay_port) = front_client(front_addr, 0x03);
        assert_eq!(bound, FrontAddr::V4(Ipv4Addr::LOCALHOST));
        let udp = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let relay = SocketAddr::from(([127, 0, 0, 1], relay_port));
        let dns_dst = FrontAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        // Some sandboxes block UDP sendmsg entirely; the CONNECT
        // half above already proved the front, so skip the UDP
        // half there instead of failing (CI runs it for real).
        if udp
            .send_to(&encode_udp_datagram(&dns_dst, 53, b"dns-query"), relay)
            .is_err()
        {
            front.stop();
            return;
        }
        let mut buf = [0u8; 2048];
        let (len, _) = udp.recv_from(&mut buf).unwrap();
        let (src, src_port, payload) = parse_udp_datagram(&buf[..len]).unwrap();
        assert_eq!(src, dns_dst);
        assert_eq!(src_port, 53);
        assert_eq!(payload, b"dns-query");

        // Non-DNS UDP is dropped, never relayed direct.
        udp.set_read_timeout(Some(Duration::from_millis(400)))
            .unwrap();
        udp.send_to(&encode_udp_datagram(&dns_dst, 443, b"quic"), relay)
            .unwrap();
        assert!(udp.recv_from(&mut buf).is_err());

        front.stop();
    }

}
