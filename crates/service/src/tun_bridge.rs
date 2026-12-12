//! Wintun ↔ SOCKS packet bridge (tun2socks role): interfaces + plan.
//!
//! Phase 6 status: the smoltcp bridge is implemented as a working
//! skeleton — packet device over [`PacketIo`], interface with the
//! TUN addresses, per-flow TCP sockets listening on the flow's
//! destination (destination IPs are added to the interface as flows
//! appear, the standard tun2socks any-IP substitute), each TCP flow
//! relayed through a SOCKS5 CONNECT and each UDP flow through a
//! SOCKS5 UDP ASSOCIATE, byte counters for the traffic monitor.
//! Known skeleton limits, stated plainly: SOCKS dials are blocking
//! with a timeout inside the pump (a slow dial stalls other flows),
//! ICMP is not answered/tunnelled yet, DNS gets no special
//! interception (it rides UDP like everything else), and nothing
//! has run against a real Wintun adapter yet. Phase 7 wires the pump into the connect path
//! (state.rs orchestration) with shared counters for status IPC;
//! still never run against a real adapter.
//!
//! Engine evaluation (full write-up: docs/tun2socks-evaluation.md):
//! Android bridges its TUN with BadVPN tun2socks (lwIP), hev-socks5-
//! tunnel, or Zeptun, selectable in settings. On Windows the honest
//! equivalents are: (a) a Rust userspace stack (smoltcp — already an
//! aether dependency) terminating TCP/UDP and re-dialling via SOCKS5;
//! (b) vendoring hev-socks5-tunnel (C, needs its own build + licence
//! check); (c) BadVPN (C, lwIP, ageing). Recommendation: (a) smoltcp
//! in the service, keeping the whole data plane Rust; the settings
//! TUN-engine picker maps to it until a second engine earns its place.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Which bridge engine the settings picker selected. Mirrors the
/// Android TUN-engine row; only `RustStack` is planned for Windows
/// initially, the others exist so the setting round-trips honestly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeEngine {
    /// Planned: smoltcp userspace stack in the service.
    RustStack,
    /// Android BadVPN/lwIP. Not ported; selecting it is an honest
    /// error on Windows, never a silent substitution.
    BadVpn,
    /// Android hev-socks5-tunnel. Candidate if smoltcp falls short.
    Hev,
    /// Android Zeptun. No Windows source identified yet.
    Zeptun,
}

#[derive(Debug, Clone)]
pub struct BridgeConfig {
    pub engine: BridgeEngine,
    /// Loopback SOCKS5 listener of the core sidecar.
    pub socks_addr: SocketAddr,
    /// Adapter MTU (per-method setting; must be ≤ tunnel MTU).
    pub mtu: u16,
    /// Address assigned to the TUN adapter (interface address for
    /// the stack; replies route back to flow sources through it).
    pub tun_ipv4: Option<(Ipv4Addr, u8)>,
    pub tun_ipv6: Option<(Ipv6Addr, u8)>,
}

/// Packet source/sink abstraction over the Wintun session ring.
/// Implemented by the DLL-backed session once wintun.rs loading lands;
/// tests can substitute an in-memory ring.
pub trait PacketIo {
    /// Next outbound IP packet from the OS, if one is queued.
    fn receive(&mut self) -> Option<Vec<u8>>;
    /// Inject one inbound IP packet toward the OS.
    fn send(&mut self, packet: &[u8]) -> Result<(), String>;
    /// Block up to `timeout_ms` for readability (Wintun read event).
    /// Default: no wait support, pump polls.
    fn wait_readable(&self, _timeout_ms: u32) -> bool {
        false
    }
}

/// The bridge pump. Skeleton: construction validates config, `run`
/// refuses honestly until the stack + DLL session exist.
pub struct TunBridge {
    config: BridgeConfig,
}

impl TunBridge {
    pub fn new(config: BridgeConfig) -> Result<TunBridge, String> {
        if !(68..=1500).contains(&config.mtu) {
            return Err(format!("bridge MTU {} outside 68..=1500", config.mtu));
        }
        if !config.socks_addr.ip().is_loopback() {
            return Err(
                "bridge SOCKS target must be loopback; the core listener is \
                 unauthenticated and must never be reached over a network"
                    .to_string(),
            );
        }
        Ok(TunBridge { config })
    }

    pub fn config(&self) -> &BridgeConfig {
        &self.config
    }

    /// Pump packets until `stop` is set. Only the Rust (smoltcp)
    /// engine exists on Windows; other picker values are an honest
    /// error, never a silent substitution.
    pub fn run_until(
        &mut self,
        io: &mut dyn PacketIo,
        stop: &AtomicBool,
    ) -> Result<BridgeCounters, String> {
        self.run_until_shared(io, stop, &SharedCounters::default())
    }

    /// Pump until `stop`, publishing counters into `shared` after
    /// every iteration so status IPC can read live traffic without
    /// touching the pump thread.
    pub fn run_until_shared(
        &mut self,
        io: &mut dyn PacketIo,
        stop: &AtomicBool,
        shared: &SharedCounters,
    ) -> Result<BridgeCounters, String> {
        if self.config.engine != BridgeEngine::RustStack {
            return Err(
                "this TUN engine is not available on Windows in this build;                  no packets are being bridged"
                    .to_string(),
            );
        }
        let mut bridge = SmoltcpBridge::new(&self.config);
        while !stop.load(Ordering::SeqCst) {
            let moved = bridge.pump_once(io, 256);
            shared.store(&bridge.counters);
            if moved == 0 {
                if !io.wait_readable(50) {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        }
        shared.store(&bridge.counters);
        Ok(bridge.counters)
    }

    /// Blocking pump (service-thread semantics; stop via process /
    /// session teardown). Prefer [`TunBridge::run_until`].
    pub fn run(&mut self, io: &mut dyn PacketIo) -> Result<BridgeCounters, String> {
        self.run_until(io, &AtomicBool::new(false))
    }
}

/// Minimal IP packet classification the pump needs for flow routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketInfo {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// IP protocol number (6 = TCP, 17 = UDP, 1/58 = ICMP).
    pub protocol: u8,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
}

/// Parse the fixed IP header (+ transport ports when present and not
/// fragmented). Returns `None` for truncated/unknown packets; the pump
/// drops those rather than guessing.
pub fn classify_packet(packet: &[u8]) -> Option<PacketInfo> {
    let version = packet.first()? >> 4;
    match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            let protocol = packet[9];
            let src = IpAddr::V4(Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]));
            // Fragment offset != 0: ports are not in this fragment.
            let frag_offset = u16::from_be_bytes([packet[6] & 0x1f, packet[7]]);
            let (src_port, dst_port) = if frag_offset == 0 {
                ports(&packet[ihl..], protocol)
            } else {
                (None, None)
            };
            Some(PacketInfo {
                src,
                dst,
                protocol,
                src_port,
                dst_port,
            })
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let protocol = packet[6];
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            dst.copy_from_slice(&packet[24..40]);
            // Extension headers are not walked in the skeleton; ports
            // are only read when TCP/UDP follows the fixed header.
            let (src_port, dst_port) = ports(&packet[40..], protocol);
            Some(PacketInfo {
                src: IpAddr::V6(Ipv6Addr::from(src)),
                dst: IpAddr::V6(Ipv6Addr::from(dst)),
                protocol,
                src_port,
                dst_port,
            })
        }
        _ => None,
    }
}

fn ports(transport: &[u8], protocol: u8) -> (Option<u16>, Option<u16>) {
    if (protocol == 6 || protocol == 17) && transport.len() >= 4 {
        (
            Some(u16::from_be_bytes([transport[0], transport[1]])),
            Some(u16::from_be_bytes([transport[2], transport[3]])),
        )
    } else {
        (None, None)
    }
}

/// Encode a SOCKS5 UDP-associate datagram header + payload for an
/// IPv4/IPv6 destination (RFC 1928 §7). Domain destinations are not
/// produced by the packet pump (packets already carry IPs).
pub fn encode_udp_datagram(dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x00, 0x00, 0x00]; // RSV + FRAG (no fragmentation)
    match dst.ip() {
        IpAddr::V4(ip) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(0x04);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&dst.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decode a SOCKS5 UDP-associate datagram into (source, payload).
pub fn decode_udp_datagram(datagram: &[u8]) -> Option<(SocketAddr, &[u8])> {
    if datagram.len() < 4 || datagram[2] != 0x00 {
        return None; // fragmented datagrams are dropped, not reassembled
    }
    let (ip, rest) = match datagram[3] {
        0x01 => {
            if datagram.len() < 10 {
                return None;
            }
            (
                IpAddr::V4(Ipv4Addr::new(
                    datagram[4],
                    datagram[5],
                    datagram[6],
                    datagram[7],
                )),
                &datagram[8..],
            )
        }
        0x04 => {
            if datagram.len() < 22 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&datagram[4..20]);
            (IpAddr::V6(Ipv6Addr::from(octets)), &datagram[20..])
        }
        _ => return None,
    };
    if rest.len() < 2 {
        return None;
    }
    let port = u16::from_be_bytes([rest[0], rest[1]]);
    Some((SocketAddr::new(ip, port), &rest[2..]))
}

/// Byte/packet counters from the pump (traffic-monitor source).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BridgeCounters {
    pub packets_from_os: u64,
    pub packets_to_os: u64,
    pub bytes_from_os: u64,
    pub bytes_to_os: u64,
    pub tcp_flows_opened: u64,
    pub udp_flows_opened: u64,
    pub flows_failed: u64,
}


/// Counters shared between the pump thread (writer) and the
/// service status path (reader). Absolute values, stored after
/// every pump iteration; `bytes_from_os` is upload (device ->
/// tunnel), `bytes_to_os` is download.
#[derive(Debug, Default)]
pub struct SharedCounters {
    pub packets_from_os: AtomicU64,
    pub packets_to_os: AtomicU64,
    pub bytes_from_os: AtomicU64,
    pub bytes_to_os: AtomicU64,
    pub tcp_flows_opened: AtomicU64,
    pub udp_flows_opened: AtomicU64,
    pub flows_failed: AtomicU64,
}

impl SharedCounters {
    pub fn new() -> Arc<SharedCounters> {
        Arc::new(SharedCounters::default())
    }

    pub fn store(&self, counters: &BridgeCounters) {
        self.packets_from_os
            .store(counters.packets_from_os, Ordering::Relaxed);
        self.packets_to_os
            .store(counters.packets_to_os, Ordering::Relaxed);
        self.bytes_from_os
            .store(counters.bytes_from_os, Ordering::Relaxed);
        self.bytes_to_os
            .store(counters.bytes_to_os, Ordering::Relaxed);
        self.tcp_flows_opened
            .store(counters.tcp_flows_opened, Ordering::Relaxed);
        self.udp_flows_opened
            .store(counters.udp_flows_opened, Ordering::Relaxed);
        self.flows_failed
            .store(counters.flows_failed, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> BridgeCounters {
        BridgeCounters {
            packets_from_os: self.packets_from_os.load(Ordering::Relaxed),
            packets_to_os: self.packets_to_os.load(Ordering::Relaxed),
            bytes_from_os: self.bytes_from_os.load(Ordering::Relaxed),
            bytes_to_os: self.bytes_to_os.load(Ordering::Relaxed),
            tcp_flows_opened: self.tcp_flows_opened.load(Ordering::Relaxed),
            udp_flows_opened: self.udp_flows_opened.load(Ordering::Relaxed),
            flows_failed: self.flows_failed.load(Ordering::Relaxed),
        }
    }
}

// --- SOCKS5 client helpers (RFC 1928, no-auth, IP destinations) ---

fn socks_greeting(stream: &mut TcpStream) -> io::Result<()> {
    stream.write_all(&[0x05, 0x01, 0x00])?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply)?;
    if reply != [0x05, 0x00] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 server refused no-auth",
        ));
    }
    Ok(())
}

fn socks_request(stream: &mut TcpStream, cmd: u8, dst: SocketAddr) -> io::Result<SocketAddr> {
    let mut req = vec![0x05, cmd, 0x00];
    match dst.ip() {
        IpAddr::V4(ip) => {
            req.push(0x01);
            req.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            req.push(0x04);
            req.extend_from_slice(&ip.octets());
        }
    }
    req.extend_from_slice(&dst.port().to_be_bytes());
    stream.write_all(&req)?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head)?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 request failed with reply code {}", head[1]),
        ));
    }
    let ip = match head[3] {
        0x01 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets)?;
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        0x04 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets)?;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            let mut domain = vec![0u8; len[0] as usize];
            stream.read_exact(&mut domain)?;
            // Domain bind address: not usable as a relay target;
            // caller substitutes the SOCKS server address.
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SOCKS5 reply has unknown address type {other}"),
            ))
        }
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port)?;
    Ok(SocketAddr::new(ip, u16::from_be_bytes(port)))
}

/// SOCKS5 CONNECT to `dst` through the loopback core listener.
/// Returned stream is nonblocking, ready for the pump relay.
pub fn socks5_connect(socks_addr: SocketAddr, dst: SocketAddr) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect_timeout(&socks_addr, Duration::from_secs(5))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    socks_greeting(&mut stream)?;
    socks_request(&mut stream, 0x01, dst)?;
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    stream.set_nonblocking(true)?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// SOCKS5 UDP ASSOCIATE: returns (control stream to keep alive,
/// local UDP socket, relay address to send datagrams to).
pub fn socks5_udp_associate(
    socks_addr: SocketAddr,
) -> io::Result<(TcpStream, UdpSocket, SocketAddr)> {
    let mut control = TcpStream::connect_timeout(&socks_addr, Duration::from_secs(5))?;
    control.set_read_timeout(Some(Duration::from_secs(10)))?;
    socks_greeting(&mut control)?;
    let relay = socks_request(
        &mut control,
        0x03,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    )?;
    control.set_read_timeout(None)?;
    let relay = if relay.ip().is_unspecified() {
        SocketAddr::new(socks_addr.ip(), relay.port())
    } else {
        relay
    };
    let udp = UdpSocket::bind(if socks_addr.is_ipv6() {
        "[::1]:0"
    } else {
        "127.0.0.1:0"
    })?;
    udp.set_nonblocking(true)?;
    Ok((control, udp, relay))
}

// --- smoltcp packet device + flow bridge ---

struct PacketDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

struct RxToken(Vec<u8>);
struct TxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl smoltcp::phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl smoltcp::phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.0.push_back(buf);
        result
    }
}

impl smoltcp::phy::Device for PacketDevice {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((RxToken(packet), TxToken(&mut self.tx)))
    }

    fn transmit(
        &mut self,
        _timestamp: smoltcp::time::Instant,
    ) -> Option<Self::TxToken<'_>> {
        Some(TxToken(&mut self.tx))
    }

    fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
        let mut caps = smoltcp::phy::DeviceCapabilities::default();
        caps.medium = smoltcp::phy::Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum.ipv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum.tcp = smoltcp::phy::Checksum::Tx;
        caps.checksum.udp = smoltcp::phy::Checksum::Tx;
        caps
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    src: SocketAddr,
    dst: SocketAddr,
}

struct TcpFlow {
    handle: smoltcp::iface::SocketHandle,
    stream: Option<TcpStream>,
    pending_to_socks: Vec<u8>,
    pending_to_tun: Vec<u8>,
    socks_closed: bool,
}

struct UdpFlow {
    handle: smoltcp::iface::SocketHandle,
    _control: TcpStream,
    udp: UdpSocket,
    relay: SocketAddr,
    app_endpoint: Option<SocketAddr>,
}

fn to_ip_address(ip: IpAddr) -> smoltcp::wire::IpAddress {
    match ip {
        IpAddr::V4(v4) => {
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::from(v4))
        }
        IpAddr::V6(v6) => {
            smoltcp::wire::IpAddress::Ipv6(smoltcp::wire::Ipv6Address::from(v6))
        }
    }
}

fn to_endpoint(addr: SocketAddr) -> smoltcp::wire::IpEndpoint {
    smoltcp::wire::IpEndpoint::new(to_ip_address(addr.ip()), addr.port())
}

/// The smoltcp flow bridge. One pump thread owns it.
pub struct SmoltcpBridge {
    device: PacketDevice,
    iface: smoltcp::iface::Interface,
    sockets: smoltcp::iface::SocketSet<'static>,
    tcp_flows: HashMap<FlowKey, TcpFlow>,
    udp_flows: HashMap<FlowKey, UdpFlow>,
    added_dst_addrs: HashSet<IpAddr>,
    socks_addr: SocketAddr,
    pub counters: BridgeCounters,
}

impl SmoltcpBridge {
    pub fn new(config: &BridgeConfig) -> SmoltcpBridge {
        let mut device = PacketDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu: config.mtu as usize,
        };
        let iface_config =
            smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip);
        let mut iface = smoltcp::iface::Interface::new(
            iface_config,
            &mut device,
            smoltcp::time::Instant::now(),
        );
        iface.update_ip_addrs(|addrs| {
            if let Some((ip, prefix)) = config.tun_ipv4 {
                let _ = addrs.push(smoltcp::wire::IpCidr::new(
                    to_ip_address(IpAddr::V4(ip)),
                    prefix,
                ));
            }
            if let Some((ip, prefix)) = config.tun_ipv6 {
                let _ = addrs.push(smoltcp::wire::IpCidr::new(
                    to_ip_address(IpAddr::V6(ip)),
                    prefix,
                ));
            }
        });
        SmoltcpBridge {
            device,
            iface,
            sockets: smoltcp::iface::SocketSet::new(Vec::new()),
            tcp_flows: HashMap::new(),
            udp_flows: HashMap::new(),
            added_dst_addrs: HashSet::new(),
            socks_addr: config.socks_addr,
            counters: BridgeCounters::default(),
        }
    }

    /// Destination IPs become interface addresses so the stack
    /// accepts packets for them (any-IP substitute). Bounded by
    /// flow count; addresses are kept for the session (removing
    /// them mid-flow would break replies).
    fn ensure_dst_addr(&mut self, dst: IpAddr) {
        if self.added_dst_addrs.insert(dst) {
            let prefix = if dst.is_ipv4() { 32 } else { 128 };
            self.iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(smoltcp::wire::IpCidr::new(
                    to_ip_address(dst),
                    prefix,
                ));
            });
        }
    }

    fn ensure_tcp_flow(&mut self, key: FlowKey) {
        if self.tcp_flows.contains_key(&key) {
            return;
        }
        self.ensure_dst_addr(key.dst.ip());
        let rx = smoltcp::socket::tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
        let tx = smoltcp::socket::tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
        let mut socket = smoltcp::socket::tcp::Socket::new(rx, tx);
        socket.set_nagle_enabled(false);
        if socket.listen(to_endpoint(key.dst)).is_err() {
            self.counters.flows_failed += 1;
            return;
        }
        let handle = self.sockets.add(socket);
        // Blocking dial with timeout (skeleton limit, see module
        // docs). Failure keeps the socket so the app gets a RST
        // instead of hanging.
        let stream = match socks5_connect(self.socks_addr, key.dst) {
            Ok(stream) => Some(stream),
            Err(_) => {
                self.counters.flows_failed += 1;
                self.sockets
                    .get_mut::<smoltcp::socket::tcp::Socket>(handle)
                    .abort();
                None
            }
        };
        self.counters.tcp_flows_opened += 1;
        self.tcp_flows.insert(
            key,
            TcpFlow {
                handle,
                stream,
                pending_to_socks: Vec::new(),
                pending_to_tun: Vec::new(),
                socks_closed: false,
            },
        );
    }

    fn ensure_udp_flow(&mut self, key: FlowKey) {
        if self.udp_flows.contains_key(&key) {
            return;
        }
        self.ensure_dst_addr(key.dst.ip());
        let rx_meta = vec![smoltcp::socket::udp::PacketMetadata::EMPTY; 64];
        let tx_meta = vec![smoltcp::socket::udp::PacketMetadata::EMPTY; 64];
        let rx = smoltcp::socket::udp::PacketBuffer::new(rx_meta, vec![0u8; 64 * 1024]);
        let tx = smoltcp::socket::udp::PacketBuffer::new(tx_meta, vec![0u8; 64 * 1024]);
        let mut socket = smoltcp::socket::udp::Socket::new(rx, tx);
        if socket.bind(to_endpoint(key.dst)).is_err() {
            self.counters.flows_failed += 1;
            return;
        }
        match socks5_udp_associate(self.socks_addr) {
            Ok((control, udp, relay)) => {
                let handle = self.sockets.add(socket);
                self.counters.udp_flows_opened += 1;
                self.udp_flows.insert(
                    key,
                    UdpFlow {
                        handle,
                        _control: control,
                        udp,
                        relay,
                        app_endpoint: None,
                    },
                );
            }
            Err(_) => {
                self.counters.flows_failed += 1;
            }
        }
    }

    /// One pump iteration: ingest OS packets, poll the stack,
    /// relay flow data both ways, flush packets back to the OS.
    /// Returns how many packets moved (0 = idle).
    pub fn pump_once(&mut self, io: &mut dyn PacketIo, max_packets: usize) -> usize {
        let mut moved = 0usize;
        for _ in 0..max_packets {
            let Some(packet) = io.receive() else { break };
            self.counters.packets_from_os += 1;
            self.counters.bytes_from_os += packet.len() as u64;
            if let Some(info) = classify_packet(&packet) {
                if let (Some(src_port), Some(dst_port)) =
                    (info.src_port, info.dst_port)
                {
                    let key = FlowKey {
                        src: SocketAddr::new(info.src, src_port),
                        dst: SocketAddr::new(info.dst, dst_port),
                    };
                    match info.protocol {
                        6 => self.ensure_tcp_flow(key),
                        17 => self.ensure_udp_flow(key),
                        _ => {} // ICMP etc.: dropped for now (module docs)
                    }
                }
            }
            self.device.rx.push_back(packet);
            moved += 1;
        }

        for _ in 0..8 {
            self.iface.poll(
                smoltcp::time::Instant::now(),
                &mut self.device,
                &mut self.sockets,
            );
            self.service_tcp_flows();
            self.service_udp_flows();
            if self.device.rx.is_empty() && self.device.tx.is_empty() {
                break;
            }
        }

        while let Some(packet) = self.device.tx.pop_front() {
            self.counters.packets_to_os += 1;
            self.counters.bytes_to_os += packet.len() as u64;
            if io.send(&packet).is_ok() {
                moved += 1;
            }
        }
        moved
    }

    fn service_tcp_flows(&mut self) {
        let keys: Vec<FlowKey> = self.tcp_flows.keys().copied().collect();
        for key in keys {
            let handle = self.tcp_flows[&key].handle;
            // TUN -> SOCKS
            loop {
                let socket = self
                    .sockets
                    .get_mut::<smoltcp::socket::tcp::Socket>(handle);
                if !socket.can_recv() {
                    break;
                }
                let chunk = match socket.recv(|buf| {
                    let data = buf.to_vec();
                    (data.len(), data)
                }) {
                    Ok(data) if !data.is_empty() => data,
                    _ => break,
                };
                self.tcp_flows
                    .get_mut(&key)
                    .unwrap()
                    .pending_to_socks
                    .extend_from_slice(&chunk);
            }
            // SOCKS -> TUN (read)
            if let Some(flow) = self.tcp_flows.get_mut(&key) {
                if let Some(stream) = flow.stream.as_mut() {
                    let mut buf = [0u8; 16 * 1024];
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) => {
                                flow.socks_closed = true;
                                break;
                            }
                            Ok(n) => flow.pending_to_tun.extend_from_slice(&buf[..n]),
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => {
                                flow.socks_closed = true;
                                break;
                            }
                        }
                    }
                }
            }
            // Flush pending both ways.
            if let Some(flow) = self.tcp_flows.get_mut(&key) {
                if !flow.pending_to_socks.is_empty() {
                    if let Some(stream) = flow.stream.as_mut() {
                        match stream.write(&flow.pending_to_socks) {
                            Ok(n) => {
                                flow.pending_to_socks.drain(..n);
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                            Err(_) => flow.socks_closed = true,
                        }
                    }
                }
                if !flow.pending_to_tun.is_empty() {
                    let socket = self
                        .sockets
                        .get_mut::<smoltcp::socket::tcp::Socket>(handle);
                    if socket.can_send() {
                        let sent = socket
                            .send_slice(&flow.pending_to_tun)
                            .unwrap_or(0);
                        flow.pending_to_tun.drain(..sent);
                    }
                }
                if flow.socks_closed && flow.pending_to_tun.is_empty() {
                    let socket = self
                        .sockets
                        .get_mut::<smoltcp::socket::tcp::Socket>(handle);
                    if socket.state() != smoltcp::socket::tcp::State::Closed {
                        socket.close();
                    }
                }
            }
            // Reap closed flows.
            let state = self
                .sockets
                .get_mut::<smoltcp::socket::tcp::Socket>(handle)
                .state();
            if state == smoltcp::socket::tcp::State::Closed {
                self.sockets.remove(handle);
                self.tcp_flows.remove(&key);
            }
        }
    }

    fn service_udp_flows(&mut self) {
        let keys: Vec<FlowKey> = self.udp_flows.keys().copied().collect();
        for key in keys {
            let handle = self.udp_flows[&key].handle;
            // TUN -> SOCKS UDP relay
            loop {
                let socket = self
                    .sockets
                    .get_mut::<smoltcp::socket::udp::Socket>(handle);
                if !socket.can_recv() {
                    break;
                }
                let (data, meta) = match socket.recv() {
                    Ok((data, meta)) => (data.to_vec(), meta),
                    Err(_) => break,
                };
                let flow = self.udp_flows.get_mut(&key).unwrap();
                flow.app_endpoint = Some(SocketAddr::new(
                    match meta.endpoint.addr {
                        smoltcp::wire::IpAddress::Ipv4(v4) => {
                            IpAddr::V4(Ipv4Addr::from(v4))
                        }
                        smoltcp::wire::IpAddress::Ipv6(v6) => {
                            IpAddr::V6(Ipv6Addr::from(v6))
                        }
                    },
                    meta.endpoint.port,
                ));
                let datagram = encode_udp_datagram(key.dst, &data);
                let _ = flow.udp.send_to(&datagram, flow.relay);
            }
            // SOCKS UDP relay -> TUN
            loop {
                let mut buf = vec![0u8; 65_535];
                let flow = self.udp_flows.get_mut(&key).unwrap();
                match flow.udp.recv_from(&mut buf) {
                    Ok((n, _from)) => {
                        let Some(app) = flow.app_endpoint else { continue };
                        let Some((_src, payload)) =
                            decode_udp_datagram(&buf[..n])
                        else {
                            continue;
                        };
                        let payload = payload.to_vec();
                        let socket = self
                            .sockets
                            .get_mut::<smoltcp::socket::udp::Socket>(handle);
                        let _ = socket.send_slice(&payload, to_endpoint(app));
                    }
                    Err(_) => break,
                }
            }
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_ipv4_udp() {
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
        packet[20..22].copy_from_slice(&5353u16.to_be_bytes());
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());
        let info = classify_packet(&packet).unwrap();
        assert_eq!(info.protocol, 17);
        assert_eq!(info.dst_port, Some(53));
        assert_eq!(info.dst, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn classify_rejects_truncated() {
        assert!(classify_packet(&[]).is_none());
        assert!(classify_packet(&[0x45, 0, 0]).is_none());
        assert!(classify_packet(&[0x60; 10]).is_none());
    }

    #[test]
    fn udp_datagram_round_trip() {
        let dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let encoded = encode_udp_datagram(dst, b"query");
        let (decoded, payload) = decode_udp_datagram(&encoded).unwrap();
        assert_eq!(decoded, dst);
        assert_eq!(payload, b"query");
        let dst6: SocketAddr = "[2606:4700:4700::1111]:53".parse().unwrap();
        let encoded = encode_udp_datagram(dst6, b"q");
        assert_eq!(decode_udp_datagram(&encoded).unwrap().0, dst6);
    }

    #[test]
    fn bridge_pump_stops_and_other_engines_refuse() {
        let mut bridge = TunBridge::new(BridgeConfig {
            engine: BridgeEngine::RustStack,
            socks_addr: "127.0.0.1:1819".parse().unwrap(),
            mtu: 1280,
            tun_ipv4: Some((Ipv4Addr::new(10, 0, 0, 2), 24)),
            tun_ipv6: None,
        })
        .unwrap();
        struct NullIo;
        impl PacketIo for NullIo {
            fn receive(&mut self) -> Option<Vec<u8>> {
                None
            }
            fn send(&mut self, _packet: &[u8]) -> Result<(), String> {
                Ok(())
            }
        }
        // Pre-set stop: pump exits immediately with zero counters.
        let counters = bridge
            .run_until(&mut NullIo, &AtomicBool::new(true))
            .unwrap();
        assert_eq!(counters, BridgeCounters::default());
        // Non-Rust engines are an honest error, never substituted.
        let mut hev = TunBridge::new(BridgeConfig {
            engine: BridgeEngine::Hev,
            socks_addr: "127.0.0.1:1819".parse().unwrap(),
            mtu: 1280,
            tun_ipv4: None,
            tun_ipv6: None,
        })
        .unwrap();
        assert!(hev.run_until(&mut NullIo, &AtomicBool::new(true)).is_err());
        // Non-loopback SOCKS target is rejected at construction.
        assert!(TunBridge::new(BridgeConfig {
            engine: BridgeEngine::RustStack,
            socks_addr: "192.168.1.1:1819".parse().unwrap(),
            mtu: 1280,
            tun_ipv4: None,
            tun_ipv6: None,
        })
        .is_err());
    }

    #[test]
    fn shared_counters_round_trip() {
        let shared = SharedCounters::new();
        let counters = BridgeCounters {
            packets_from_os: 3,
            packets_to_os: 4,
            bytes_from_os: 300,
            bytes_to_os: 400,
            tcp_flows_opened: 1,
            udp_flows_opened: 2,
            flows_failed: 1,
        };
        shared.store(&counters);
        assert_eq!(shared.snapshot(), counters);
    }
}
