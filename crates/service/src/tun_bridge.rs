//! Wintun ↔ SOCKS packet bridge (tun2socks role): interfaces + plan.
//!
//! Phase 3b status: **skeleton**. The pure packet-classification and
//! SOCKS UDP-associate framing helpers below are real and unit-tested;
//! the pump itself returns `NotImplemented` until the Wintun DLL
//! loader (wintun.rs) and a userspace TCP/IP stack land. No code path
//! here claims packets are flowing.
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

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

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
}

/// Packet source/sink abstraction over the Wintun session ring.
/// Implemented by the DLL-backed session once wintun.rs loading lands;
/// tests can substitute an in-memory ring.
pub trait PacketIo {
    /// Next outbound IP packet from the OS, if one is queued.
    fn receive(&mut self) -> Option<Vec<u8>>;
    /// Inject one inbound IP packet toward the OS.
    fn send(&mut self, packet: &[u8]) -> Result<(), String>;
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

    /// Start pumping packets. Not implemented in this build.
    pub fn run(&mut self, _io: &mut dyn PacketIo) -> Result<(), String> {
        Err(match self.config.engine {
            BridgeEngine::RustStack => {
                "Wintun packet pump is not implemented yet (DLL session + \
                 smoltcp stack pending); no packets are being bridged"
                    .to_string()
            }
            BridgeEngine::BadVpn | BridgeEngine::Hev | BridgeEngine::Zeptun => {
                "this TUN engine is not available on Windows in this build; \
                 no packets are being bridged"
                    .to_string()
            }
        })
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
    fn bridge_refuses_honestly() {
        let mut bridge = TunBridge::new(BridgeConfig {
            engine: BridgeEngine::RustStack,
            socks_addr: "127.0.0.1:1819".parse().unwrap(),
            mtu: 1280,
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
        assert!(bridge.run(&mut NullIo).is_err());
        // Non-loopback SOCKS target is rejected at construction.
        assert!(TunBridge::new(BridgeConfig {
            engine: BridgeEngine::RustStack,
            socks_addr: "192.168.1.1:1819".parse().unwrap(),
            mtu: 1280,
        })
        .is_err());
    }
}
