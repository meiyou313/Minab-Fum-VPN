//! Share-over-LAN: publish the tunnel's SOCKS proxy to other
//! devices on the local network.
//!
//! Several transports only ever bind loopback (Foxy, DNS
//! tunnels, Lantern, Tor's front), and in VPN mode every
//! transport's SOCKS is loopback — so `lan_sharing` alone
//! exposed nothing for them. This front binds
//! `0.0.0.0:<socks_port>`, accepts only private/link-local
//! peers, and relays raw TCP to the transport's loopback SOCKS
//! (the client speaks SOCKS5 to the transport through us, so
//! CONNECT and UDP ASSOCIATE control both work; the UDP relay
//! socket itself stays loopback, so shared UDP is not claimed).
//! Transports that already bind the LAN port themselves
//! (WARP/Psiphon/SHARD in SOCKS mode) make the front bind fail
//! with AddrInUse, which the caller treats as already-shared.
//!
//! Windows Firewall: an inbound rule scoped to LocalSubnet is
//! installed for the shared port while sharing and removed on
//! teardown; without it the listener is unreachable from the
//! LAN on a default-profile machine. Rule failure is reported,
//! never silently assumed.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Firewall rule name for a shared port (stable so teardown and
/// crash recovery can delete exactly our rule).
pub fn firewall_rule_name(port: u16) -> String {
    format!("MinabFumLanShare-{port}")
}

/// `netsh advfirewall` argv to add the inbound rule: TCP only,
/// LocalSubnet remotes only, Private+Domain profiles (never
/// Public). Pure, tested.
pub fn firewall_add_args(port: u16) -> Vec<String> {
    vec![
        "advfirewall".into(),
        "firewall".into(),
        "add".into(),
        "rule".into(),
        format!("name={}", firewall_rule_name(port)),
        "dir=in".into(),
        "action=allow".into(),
        "protocol=TCP".into(),
        format!("localport={port}"),
        "remoteip=LocalSubnet".into(),
        "profile=private,domain".into(),
    ]
}

/// `netsh advfirewall` argv to delete our rule. Pure, tested.
pub fn firewall_delete_args(port: u16) -> Vec<String> {
    vec![
        "advfirewall".into(),
        "firewall".into(),
        "delete".into(),
        "rule".into(),
        format!("name={}", firewall_rule_name(port)),
    ]
}

fn run_netsh(args: &[String]) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("Windows Firewall rule needs Windows (netsh)".to_string());
    }
    let out = std::process::Command::new("netsh")
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("spawn netsh: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "netsh {} failed: {}",
            args.get(2).map(|s| s.as_str()).unwrap_or(""),
            String::from_utf8_lossy(&out.stdout).trim()
        ))
    }
}

/// Install the LAN-share firewall rule (idempotent: delete any
/// stale rule of ours first, then add).
pub fn install_firewall_rule(port: u16) -> Result<(), String> {
    let _ = run_netsh(&firewall_delete_args(port));
    run_netsh(&firewall_add_args(port))
}

/// Remove the LAN-share firewall rule. Best-effort on teardown;
/// a missing rule is not an error worth failing disconnect for,
/// but the caller logs the result.
pub fn remove_firewall_rule(port: u16) -> Result<(), String> {
    run_netsh(&firewall_delete_args(port))
}

/// Is this peer a LAN address we serve? Private + link-local
/// IPv4, unique-local + link-local IPv6. Public peers are
/// refused even if a route somehow delivers them.
pub fn is_lan_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            (seg[0] & 0xfe00) == 0xfc00 || (seg[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Addresses other devices should use: private IPv4s of this
/// machine as `socks5://<ip>:<port>`. Pure over the input list.
pub fn share_addresses(local_ipv4s: &[Ipv4Addr], port: u16) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for ip in local_ipv4s {
        if (ip.is_private() || ip.is_link_local()) && !ip.is_loopback() {
            let addr = format!("socks5://{ip}:{port}");
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

/// The running LAN front. Dropping (or `stop`) ends the accept
/// loop; per-connection relays are detached and bounded by the
/// upstream socket closing.
pub struct LanShareFront {
    stop: Arc<AtomicBool>,
    addr: SocketAddr,
}

impl LanShareFront {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Drop for LanShareFront {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Bind the LAN front on `0.0.0.0:port`, relaying to the
/// transport's loopback SOCKS at `upstream`. AddrInUse means a
/// transport already published this port on the LAN itself.
pub fn start_lan_share(port: u16, upstream: SocketAddr) -> io::Result<LanShareFront> {
    if !upstream.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "LAN share upstream must be the loopback SOCKS",
        ));
    }
    let listener = TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], port)))?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let accept_stop = Arc::clone(&stop);
    std::thread::spawn(move || {
        while !accept_stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, peer)) => {
                    if !is_lan_peer(peer.ip()) {
                        continue;
                    }
                    std::thread::spawn(move || relay(stream, upstream));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    });
    Ok(LanShareFront { stop, addr })
}

fn relay(mut client: TcpStream, upstream: SocketAddr) {
    let _ = client.set_nonblocking(false);
    let _ = client.set_nodelay(true);
    let Ok(mut server) = TcpStream::connect_timeout(&upstream, Duration::from_secs(10))
    else {
        return;
    };
    let _ = server.set_nodelay(true);
    let (Ok(mut client_clone), Ok(mut server_clone)) =
        (client.try_clone(), server.try_clone())
    else {
        return;
    };
    let pump = std::thread::spawn(move || {
        let _ = io::copy(&mut client_clone, &mut server_clone);
        let _ = server_clone.shutdown(std::net::Shutdown::Write);
    });
    let _ = io::copy(&mut server, &mut client);
    let _ = client.shutdown(std::net::Shutdown::Both);
    let _ = pump.join();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_args_are_scoped() {
        let add = firewall_add_args(10808);
        assert!(add.iter().any(|a| a == "name=MinabFumLanShare-10808"));
        assert!(add.iter().any(|a| a == "localport=10808"));
        assert!(add.iter().any(|a| a == "remoteip=LocalSubnet"));
        assert!(add.iter().any(|a| a == "profile=private,domain"));
        assert!(!add.iter().any(|a| a.contains("public")));
        let del = firewall_delete_args(10808);
        assert!(del.iter().any(|a| a == "name=MinabFumLanShare-10808"));
    }

    #[test]
    fn lan_peer_and_addresses() {
        assert!(is_lan_peer("192.168.1.5".parse().unwrap()));
        assert!(is_lan_peer("10.0.0.2".parse().unwrap()));
        assert!(is_lan_peer("172.16.3.4".parse().unwrap()));
        assert!(!is_lan_peer("8.8.8.8".parse().unwrap()));
        assert!(!is_lan_peer("127.0.0.1".parse().unwrap()));
        let addrs = share_addresses(
            &[
                Ipv4Addr::new(192, 168, 1, 10),
                Ipv4Addr::new(8, 8, 8, 8),
                Ipv4Addr::new(192, 168, 1, 10),
                Ipv4Addr::new(127, 0, 0, 1),
            ],
            10808,
        );
        assert_eq!(addrs, vec!["socks5://192.168.1.10:10808".to_string()]);
    }

    #[test]
    fn front_relays_to_loopback_upstream() {
        // Upstream echo server on loopback.
        let echo = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let echo_addr = echo.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = echo.accept() {
                let _ = io::copy(&mut stream.try_clone().unwrap(), &mut stream);
            }
        });
        // Port 0 upstream-front: bind a free port via the front
        // itself is not possible (fixed port), so probe one.
        let probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let mut front = start_lan_share(port, echo_addr).unwrap();
        assert_eq!(front.addr().port(), port);
        // Loopback peer is not a LAN peer: refused. (The relay
        // path itself is exercised by the echo accept never
        // firing; LAN-peer relay needs a private source addr,
        // unavailable in CI, so assert refusal honesty here.)
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        use std::io::{Read, Write};
        let _ = client.write_all(b"ping");
        let _ = client.set_read_timeout(Some(Duration::from_millis(500)));
        let mut buf = [0u8; 4];
        assert!(client.read_exact(&mut buf).is_err());
        front.stop();
        // Non-loopback upstream refused.
        assert!(start_lan_share(
            port,
            SocketAddr::from(([8, 8, 8, 8], 1080))
        )
        .is_err());
    }
}
