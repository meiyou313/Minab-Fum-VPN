//! MTU auto-scan logic (Android `MtuAutoScan.kt` equivalent):
//! binary-search the largest payload that passes unfragmented.
//! Pure: the caller supplies the probe (ICMP DF ping on Windows).

use crate::config::{MAX_MTU, MIN_MTU};

/// Overhead subtracted from a passing IP packet size to get the
/// tunnel MTU Android applies per method (encapsulation headroom).
pub const TUNNEL_OVERHEAD: u16 = 80;

/// Largest MTU in `[MIN_MTU, MAX_MTU]` for which `probe(mtu)` passes,
/// assuming monotonicity (if a size passes, smaller sizes pass).
/// Returns `None` when even the minimum fails (path dead / ICMP
/// blocked) so the UI can say so instead of inventing a value.
pub fn scan_mtu<F: FnMut(u16) -> bool>(mut probe: F) -> Option<u16> {
    if !probe(MIN_MTU) {
        return None;
    }
    let (mut lo, mut hi) = (MIN_MTU, MAX_MTU);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if probe(mid) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Some(lo)
}

/// Recommended tunnel MTU from a measured path MTU.
pub fn recommended_tunnel_mtu(path_mtu: u16) -> u16 {
    path_mtu.saturating_sub(TUNNEL_OVERHEAD).max(MIN_MTU)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_exact_ceiling() {
        assert_eq!(scan_mtu(|m| m <= 1400), Some(1400));
        assert_eq!(scan_mtu(|_| true), Some(MAX_MTU));
        assert_eq!(scan_mtu(|_| false), None);
    }

    #[test]
    fn recommendation_subtracts_overhead() {
        assert_eq!(recommended_tunnel_mtu(1500), 1420);
        assert_eq!(recommended_tunnel_mtu(100), MIN_MTU);
    }
}
