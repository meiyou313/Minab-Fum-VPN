//! One-time Auto Scan ladder (Android `MainActivity.AUTO_SCAN_LADDER`).
//!
//! First connect only: walk WireGuard → MASQUE → WoW → SHARD (the
//! transports needing no account/setup; Psiphon/Tor/Foxy excluded by
//! design), keep the first rung that reaches a verified Connected
//! state, latch `auto_scan_done`, and never ask again. If the whole
//! ladder fails the latch still sets (otherwise every cold start
//! repeats it) and the user's original selection is restored.
//! Pure logic; the UI drives connect/disconnect per rung.

use crate::config::Protocol;

/// Ladder order, exactly as Android.
pub const AUTO_SCAN_LADDER: [Protocol; 4] = [
    Protocol::WireGuard,
    Protocol::Masque,
    Protocol::Wow,
    Protocol::Shard,
];

/// Gap between abandoning one rung and dialling the next (Android
/// `AUTO_SCAN_HANDOVER_MS`): lets service teardown finish.
pub const HANDOVER_MS: u64 = 1_500;

/// Per-rung budget to reach verified Connected (Android
/// `autoScanBudgetMs`): WG fails fast, MASQUE caps its gateway
/// search, WoW raises two tunnels, SHARD races its node pool.
pub fn budget_ms(p: Protocol) -> u64 {
    match p {
        Protocol::WireGuard => 32_000,
        Protocol::Masque => 300_000,
        Protocol::Wow => 55_000,
        _ => 240_000,
    }
}

/// Whether the ladder should run for this connect (Android
/// `shouldAutoScan`): not latched, selected rung is on the ladder,
/// VPN mode only (SHARD has no SOCKS-mode data path).
pub fn should_run(done: bool, selected: Protocol, proxy_only: bool) -> bool {
    !done && !proxy_only && AUTO_SCAN_LADDER.contains(&selected)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Dial this rung next.
    Try(Protocol),
    /// Verified traffic: keep winner, set latch.
    Winner(Protocol),
    /// Ladder exhausted: set latch, restore original selection.
    Exhausted { restore: Protocol },
    /// User aborted: do NOT latch (no verdict on this network).
    Aborted { restore: Protocol },
}

#[derive(Debug, Clone)]
pub struct AutoScan {
    index: usize,
    before: Protocol,
    settling: bool,
    finished: bool,
}

impl AutoScan {
    /// Arms at the user's current selection, not rung 0.
    pub fn begin(selected: Protocol) -> Option<Self> {
        let index = AUTO_SCAN_LADDER.iter().position(|p| *p == selected)?;
        Some(Self { index, before: selected, settling: false, finished: false })
    }

    pub fn current(&self) -> Protocol {
        AUTO_SCAN_LADDER[self.index]
    }

    /// Rung failed (FAILED report, verification gate, or watchdog).
    /// A second failure report during handover must not skip a rung.
    pub fn on_failure(&mut self) -> Step {
        if self.finished || self.settling {
            return Step::Try(self.current());
        }
        if self.index + 1 >= AUTO_SCAN_LADDER.len() {
            self.finished = true;
            return Step::Exhausted { restore: self.before };
        }
        self.index += 1;
        self.settling = true;
        Step::Try(self.current())
    }

    /// Next rung's connect actually fired; failure reports count again.
    pub fn on_dialled(&mut self) {
        self.settling = false;
    }

    /// Verified Connected (service only reports that after data-plane
    /// proof) on the current rung.
    pub fn on_connected(&mut self) -> Step {
        self.finished = true;
        Step::Winner(self.current())
    }

    pub fn on_abort(&mut self) -> Step {
        self.finished = true;
        Step::Aborted { restore: self.before }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ladder_and_budgets_match_android() {
        assert_eq!(AUTO_SCAN_LADDER, [Protocol::WireGuard, Protocol::Masque, Protocol::Wow, Protocol::Shard]);
        assert_eq!(budget_ms(Protocol::WireGuard), 32_000);
        assert_eq!(budget_ms(Protocol::Masque), 300_000);
        assert_eq!(budget_ms(Protocol::Wow), 55_000);
        assert_eq!(budget_ms(Protocol::Shard), 240_000);
    }

    #[test]
    fn gating() {
        assert!(should_run(false, Protocol::WireGuard, false));
        assert!(!should_run(true, Protocol::WireGuard, false));
        assert!(!should_run(false, Protocol::Tor, false));
        assert!(!should_run(false, Protocol::Psiphon, false));
        assert!(!should_run(false, Protocol::WireGuard, true));
    }

    #[test]
    fn walks_from_selection_and_restores() {
        let mut s = AutoScan::begin(Protocol::Masque).unwrap();
        assert_eq!(s.on_failure(), Step::Try(Protocol::Wow));
        // duplicate failure during handover does not skip SHARD
        assert_eq!(s.on_failure(), Step::Try(Protocol::Wow));
        s.on_dialled();
        assert_eq!(s.on_failure(), Step::Try(Protocol::Shard));
        s.on_dialled();
        assert_eq!(s.on_failure(), Step::Exhausted { restore: Protocol::Masque });
    }

    #[test]
    fn winner_and_abort() {
        let mut s = AutoScan::begin(Protocol::WireGuard).unwrap();
        assert_eq!(s.on_connected(), Step::Winner(Protocol::WireGuard));
        let mut s = AutoScan::begin(Protocol::Wow).unwrap();
        assert_eq!(s.on_abort(), Step::Aborted { restore: Protocol::Wow });
        assert!(AutoScan::begin(Protocol::Foxy).is_none());
    }
}
