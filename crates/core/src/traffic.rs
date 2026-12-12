//! Traffic completeness: engine stats-line parsing, a bounded
//! rate history for the Traffic monitor graph, peak/average
//! summaries, and the this-month accumulator.
//!
//! Gaps this closes: in SOCKS mode the WARP sidecar's counters were
//! reported as a permanent 0 ("until the stats channel lands") even
//! though the engine logs `[=] up … down … uptime …` every
//! `AETHER_STATS_SECS` (vendored `third_party/aether/src/stats.rs`);
//! the Traffic screen had live/session/month numbers but no history
//! or peaks behind them; and the month total lived only in UI
//! settings, reset by whichever screen rendered first, with no
//! delta accounting across sessions. Pure logic here; the service
//! feeds it bridge/transport counters and IPC exposes the history.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::logs::civil_from_unix_ms;

/// Samples retained for the history graph. At the UI's ~2 s status
/// poll that is ~24 minutes; older samples evict silently (the
/// summary peaks are kept separately and do not evict).
pub const DEFAULT_HISTORY_CAPACITY: usize = 720;

/// Minimum spacing between history samples; faster polls update the
/// newest sample in place instead of flooding the ring.
pub const MIN_SAMPLE_INTERVAL_MS: u64 = 500;

/// Byte counters parsed from one engine stats line. The engine
/// formats with one decimal (`1.0 KiB`), so values are approximate
/// above 1 KiB — real traffic, honestly rounded by the source, and
/// still the only counters available in SOCKS mode. VPN mode uses
/// exact TUN-bridge counters instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineStats {
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub uptime_secs: u64,
}

/// Parse a human byte count as the engine prints it
/// (`512 B`, `1.0 KiB`, `2.5 MiB`, `5.0 GiB`, `1.0 TiB`).
pub fn parse_human_bytes(value: &str, unit: &str) -> Option<u64> {
    let number: f64 = value.parse().ok()?;
    if !number.is_finite() || number < 0.0 {
        return None;
    }
    let multiplier: f64 = match unit {
        "B" => 1.0,
        "KiB" | "KB" => 1024.0,
        "MiB" | "MB" => 1024.0 * 1024.0,
        "GiB" | "GB" => 1024.0 * 1024.0 * 1024.0,
        "TiB" | "TB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((number * multiplier).round() as u64)
}

/// Parse `[=] up 1.0 KiB down 2.5 MiB uptime 01:02:03` (optionally
/// `1d 01:02:03`), anywhere in the line — env_logger prefixes a
/// timestamp. Returns `None` for non-stats lines.
pub fn parse_engine_stats_line(line: &str) -> Option<EngineStats> {
    let start = line.find("[=] up ")?;
    let rest = &line[start + "[=] up ".len()..];
    let mut parts = rest.split_whitespace();
    let up_bytes = parse_human_bytes(parts.next()?, parts.next()?)?;
    if parts.next()? != "down" {
        return None;
    }
    let down_bytes = parse_human_bytes(parts.next()?, parts.next()?)?;
    if parts.next()? != "uptime" {
        return None;
    }
    // Remaining tokens: ["01:02:03"] or ["1d", "01:02:03"].
    let tail: Vec<&str> = parts.collect();
    let uptime_secs = parse_engine_uptime(&tail)?;
    Some(EngineStats {
        up_bytes,
        down_bytes,
        uptime_secs,
    })
}

fn parse_engine_uptime(tokens: &[&str]) -> Option<u64> {
    let (days, clock) = match tokens {
        [clock] => (0u64, *clock),
        [days, clock] => (days.strip_suffix('d')?.parse::<u64>().ok()?, *clock),
        _ => return None,
    };
    let mut fields = clock.split(':');
    let hours: u64 = fields.next()?.parse().ok()?;
    let minutes: u64 = fields.next()?.parse().ok()?;
    let seconds: u64 = fields.next()?.parse().ok()?;
    if fields.next().is_some() || minutes >= 60 || seconds >= 60 {
        return None;
    }
    Some(days * 86_400 + hours * 3600 + minutes * 60 + seconds)
}

/// One traffic sample for the monitor graph / IPC history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TrafficSample {
    pub unix_ms: u64,
    pub down_bps: u64,
    pub up_bps: u64,
    pub session_down_bytes: u64,
    pub session_up_bytes: u64,
}

impl Default for TrafficSample {
    fn default() -> Self {
        TrafficSample {
            unix_ms: 0,
            down_bps: 0,
            up_bps: 0,
            session_down_bytes: 0,
            session_up_bytes: 0,
        }
    }
}

/// Bounded sample history plus non-evicting peaks.
#[derive(Debug, Clone)]
pub struct TrafficHistory {
    capacity: usize,
    samples: VecDeque<TrafficSample>,
    peak_down_bps: u64,
    peak_up_bps: u64,
}

impl Default for TrafficHistory {
    fn default() -> Self {
        TrafficHistory::new(DEFAULT_HISTORY_CAPACITY)
    }
}

impl TrafficHistory {
    pub fn new(capacity: usize) -> TrafficHistory {
        TrafficHistory {
            capacity: capacity.max(1),
            samples: VecDeque::new(),
            peak_down_bps: 0,
            peak_up_bps: 0,
        }
    }

    /// Record one sample. Polls faster than
    /// [`MIN_SAMPLE_INTERVAL_MS`] replace the newest sample (rates
    /// still update peaks) so history span depends on time, not on
    /// how many clients poll status.
    pub fn push(&mut self, sample: TrafficSample) {
        self.peak_down_bps = self.peak_down_bps.max(sample.down_bps);
        self.peak_up_bps = self.peak_up_bps.max(sample.up_bps);
        if let Some(last) = self.samples.back_mut() {
            if sample.unix_ms.saturating_sub(last.unix_ms) < MIN_SAMPLE_INTERVAL_MS {
                *last = sample;
                return;
            }
        }
        if self.samples.len() >= self.capacity {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    /// New session: history and peaks reset (they describe *this*
    /// session on the Traffic screen).
    pub fn reset(&mut self) {
        self.samples.clear();
        self.peak_down_bps = 0;
        self.peak_up_bps = 0;
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    pub fn peak_down_bps(&self) -> u64 {
        self.peak_down_bps
    }

    pub fn peak_up_bps(&self) -> u64 {
        self.peak_up_bps
    }

    /// Newest `limit` samples, oldest first (0 = all retained).
    pub fn samples(&self, limit: usize) -> Vec<TrafficSample> {
        let skip = if limit > 0 && self.samples.len() > limit {
            self.samples.len() - limit
        } else {
            0
        };
        self.samples.iter().skip(skip).copied().collect()
    }

    /// Mean rate over retained samples (0 when empty).
    pub fn average_bps(&self) -> (u64, u64) {
        if self.samples.is_empty() {
            return (0, 0);
        }
        let n = self.samples.len() as u128;
        let down: u128 = self.samples.iter().map(|s| s.down_bps as u128).sum();
        let up: u128 = self.samples.iter().map(|s| s.up_bps as u128).sum();
        ((down / n) as u64, (up / n) as u64)
    }
}

/// `YYYY-MM` (UTC) bucket key for a timestamp — same key the UI
/// settings used (`toISOString().slice(0, 7)`).
pub fn month_key(unix_ms: u64) -> String {
    let (year, month, ..) = civil_from_unix_ms(unix_ms);
    format!("{year:04}-{month:02}")
}

/// This-month byte accumulator fed with absolute session counters.
///
/// Delta rules: the first observation only primes the baseline (a
/// service restart mid-session must not re-count the whole session);
/// a counter going backwards is a new session, so its current value
/// is the delta; a month rollover zeroes the total and attributes
/// the crossing delta to the new month. State is serialisable so
/// the service can persist it beside its other intent files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MonthAccumulator {
    pub month_key: String,
    pub bytes: u64,
    last_down: u64,
    last_up: u64,
    primed: bool,
}

impl MonthAccumulator {
    pub fn new() -> MonthAccumulator {
        MonthAccumulator::default()
    }

    /// Observe absolute session counters; returns the month total.
    pub fn observe(&mut self, unix_ms: u64, session_down: u64, session_up: u64) -> u64 {
        let key = month_key(unix_ms);
        if self.month_key != key {
            self.month_key = key;
            self.bytes = 0;
        }
        if !self.primed {
            self.primed = true;
            self.last_down = session_down;
            self.last_up = session_up;
            return self.bytes;
        }
        let delta = |current: u64, last: u64| {
            if current >= last {
                current - last
            } else {
                current
            }
        };
        self.bytes = self
            .bytes
            .saturating_add(delta(session_down, self.last_down))
            .saturating_add(delta(session_up, self.last_up));
        self.last_down = session_down;
        self.last_up = session_up;
        self.bytes
    }

    /// Total for `unix_ms`'s month without observing (0 after a
    /// rollover that no sample has crossed yet).
    pub fn total_at(&self, unix_ms: u64) -> u64 {
        if self.month_key == month_key(unix_ms) {
            self.bytes
        } else {
            0
        }
    }
}

/// UI-parity byte formatting (`fmtBytes` in the Traffic screen):
/// binary units, one decimal below 100.
pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Bits-per-second formatting for live speed / peaks.
pub fn format_bps(bps: u64) -> String {
    if bps < 1000 {
        return format!("{bps} bps");
    }
    const UNITS: [&str; 4] = ["Kbps", "Mbps", "Gbps", "Tbps"];
    let mut value = bps as f64 / 1000.0;
    let mut unit = 0;
    while value >= 1000.0 && unit + 1 < UNITS.len() {
        value /= 1000.0;
        unit += 1;
    }
    if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-12T00:00:00Z and 2027-01-01T00:00:00Z in ms.
    const DEC_12: u64 = 1_797_033_600_000;
    const JAN_1: u64 = 1_798_761_600_000;

    #[test]
    fn parses_engine_stats_lines() {
        let stats =
            parse_engine_stats_line("[=] up 512 B down 1.0 KiB uptime 00:01:30").unwrap();
        assert_eq!(stats.up_bytes, 512);
        assert_eq!(stats.down_bytes, 1024);
        assert_eq!(stats.uptime_secs, 90);
        // env_logger timestamp prefix + day field + MiB/GiB.
        let stats = parse_engine_stats_line(
            "2026-12-12T15:48:40.123Z INFO aether::stats [=] up 2.5 MiB down 5.0 GiB uptime 1d 02:00:00",
        )
        .unwrap();
        assert_eq!(stats.up_bytes, 2_621_440);
        assert_eq!(stats.down_bytes, 5_368_709_120);
        assert_eq!(stats.uptime_secs, 86_400 + 7200);
        assert!(parse_engine_stats_line("[+] socks5 server listening").is_none());
        assert!(parse_engine_stats_line("[=] up lots down some uptime soon").is_none());
    }

    #[test]
    fn history_coalesces_evicts_and_keeps_peaks() {
        let mut history = TrafficHistory::new(3);
        let sample = |unix_ms, down_bps| TrafficSample {
            unix_ms,
            down_bps,
            up_bps: down_bps / 2,
            session_down_bytes: 0,
            session_up_bytes: 0,
        };
        history.push(sample(0, 100));
        history.push(sample(100, 900)); // coalesced into first slot
        assert_eq!(history.len(), 1);
        assert_eq!(history.samples(0)[0].down_bps, 900);
        history.push(sample(1_000, 200));
        history.push(sample(2_000, 300));
        history.push(sample(3_000, 400)); // evicts oldest
        assert_eq!(history.len(), 3);
        assert_eq!(history.samples(0)[0].unix_ms, 1_000);
        assert_eq!(history.peak_down_bps(), 900);
        assert_eq!(history.samples(2).len(), 2);
        assert_eq!(history.average_bps().0, 300);
        history.reset();
        assert!(history.is_empty());
        assert_eq!(history.peak_down_bps(), 0);
    }

    #[test]
    fn month_accumulator_deltas_resets_and_rollover() {
        let mut month = MonthAccumulator::new();
        // First observation primes only — no double-count on restart.
        assert_eq!(month.observe(DEC_12, 1_000, 500), 0);
        assert_eq!(month.observe(DEC_12 + 60_000, 3_000, 1_500), 3_000);
        // New session (counters reset): current values are the delta.
        assert_eq!(month.observe(DEC_12 + 120_000, 100, 50), 3_150);
        assert_eq!(month.month_key, "2026-12");
        // Rollover: total zeroes, crossing delta lands in January.
        assert_eq!(month.total_at(JAN_1), 0);
        assert_eq!(month.observe(JAN_1, 200, 50), 100);
        assert_eq!(month.month_key, "2027-01");
        // Serialisable for service persistence.
        let json = serde_json::to_string(&month).unwrap();
        let back: MonthAccumulator = serde_json::from_str(&json).unwrap();
        assert_eq!(back, month);
    }

    #[test]
    fn formatting_matches_ui() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(format_bps(0), "0 bps");
        assert_eq!(format_bps(1_500_000), "1.5 Mbps");
        assert_eq!(month_key(DEC_12), "2026-12");
    }
}
