//! SHARD subscription / SmartSplit profile fetch policy + measurement
//! logic (Android `ShardSubscription.kt`, `SmartSplitSub.kt`,
//! `SmartSplit.kt`, `ShardRealDelayTester.kt`). Pure logic; the
//! service performs HTTPS via the OS curl and caches bodies.

use serde_json::Value;

/// Upstream subscription (Android `SUBSCRIPTION_URL`). Fetching is
/// user-triggered by connecting with SHARD; no seed is bundled
/// (node-ownership decision still open — docs/final-audit.md).
pub const SUBSCRIPTION_URL: &str =
    "https://raw.githubusercontent.com/patterniha/Free-Configs/main/configs.txt";
pub const SMART_SPLIT_URL: &str =
    "https://raw.githubusercontent.com/mbm110/MSN-GUARD/master/remote/smart-split.json";
pub const MIN_INTERVAL_MS: u64 = 6 * 60 * 60 * 1000;
pub const CONNECT_TIMEOUT_MS: u64 = 12_000;
pub const READ_TIMEOUT_MS: u64 = 20_000;

/// Refresh due? (Android `refreshIfDue`: force, never checked, or
/// older than the 6 h floor.)
pub fn refresh_due(last_check_ms: u64, now_ms: u64, force: bool) -> bool {
    force || last_check_ms == 0 || now_ms.saturating_sub(last_check_ms) >= MIN_INTERVAL_MS
}

#[derive(Debug, Clone, PartialEq)]
pub struct FragmentProfile {
    pub key: String,
    pub name: String,
    pub masks: Value,
    pub probe_budget_ms: u64,
    pub ordinal: usize,
    pub total: usize,
}

impl FragmentProfile {
    pub fn attempt_label(&self) -> String {
        format!("attempt {} of {}", self.ordinal + 1, self.total)
    }
}

/// Probe budget from mask stalls (Android `SmartSplit.budgetFor`):
/// sum delays > 1, +8 s, floor 12 s, cap 45 s.
pub fn budget_for(masks: &Value) -> u64 {
    let mut stall: u64 = 0;
    if let Some(arr) = masks.as_array() {
        for m in arr {
            if let Some(delays) = m
                .get("settings")
                .and_then(|s| s.get("delays"))
                .and_then(|d| d.as_array())
            {
                for d in delays {
                    let v = d.as_u64().or_else(|| d.as_str().and_then(|s| s.parse().ok()));
                    if let Some(v) = v {
                        if v > 1 {
                            stall += v;
                        }
                    }
                }
            }
        }
    }
    (stall + 8_000).max(12_000).min(45_000)
}

/// Parse smart-split mirror body (Android `SmartSplitSub.parse`).
pub fn parse_profiles(body: &str) -> Option<Vec<FragmentProfile>> {
    let root: Value = serde_json::from_str(body).ok()?;
    let array = root.get("profiles")?.as_array()?;
    let mut out = Vec::new();
    for (i, entry) in array.iter().enumerate() {
        let masks = match entry.get("masks") {
            Some(m) if m.as_array().map(|a| !a.is_empty()).unwrap_or(false) => m.clone(),
            _ => continue,
        };
        out.push(FragmentProfile {
            key: i.to_string(),
            name: entry.get("name").and_then(|n| n.as_str()).unwrap_or("").into(),
            probe_budget_ms: budget_for(&masks),
            masks,
            ordinal: i,
            total: array.len(),
        });
    }
    if out.is_empty() { None } else { Some(out) }
}

/// SmartSplit measurement hosts (SNI-blocked, three operators).
pub const PROBE_HOSTS: [&str; 3] = ["www.instagram.com", "www.youtube.com", "twitter.com"];

/// A probe counts when TLS completed past DPI: HTTP 200 or 301.
pub fn probe_counts(status: Option<u16>) -> bool {
    matches!(status, Some(200) | Some(301))
}

/// Measurement verdict: first profile with any counting probe wins;
/// none counting = measured unavailable ("none" latch), distinct
/// from not-measured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Measurement {
    Profile(String),
    Unavailable,
}

pub fn decide_measurement(results: &[(String, Vec<Option<u16>>)]) -> Measurement {
    for (key, statuses) in results {
        if statuses.iter().any(|s| probe_counts(*s)) {
            return Measurement::Profile(key.clone());
        }
    }
    Measurement::Unavailable
}

/// Real-delay tester constants (Android `ShardRealDelayTester`).
pub const DELAY_TEST_URL: &str = "https://www.gstatic.com/generate_204";
pub const DELAY_TEST_URL2: &str = "https://www.google.com/generate_204";
pub const UNTESTED: i64 = -1;
pub const TCP_TIMEOUT_MS: u64 = 1_000;
pub const CONCURRENCY: usize = 16;
pub const BATCH_BASE_PORT: u16 = 21_400;
pub const PROBE_TIMEOUT_MS: u64 = 5_000;

/// Batch plan: chunks of CONCURRENCY, inbound ports from base.
pub fn delay_batches(count: usize) -> Vec<Vec<(usize, u16)>> {
    (0..count)
        .collect::<Vec<_>>()
        .chunks(CONCURRENCY)
        .map(|c| c.iter().enumerate().map(|(j, i)| (*i, BATCH_BASE_PORT + j as u16)).collect())
        .collect()
}

/// Sort measured results: fastest first, untested/dead last.
pub fn sort_delays(mut results: Vec<(String, i64)>) -> Vec<(String, i64)> {
    results.sort_by_key(|(_, d)| if *d < 0 { i64::MAX } else { *d });
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_policy() {
        assert!(refresh_due(0, 100, false));
        assert!(!refresh_due(100, 100 + MIN_INTERVAL_MS - 1, false));
        assert!(refresh_due(100, 100 + MIN_INTERVAL_MS, false));
        assert!(refresh_due(100, 101, true));
    }

    #[test]
    fn profiles_and_budget() {
        let body = r#"{"profiles":[
          {"name":"a","masks":[{"settings":{"delays":[1,2000,3000]}}]},
          {"name":"b","masks":[]},
          {"name":"c","masks":[{"settings":{"delays":[60000]}}]}]}"#;
        let p = parse_profiles(body).unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].probe_budget_ms, 13_000);
        assert_eq!(p[0].attempt_label(), "attempt 1 of 3");
        assert_eq!(p[1].probe_budget_ms, 45_000);
        assert!(parse_profiles("{}").is_none());
        assert!(parse_profiles("nope").is_none());
    }

    #[test]
    fn measurement_decision() {
        assert_eq!(
            decide_measurement(&[("0".into(), vec![None, Some(403)]), ("1".into(), vec![Some(301)])]),
            Measurement::Profile("1".into())
        );
        assert_eq!(
            decide_measurement(&[("0".into(), vec![None])]),
            Measurement::Unavailable
        );
    }

    #[test]
    fn delay_plan_and_sort() {
        let b = delay_batches(20);
        assert_eq!(b.len(), 2);
        assert_eq!(b[1][0], (16, BATCH_BASE_PORT));
        let s = sort_delays(vec![("a".into(), -1), ("b".into(), 50), ("c".into(), 10)]);
        assert_eq!(s[0].0, "c");
        assert_eq!(s[2].0, "a");
    }
}
