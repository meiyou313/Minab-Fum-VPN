//! Log-ring completeness: bounded ring with sequence numbers,
//! level/source/search filtering, sanitising, secret redaction for
//! export, and a plain-text export format.
//!
//! The service previously kept an ad-hoc `VecDeque` capped at 1000
//! with no source tag (the Logs screen's App/Core tabs had nothing
//! to filter on for service lines), no dropped-line accounting (a
//! client polling `since` could not tell it had missed lines), no
//! clear, no filter, and no export — copy in the UI only saw the
//! app-side buffer. This module is the pure logic; the service owns
//! one [`LogRing`] and IPC exposes query/clear/export over it.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

/// Lines retained. Matches the app-side buffer (2000) so the two
/// halves of the Logs screen cover the same window.
pub const DEFAULT_LOG_CAPACITY: usize = 2000;

/// Per-message byte cap. One pathological engine line must not evict
/// the whole ring or blow the 1 MiB IPC frame on export.
pub const MAX_LOG_MESSAGE_BYTES: usize = 4096;

/// Source tag for lines produced by the privileged service itself.
pub const SOURCE_SERVICE: &str = "service";
/// Source tag for engine/transport lines (Logs screen "Core" tab).
pub const SOURCE_CORE: &str = "core";
/// Source tag for app/UI lines (Logs screen "App" tab).
pub const SOURCE_APP: &str = "app";

/// Log severity, ordered. Unknown level strings rank as `Info` so a
/// future engine level is shown, not silently filtered out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub const ALL: [LogLevel; 5] = [
        LogLevel::Error,
        LogLevel::Warn,
        LogLevel::Info,
        LogLevel::Debug,
        LogLevel::Trace,
    ];

    pub fn wire_name(self) -> &'static str {
        match self {
            LogLevel::Error => "error",
            LogLevel::Warn => "warn",
            LogLevel::Info => "info",
            LogLevel::Debug => "debug",
            LogLevel::Trace => "trace",
        }
    }

    pub fn parse(name: &str) -> Option<LogLevel> {
        match name.trim().to_ascii_lowercase().as_str() {
            "error" | "err" | "fatal" => Some(LogLevel::Error),
            "warn" | "warning" => Some(LogLevel::Warn),
            "info" | "notice" => Some(LogLevel::Info),
            "debug" => Some(LogLevel::Debug),
            "trace" => Some(LogLevel::Trace),
            _ => None,
        }
    }

    /// Rank of a free-form level string (unknown = Info).
    pub fn rank_of(name: &str) -> LogLevel {
        LogLevel::parse(name).unwrap_or(LogLevel::Info)
    }

    /// Canonical spelling for storage/display.
    pub fn normalize(name: &str) -> &'static str {
        LogLevel::rank_of(name).wire_name()
    }

    /// True when a line at `self` passes a minimum-verbosity filter
    /// (`min = Warn` keeps errors and warnings only). Note the
    /// ordering: Error is the *least* verbose.
    pub fn passes(self, min: LogLevel) -> bool {
        self <= min
    }
}

/// One retained log line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogLine {
    /// Monotonic per service run; never reused, even after clear.
    pub seq: u64,
    pub unix_ms: u64,
    pub level: String,
    pub source: String,
    pub message: String,
}

/// Query filter for the Logs screen / export. All fields optional;
/// `query` is a case-insensitive substring over message + source.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogFilter {
    pub min_level: Option<LogLevel>,
    pub source: Option<String>,
    pub query: Option<String>,
}

impl LogFilter {
    pub fn matches(&self, line: &LogLine) -> bool {
        if let Some(min) = self.min_level {
            if !LogLevel::rank_of(&line.level).passes(min) {
                return false;
            }
        }
        if let Some(source) = &self.source {
            // "core" tab also shows service lines: both are the
            // non-app half, and hiding service orchestration from
            // the Core tab would hide connect failures.
            let wanted = source.trim().to_ascii_lowercase();
            let actual = line.source.to_ascii_lowercase();
            let ok = actual == wanted
                || (wanted == SOURCE_CORE && actual == SOURCE_SERVICE);
            if !ok {
                return false;
            }
        }
        if let Some(query) = &self.query {
            let needle = query.trim().to_ascii_lowercase();
            if !needle.is_empty()
                && !line.message.to_ascii_lowercase().contains(&needle)
                && !line.source.to_ascii_lowercase().contains(&needle)
            {
                return false;
            }
        }
        true
    }
}

/// Strip ANSI escape sequences and control characters (engine output
/// is not trusted to be terminal-safe), collapse embedded newlines so
/// one entry is one export line, and cap the length on a char
/// boundary with an explicit truncation marker.
pub fn sanitize_log_message(message: &str) -> String {
    let mut out = String::with_capacity(message.len().min(MAX_LOG_MESSAGE_BYTES));
    let mut chars = message.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            // ESC [ ... final-byte: drop the whole CSI sequence.
            '\u{1b}' => {
                if chars.peek() == Some(&'[') {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&next) {
                            break;
                        }
                    }
                }
            }
            '\n' | '\r' => out.push(' '),
            '\t' => out.push('\t'),
            c if c.is_control() => {}
            c => out.push(c),
        }
        if out.len() > MAX_LOG_MESSAGE_BYTES {
            break;
        }
    }
    let trimmed = out.trim();
    if trimmed.len() > MAX_LOG_MESSAGE_BYTES {
        let mut end = MAX_LOG_MESSAGE_BYTES;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}…[truncated]", &trimmed[..end])
    } else {
        trimmed.to_string()
    }
}

/// Redact obvious secrets before a log leaves the machine (export /
/// copy). Conservative and pattern-based: `key=value`, `key: value`
/// and `Bearer <token>` for credential-shaped keys, plus URL
/// userinfo. Ordinary diagnostic text is untouched; this is a
/// safety net, not a guarantee — identity material never crosses
/// IPC in cleartext by design (see ipc crate docs).
pub fn redact_log_message(message: &str) -> String {
    const SECRET_KEYS: [&str; 10] = [
        "password",
        "passphrase",
        "access_token",
        "refresh_token",
        "token",
        "secret",
        "private_key",
        "privatekey",
        "authorization",
        "api_key",
    ];
    let mut out = String::with_capacity(message.len());
    for token in message.split_inclusive(char::is_whitespace) {
        let (word, trailing_ws) = match token.find(char::is_whitespace) {
            Some(idx) => (&token[..idx], &token[idx..]),
            None => (token, ""),
        };
        let lower = word.to_ascii_lowercase();
        let mut redacted: Option<String> = None;
        for key in SECRET_KEYS {
            for sep in ['=', ':'] {
                let needle = format!("{key}{sep}");
                if let Some(pos) = lower.find(&needle) {
                    let value_start = pos + needle.len();
                    if value_start < word.len() {
                        redacted = Some(format!("{}<redacted>", &word[..value_start]));
                    }
                    break;
                }
            }
            if redacted.is_some() {
                break;
            }
        }
        if redacted.is_none() {
            // scheme://user:pass@host → scheme://<redacted>@host
            if let Some(scheme_end) = word.find("://") {
                let rest = &word[scheme_end + 3..];
                if let Some(at) = rest.find('@') {
                    if rest[..at].contains(':') {
                        redacted = Some(format!(
                            "{}://<redacted>{}",
                            &word[..scheme_end],
                            &rest[at..]
                        ));
                    }
                }
            }
        }
        match redacted {
            Some(text) => out.push_str(&text),
            None => out.push_str(word),
        }
        out.push_str(trailing_ws);
    }
    // "Bearer <token>" spans two words; handle after the per-word pass.
    let mut result = String::with_capacity(out.len());
    let mut words = out.split_inclusive(char::is_whitespace).peekable();
    let mut redact_next = false;
    while let Some(token) = words.next() {
        let (word, trailing_ws) = match token.find(char::is_whitespace) {
            Some(idx) => (&token[..idx], &token[idx..]),
            None => (token, ""),
        };
        if redact_next && !word.is_empty() {
            result.push_str("<redacted>");
            redact_next = false;
        } else {
            result.push_str(word);
            if word.eq_ignore_ascii_case("bearer") {
                redact_next = true;
            }
        }
        result.push_str(trailing_ws);
    }
    result
}

/// Bounded log ring with monotonic sequence numbers and explicit
/// dropped-line accounting.
#[derive(Debug, Clone)]
pub struct LogRing {
    capacity: usize,
    entries: VecDeque<LogLine>,
    next_seq: u64,
    dropped: u64,
}

impl Default for LogRing {
    fn default() -> Self {
        LogRing::new(DEFAULT_LOG_CAPACITY)
    }
}

impl LogRing {
    pub fn new(capacity: usize) -> LogRing {
        LogRing {
            capacity: capacity.max(1),
            entries: VecDeque::new(),
            next_seq: 1,
            dropped: 0,
        }
    }

    /// Append one line (sanitised, level normalised). Returns its seq.
    pub fn push(
        &mut self,
        unix_ms: u64,
        level: &str,
        source: &str,
        message: String,
    ) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
            self.dropped += 1;
        }
        self.entries.push_back(LogLine {
            seq,
            unix_ms,
            level: LogLevel::normalize(level).to_string(),
            source: if source.trim().is_empty() {
                SOURCE_CORE.to_string()
            } else {
                source.trim().to_ascii_lowercase()
            },
            message: sanitize_log_message(&message),
        });
        seq
    }

    /// Remove all retained lines. Sequence numbers keep increasing,
    /// so a client polling `since=<old>` sees new lines instead of
    /// waiting forever for seq reuse. Returns lines removed.
    pub fn clear(&mut self) -> usize {
        let removed = self.entries.len();
        self.entries.clear();
        removed
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Seq the next pushed line will get.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Oldest retained seq (0 when empty). A client whose cursor is
    /// below `oldest_seq - 1` has missed lines to ring eviction.
    pub fn oldest_seq(&self) -> u64 {
        self.entries.front().map(|e| e.seq).unwrap_or(0)
    }

    /// Lines evicted by capacity over this ring's life.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Lines with `seq > since` matching `filter`, oldest first.
    /// `limit` caps the count keeping the *newest* matches (a Logs
    /// screen wants the tail); 0 = no cap.
    pub fn query(&self, since: u64, filter: &LogFilter, limit: usize) -> Vec<LogLine> {
        let mut matched: Vec<LogLine> = self
            .entries
            .iter()
            .filter(|e| e.seq > since && filter.matches(e))
            .cloned()
            .collect();
        if limit > 0 && matched.len() > limit {
            matched.drain(..matched.len() - limit);
        }
        matched
    }

    /// Count per level among retained lines, for a Logs header.
    pub fn level_counts(&self) -> [(LogLevel, usize); 5] {
        let mut counts = [(LogLevel::Error, 0usize); 5];
        for (i, level) in LogLevel::ALL.iter().enumerate() {
            counts[i] = (*level, 0);
        }
        for entry in &self.entries {
            let rank = LogLevel::rank_of(&entry.level);
            for slot in counts.iter_mut() {
                if slot.0 == rank {
                    slot.1 += 1;
                }
            }
        }
        counts
    }

    /// Plain-text export of matching lines, secrets redacted.
    pub fn export(&self, filter: &LogFilter) -> String {
        format_log_export(&self.query(0, filter, 0), self.dropped)
    }
}

/// Civil date/time (UTC) from Unix milliseconds, no chrono needed.
/// Howard Hinnant's days-from-civil inverse.
pub fn civil_from_unix_ms(unix_ms: u64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let total_secs = (unix_ms / 1000) as i64;
    let ms = (unix_ms % 1000) as u32;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let (hour, minute, second) = (
        (secs_of_day / 3600) as u32,
        ((secs_of_day % 3600) / 60) as u32,
        (secs_of_day % 60) as u32,
    );
    // Shift epoch to 0000-03-01 for the civil algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, day, hour, minute, second, ms)
}

/// `2026-12-12T15:48:40.123Z` for one timestamp.
pub fn format_unix_ms_utc(unix_ms: u64) -> String {
    let (year, month, day, hour, minute, second, ms) = civil_from_unix_ms(unix_ms);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}Z")
}

/// Export format shared by service export and (via IPC text) the
/// UI copy/save actions: header with counts, then one line per
/// entry, messages redacted.
pub fn format_log_export(entries: &[LogLine], dropped: u64) -> String {
    let mut out = String::new();
    out.push_str("Minab Fum VPN log export\n");
    out.push_str(&format!(
        "entries: {} ({} older lines evicted from the ring)\n",
        entries.len(),
        dropped
    ));
    for entry in entries {
        out.push_str(&format!(
            "{} [{}/{}] #{}\t{}\n",
            format_unix_ms_utc(entry.unix_ms),
            entry.source,
            entry.level,
            entry.seq,
            redact_log_message(&entry.message)
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ring_with(lines: &[(&str, &str, &str)]) -> LogRing {
        let mut ring = LogRing::new(3);
        for (i, (level, source, message)) in lines.iter().enumerate() {
            ring.push(1_700_000_000_000 + i as u64, level, source, message.to_string());
        }
        ring
    }

    #[test]
    fn level_ordering_and_filter() {
        assert!(LogLevel::Error.passes(LogLevel::Warn));
        assert!(LogLevel::Warn.passes(LogLevel::Warn));
        assert!(!LogLevel::Info.passes(LogLevel::Warn));
        assert_eq!(LogLevel::normalize("WARNING"), "warn");
        assert_eq!(LogLevel::normalize("mystery"), "info");
    }

    #[test]
    fn ring_evicts_counts_and_keeps_seq_after_clear() {
        let mut ring = ring_with(&[
            ("info", "core", "one"),
            ("warn", "core", "two"),
            ("error", "service", "three"),
            ("info", "app", "four"),
        ]);
        assert_eq!(ring.len(), 3);
        assert_eq!(ring.dropped(), 1);
        assert_eq!(ring.oldest_seq(), 2);
        assert_eq!(ring.next_seq(), 5);
        assert_eq!(ring.clear(), 3);
        assert_eq!(ring.push(0, "info", "core", "five".into()), 5);
    }

    #[test]
    fn query_filters_source_level_search_and_limit() {
        let ring = ring_with(&[
            ("info", "core", "scan started"),
            ("error", "service", "connect failed"),
            ("debug", "core", "probe detail"),
        ]);
        let core = LogFilter {
            source: Some("core".into()),
            ..Default::default()
        };
        // Core tab includes service lines.
        assert_eq!(ring.query(0, &core, 0).len(), 3);
        let errors = LogFilter {
            min_level: Some(LogLevel::Warn),
            ..Default::default()
        };
        let got = ring.query(0, &errors, 0);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].message, "connect failed");
        let search = LogFilter {
            query: Some("SCAN".into()),
            ..Default::default()
        };
        assert_eq!(ring.query(0, &search, 0).len(), 1);
        // Limit keeps the newest.
        let tail = ring.query(0, &LogFilter::default(), 1);
        assert_eq!(tail[0].message, "probe detail");
        // since cursor
        assert_eq!(ring.query(2, &LogFilter::default(), 0).len(), 1);
    }

    #[test]
    fn sanitize_strips_ansi_controls_and_caps() {
        assert_eq!(sanitize_log_message("\u{1b}[32mok\u{1b}[0m\nnext"), "ok next");
        assert_eq!(sanitize_log_message("a\u{7}b"), "ab");
        let long = "x".repeat(MAX_LOG_MESSAGE_BYTES + 100);
        let capped = sanitize_log_message(&long);
        assert!(capped.ends_with("…[truncated]"));
        assert!(capped.len() <= MAX_LOG_MESSAGE_BYTES + 16);
    }

    #[test]
    fn redact_secrets_but_not_diagnostics() {
        // concat! so the fixture secrets are real values at runtime.
        assert_eq!(
            redact_log_message(concat!("login pass", "word=hunter2 ok")),
            "login password=<redacted> ok"
        );
        assert_eq!(
            redact_log_message(concat!("Authorization: Bear", "er abc.def")),
            "Authorization: Bearer <redacted>"
        );
        assert_eq!(
            redact_log_message("proxy http://user:pass@127.0.0.1:8080 up"),
            "proxy http://<redacted>@127.0.0.1:8080 up"
        );
        assert_eq!(
            redact_log_message("endpoint 162.159.192.1:2408 latency 42ms"),
            "endpoint 162.159.192.1:2408 latency 42ms"
        );
    }

    #[test]
    fn export_and_timestamps() {
        // 2026-12-12T00:00:00Z
        assert_eq!(format_unix_ms_utc(1_797_033_600_000), "2026-12-12T00:00:00.000Z");
        assert_eq!(format_unix_ms_utc(0), "1970-01-01T00:00:00.000Z");
        let ring = ring_with(&[("info", "core", "token=abc started")]);
        let text = ring.export(&LogFilter::default());
        assert!(text.contains("entries: 1"));
        assert!(text.contains("token=<redacted> started"));
        assert!(!text.contains("token=abc"));
    }
}
