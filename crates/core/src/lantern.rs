//! Lantern settings model + radiance supervisor contract.
//!
//! Integration route (docs/dns-tunnels.md §Lantern), verified
//! 2026-12-12 against getlantern/radiance pinned at
//! `1f24956e1f70745b89de8330ddfae1f5b348b2b7` (main, 2026-12-11;
//! scripts/build_lantern.py): build `lanternd` (daemon) + `lantern`
//! (IPC CLI) from Go source, daemon with the `novpn` build tag so a
//! mixed HTTP/SOCKS inbound at `RADIANCE_SOCKS_ADDRESS` replaces its
//! TUN. The default build is TUN-only and
//! `RADIANCE_USE_SOCKS_PROXY` is not read by `common/env` at the pin
//! (README only) — the tag is the real switch; the env var is still
//! set for README-documented builds. The daemon does NOT
//! auto-connect: supervision is `lanternd run --data-path …
//! --log-path …`, then `lantern set --smart-routing …`, then
//! `lantern connect --name auto`, then the shared data-plane probe
//! on the SOCKS port. IPC is the fixed Windows named pipe
//! `\\.\pipe\Lantern\lantern`, so an official Lantern daemon would
//! collide (documented gate in docs/dns-tunnels.md).
//!
//! Code licence is GPL-3.0 (sidecar source must be published);
//! Lantern's service Terms grant personal, non-commercial use only
//! with no trademark rights, so bundling/network access is an
//! opt-in permission decision: default installers contain no
//! Lantern engine and the transport reports that honestly. No
//! Lantern account material is bundled; Pro sign-in is not wired
//! headless yet, so `use_pro_account` fails honestly instead of
//! silently connecting on the free tier.

use serde::{Deserialize, Serialize};

/// Loopback SOCKS port the Lantern sidecar is asked to listen on.
/// 1826: after DNS-tunnel 1824/1825.
pub const LANTERN_SOCKS_PORT: u16 = 1826;
/// Loopback HTTP proxy port (legacy headless client serves both;
/// the radiance mixed inbound serves HTTP+SOCKS on the SOCKS port).
pub const LANTERN_HTTP_PORT: u16 = 1827;
/// Staged radiance daemon binary name (engines/).
pub const LANTERND_EXE: &str = "lanternd.exe";
/// Staged radiance IPC CLI binary name (engines/).
pub const LANTERN_CLI_EXE: &str = "lantern.exe";
/// Legacy flashlight headless client binary name (engines/);
/// unverified against today's network, test candidate only.
pub const LANTERN_HEADLESS_EXE: &str = "lantern-headless.exe";
/// Fixed radiance IPC pipe. Not configurable at the pin, so an
/// official Lantern daemon owns the same pipe: the supervisor
/// preflights for it and refuses to start (its CLI would otherwise
/// talk to the official daemon) instead of colliding silently.
pub const LANTERN_IPC_PIPE: &str = r"\\.\pipe\Lantern\lantern";
/// Pinned radiance commit the supervisor contract was verified
/// against (scripts/build_lantern.py PINNED_COMMIT).
pub const RADIANCE_PINNED_COMMIT: &str =
    "1f24956e1f70745b89de8330ddfae1f5b348b2b7";

/// Inherited environment that must be stripped before spawning the
/// daemon, so a stray shell/CI setting cannot silently change its
/// behaviour: config fetch must stay on, no feature overrides, no
/// version spoofing, no peer inbound, no test mode, and never the
/// daemon's own supervised-child marker / stdout-log switch (the
/// daemon's babysitter sets those for its child itself).
pub const RADIANCE_ENV_REMOVE: &[&str] = &[
    "RADIANCE_DISABLE_FETCH_CONFIG",
    "RADIANCE_FEATURE_OVERRIDES",
    "RADIANCE_VERSION",
    "RADIANCE_PEER_EXTERNAL_PORT",
    "RADIANCE_TESTING",
    "RADIANCE_LOG_TO_STDOUT",
    "RADIANCE_PRINT_CURL",
    "_LANTERND_CHILD",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LanternSettings {
    /// Preferred exit country code ("auto" = Lantern chooses).
    /// At the pin this only sets `RADIANCE_COUNTRY` (the country the
    /// config fetch simulates); exit selection is `connect --name
    /// auto`, because server tags are not country codes. Honest
    /// limitation, documented in docs/dns-tunnels.md.
    pub exit_country: String,
    /// Use a signed-in Lantern Pro account. Headless sign-in is not
    /// wired yet: the transport refuses honestly rather than
    /// silently using the free tier. No credentials in settings.
    pub use_pro_account: bool,
    /// Smart routing (only blocked destinations via proxy) vs full
    /// tunnel; applied with `lantern set --smart-routing <bool>`
    /// before connecting.
    pub smart_routing: bool,
}

impl Default for LanternSettings {
    fn default() -> Self {
        LanternSettings {
            exit_country: "auto".to_string(),
            use_pro_account: false,
            smart_routing: true,
        }
    }
}

/// Which staged Lantern engine a start would use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanternEngine {
    /// radiance daemon + IPC CLI (the pinned, supervised route).
    Radiance,
    /// Legacy flashlight headless client (no IPC; stop is kill-only
    /// and must never run the radiance CLI disconnect, which would
    /// talk to whatever daemon owns the fixed pipe).
    LegacyHeadless,
}

impl LanternEngine {
    pub fn uses_ipc(self) -> bool {
        matches!(self, LanternEngine::Radiance)
    }
}

/// Presence of the staged engine binaries (engines/), probed by the
/// service and classified here so the gate logic stays testable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LanternEnginePresence {
    pub daemon: bool,
    pub cli: bool,
    pub headless: bool,
}

/// Why a Lantern start is refused before any process spawns. Every
/// variant is an honest NotImplemented in the transport: the opt-in
/// permission gate is never bypassed or faked around.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanternGate {
    /// Pro requested but headless sign-in is not wired; never fall
    /// back to the free tier silently.
    ProNotWired,
    /// No engine staged: default installers ship no Lantern at all.
    EngineNotInstalled,
    /// Half a radiance install (daemon without CLI or vice versa).
    /// Refused rather than silently downgrading to the legacy
    /// headless client, which would hide a broken opt-in staging.
    PartialRadianceInstall { daemon: bool, cli: bool },
}

impl LanternGate {
    pub fn message(self) -> String {
        match self {
            LanternGate::ProNotWired => "Lantern Pro sign-in is not wired \
                headless yet; disable the Pro account option to use the \
                free tier"
                .to_string(),
            LanternGate::EngineNotInstalled => "Lantern engine is not \
                installed: it is opt-in only, gated on the Lantern \
                network-access permission decision (docs/dns-tunnels.md)"
                .to_string(),
            LanternGate::PartialRadianceInstall { daemon, .. } => format!(
                "Lantern radiance install is incomplete ({} present, {} \
                 missing); re-stage the opt-in sidecars instead of \
                 falling back to the legacy client",
                if daemon { LANTERND_EXE } else { LANTERN_CLI_EXE },
                if daemon { LANTERN_CLI_EXE } else { LANTERND_EXE },
            ),
        }
    }
}

impl LanternEnginePresence {
    pub fn classify(self) -> Result<LanternEngine, LanternGate> {
        match (self.daemon, self.cli) {
            (true, true) => Ok(LanternEngine::Radiance),
            (false, false) if self.headless => Ok(LanternEngine::LegacyHeadless),
            (false, false) => Err(LanternGate::EngineNotInstalled),
            (daemon, cli) => Err(LanternGate::PartialRadianceInstall { daemon, cli }),
        }
    }
}

/// Short, safe summary of radiance CLI output for error messages:
/// control characters stripped, last three non-empty lines, capped.
/// CLI output is diagnostics only; it never carries credentials in
/// our invocation (no account material is passed on argv).
pub fn summarize_cli_output(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|ch| match ch {
            '\n' => '\n',
            '\t' | '\r' => ' ',
            ch if ch.is_control() => ' ',
            ch => ch,
        })
        .collect();
    let lines: Vec<&str> = cleaned
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let tail = lines[lines.len().saturating_sub(3)..].join(" | ");
    if tail.chars().count() > 300 {
        let capped: String = tail.chars().take(297).collect();
        format!("{capped}...")
    } else {
        tail
    }
}

impl LanternSettings {
    /// Normalised exit country: `None` = auto (empty or "auto" in
    /// any case), `Some("de")` = lowercase two-letter code. `Err`
    /// carries the offending value for the validation message.
    pub fn normalized_exit_country(&self) -> Result<Option<String>, String> {
        let c = self.exit_country.trim();
        if c.is_empty() || c.eq_ignore_ascii_case("auto") {
            Ok(None)
        } else if c.len() == 2 && c.chars().all(|ch| ch.is_ascii_alphabetic()) {
            Ok(Some(c.to_ascii_lowercase()))
        } else {
            Err(format!("invalid exit country: {c}"))
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        self.normalized_exit_country().map(|_| ())
    }

    /// Pre-spawn gate: Pro refusal first (never silently free-tier),
    /// then engine classification. The permission/opt-in gate lives
    /// in staging (no binaries in default installers), so a missing
    /// engine is reported, never worked around.
    pub fn start_gate(
        &self,
        presence: LanternEnginePresence,
    ) -> Result<LanternEngine, LanternGate> {
        if self.use_pro_account {
            return Err(LanternGate::ProNotWired);
        }
        presence.classify()
    }

    /// Legacy headless-client argv (documented flags:
    /// `start --http-proxy-addr --socks-proxy-addr`). Kept pure
    /// for unit tests; radiance route uses daemon+CLI instead.
    pub fn headless_argv(&self) -> Vec<String> {
        vec![
            "start".to_string(),
            "--socks-proxy-addr".to_string(),
            format!("127.0.0.1:{LANTERN_SOCKS_PORT}"),
            "--http-proxy-addr".to_string(),
            format!("127.0.0.1:{LANTERN_HTTP_PORT}"),
        ]
    }

    /// Radiance daemon argv: foreground run with isolated data/log
    /// dirs (never the official install's %ProgramData%\Lantern).
    pub fn daemon_argv(&self, data_path: &str, log_path: &str) -> Vec<String> {
        vec![
            "run".to_string(),
            "--data-path".to_string(),
            data_path.to_string(),
            "--log-path".to_string(),
            log_path.to_string(),
            "--log-level".to_string(),
            "info".to_string(),
            "--environment".to_string(),
            "prod".to_string(),
        ]
    }

    /// Radiance daemon environment for SOCKS-inbound (novpn) mode.
    /// Complete against `common/env` at the pin: SOCKS address,
    /// isolated data/log paths (env wins over argv upstream, so set
    /// both to the same dirs), log level, prod environment, and the
    /// simulated config-fetch country when one is chosen.
    /// Deliberately NOT set: DISABLE_FETCH_CONFIG (config must be
    /// fetched), FEATURE_OVERRIDES, VERSION — and those are stripped
    /// from the inherited env via [`RADIANCE_ENV_REMOVE`].
    pub fn radiance_env(
        &self,
        data_path: &str,
        log_path: &str,
    ) -> Vec<(String, String)> {
        let mut env = vec![
            // README-documented switch; harmless at the pin, where
            // the novpn build tag is what enables SOCKS inbound.
            ("RADIANCE_USE_SOCKS_PROXY".to_string(), "true".to_string()),
            (
                "RADIANCE_SOCKS_ADDRESS".to_string(),
                format!("127.0.0.1:{LANTERN_SOCKS_PORT}"),
            ),
            ("RADIANCE_DATA_PATH".to_string(), data_path.to_string()),
            ("RADIANCE_LOG_PATH".to_string(), log_path.to_string()),
            ("RADIANCE_LOG_LEVEL".to_string(), "info".to_string()),
            ("RADIANCE_ENV".to_string(), "prod".to_string()),
        ];
        // Invalid values are refused by validate() before start;
        // here they simply add no simulation rather than passing a
        // malformed country to the daemon.
        if let Ok(Some(country)) = self.normalized_exit_country() {
            // Simulates country for config fetch (upstream example
            // is lowercase, e.g. RADIANCE_COUNTRY=cn).
            env.push(("RADIANCE_COUNTRY".to_string(), country));
        }
        env
    }

    /// CLI argv applying smart-routing before connect
    /// (`lantern set --smart-routing true|false` at the pin).
    pub fn cli_set_argv(&self) -> Vec<String> {
        vec![
            "set".to_string(),
            "--smart-routing".to_string(),
            self.smart_routing.to_string(),
        ]
    }

    /// CLI argv connecting with auto server selection
    /// (`lantern connect --name auto` at the pin).
    pub fn cli_connect_argv(&self) -> Vec<String> {
        vec![
            "connect".to_string(),
            "--name".to_string(),
            "auto".to_string(),
        ]
    }

    /// CLI argv disconnecting (best-effort on stop).
    pub fn cli_disconnect_argv(&self) -> Vec<String> {
        vec!["disconnect".to_string()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_map(s: &LanternSettings) -> std::collections::HashMap<String, String> {
        s.radiance_env(r"C:\ProgramData\MinabFum\lantern", r"C:\ProgramData\MinabFum\lantern\logs")
            .into_iter()
            .collect()
    }

    #[test]
    fn lantern_settings_validate_and_argv() {
        let s = LanternSettings::default();
        assert!(s.validate().is_ok());
        let argv = s.headless_argv();
        assert!(argv.iter().any(|a| a == "127.0.0.1:1826"));
        assert_eq!(
            s.daemon_argv("D", "L"),
            vec!["run", "--data-path", "D", "--log-path", "L",
                 "--log-level", "info", "--environment", "prod"]
        );
        assert_eq!(s.cli_connect_argv(), vec!["connect", "--name", "auto"]);
        assert_eq!(
            s.cli_set_argv(),
            vec!["set", "--smart-routing", "true"]
        );
        let bad = LanternSettings {
            exit_country: "deutschland".into(),
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn radiance_env_is_complete_and_clean() {
        let env = env_map(&LanternSettings::default());
        assert_eq!(env["RADIANCE_SOCKS_ADDRESS"], "127.0.0.1:1826");
        assert_eq!(env["RADIANCE_USE_SOCKS_PROXY"], "true");
        assert_eq!(env["RADIANCE_DATA_PATH"], r"C:\ProgramData\MinabFum\lantern");
        assert_eq!(env["RADIANCE_LOG_PATH"], r"C:\ProgramData\MinabFum\lantern\logs");
        assert_eq!(env["RADIANCE_LOG_LEVEL"], "info");
        assert_eq!(env["RADIANCE_ENV"], "prod");
        // Auto country: no simulation; dangerous keys never set here
        // and always stripped from the inherited environment.
        assert!(!env.contains_key("RADIANCE_COUNTRY"));
        for key in RADIANCE_ENV_REMOVE {
            assert!(!env.contains_key(*key), "{key} must not be set");
        }
        assert!(RADIANCE_ENV_REMOVE.contains(&"RADIANCE_DISABLE_FETCH_CONFIG"));
        assert!(RADIANCE_ENV_REMOVE.contains(&"_LANTERND_CHILD"));

        let s = LanternSettings {
            exit_country: "DE".into(),
            smart_routing: false,
            ..Default::default()
        };
        assert_eq!(env_map(&s)["RADIANCE_COUNTRY"], "de");
        assert_eq!(s.cli_set_argv(), vec!["set", "--smart-routing", "false"]);
    }

    #[test]
    fn exit_country_normalisation() {
        for auto in ["auto", "AUTO", " Auto ", ""] {
            let s = LanternSettings {
                exit_country: auto.into(),
                ..Default::default()
            };
            assert_eq!(s.normalized_exit_country(), Ok(None), "{auto:?}");
            assert!(s.validate().is_ok());
            assert!(!env_map(&s).contains_key("RADIANCE_COUNTRY"));
        }
        let s = LanternSettings {
            exit_country: " dE ".into(),
            ..Default::default()
        };
        assert_eq!(s.normalized_exit_country(), Ok(Some("de".to_string())));
        assert_eq!(env_map(&s)["RADIANCE_COUNTRY"], "de");
        for bad in ["d", "deu", "d1", "d-"] {
            let s = LanternSettings {
                exit_country: bad.into(),
                ..Default::default()
            };
            assert!(s.validate().is_err(), "{bad}");
            // Malformed country never reaches the daemon env.
            assert!(!env_map(&s).contains_key("RADIANCE_COUNTRY"));
        }
    }

    #[test]
    fn start_gate_matrix() {
        let free = LanternSettings::default();
        let presence = |daemon, cli, headless| LanternEnginePresence {
            daemon,
            cli,
            headless,
        };
        assert_eq!(
            free.start_gate(presence(true, true, false)),
            Ok(LanternEngine::Radiance)
        );
        // Radiance wins over a also-staged legacy client.
        assert_eq!(
            free.start_gate(presence(true, true, true)),
            Ok(LanternEngine::Radiance)
        );
        assert_eq!(
            free.start_gate(presence(false, false, true)),
            Ok(LanternEngine::LegacyHeadless)
        );
        assert_eq!(
            free.start_gate(presence(false, false, false)),
            Err(LanternGate::EngineNotInstalled)
        );
        // Half a radiance install never downgrades to legacy.
        for p in [presence(true, false, true), presence(false, true, true)] {
            match free.start_gate(p) {
                Err(gate @ LanternGate::PartialRadianceInstall { .. }) => {
                    assert!(gate.message().contains("incomplete"), "{}", gate.message());
                }
                other => panic!("expected partial-install gate, got {other:?}"),
            }
        }
        // Pro is refused before engine classification, even with a
        // complete engine staged and even with none.
        let pro = LanternSettings {
            use_pro_account: true,
            ..Default::default()
        };
        assert_eq!(
            pro.start_gate(presence(true, true, false)),
            Err(LanternGate::ProNotWired)
        );
        assert_eq!(
            pro.start_gate(presence(false, false, false)),
            Err(LanternGate::ProNotWired)
        );
        assert!(LanternGate::EngineNotInstalled
            .message()
            .contains("opt-in only"));
        assert!(LanternEngine::Radiance.uses_ipc());
        assert!(!LanternEngine::LegacyHeadless.uses_ipc());
    }

    #[test]
    fn cli_output_summary_is_bounded_and_clean() {
        assert_eq!(summarize_cli_output(""), "");
        assert_eq!(summarize_cli_output("\n \n\t\n"), "");
        assert_eq!(
            summarize_cli_output("one\ntwo\nthree\nfour\n"),
            "two | three | four"
        );
        // ANSI/control bytes never reach an error message raw.
        let summary = summarize_cli_output("\u{1b}[31mfailed\u{7}\r\nretry\r\n");
        assert!(!summary.contains('\u{1b}'), "{summary:?}");
        assert!(summary.contains("failed"), "{summary:?}");
        let long = "x".repeat(1000);
        let summary = summarize_cli_output(&long);
        assert_eq!(summary.chars().count(), 300);
        assert!(summary.ends_with("..."));
    }
}
