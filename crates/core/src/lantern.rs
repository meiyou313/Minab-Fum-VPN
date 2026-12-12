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

impl LanternSettings {
    pub fn validate(&self) -> Result<(), String> {
        let c = self.exit_country.trim();
        if c != "auto"
            && !(c.len() == 2 && c.chars().all(|ch| ch.is_ascii_alphabetic()))
        {
            return Err(format!("invalid exit country: {c}"));
        }
        Ok(())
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
        let c = self.exit_country.trim();
        if c != "auto" && !c.is_empty() {
            // Simulates country for config fetch (upstream example
            // is lowercase, e.g. RADIANCE_COUNTRY=cn).
            env.push(("RADIANCE_COUNTRY".to_string(), c.to_ascii_lowercase()));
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
}
