//! Lantern settings model (README-only upstream; new development).
//!
//! Integration route (docs/dns-tunnels.md §Lantern): build the
//! current radiance daemon+CLI (getlantern/radiance, GPL-3.0, no
//! prebuilt releases) as a sidecar with
//! `RADIANCE_USE_SOCKS_PROXY=true` + `RADIANCE_SOCKS_ADDRESS`, so
//! it exposes loopback SOCKS5 instead of its own TUN. The legacy
//! flashlight-based lantern-headless-client has ready Windows
//! binaries but its compatibility with today's network is
//! unverified. Code licence is GPL-3.0 (sidecar source must be
//! published); Lantern's service Terms grant personal,
//! non-commercial use only with no trademark rights, so network
//! access from this client is a permission decision. Transport
//! stays gated; no Lantern account material is bundled.

use serde::{Deserialize, Serialize};

/// Loopback SOCKS port the Lantern sidecar is asked to listen on.
/// 1826: after DNS-tunnel 1824/1825.
pub const LANTERN_SOCKS_PORT: u16 = 1826;
/// Loopback HTTP proxy port (headless client serves both).
pub const LANTERN_HTTP_PORT: u16 = 1827;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LanternSettings {
    /// Preferred exit country code ("auto" = Lantern chooses).
    pub exit_country: String,
    /// Use a signed-in Lantern Pro account if one is stored by the
    /// sign-in flow; free tier otherwise. No credentials in settings.
    pub use_pro_account: bool,
    /// Data-cap / split behaviour mirror: route only blocked
    /// destinations (Lantern's own smart routing) vs everything.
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
    /// for unit tests; radiance route uses env vars instead.
    pub fn headless_argv(&self) -> Vec<String> {
        vec![
            "start".to_string(),
            "--socks-proxy-addr".to_string(),
            format!("127.0.0.1:{LANTERN_SOCKS_PORT}"),
            "--http-proxy-addr".to_string(),
            format!("127.0.0.1:{LANTERN_HTTP_PORT}"),
        ]
    }

    /// Radiance daemon environment for SOCKS-inbound mode.
    pub fn radiance_env(&self) -> Vec<(String, String)> {
        let mut env = vec![
            ("RADIANCE_USE_SOCKS_PROXY".to_string(), "true".to_string()),
            (
                "RADIANCE_SOCKS_ADDRESS".to_string(),
                format!("127.0.0.1:{LANTERN_SOCKS_PORT}"),
            ),
        ];
        let c = self.exit_country.trim();
        if c != "auto" && !c.is_empty() {
            // Simulates country for config fetch (upstream env);
            // exit selection itself is via server tag at connect.
            env.push(("RADIANCE_COUNTRY".to_string(), c.to_ascii_uppercase()));
        }
        env
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lantern_settings_validate_and_argv() {
        let s = LanternSettings::default();
        assert!(s.validate().is_ok());
        let argv = s.headless_argv();
        assert!(argv.iter().any(|a| a == "127.0.0.1:1826"));
        assert!(s.radiance_env().iter().any(|(k, _)| k == "RADIANCE_USE_SOCKS_PROXY"));
        let s = LanternSettings {
            exit_country: "de".into(),
            ..Default::default()
        };
        assert!(s.radiance_env().iter().any(|(_, v)| v == "DE"));
        let bad = LanternSettings {
            exit_country: "deutschland".into(),
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }
}
