//! Per-executable split tunneling: mode, app set, routing decision.
//!
//! Android splits per *app*; Windows has no per-app routing table, so
//! the decision logic here is enforced by WFP app-id filters (see
//! `docs/service-design.md`):
//!
//! - [`SplitMode::All`]: everything through the tunnel (default).
//! - [`SplitMode::Exclude`]: listed executables bypass the tunnel.
//!   Enforced by permitting those app-ids on the physical interface
//!   while the kill switch / route plan captures the rest — "soft":
//!   a bypassed app that resolves DNS through the tunnel resolver can
//!   still leak queries unless DNS is pinned per-app, which WFP
//!   cannot do; documented honestly in the design doc.
//! - [`SplitMode::Include`]: only listed executables use the tunnel,
//!   everything else goes direct. This is the hard mode: routes alone
//!   cannot express it, so it needs block-on-physical filters for the
//!   included apps plus permit-on-TUN, and it interacts with the kill
//!   switch (include-mode "direct" traffic must not be blocked).
//!   [`app_filter_specs`] generates those specs; installation is the
//!   same not-yet-implemented WFP executor as the kill switch.
//!
//! Phase 7 status: the connect orchestration installs these specs
//! in the same WFP dynamic session as the kill switch
//! (`killswitch::generate_wfp_filters`). Honest limits, also in
//! docs/connect-orchestration.md: WFP filters without a callout
//! driver cannot *route* per app. Include mode blocks listed
//! apps off-TUN (they can only use the tunnel) but non-listed
//! apps still follow the device routes into the TUN unless the
//! kill-switch block-all is suppressed for them — and even then
//! the /1 capture routes send them into the TUN, so "direct" is
//! not achieved by filters alone. Exclude mode permits listed
//! apps past the kill-switch block-all, but the capture routes
//! still deliver their packets to the TUN. True per-app routing
//! needs an ALE redirect callout driver, which is out of scope;
//! nothing here claims otherwise.

use std::collections::BTreeSet;

use crate::killswitch::{FilterAction, FilterCondition, FilterSpec, WfpLayer};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SplitMode {
    #[default]
    All,
    Include,
    Exclude,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteDecision {
    Tunnel,
    Direct,
}

/// Normalise an executable path for set membership: trim, unify
/// separators to `\`, lowercase (Windows paths are case-insensitive).
/// Deliberately does not resolve `..`/symlinks — the UI supplies
/// absolute paths from a file picker, and the WFP app-id is derived
/// from the same path the executor is given.
pub fn normalize_exe_path(path: &str) -> String {
    path.trim().replace('/', "\\").to_ascii_lowercase()
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SplitTunnelConfig {
    pub mode: SplitMode,
    /// Normalised executable paths (see [`normalize_exe_path`]).
    pub apps: BTreeSet<String>,
}

impl SplitTunnelConfig {
    pub fn new(mode: SplitMode, apps: impl IntoIterator<Item = String>) -> Self {
        SplitTunnelConfig {
            mode,
            apps: apps
                .into_iter()
                .map(|app| normalize_exe_path(&app))
                .filter(|app| !app.is_empty())
                .collect(),
        }
    }

    pub fn contains(&self, exe_path: &str) -> bool {
        self.apps.contains(&normalize_exe_path(exe_path))
    }

    /// Where should traffic from `exe_path` go?
    pub fn decision(&self, exe_path: &str) -> RouteDecision {
        match self.mode {
            SplitMode::All => RouteDecision::Tunnel,
            SplitMode::Include => {
                if self.contains(exe_path) {
                    RouteDecision::Tunnel
                } else {
                    RouteDecision::Direct
                }
            }
            SplitMode::Exclude => {
                if self.contains(exe_path) {
                    RouteDecision::Direct
                } else {
                    RouteDecision::Tunnel
                }
            }
        }
    }
}


impl SplitTunnelConfig {
    /// Convert the IPC/core settings shape into the service
    /// decision config (normalising + de-duplicating paths).
    pub fn from_core(settings: &minab_fum_core::SplitTunnelSettings) -> SplitTunnelConfig {
        let mode = match settings.mode {
            minab_fum_core::SplitTunnelMode::All => SplitMode::All,
            minab_fum_core::SplitTunnelMode::Include => SplitMode::Include,
            minab_fum_core::SplitTunnelMode::Exclude => SplitMode::Exclude,
        };
        SplitTunnelConfig::new(mode, settings.apps.iter().cloned())
    }

    pub fn is_active(&self) -> bool {
        self.mode != SplitMode::All && !self.apps.is_empty()
    }
}

// Weights sit between the kill-switch LAN permit and loopback permit
// bands (see killswitch.rs): split-tunnel app rules must beat the
// kill-switch block-all, but the service/TUN permits stay on top.
pub const WEIGHT_SPLIT_APP: u64 = 0x2800;

/// WFP specs expressing the split decision for each listed app.
///
/// - Exclude mode: permit the app on any interface at a weight above
///   block-all, so it can use the physical network while everything
///   else is captured. (Route selection for the bypassed app still
///   needs the physical default route to win for its sockets — the
///   executor binds this with interface conditions; see design doc.)
/// - Include mode: block the app everywhere *except* the TUN. WFP has
///   no "except interface" condition in one filter, so this is a
///   permit-on-TUN (higher weight) plus block-anywhere (lower) pair
///   per app. Non-listed apps get no specs: they follow the normal
///   (direct) route plan, and the kill switch must be configured to
///   not block them — the service sequences that combination.
/// - All mode: no specs.
pub fn app_filter_specs(config: &SplitTunnelConfig, tun_luid: Option<u64>) -> Vec<FilterSpec> {
    let mut specs = Vec::new();
    let connect_layers = [WfpLayer::AleAuthConnectV4, WfpLayer::AleAuthConnectV6];
    match config.mode {
        SplitMode::All => specs,
        SplitMode::Exclude => {
            for app in &config.apps {
                for layer in connect_layers {
                    specs.push(FilterSpec {
                        name: "MinabFum split: excluded app may go direct".to_string(),
                        layer,
                        action: FilterAction::Permit,
                        condition: FilterCondition::AppPath(app.clone()),
                        weight: WEIGHT_SPLIT_APP,
                    });
                }
            }
            specs
        }
        SplitMode::Include => {
            for app in &config.apps {
                for layer in connect_layers {
                    // The TUN-interface permit (kill-switch set,
                    // weight 0x4000) outranks this app block
                    // (0x2800), so the app can use the tunnel but not
                    // the physical network. Without a TUN LUID yet
                    // there is no permit to outrank it, so callers
                    // must sequence adapter-first; the spec still
                    // records the block intent.
                    let _ = tun_luid;
                    specs.push(FilterSpec {
                        name: "MinabFum split: included app blocked off-tunnel".to_string(),
                        layer,
                        action: FilterAction::Block,
                        condition: FilterCondition::AppPath(app.clone()),
                        weight: WEIGHT_SPLIT_APP,
                    });
                }
            }
            specs
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decisions_per_mode() {
        let chrome = "C:\\Program Files\\Google\\Chrome\\chrome.exe";
        let other = "C:\\Windows\\System32\\notepad.exe";

        let all = SplitTunnelConfig::new(SplitMode::All, vec![chrome.to_string()]);
        assert_eq!(all.decision(chrome), RouteDecision::Tunnel);
        assert_eq!(all.decision(other), RouteDecision::Tunnel);

        let include = SplitTunnelConfig::new(SplitMode::Include, vec![chrome.to_string()]);
        assert_eq!(include.decision(chrome), RouteDecision::Tunnel);
        assert_eq!(include.decision(other), RouteDecision::Direct);

        let exclude = SplitTunnelConfig::new(SplitMode::Exclude, vec![chrome.to_string()]);
        assert_eq!(exclude.decision(chrome), RouteDecision::Direct);
        assert_eq!(exclude.decision(other), RouteDecision::Tunnel);
    }

    #[test]
    fn paths_are_normalised() {
        let cfg = SplitTunnelConfig::new(
            SplitMode::Include,
            vec!["C:/Apps/Foo.EXE".to_string(), "  ".to_string()],
        );
        assert_eq!(cfg.apps.len(), 1);
        assert!(cfg.contains("c:\\apps\\foo.exe"));
        assert_eq!(
            cfg.decision("C:\\APPS\\FOO.EXE"),
            RouteDecision::Tunnel
        );
    }

    #[test]
    fn filter_specs_per_mode() {
        let app = vec!["C:\\Apps\\foo.exe".to_string()];
        assert!(app_filter_specs(
            &SplitTunnelConfig::new(SplitMode::All, app.clone()),
            Some(1)
        )
        .is_empty());

        let exclude =
            app_filter_specs(&SplitTunnelConfig::new(SplitMode::Exclude, app.clone()), Some(1));
        assert_eq!(exclude.len(), 2);
        assert!(exclude.iter().all(|f| f.action == FilterAction::Permit));

        let include =
            app_filter_specs(&SplitTunnelConfig::new(SplitMode::Include, app), Some(1));
        assert_eq!(include.len(), 2);
        assert!(include.iter().all(|f| f.action == FilterAction::Block));
    }

    #[test]
    fn from_core_normalises_and_dedupes() {
        let settings = minab_fum_core::SplitTunnelSettings {
            mode: minab_fum_core::SplitTunnelMode::Exclude,
            apps: vec![
                "C:/Apps/Foo.EXE".to_string(),
                "c:\\apps\\foo.exe".to_string(),
                "C:\\Apps\\bar.exe".to_string(),
            ],
        };
        let cfg = SplitTunnelConfig::from_core(&settings);
        assert_eq!(cfg.mode, SplitMode::Exclude);
        assert_eq!(cfg.apps.len(), 2);
        assert!(cfg.is_active());
        assert!(!SplitTunnelConfig::default().is_active());
        // Two apps -> specs on both connect layers each.
        let specs = app_filter_specs(&cfg, Some(7));
        assert_eq!(specs.len(), 4);
        assert!(specs.iter().all(|f| f.weight == WEIGHT_SPLIT_APP));
    }
}
