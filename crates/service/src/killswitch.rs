//! Kill-switch design: WFP (Windows Filtering Platform) filter-spec
//! generation as pure logic.
//!
//! Phase 2 status: [`generate_filters`] is implemented and tested;
//! installing the filters (`FwpmFilterAdd0` in a dynamic session) is
//! not — [`apply`] returns `NotImplemented`. The service therefore
//! reports `kill_switch_enforced: false` until the WFP executor lands.
//! Full design, including crash-safety/watchdog reasoning, is in
//! `docs/service-design.md`.
//!
//! Policy shape (when enabled):
//! - Permit the service/core process itself (it must reach the VPN
//!   endpoint over the physical network).
//! - Permit traffic on the TUN interface (that *is* the tunnel).
//! - Permit loopback (local IPC, SOCKS listener, DNS front).
//! - Optionally permit LAN destinations (user setting; off by
//!   default — LAN access is a leak on hostile networks).
//! - Block everything else, IPv4 and IPv6, at ALE auth-connect /
//!   auth-receive layers so both outbound connects and inbound
//!   accepts are covered.
//!
//! WFP evaluates higher-weight filters first within a sublayer, so
//! permits carry higher weights than the block-all. All filters live
//! in one provider/sublayer owned by the service, installed in a
//! *dynamic* WFP session so a service crash removes them with the
//! session instead of leaving the machine permanently offline; the
//! watchdog design in the doc covers the opposite failure (tunnel
//! dies, traffic must stay blocked until reconnect or user action).

use std::net::IpAddr;

/// WFP layer a filter attaches to (subset we use).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpLayer {
    AleAuthConnectV4,
    AleAuthConnectV6,
    AleAuthRecvAcceptV4,
    AleAuthRecvAcceptV6,
}

/// What a filter matches on (subset we use).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterCondition {
    /// Executable path (resolved to an app-id blob by the executor).
    AppPath(String),
    /// Traffic on this interface LUID (the TUN adapter).
    InterfaceLuid(u64),
    /// Remote address is loopback.
    RemoteLoopback,
    /// Remote address inside this CIDR (LAN permit).
    RemoteNet { addr: IpAddr, prefix: u8 },
    /// Matches everything (block-all).
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterAction {
    Permit,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterSpec {
    pub name: String,
    pub layer: WfpLayer,
    pub action: FilterAction,
    pub condition: FilterCondition,
    /// Higher wins within the sublayer.
    pub weight: u64,
}

// Weight bands. Permits must outrank block-all; app/interface permits
// outrank the broader loopback/LAN permits so intent stays readable in
// `netsh wfp show filters` dumps.
pub const WEIGHT_BLOCK_ALL: u64 = 0x1000;
pub const WEIGHT_LAN_PERMIT: u64 = 0x2000;
pub const WEIGHT_LOOPBACK_PERMIT: u64 = 0x3000;
pub const WEIGHT_TUN_PERMIT: u64 = 0x4000;
pub const WEIGHT_SERVICE_PERMIT: u64 = 0x5000;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KillSwitchConfig {
    pub enabled: bool,
    /// Permit RFC1918 / link-local destinations outside the tunnel.
    pub allow_lan: bool,
}

const CONNECT_LAYERS: [WfpLayer; 2] = [WfpLayer::AleAuthConnectV4, WfpLayer::AleAuthConnectV6];
const ALL_LAYERS: [WfpLayer; 4] = [
    WfpLayer::AleAuthConnectV4,
    WfpLayer::AleAuthConnectV6,
    WfpLayer::AleAuthRecvAcceptV4,
    WfpLayer::AleAuthRecvAcceptV6,
];

fn is_v6(layer: WfpLayer) -> bool {
    matches!(
        layer,
        WfpLayer::AleAuthConnectV6 | WfpLayer::AleAuthRecvAcceptV6
    )
}

/// Generate the complete filter set for one connect. Pure function:
/// same inputs, same specs, no OS calls.
///
/// - `service_exe`: absolute path of the service/core binary allowed
///   to talk to the endpoint directly.
/// - `tun_luid`: LUID of the Wintun adapter, once known. `None`
///   (adapter not up yet) omits the TUN permit — callers must not
///   install a kill switch without it while claiming the tunnel
///   works; the state machine sequences adapter-first.
pub fn generate_filters(
    config: &KillSwitchConfig,
    service_exe: &str,
    tun_luid: Option<u64>,
) -> Vec<FilterSpec> {
    if !config.enabled {
        return Vec::new();
    }
    let mut filters = Vec::new();

    for layer in CONNECT_LAYERS {
        filters.push(FilterSpec {
            name: "MinabFum killswitch: permit service".to_string(),
            layer,
            action: FilterAction::Permit,
            condition: FilterCondition::AppPath(service_exe.to_string()),
            weight: WEIGHT_SERVICE_PERMIT,
        });
        filters.push(FilterSpec {
            name: "MinabFum killswitch: permit loopback".to_string(),
            layer,
            action: FilterAction::Permit,
            condition: FilterCondition::RemoteLoopback,
            weight: WEIGHT_LOOPBACK_PERMIT,
        });
        if config.allow_lan {
            let nets: [(IpAddr, u8); 4] = if is_v6(layer) {
                [
                    ("fc00::".parse().unwrap(), 7),
                    ("fe80::".parse().unwrap(), 10),
                    ("ff02::".parse().unwrap(), 10),
                    ("::1".parse().unwrap(), 128),
                ]
            } else {
                [
                    ("10.0.0.0".parse().unwrap(), 8),
                    ("172.16.0.0".parse().unwrap(), 12),
                    ("192.168.0.0".parse().unwrap(), 16),
                    ("169.254.0.0".parse().unwrap(), 16),
                ]
            };
            for (addr, prefix) in nets {
                filters.push(FilterSpec {
                    name: "MinabFum killswitch: permit LAN".to_string(),
                    layer,
                    action: FilterAction::Permit,
                    condition: FilterCondition::RemoteNet { addr, prefix },
                    weight: WEIGHT_LAN_PERMIT,
                });
            }
        }
    }

    if let Some(luid) = tun_luid {
        for layer in ALL_LAYERS {
            filters.push(FilterSpec {
                name: "MinabFum killswitch: permit TUN interface".to_string(),
                layer,
                action: FilterAction::Permit,
                condition: FilterCondition::InterfaceLuid(luid),
                weight: WEIGHT_TUN_PERMIT,
            });
        }
    }

    for layer in ALL_LAYERS {
        filters.push(FilterSpec {
            name: "MinabFum killswitch: block all".to_string(),
            layer,
            action: FilterAction::Block,
            condition: FilterCondition::Any,
            weight: WEIGHT_BLOCK_ALL,
        });
    }

    filters
}

/// Install filters via WFP. Not implemented in phase 2.
pub fn apply(_filters: &[FilterSpec]) -> Result<(), String> {
    Err(
        "WFP kill-switch enforcement is not implemented in this build; \
         no filters were installed and traffic is NOT being blocked"
            .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_means_no_filters() {
        let cfg = KillSwitchConfig::default();
        assert!(generate_filters(&cfg, "C:\\svc.exe", Some(1)).is_empty());
    }

    #[test]
    fn enabled_set_blocks_all_and_permits_service_and_tun() {
        let cfg = KillSwitchConfig {
            enabled: true,
            allow_lan: false,
        };
        let filters = generate_filters(&cfg, "C:\\MinabFum\\minab-fum-service.exe", Some(99));

        let blocks: Vec<_> = filters
            .iter()
            .filter(|f| f.action == FilterAction::Block)
            .collect();
        assert_eq!(blocks.len(), 4, "block-all on connect+accept, v4+v6");

        assert!(filters.iter().any(|f| matches!(
            &f.condition,
            FilterCondition::AppPath(p) if p.ends_with("minab-fum-service.exe")
        )));
        assert!(filters
            .iter()
            .any(|f| f.condition == FilterCondition::InterfaceLuid(99)));

        // Every permit outranks every block, or the tunnel/service
        // would be blocked by our own kill switch.
        let min_permit = filters
            .iter()
            .filter(|f| f.action == FilterAction::Permit)
            .map(|f| f.weight)
            .min()
            .unwrap();
        let max_block = blocks.iter().map(|f| f.weight).max().unwrap();
        assert!(min_permit > max_block);

        // No LAN permits unless asked.
        assert!(!filters
            .iter()
            .any(|f| matches!(f.condition, FilterCondition::RemoteNet { .. })));
    }

    #[test]
    fn lan_permit_is_opt_in() {
        let cfg = KillSwitchConfig {
            enabled: true,
            allow_lan: true,
        };
        let filters = generate_filters(&cfg, "C:\\svc.exe", Some(1));
        assert!(filters
            .iter()
            .any(|f| matches!(f.condition, FilterCondition::RemoteNet { .. })));
    }

    #[test]
    fn apply_is_honest() {
        assert!(apply(&[]).is_err());
    }
}
