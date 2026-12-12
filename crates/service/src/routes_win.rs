//! Windows route/DNS executor (IP Helper) + crash-recovery
//! persistence for route plans.
//!
//! Phase 6. The transaction logic lives in `routes.rs`; this module
//! performs the OS calls:
//!
//! - Routes: `InitializeIpForwardEntry` + `CreateIpForwardEntry2` /
//!   `DeleteIpForwardEntry2` (`MIB_IPFORWARD_ROW2`). Adding an
//!   already-present identical route and deleting an absent one are
//!   treated as success so rollback/recovery are idempotent.
//! - DNS: `SetInterfaceDnsSettings` with `DNS_SETTING_NAMESERVER`
//!   (plus `DNS_SETTING_IPV6` when a v6 resolver is present), the
//!   interface GUID resolved from its index via
//!   `ConvertInterfaceIndexToLuid` + `ConvertInterfaceLuidToGuid`.
//!   Restoring an empty previous list passes an empty name-server
//!   string, which returns the interface to DHCP/automatic.
//! - Adapter address/MTU helpers (`CreateUnicastIpAddressEntry`,
//!   `SetIpInterfaceEntry`) for the Wintun connect path.
//!
//! Crash recovery: before a plan is applied it is persisted as JSON
//! under `%ProgramData%\MinabFum\state\route-plan.json` (override
//! with `MINAB_FUM_STATE_DIR`, used by tests). On service start,
//! [`recover_persisted_plan`] rolls a leftover plan back before any
//! new connect is accepted. The persistence half is cross-platform
//! and unit-tested with a fake executor; the IP Helper calls compile
//! first in Windows CI and are not claimed runtime-tested.

use std::net::IpAddr;
use std::path::PathBuf;

use crate::routes::{
    DnsChange, Executor, RouteChange, RouteError, RoutePlan, RouteTransaction,
};

/// Serialises tests that override `MINAB_FUM_STATE_DIR`.
#[cfg(test)]
pub static STATE_DIR_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Directory holding crash-recovery state. `%ProgramData%\MinabFum\
/// state` on Windows (admin-writable only once the installer ACLs
/// it); a temp fallback elsewhere so logic tests run anywhere.
pub fn state_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("MINAB_FUM_STATE_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(program_data) = std::env::var("ProgramData") {
            return PathBuf::from(program_data).join("MinabFum").join("state");
        }
    }
    std::env::temp_dir().join("minab-fum-vpn-state")
}

pub fn persisted_plan_path() -> PathBuf {
    state_dir().join("route-plan.json")
}

/// Persist a plan before applying it. Write-then-rename so a crash
/// mid-write cannot leave a torn file that recovery would misread.
pub fn persist_plan(plan: &RoutePlan) -> Result<PathBuf, RouteError> {
    let path = persisted_plan_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| RouteError::Os(format!("create state dir: {e}")))?;
    }
    let text = serde_json::to_string_pretty(plan)
        .map_err(|e| RouteError::Os(format!("serialise route plan: {e}")))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, text)
        .map_err(|e| RouteError::Os(format!("write route plan: {e}")))?;
    std::fs::rename(&tmp, &path)
        .map_err(|e| RouteError::Os(format!("commit route plan: {e}")))?;
    Ok(path)
}

pub fn clear_persisted_plan() {
    let _ = std::fs::remove_file(persisted_plan_path());
}

/// Load a leftover plan, if any. A corrupt file is reported, not
/// silently ignored — leftover routes are a user-visible incident.
pub fn load_persisted_plan() -> Result<Option<RoutePlan>, RouteError> {
    let path = persisted_plan_path();
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let plan: RoutePlan = serde_json::from_str(&text).map_err(|e| {
                RouteError::Os(format!(
                    "persisted route plan at {} is unreadable ({e}); \
                     routes/DNS from a crashed session may remain",
                    path.display()
                ))
            })?;
            Ok(Some(plan))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(RouteError::Os(format!(
            "read persisted route plan: {e}"
        ))),
    }
}

/// Apply a plan with crash-recovery persistence: persist first,
/// execute, and keep the file until [`rollback_persisted`] runs on
/// disconnect. On apply failure the transaction has already rolled
/// back, so the file is cleared.
pub fn execute_persisted(
    plan: RoutePlan,
    executor: &mut dyn Executor,
) -> Result<RouteTransaction, RouteError> {
    persist_plan(&plan)?;
    let mut tx = RouteTransaction::new(plan);
    match tx.execute(executor) {
        Ok(()) => Ok(tx),
        Err(e) => {
            clear_persisted_plan();
            Err(e)
        }
    }
}

/// Roll back a fully-applied transaction and clear its persisted
/// plan. The file is cleared only when rollback fully succeeds; if
/// steps remain, the file stays so the next start retries.
pub fn rollback_persisted(
    tx: &mut RouteTransaction,
    executor: &mut dyn Executor,
) -> Result<(), RouteError> {
    tx.rollback(executor)?;
    clear_persisted_plan();
    Ok(())
}

/// Service-start recovery: if a previous run died with a plan
/// applied, undo it (reverse order) before accepting connects.
/// Returns a human-readable note for the log, `None` when clean.
pub fn recover_persisted_plan(
    executor: &mut dyn Executor,
) -> Result<Option<String>, RouteError> {
    let Some(plan) = load_persisted_plan()? else {
        return Ok(None);
    };
    // Rebuild the transaction as fully applied, then roll back.
    // Steps that were never applied delete/restore idempotently in
    // the Windows executor, so over-rolling-back is safe.
    let mut tx = RouteTransaction::new(plan);
    tx.mark_all_applied();
    tx.rollback(executor)?;
    clear_persisted_plan();
    Ok(Some(
        "rolled back route/DNS plan left by a previous crashed session".to_string(),
    ))
}

/// The executor for this platform: IP Helper on Windows, the honest
/// stub elsewhere.
pub fn platform_executor() -> Box<dyn Executor> {
    #[cfg(windows)]
    {
        Box::new(win::IpHelperExecutor)
    }
    #[cfg(not(windows))]
    {
        Box::new(crate::routes::StubExecutor)
    }
}


/// The physical default route (gateway + interface), used for
/// endpoint bypass routes and network-change snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultRoute {
    pub gateway: IpAddr,
    pub interface_index: u32,
    pub metric: u32,
}

/// Lowest-metric IPv4 default route with a real gateway, if any.
/// Our own /1 capture routes never match (prefix length 1), so
/// this stays the physical route while connected.
pub fn default_ipv4_route() -> Result<Option<DefaultRoute>, RouteError> {
    #[cfg(windows)]
    {
        win::default_ipv4_route()
    }
    #[cfg(not(windows))]
    {
        Err(RouteError::NotImplemented(
            "default-route discovery is Windows-only".to_string(),
        ))
    }
}

/// Interface index for an adapter LUID (route/DNS executors key
/// on the index, Wintun hands us the LUID).
pub fn interface_index_from_luid(luid: u64) -> Result<u32, RouteError> {
    #[cfg(windows)]
    {
        win::interface_index_from_luid(luid)
    }
    #[cfg(not(windows))]
    {
        let _ = luid;
        Err(RouteError::NotImplemented(
            "interface index lookup is Windows-only".to_string(),
        ))
    }
}

// Referenced by the Windows executor; kept here so the plan types
// stay the single source of truth for both halves.
#[allow(dead_code)]
fn _types(_: &RouteChange, _: &DnsChange, _: IpAddr) {}

#[cfg(windows)]
mod win {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use windows_sys::core::GUID;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToGuid,
        ConvertInterfaceLuidToIndex, CreateIpForwardEntry2,
        CreateUnicastIpAddressEntry, DeleteIpForwardEntry2,
        DeleteUnicastIpAddressEntry, FreeMibTable, GetIpForwardTable2,
        GetIpInterfaceEntry, InitializeIpForwardEntry,
        InitializeUnicastIpAddressEntry, SetInterfaceDnsSettings,
        SetIpInterfaceEntry, DNS_INTERFACE_SETTINGS, MIB_IPFORWARD_ROW2,
        MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    use super::{DefaultRoute, DnsChange, Executor, RouteChange, RouteError};
    use crate::win_util::wide;

    // NETIO_STATUS values (winerror.h) we treat specially.
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_NOT_FOUND: u32 = 1168;
    const ERROR_OBJECT_ALREADY_EXISTS: u32 = 5010;

    // DNS_INTERFACE_SETTINGS flags (netioapi.h).
    const DNS_SETTING_IPV6: u64 = 0x0001;
    const DNS_SETTING_NAMESERVER: u64 = 0x0002;
    const DNS_INTERFACE_SETTINGS_VERSION1: u32 = 1;

    // MIB_IPPROTO_NETMGMT: route added by management software.
    const MIB_IPPROTO_NETMGMT: i32 = 3;

    pub struct IpHelperExecutor;

    fn os_err(what: &str, status: u32) -> RouteError {
        RouteError::Os(format!("{what} failed: NETIO_STATUS {status}"))
    }

    /// Fill a SOCKADDR_INET (inside the row structs) from an IpAddr.
    /// The union fields are written through raw pointers because
    /// windows-sys models SOCKADDR_INET as a union.
    unsafe fn set_sockaddr_inet(
        target: *mut windows_sys::Win32::Networking::WinSock::SOCKADDR_INET,
        addr: IpAddr,
    ) {
        match addr {
            IpAddr::V4(v4) => {
                let in4 = &mut (*target).Ipv4;
                in4.sin_family = AF_INET;
                in4.sin_port = 0;
                // S_addr is network byte order in memory.
                in4.sin_addr.S_un.S_addr = u32::from_le_bytes(v4.octets());
            }
            IpAddr::V6(v6) => {
                let in6 = &mut (*target).Ipv6;
                in6.sin6_family = AF_INET6;
                in6.sin6_port = 0;
                in6.sin6_flowinfo = 0;
                in6.sin6_addr.u.Byte = v6.octets();
                in6.Anonymous.sin6_scope_id = 0;
            }
        }
    }

    fn forward_row(route: &RouteChange) -> MIB_IPFORWARD_ROW2 {
        let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
        unsafe {
            InitializeIpForwardEntry(&mut row);
            set_sockaddr_inet(
                &mut row.DestinationPrefix.Prefix,
                route.destination.addr,
            );
            row.DestinationPrefix.PrefixLength = route.destination.prefix;
            // On-link (tunnel) routes use the unspecified next hop of
            // the same family.
            let next_hop = route.gateway.unwrap_or(match route.destination.addr {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            });
            set_sockaddr_inet(&mut row.NextHop, next_hop);
        }
        row.InterfaceIndex = route.interface_index;
        row.Metric = route.metric;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row
    }

    fn interface_guid(interface_index: u32) -> Result<GUID, RouteError> {
        let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
        let status =
            unsafe { ConvertInterfaceIndexToLuid(interface_index, &mut luid) };
        if status != ERROR_SUCCESS {
            return Err(os_err("ConvertInterfaceIndexToLuid", status));
        }
        let mut guid: GUID = unsafe { std::mem::zeroed() };
        let status = unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) };
        if status != ERROR_SUCCESS {
            return Err(os_err("ConvertInterfaceLuidToGuid", status));
        }
        Ok(guid)
    }

    fn set_dns_servers(
        interface_index: u32,
        servers: &[IpAddr],
    ) -> Result<(), RouteError> {
        let guid = interface_guid(interface_index)?;
        // Comma-separated list; empty string = back to DHCP.
        let list = servers
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let list_wide = wide(&list);
        let mut flags = DNS_SETTING_NAMESERVER;
        if servers.iter().any(|s| s.is_ipv6()) {
            flags |= DNS_SETTING_IPV6;
        }
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: flags,
            Domain: (std::ptr::null_mut()),
            NameServer: (list_wide.as_ptr() as *mut u16),
            SearchList: (std::ptr::null_mut()),
            RegistrationEnabled: 0,
            RegisterAdapterName: 0,
            EnableLLMNR: 0,
            QueryAdapterName: 0,
            ProfileNameServer: (std::ptr::null_mut()),
        };
        let status = unsafe { SetInterfaceDnsSettings(guid, &settings) };
        if status != ERROR_SUCCESS {
            return Err(os_err("SetInterfaceDnsSettings", status));
        }
        // Flush the resolver cache so stale answers from the
        // previous (physical) resolvers cannot leak into the
        // tunnel session, and vice versa on restore.
        #[link(name = "dnsapi")]
        extern "system" {
            fn DnsFlushResolverCache() -> i32;
        }
        unsafe {
            DnsFlushResolverCache();
        }
        Ok(())
    }

    impl Executor for IpHelperExecutor {
        fn add_route(&mut self, route: &RouteChange) -> Result<(), RouteError> {
            let row = forward_row(route);
            let status = unsafe { CreateIpForwardEntry2(&row) };
            if status == ERROR_SUCCESS || status == ERROR_OBJECT_ALREADY_EXISTS {
                Ok(())
            } else {
                Err(os_err(
                    &format!("CreateIpForwardEntry2({})", route.destination),
                    status,
                ))
            }
        }

        fn remove_route(&mut self, route: &RouteChange) -> Result<(), RouteError> {
            let row = forward_row(route);
            let status = unsafe { DeleteIpForwardEntry2(&row) };
            if status == ERROR_SUCCESS || status == ERROR_NOT_FOUND {
                Ok(())
            } else {
                Err(os_err(
                    &format!("DeleteIpForwardEntry2({})", route.destination),
                    status,
                ))
            }
        }

        fn set_dns(&mut self, dns: &DnsChange) -> Result<(), RouteError> {
            set_dns_servers(dns.interface_index, &dns.servers)
        }

        fn restore_dns(&mut self, dns: &DnsChange) -> Result<(), RouteError> {
            set_dns_servers(dns.interface_index, &dns.previous)
        }
    }

    /// Assign (or remove) the tunnel address on the adapter.
    pub fn set_adapter_address(
        luid: u64,
        addr: IpAddr,
        prefix: u8,
        add: bool,
    ) -> Result<(), RouteError> {
        let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
        unsafe {
            InitializeUnicastIpAddressEntry(&mut row);
            set_sockaddr_inet(&mut row.Address, addr);
            row.InterfaceLuid.Value = luid;
            row.OnLinkPrefixLength = prefix;
            // DadState/prefix/suffix origins keep the Initialize*
            // defaults (manual). Lifetime: infinite for a tunnel
            // address we own end-to-end.
            row.ValidLifetime = 0xFFFF_FFFF;
            row.PreferredLifetime = 0xFFFF_FFFF;
        }
        let status = unsafe {
            if add {
                CreateUnicastIpAddressEntry(&row)
            } else {
                DeleteUnicastIpAddressEntry(&row)
            }
        };
        if status == ERROR_SUCCESS
            || (add && status == ERROR_OBJECT_ALREADY_EXISTS)
            || (!add && status == ERROR_NOT_FOUND)
        {
            Ok(())
        } else {
            Err(os_err("unicast address entry", status))
        }
    }

    /// Set adapter MTU for one address family (per-method MTU).
    pub fn set_adapter_mtu(
        luid: u64,
        ipv6: bool,
        mtu: u32,
    ) -> Result<(), RouteError> {
        let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
        row.Family = if ipv6 { AF_INET6 } else { AF_INET };
        row.InterfaceLuid.Value = luid;
        let status = unsafe { GetIpInterfaceEntry(&mut row) };
        if status != ERROR_SUCCESS {
            return Err(os_err("GetIpInterfaceEntry", status));
        }
        row.NlMtu = mtu;
        // SitePrefixLength must be zeroed for SetIpInterfaceEntry
        // unless changing it (documented API requirement).
        row.SitePrefixLength = 0;
        let status = unsafe { SetIpInterfaceEntry(&mut row) };
        if status != ERROR_SUCCESS {
            return Err(os_err("SetIpInterfaceEntry(MTU)", status));
        }
        Ok(())
    }
    pub fn interface_index_from_luid(luid: u64) -> Result<u32, RouteError> {
        let mut net_luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
        net_luid.Value = luid;
        let mut index: u32 = 0;
        let status = unsafe { ConvertInterfaceLuidToIndex(&net_luid, &mut index) };
        if status != ERROR_SUCCESS || index == 0 {
            return Err(os_err("ConvertInterfaceLuidToIndex", status));
        }
        Ok(index)
    }

    pub fn default_ipv4_route() -> Result<Option<DefaultRoute>, RouteError> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        let status = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
        if status != ERROR_SUCCESS || table.is_null() {
            return Err(os_err("GetIpForwardTable2", status));
        }
        // SAFETY: table owned by us until FreeMibTable below;
        // NumEntries bounds the row array.
        let best = unsafe {
            let count = (*table).NumEntries as usize;
            let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
            let mut best: Option<DefaultRoute> = None;
            for row in rows {
                if row.DestinationPrefix.PrefixLength != 0 {
                    continue;
                }
                let prefix = &row.DestinationPrefix.Prefix;
                if prefix.Ipv4.sin_family != AF_INET {
                    continue;
                }
                let gateway_octets = row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_le_bytes();
                let gateway = Ipv4Addr::from(gateway_octets);
                if gateway.is_unspecified() || row.InterfaceIndex == 0 {
                    continue;
                }
                let candidate = DefaultRoute {
                    gateway: IpAddr::V4(gateway),
                    interface_index: row.InterfaceIndex,
                    metric: row.Metric,
                };
                if best.map(|b| candidate.metric < b.metric).unwrap_or(true) {
                    best = Some(candidate);
                }
            }
            best
        };
        unsafe {
            FreeMibTable(table as *const std::ffi::c_void);
        }
        Ok(best)
    }

}

#[cfg(windows)]
pub use win::{set_adapter_address, set_adapter_mtu};

#[cfg(not(windows))]
pub fn set_adapter_address(
    _luid: u64,
    _addr: IpAddr,
    _prefix: u8,
    _add: bool,
) -> Result<(), RouteError> {
    Err(RouteError::NotImplemented(
        "adapter address assignment is Windows-only".to_string(),
    ))
}

#[cfg(not(windows))]
pub fn set_adapter_mtu(_luid: u64, _ipv6: bool, _mtu: u32) -> Result<(), RouteError> {
    Err(RouteError::NotImplemented(
        "adapter MTU assignment is Windows-only".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_state_dir<F: FnOnce()>(f: F) {
        // Poison-tolerant: one panicking test must not cascade into
        // every other test sharing this lock.
        let _guard = super::STATE_DIR_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "minab-fum-routes-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("MINAB_FUM_STATE_DIR", &dir);
        f();
        std::env::remove_var("MINAB_FUM_STATE_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn sample_plan() -> RoutePlan {
        RoutePlan::full_tunnel_v4(
            42,
            "162.159.192.1".parse().unwrap(),
            "192.168.1.1".parse().unwrap(),
            7,
            vec!["1.1.1.1".parse().unwrap()],
            vec!["192.168.1.1".parse().unwrap()],
        )
        .unwrap()
    }

    #[derive(Default)]
    struct RecordingExecutor {
        calls: Vec<String>,
    }

    impl Executor for RecordingExecutor {
        fn add_route(&mut self, route: &RouteChange) -> Result<(), RouteError> {
            self.calls.push(format!("add {}", route.destination));
            Ok(())
        }
        fn remove_route(&mut self, route: &RouteChange) -> Result<(), RouteError> {
            self.calls.push(format!("remove {}", route.destination));
            Ok(())
        }
        fn set_dns(&mut self, _dns: &DnsChange) -> Result<(), RouteError> {
            self.calls.push("set_dns".to_string());
            Ok(())
        }
        fn restore_dns(&mut self, _dns: &DnsChange) -> Result<(), RouteError> {
            self.calls.push("restore_dns".to_string());
            Ok(())
        }
    }

    #[test]
    fn persisted_plan_round_trip_and_recovery() {
        with_state_dir(|| {
            let plan = sample_plan();
            persist_plan(&plan).unwrap();
            assert_eq!(load_persisted_plan().unwrap(), Some(plan));

            // Simulate crash + restart: recovery rolls everything
            // back in reverse and clears the file.
            let mut exec = RecordingExecutor::default();
            let note = recover_persisted_plan(&mut exec).unwrap();
            assert!(note.is_some());
            assert_eq!(
                exec.calls,
                vec![
                    "restore_dns",
                    "remove 8000::/1",
                    "remove ::/1",
                    "remove 128.0.0.0/1",
                    "remove 0.0.0.0/1",
                    "remove 162.159.192.1/32",
                ]
            );
            assert_eq!(load_persisted_plan().unwrap(), None);
            // Second recovery is a clean no-op.
            assert!(recover_persisted_plan(&mut exec).unwrap().is_none());
        });
    }

    #[test]
    fn execute_persisted_keeps_file_until_rollback() {
        with_state_dir(|| {
            let mut exec = RecordingExecutor::default();
            let mut tx = execute_persisted(sample_plan(), &mut exec).unwrap();
            assert!(load_persisted_plan().unwrap().is_some());
            rollback_persisted(&mut tx, &mut exec).unwrap();
            assert!(load_persisted_plan().unwrap().is_none());
        });
    }

    #[test]
    fn corrupt_persisted_plan_is_reported() {
        with_state_dir(|| {
            std::fs::create_dir_all(state_dir()).unwrap();
            std::fs::write(persisted_plan_path(), "not json").unwrap();
            assert!(load_persisted_plan().is_err());
        });
    }
}
