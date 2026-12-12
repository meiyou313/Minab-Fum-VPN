//! Route + DNS change transactions: plan, apply in a leak-safe order,
//! roll back in exact reverse on any failure.
//!
//! The transaction logic here is real and executor-agnostic: an
//! [`Executor`] performs the OS calls (IP Helper `CreateIpForwardEntry2`
//! / `SetInterfaceDnsSettings` on Windows, later), while this module
//! owns ordering and rollback. The only executor shipped in phase 2 is
//! [`StubExecutor`], which fails every operation with
//! `NotImplemented` — so `execute` today rolls back cleanly and changes
//! nothing on the machine. Tests drive the transaction with recording
//! fake executors.
//!
//! Ordering rationale:
//! 1. Endpoint bypass host-routes first, so the core's own traffic to
//!    the VPN endpoint keeps using the physical gateway after the
//!    tunnel routes land (otherwise the tunnel eats itself).
//! 2. Tunnel routes (`0.0.0.0/1` + `128.0.0.0/1` instead of replacing
//!    the default route, so the original default survives for instant
//!    rollback and for the bypass routes to resolve through).
//! 3. DNS last, so name resolution never points at a tunnel resolver
//!    before the tunnel routes exist.
//! Rollback is the exact reverse: DNS restored first, bypass removed
//! last.

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpNet {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl IpNet {
    pub fn new(addr: IpAddr, prefix: u8) -> Result<IpNet, RouteError> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(RouteError::InvalidPlan(format!(
                "prefix /{prefix} too long for {addr}"
            )));
        }
        Ok(IpNet { addr, prefix })
    }

    pub fn host(addr: IpAddr) -> IpNet {
        IpNet {
            addr,
            prefix: if addr.is_ipv4() { 32 } else { 128 },
        }
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteChange {
    pub destination: IpNet,
    /// `None` = on-link (tunnel interface).
    pub gateway: Option<IpAddr>,
    pub interface_index: u32,
    pub metric: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsChange {
    pub interface_index: u32,
    pub servers: Vec<IpAddr>,
    /// Snapshot taken before applying; rollback restores exactly this
    /// (empty = back to DHCP/automatic).
    pub previous: Vec<IpAddr>,
}

/// A complete, ordered set of changes for one connect.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RoutePlan {
    /// Host routes keeping endpoint traffic on the physical network.
    pub bypass: Vec<RouteChange>,
    /// Routes sending user traffic into the tunnel.
    pub tunnel: Vec<RouteChange>,
    pub dns: Option<DnsChange>,
}

impl RoutePlan {
    /// Standard full-tunnel plan: endpoint bypass via the physical
    /// gateway, IPv4 `/1` pair AND IPv6 `/1` pair into the TUN
    /// (decision: capture IPv6, never leak it; kill switch blocks
    /// both families when the tunnel is down), DNS onto the TUN.
    pub fn full_tunnel_v4(
        tun_interface_index: u32,
        endpoint: IpAddr,
        physical_gateway: IpAddr,
        physical_interface_index: u32,
        dns_servers: Vec<IpAddr>,
        previous_dns: Vec<IpAddr>,
    ) -> Result<RoutePlan, RouteError> {
        Self::full_tunnel_v4_optional_bypass(
            tun_interface_index,
            Some((endpoint, physical_gateway, physical_interface_index)),
            dns_servers,
            previous_dns,
        )
    }

    /// Full-tunnel plan where the endpoint bypass is optional:
    /// when the engine scanned for its endpoint the service does
    /// not know the endpoint IP, so no host route can be pinned.
    /// That is safe only because the kill-switch service permit
    /// lets the core reach the endpoint — but route selection
    /// would still send endpoint traffic into the TUN via the
    /// /1 pair unless the core binds to the physical interface.
    /// Callers must log this gap (state.rs does); a pinned
    /// manual endpoint gets the bypass route.
    pub fn full_tunnel_v4_optional_bypass(
        tun_interface_index: u32,
        bypass: Option<(IpAddr, IpAddr, u32)>,
        dns_servers: Vec<IpAddr>,
        previous_dns: Vec<IpAddr>,
    ) -> Result<RoutePlan, RouteError> {
        if tun_interface_index == 0 {
            return Err(RouteError::InvalidPlan(
                "interface index 0 is not a real interface".to_string(),
            ));
        }
        let bypass = match bypass {
            Some((endpoint, physical_gateway, physical_interface_index)) => {
                if physical_interface_index == 0 {
                    return Err(RouteError::InvalidPlan(
                        "interface index 0 is not a real interface".to_string(),
                    ));
                }
                vec![RouteChange {
                    destination: IpNet::host(endpoint),
                    gateway: Some(physical_gateway),
                    interface_index: physical_interface_index,
                    metric: 1,
                }]
            }
            None => Vec::new(),
        };
        let tunnel = vec![
            RouteChange {
                destination: IpNet::new("0.0.0.0".parse().unwrap(), 1)?,
                gateway: None,
                interface_index: tun_interface_index,
                metric: 1,
            },
            RouteChange {
                destination: IpNet::new("128.0.0.0".parse().unwrap(), 1)?,
                gateway: None,
                interface_index: tun_interface_index,
                metric: 1,
            },
            // IPv6 capture pair (::/1 + 8000::/1), same rationale.
            RouteChange {
                destination: IpNet::new("::".parse().unwrap(), 1)?,
                gateway: None,
                interface_index: tun_interface_index,
                metric: 1,
            },
            RouteChange {
                destination: IpNet::new("8000::".parse().unwrap(), 1)?,
                gateway: None,
                interface_index: tun_interface_index,
                metric: 1,
            },
        ];
        let dns = if dns_servers.is_empty() {
            None
        } else {
            Some(DnsChange {
                interface_index: tun_interface_index,
                servers: dns_servers,
                previous: previous_dns,
            })
        };
        Ok(RoutePlan {
            bypass,
            tunnel,
            dns,
        })
    }

    /// Steps in apply order.
    pub fn steps(&self) -> Vec<Step> {
        let mut steps: Vec<Step> = Vec::new();
        for route in &self.bypass {
            steps.push(Step::AddRoute(route.clone()));
        }
        for route in &self.tunnel {
            steps.push(Step::AddRoute(route.clone()));
        }
        if let Some(dns) = &self.dns {
            steps.push(Step::SetDns(dns.clone()));
        }
        steps
    }
}

/// One applied (or to-apply) change, and its inverse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    AddRoute(RouteChange),
    RemoveRoute(RouteChange),
    SetDns(DnsChange),
    RestoreDns(DnsChange),
}

impl Step {
    pub fn inverse(&self) -> Step {
        match self {
            Step::AddRoute(route) => Step::RemoveRoute(route.clone()),
            Step::RemoveRoute(route) => Step::AddRoute(route.clone()),
            Step::SetDns(dns) => Step::RestoreDns(dns.clone()),
            Step::RestoreDns(dns) => Step::SetDns(dns.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteError {
    InvalidPlan(String),
    NotImplemented(String),
    Os(String),
    /// Apply failed partway; `rolled_back` steps were undone. If
    /// rollback itself failed, `rollback_failures` says what may be
    /// left behind — the caller must surface this, never hide it.
    ApplyFailed {
        step: String,
        cause: String,
        rolled_back: usize,
        rollback_failures: Vec<String>,
    },
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RouteError::InvalidPlan(m) => write!(f, "invalid route plan: {m}"),
            RouteError::NotImplemented(m) => write!(f, "routes not implemented yet: {m}"),
            RouteError::Os(m) => write!(f, "route OS error: {m}"),
            RouteError::ApplyFailed {
                step,
                cause,
                rolled_back,
                rollback_failures,
            } => write!(
                f,
                "apply failed at {step}: {cause}; rolled back {rolled_back} step(s), \
                 rollback failures: {rollback_failures:?}"
            ),
        }
    }
}

impl std::error::Error for RouteError {}

/// Performs the actual OS operations. The Windows implementation
/// (IP Helper API) lands with the Wintun loader; see
/// `docs/service-design.md`.
pub trait Executor {
    fn add_route(&mut self, route: &RouteChange) -> Result<(), RouteError>;
    fn remove_route(&mut self, route: &RouteChange) -> Result<(), RouteError>;
    fn set_dns(&mut self, dns: &DnsChange) -> Result<(), RouteError>;
    fn restore_dns(&mut self, dns: &DnsChange) -> Result<(), RouteError>;

    fn apply_step(&mut self, step: &Step) -> Result<(), RouteError> {
        match step {
            Step::AddRoute(route) => self.add_route(route),
            Step::RemoveRoute(route) => self.remove_route(route),
            Step::SetDns(dns) => self.set_dns(dns),
            Step::RestoreDns(dns) => self.restore_dns(dns),
        }
    }
}

/// Phase-2 executor: every operation fails honestly, so executing a
/// plan changes nothing and reports why.
pub struct StubExecutor;

impl Executor for StubExecutor {
    fn add_route(&mut self, _route: &RouteChange) -> Result<(), RouteError> {
        Err(RouteError::NotImplemented(
            "Windows IP Helper route executor is not implemented in this build".to_string(),
        ))
    }
    fn remove_route(&mut self, _route: &RouteChange) -> Result<(), RouteError> {
        Err(RouteError::NotImplemented(
            "Windows IP Helper route executor is not implemented in this build".to_string(),
        ))
    }
    fn set_dns(&mut self, _dns: &DnsChange) -> Result<(), RouteError> {
        Err(RouteError::NotImplemented(
            "Windows DNS settings executor is not implemented in this build".to_string(),
        ))
    }
    fn restore_dns(&mut self, _dns: &DnsChange) -> Result<(), RouteError> {
        Err(RouteError::NotImplemented(
            "Windows DNS settings executor is not implemented in this build".to_string(),
        ))
    }
}

/// A plan plus the record of what was actually applied, so rollback
/// undoes exactly what happened — no more, no less.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteTransaction {
    plan: RoutePlan,
    applied: Vec<Step>,
}

impl RouteTransaction {
    pub fn new(plan: RoutePlan) -> Self {
        RouteTransaction {
            plan,
            applied: Vec::new(),
        }
    }

    pub fn applied_count(&self) -> usize {
        self.applied.len()
    }

    /// Crash recovery: pretend the whole plan was applied so
    /// `rollback` undoes every step. Safe because the Windows
    /// executor's delete/restore operations are idempotent.
    pub fn mark_all_applied(&mut self) {
        self.applied = self.plan.steps();
    }

    /// Rollback steps in the order they must run (reverse of apply).
    pub fn rollback_steps(&self) -> Vec<Step> {
        self.applied.iter().rev().map(|step| step.inverse()).collect()
    }

    /// Apply the whole plan; on the first failure, roll back what was
    /// applied (best effort, collecting rollback failures) and report.
    pub fn execute(&mut self, executor: &mut dyn Executor) -> Result<(), RouteError> {
        for step in self.plan.steps() {
            match executor.apply_step(&step) {
                Ok(()) => self.applied.push(step),
                Err(cause) => {
                    let rollback = self.rollback_steps();
                    let mut rolled_back = 0usize;
                    let mut rollback_failures = Vec::new();
                    for undo in &rollback {
                        match executor.apply_step(undo) {
                            Ok(()) => rolled_back += 1,
                            Err(e) => rollback_failures.push(e.to_string()),
                        }
                    }
                    if rollback_failures.is_empty() {
                        self.applied.clear();
                    }
                    return Err(RouteError::ApplyFailed {
                        step: format!("{step:?}"),
                        cause: cause.to_string(),
                        rolled_back,
                        rollback_failures,
                    });
                }
            }
        }
        Ok(())
    }

    /// Undo a fully-applied transaction (disconnect path). Best
    /// effort: every step is attempted, failures are collected.
    pub fn rollback(&mut self, executor: &mut dyn Executor) -> Result<(), RouteError> {
        let steps = self.rollback_steps();
        let mut failures = Vec::new();
        for undo in &steps {
            if let Err(e) = executor.apply_step(undo) {
                failures.push(e.to_string());
            }
        }
        if failures.is_empty() {
            self.applied.clear();
            Ok(())
        } else {
            Err(RouteError::Os(format!(
                "rollback incomplete, possible leftover changes: {failures:?}"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// Recording executor that fails on the Nth call (0-based).
    struct FakeExecutor {
        calls: Vec<String>,
        fail_at: Option<usize>,
    }

    impl FakeExecutor {
        fn record(&mut self, what: String) -> Result<(), RouteError> {
            let index = self.calls.len();
            self.calls.push(what);
            if self.fail_at == Some(index) {
                Err(RouteError::Os("injected failure".to_string()))
            } else {
                Ok(())
            }
        }
    }

    impl Executor for FakeExecutor {
        fn add_route(&mut self, route: &RouteChange) -> Result<(), RouteError> {
            self.record(format!("add {}", route.destination))
        }
        fn remove_route(&mut self, route: &RouteChange) -> Result<(), RouteError> {
            self.record(format!("remove {}", route.destination))
        }
        fn set_dns(&mut self, _dns: &DnsChange) -> Result<(), RouteError> {
            self.record("set_dns".to_string())
        }
        fn restore_dns(&mut self, _dns: &DnsChange) -> Result<(), RouteError> {
            self.record("restore_dns".to_string())
        }
    }

    #[test]
    fn plan_order_is_bypass_tunnel_dns() {
        let plan = sample_plan();
        let steps = plan.steps();
        assert_eq!(steps.len(), 6); // bypass + v4 pair + v6 pair + DNS
        match &steps[0] {
            Step::AddRoute(route) => {
                assert_eq!(route.destination.to_string(), "162.159.192.1/32")
            }
            other => panic!("expected bypass route first, got {other:?}"),
        }
        assert!(matches!(steps[5], Step::SetDns(_)));
    }

    #[test]
    fn execute_then_rollback_reverses() {
        let mut tx = RouteTransaction::new(sample_plan());
        let mut exec = FakeExecutor {
            calls: Vec::new(),
            fail_at: None,
        };
        tx.execute(&mut exec).unwrap();
        assert_eq!(tx.applied_count(), 6);
        tx.rollback(&mut exec).unwrap();
        assert_eq!(
            exec.calls,
            vec![
                "add 162.159.192.1/32",
                "add 0.0.0.0/1",
                "add 128.0.0.0/1",
                "add ::/1",
                "add 8000::/1",
                "set_dns",
                "restore_dns",
                "remove 8000::/1",
                "remove ::/1",
                "remove 128.0.0.0/1",
                "remove 0.0.0.0/1",
                "remove 162.159.192.1/32",
            ]
        );
        assert_eq!(tx.applied_count(), 0);
    }

    #[test]
    fn failure_mid_apply_rolls_back_applied_only() {
        let mut tx = RouteTransaction::new(sample_plan());
        let mut exec = FakeExecutor {
            calls: Vec::new(),
            fail_at: Some(2), // second tunnel route fails
        };
        let err = tx.execute(&mut exec).unwrap_err();
        match err {
            RouteError::ApplyFailed {
                rolled_back,
                rollback_failures,
                ..
            } => {
                assert_eq!(rolled_back, 2);
                assert!(rollback_failures.is_empty());
            }
            other => panic!("expected ApplyFailed, got {other:?}"),
        }
        assert_eq!(
            exec.calls,
            vec![
                "add 162.159.192.1/32",
                "add 0.0.0.0/1",
                "add 128.0.0.0/1",
                "remove 0.0.0.0/1",
                "remove 162.159.192.1/32",
            ]
        );
    }

    #[test]
    fn stub_executor_changes_nothing() {
        let mut tx = RouteTransaction::new(sample_plan());
        let err = tx.execute(&mut StubExecutor).unwrap_err();
        assert!(matches!(err, RouteError::ApplyFailed { .. }));
        assert_eq!(tx.applied_count(), 0);
    }

    #[test]
    fn invalid_plan_rejected() {
        assert!(IpNet::new("10.0.0.0".parse().unwrap(), 33).is_err());
        assert!(RoutePlan::full_tunnel_v4(
            0,
            "1.2.3.4".parse().unwrap(),
            "192.168.1.1".parse().unwrap(),
            7,
            vec![],
            vec![]
        )
        .is_err());
    }

    #[test]
    fn plan_without_bypass_is_tunnel_and_dns_only() {
        let plan = RoutePlan::full_tunnel_v4_optional_bypass(
            42,
            None,
            vec!["1.1.1.1".parse().unwrap()],
            vec![],
        )
        .unwrap();
        assert!(plan.bypass.is_empty());
        assert_eq!(plan.steps().len(), 5);
        assert!(RoutePlan::full_tunnel_v4_optional_bypass(0, None, vec![], vec![]).is_err());
    }
}
