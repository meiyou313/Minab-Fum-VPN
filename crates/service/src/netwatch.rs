//! Network-change / sleep-wake recovery (phase 7).
//!
//! Android mirrors: auto-reconnect backoff 5/15/30/60/120 s
//! repeating forever (`RECONNECT_BACKOFF_S`), connectivity
//! callback retries immediately when the network returns, and
//! the UI is told CONNECTING/DEGRADED — never a fake CONNECTED
//! — while recovery runs. Windows has no connectivity callback
//! wired here yet, so a polling thread snapshots the physical
//! default route every [`POLL_INTERVAL`] and also detects
//! sleep/wake by wall-clock vs monotonic divergence.
//!
//! The thread only *detects* and queues an event; execution
//! (route/DNS re-apply, transport restart) happens in
//! `state.rs` on the next IPC status poll, because the state
//! machine owns the transport/session and the IPC server owns
//! the state mutex. The UI polls status regularly, so recovery
//! starts within about a poll of detection; meanwhile the
//! reported state is Degraded, not Connected.
//!
//! Decision logic is pure ([`decide`]) and unit-tested.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use crate::routes_win::{default_ipv4_route, DefaultRoute};

pub const POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Android `RECONNECT_BACKOFF_S`: last entry repeats forever.
pub const RECONNECT_BACKOFF_SECS: [u64; 5] = [5, 15, 30, 60, 120];

pub fn backoff_for_attempt(attempt: u32) -> Duration {
    let index = (attempt as usize).min(RECONNECT_BACKOFF_SECS.len() - 1);
    Duration::from_secs(RECONNECT_BACKOFF_SECS[index])
}

/// What the watcher observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetEvent {
    NoChange,
    /// Default gateway/interface changed (Wi-Fi switch, VPN
    /// underlay change, DHCP move...).
    GatewayChanged {
        old: Option<DefaultRoute>,
        new: DefaultRoute,
    },
    /// No default route at all (network gone).
    GatewayLost,
    /// Default route came back after being lost.
    GatewayRestored { new: DefaultRoute },
    /// Wall clock jumped far ahead of monotonic time: the
    /// machine slept (or the clock was set). Routes/DNS and
    /// the transport must be re-validated either way.
    WakeFromSleep { slept_secs: u64 },
}

impl NetEvent {
    pub fn describe(&self) -> String {
        match self {
            NetEvent::NoChange => "no network change".to_string(),
            NetEvent::GatewayChanged { old, new } => format!(
                "default gateway changed: {:?} -> {} via interface {}",
                old.map(|r| r.gateway.to_string()),
                new.gateway,
                new.interface_index
            ),
            NetEvent::GatewayLost => "default gateway lost (network gone)".to_string(),
            NetEvent::GatewayRestored { new } => format!(
                "default gateway restored: {} via interface {}",
                new.gateway, new.interface_index
            ),
            NetEvent::WakeFromSleep { slept_secs } => {
                format!("woke from sleep (~{slept_secs}s); re-validating tunnel")
            }
        }
    }
}

/// Classify one snapshot transition. Pure.
pub fn classify(
    previous: Option<DefaultRoute>,
    current: Option<DefaultRoute>,
) -> NetEvent {
    match (previous, current) {
        (Some(old), Some(new)) => {
            if old.gateway == new.gateway && old.interface_index == new.interface_index {
                NetEvent::NoChange
            } else {
                NetEvent::GatewayChanged {
                    old: Some(old),
                    new,
                }
            }
        }
        (Some(_), None) => NetEvent::GatewayLost,
        (None, Some(new)) => NetEvent::GatewayRestored { new },
        (None, None) => NetEvent::NoChange,
    }
}

/// Sleep detection: wall elapsed exceeding monotonic elapsed
/// by more than the threshold means the process was frozen.
/// Pure given the two elapsed durations.
pub fn detect_sleep(wall_elapsed: Duration, monotonic_elapsed: Duration) -> Option<u64> {
    let threshold = Duration::from_secs(30);
    if wall_elapsed > monotonic_elapsed + threshold {
        Some((wall_elapsed - monotonic_elapsed).as_secs())
    } else {
        None
    }
}

/// What recovery should do. Executed by `state.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAction {
    None,
    /// Rebuild + re-apply the route/DNS plan against the new
    /// physical gateway; transport keeps running.
    ReapplyRoutesDns,
    /// Full session teardown + reconnect after `delay`
    /// (auto-reconnect backoff). Degraded meanwhile.
    RestartTransport { delay: Duration },
    /// Nothing useful can run yet (no network, or
    /// auto-reconnect off): report Degraded and re-check
    /// after `delay`.
    DegradedWait { delay: Duration },
}

/// Pure recovery policy.
///
/// - Not connected: nothing (a disconnected service must not
///   resurrect a tunnel on network change).
/// - Gateway lost: wait; restarting into a dead network only
///   burns the attempt budget.
/// - Gateway changed/restored, wake: re-apply routes/DNS
///   first (cheap, keeps the transport). `state.rs` escalates
///   to [`RecoveryAction::RestartTransport`] when re-apply
///   fails or the transport reports Degraded/Failed, using
///   [`restart_action`] for the backoff.
pub fn decide(event: &NetEvent, connected: bool) -> RecoveryAction {
    if !connected {
        return RecoveryAction::None;
    }
    match event {
        NetEvent::NoChange => RecoveryAction::None,
        NetEvent::GatewayLost => RecoveryAction::DegradedWait {
            delay: backoff_for_attempt(0),
        },
        NetEvent::GatewayChanged { .. }
        | NetEvent::GatewayRestored { .. }
        | NetEvent::WakeFromSleep { .. } => RecoveryAction::ReapplyRoutesDns,
    }
}

/// Escalation when re-apply failed or the transport died:
/// restart with Android backoff when auto-reconnect is on,
/// otherwise Degraded and wait for the user (never silently
/// reconnect against the setting, never fake Connected).
pub fn restart_action(auto_reconnect: bool, attempt: u32) -> RecoveryAction {
    if auto_reconnect {
        RecoveryAction::RestartTransport {
            delay: backoff_for_attempt(attempt),
        }
    } else {
        RecoveryAction::DegradedWait {
            delay: backoff_for_attempt(attempt),
        }
    }
}

/// Polling watcher thread. Queues at most one pending event
/// (newest wins — recovery re-reads the live snapshot anyway).
pub struct NetWatcher {
    stop: Arc<AtomicBool>,
    pending: Arc<Mutex<Option<NetEvent>>>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl NetWatcher {
    /// Start watching from `baseline` (snapshot taken at
    /// connect). On non-Windows the snapshot call errors and
    /// the thread exits immediately — detection is honestly
    /// absent there, not faked.
    pub fn start(baseline: Option<DefaultRoute>) -> NetWatcher {
        let stop = Arc::new(AtomicBool::new(false));
        let pending: Arc<Mutex<Option<NetEvent>>> = Arc::new(Mutex::new(None));
        let thread_stop = Arc::clone(&stop);
        let thread_pending = Arc::clone(&pending);
        let join = std::thread::Builder::new()
            .name("minab-fum-netwatch".to_string())
            .spawn(move || {
                let mut previous = baseline;
                let mut last_wall = SystemTime::now();
                let mut last_mono = Instant::now();
                // NotifyRouteChange2 wakeup (Windows): route
                // changes set `dirty` so the snapshot runs within
                // ~250 ms instead of waiting out the poll. The
                // 5 s poll remains the fallback (sleep detection
                // and any missed notification).
                let dirty = Arc::new(AtomicBool::new(false));
                let notify_handle = register_route_notify(&dirty);
                while !thread_stop.load(Ordering::SeqCst) {
                    let mut waited = Duration::ZERO;
                    while waited < POLL_INTERVAL
                        && !thread_stop.load(Ordering::SeqCst)
                        && !dirty.load(Ordering::SeqCst)
                    {
                        std::thread::sleep(Duration::from_millis(250));
                        waited += Duration::from_millis(250);
                    }
                    dirty.store(false, Ordering::SeqCst);
                    if thread_stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let wall_elapsed = last_wall.elapsed().unwrap_or(Duration::ZERO);
                    let mono_elapsed = last_mono.elapsed();
                    last_wall = SystemTime::now();
                    last_mono = Instant::now();
                    if let Some(slept_secs) = detect_sleep(wall_elapsed, mono_elapsed) {
                        queue(&thread_pending, NetEvent::WakeFromSleep { slept_secs });
                        // Re-baseline after wake; the gateway
                        // comparison below would also fire, but
                        // one event is enough to trigger
                        // re-validation.
                        if let Ok(current) = default_ipv4_route() {
                            previous = current;
                        }
                        continue;
                    }
                    match default_ipv4_route() {
                        Ok(current) => {
                            let event = classify(previous, current);
                            if event != NetEvent::NoChange {
                                queue(&thread_pending, event);
                            }
                            previous = current;
                        }
                        Err(_) => {
                            // Snapshot unavailable (non-Windows
                            // or IP Helper error): stop rather
                            // than spin claiming coverage.
                            break;
                        }
                    }
                }
                cancel_route_notify(notify_handle);
            })
            .ok();
        NetWatcher {
            stop,
            pending,
            join,
        }
    }

    /// Take the pending event, if any.
    pub fn take_pending(&self) -> Option<NetEvent> {
        self.pending.lock().ok().and_then(|mut slot| slot.take())
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for NetWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Register a `NotifyRouteChange2` callback that only sets
/// `dirty`. Returns the notification handle (0 = unavailable;
/// polling still covers detection). The callback context is a
/// leaked `Arc` clone released in `cancel_route_notify` —
/// actually kept alive for the thread lifetime via the handle
/// value encoding the pointer; see below.
#[cfg(windows)]
fn register_route_notify(dirty: &Arc<AtomicBool>) -> usize {
    use std::ffi::c_void;
    type Callback = unsafe extern "system" fn(*mut c_void, *const c_void, i32);
    extern "system" {
        fn NotifyRouteChange2(
            family: u16,
            callback: Callback,
            caller_context: *mut c_void,
            initial_notification: i32,
            notification_handle: *mut *mut c_void,
        ) -> u32;
    }
    unsafe extern "system" fn on_route_change(
        context: *mut c_void,
        _row: *const c_void,
        _notification_type: i32,
    ) {
        if !context.is_null() {
            (*(context as *const AtomicBool)).store(true, Ordering::SeqCst);
        }
    }
    // Leak one Arc clone as the callback context; reclaimed in
    // cancel_route_notify after CancelMibChangeNotify2 returns
    // (no further callbacks can fire then).
    let context = Arc::into_raw(Arc::clone(dirty)) as *mut c_void;
    let mut handle: *mut c_void = std::ptr::null_mut();
    // AF_UNSPEC = 0: both IPv4 and IPv6 route changes.
    let status = unsafe {
        NotifyRouteChange2(0, on_route_change, context, 0, &mut handle)
    };
    if status != 0 || handle.is_null() {
        unsafe {
            drop(Arc::from_raw(context as *const AtomicBool));
        }
        return 0;
    }
    // Encode handle+context in one usize pair via a leaked box.
    Box::into_raw(Box::new((handle as usize, context as usize))) as usize
}

#[cfg(not(windows))]
fn register_route_notify(_dirty: &Arc<AtomicBool>) -> usize {
    0
}

#[cfg(windows)]
fn cancel_route_notify(encoded: usize) {
    use std::ffi::c_void;
    extern "system" {
        fn CancelMibChangeNotify2(handle: *mut c_void) -> u32;
    }
    if encoded == 0 {
        return;
    }
    let pair = unsafe { Box::from_raw(encoded as *mut (usize, usize)) };
    unsafe {
        CancelMibChangeNotify2(pair.0 as *mut c_void);
        drop(Arc::from_raw(pair.1 as *const AtomicBool));
    }
}

#[cfg(not(windows))]
fn cancel_route_notify(_encoded: usize) {}

fn queue(pending: &Arc<Mutex<Option<NetEvent>>>, event: NetEvent) {
    if let Ok(mut slot) = pending.lock() {
        *slot = Some(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn route(gateway: &str, index: u32) -> DefaultRoute {
        DefaultRoute {
            gateway: gateway.parse::<IpAddr>().unwrap(),
            interface_index: index,
            metric: 10,
        }
    }

    #[test]
    fn classify_transitions() {
        let a = route("192.168.1.1", 7);
        let b = route("10.0.0.1", 9);
        assert_eq!(classify(Some(a), Some(a)), NetEvent::NoChange);
        assert!(matches!(
            classify(Some(a), Some(b)),
            NetEvent::GatewayChanged { .. }
        ));
        assert_eq!(classify(Some(a), None), NetEvent::GatewayLost);
        assert!(matches!(
            classify(None, Some(b)),
            NetEvent::GatewayRestored { .. }
        ));
        assert_eq!(classify(None, None), NetEvent::NoChange);
        // Metric-only change is not a network change.
        let mut a2 = a;
        a2.metric = 99;
        assert_eq!(classify(Some(a), Some(a2)), NetEvent::NoChange);
    }

    #[test]
    fn sleep_detection_threshold() {
        assert_eq!(
            detect_sleep(Duration::from_secs(5), Duration::from_secs(5)),
            None
        );
        assert_eq!(
            detect_sleep(Duration::from_secs(3605), Duration::from_secs(5)),
            Some(3600)
        );
        // Small clock adjustments do not trigger recovery.
        assert_eq!(
            detect_sleep(Duration::from_secs(20), Duration::from_secs(5)),
            None
        );
    }

    #[test]
    fn policy_decisions() {
        let changed = NetEvent::GatewayChanged {
            old: Some(route("192.168.1.1", 7)),
            new: route("10.0.0.1", 9),
        };
        // Disconnected: never resurrect.
        assert_eq!(decide(&changed, false), RecoveryAction::None);
        assert_eq!(decide(&changed, true), RecoveryAction::ReapplyRoutesDns);
        assert_eq!(
            decide(&NetEvent::GatewayLost, true),
            RecoveryAction::DegradedWait {
                delay: Duration::from_secs(5)
            }
        );
        assert_eq!(
            decide(&NetEvent::WakeFromSleep { slept_secs: 60 }, true),
            RecoveryAction::ReapplyRoutesDns
        );
        assert_eq!(decide(&NetEvent::NoChange, true), RecoveryAction::None);
    }

    #[test]
    fn restart_backoff_mirrors_android() {
        let delays: Vec<u64> = (0..7)
            .map(|attempt| match restart_action(true, attempt) {
                RecoveryAction::RestartTransport { delay } => delay.as_secs(),
                other => panic!("expected restart, got {other:?}"),
            })
            .collect();
        assert_eq!(delays, vec![5, 15, 30, 60, 120, 120, 120]);
        // Auto-reconnect off: degraded wait, no restart.
        assert!(matches!(
            restart_action(false, 0),
            RecoveryAction::DegradedWait { .. }
        ));
    }
}
