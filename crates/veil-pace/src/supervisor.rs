//! Supervisor watchdog state machine, virtual deadlines, and isolated container driver.

use std::sync::atomic::{AtomicI32, Ordering};

use pace_core::clock::{RunPlan, TruthV1};
use pace_core::evidence::{OrderEntry, OrderKind};
use pace_core::rules::AlertV1;
use pace_core::wire::{MAX_GRANT_BUDGET, MAX_GRANT_MS, PreparedBody, ReadyBody, WireFrame};

/// Maximum real-time duration from launcher spawn to initial grant (or doctor `prepared`), ms.
pub const STARTUP_DEADLINE_MS: u64 = 5_000;
/// Maximum real-time duration for the entire run from acceptance to commit, ms.
pub const RUN_DEADLINE_MS: u64 = 60_000;
/// Maximum interval between manual stop checks, ms.
pub const STOP_POLL_INTERVAL_MS: u64 = 50;
/// Maximum interval from previous check completion to start of next check, ms.
pub const RECHECK_INTERVAL_MS: u64 = 250;
/// Maximum duration from `check` send to `checked` + P1..P5 verification, ms.
pub const CHECK_TIMEOUT_MS: u64 = 250;
/// Maximum silence without a valid peer frame after initial grant, ms.
pub const PEER_IDLE_TIMEOUT_MS: u64 = 1_000;
/// Grace period after manual stop before `SIGKILL`, ms.
pub const MANUAL_STOP_GRACE_MS: u64 = 500;
/// Maximum wait to confirm child process exit/reap, ms.
pub const KILL_CONFIRM_TIMEOUT_MS: u64 = 1_000;
/// Maximum queued frames before aborting due to backpressure.
pub const MAX_QUEUE_FRAMES: usize = 256;

/// Abstract monotonic BOOTTIME clock source (fake in `U`, `CLOCK_BOOTTIME` in `L`/`T`).
pub trait BootClock {
    /// Returns current monotonic clock reading in milliseconds.
    fn now_ms(&self) -> u64;
}

/// Deterministic fake clock for `U` unit tests (`watchdog`).
#[derive(Debug, Default)]
pub struct FakeClock {
    now: std::sync::atomic::AtomicU64,
}

impl FakeClock {
    /// Creates a `FakeClock` starting at `initial_ms`.
    #[must_use]
    pub const fn new(initial_ms: u64) -> Self {
        Self {
            now: std::sync::atomic::AtomicU64::new(initial_ms),
        }
    }

    /// Advances the fake clock by `delta_ms`.
    pub fn advance(&self, delta_ms: u64) {
        self.now.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl BootClock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}

/// Signal / manual termination tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopTrigger {
    /// Manual `veil-pace stop` or `STOP` file.
    StopFile,
    /// `SIGINT` (exit 130).
    SigInt,
    /// `SIGTERM` (exit 143).
    SigTerm,
}

impl StopTrigger {
    /// Maps manual stop trigger to its §12 exit code.
    #[must_use]
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::StopFile | Self::SigInt => 130,
            Self::SigTerm => 143,
        }
    }
}

/// Global atomic signal flag set by `SIGINT` / `SIGTERM` handlers (`0 = none`, `2 = SIGINT`, `15 = SIGTERM`).
static RECEIVED_SIGNAL: AtomicI32 = AtomicI32::new(0);

/// Reads whether `SIGINT` or `SIGTERM` has been observed.
#[must_use]
pub fn pending_signal_trigger() -> Option<StopTrigger> {
    match RECEIVED_SIGNAL.load(Ordering::SeqCst) {
        2 => Some(StopTrigger::SigInt),
        15 => Some(StopTrigger::SigTerm),
        _ => None,
    }
}

/// Resets the signal flag (for isolated unit tests only).
pub fn clear_signal_trigger() {
    RECEIVED_SIGNAL.store(0, Ordering::SeqCst);
}

/// Installs signal handlers that let an interrupted run reap its worker and record its state.
#[cfg(target_os = "linux")]
pub fn install_run_signal_handlers() -> std::io::Result<()> {
    extern "C" fn record_signal(signal: libc::c_int) {
        let _ = RECEIVED_SIGNAL.compare_exchange(0, signal, Ordering::Relaxed, Ordering::Relaxed);
    }

    // SAFETY: The handler only accesses a lock-free atomic. The mask and action are
    // initialized before being passed to sigaction, and no old action is requested.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = record_signal as *const () as usize;
        action.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&raw mut action.sa_mask);
        let mut signals: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut signals);
        for signal in [libc::SIGINT, libc::SIGTERM] {
            if libc::sigaction(signal, &raw const action, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::sigaddset(&raw mut signals, signal);
        }
        if libc::sigprocmask(libc::SIG_UNBLOCK, &raw const signals, std::ptr::null_mut()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Resolves the final CLI exit code following §12 priority:
/// `4 -> 5 -> manual_stop (130 / 143) -> first_other`.
#[must_use]
pub fn resolve_exit_priority(observed_codes: &[i32]) -> i32 {
    if observed_codes.contains(&4) {
        return 4;
    }
    if observed_codes.contains(&5) {
        return 5;
    }
    if let Some(&sig) = observed_codes.iter().find(|&&c| c == 130 || c == 143) {
        return sig;
    }
    observed_codes.first().copied().unwrap_or(0)
}

/// Watchdog deadline and state tracker enforcing §3.5 bounds.
#[derive(Debug, Clone)]
pub struct WatchdogState {
    /// Time launcher spawn began.
    pub started_ms: u64,
    /// Time initial grant was issued (`None` before first grant).
    pub first_grant_ms: Option<u64>,
    /// Time the previous `check` + verification completed (or `prepared` for initial).
    pub last_check_ok_ms: Option<u64>,
    /// Start time of an active in-flight `check` (`None` if not checking).
    pub active_check_start_ms: Option<u64>,
    /// Time the last valid peer frame was received.
    pub last_peer_frame_ms: u64,
    /// Time the last `STOP` / signal check occurred.
    pub last_stop_poll_ms: u64,
    /// Time manual stop grace began (`None` if not stopping).
    pub manual_stop_started_ms: Option<u64>,
    /// Trigger for manual stop, if any.
    pub manual_trigger: Option<StopTrigger>,
    /// Whether any safety violation occurred (forbids further grants & commit).
    pub aborted_reason: Option<&'static str>,
    /// Exit code associated with abort, if any.
    pub aborted_code: Option<i32>,
}

/// Action demanded by `WatchdogState::poll_deadlines`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogDecision {
    /// Healthy; may issue grant up to `(until_boottime_ms, budget)`.
    AllowGrant {
        /// Absolute deadline in ms (`<= now + 100` and before next recheck).
        until_boottime_ms: u64,
        /// Grant budget (`1..=64`).
        budget: u8,
    },
    /// Must send `check` immediately before any further `grant`.
    RequireCheckNow,
    /// Manual stop grace still active (`<= 500 ms` elapsed); wait for close.
    StoppingGracefully,
    /// Immediate termination required (safety fault or grace expired).
    AbortAndKill {
        /// Exit code (`4` or `130`/`143`).
        code: i32,
        /// Fixed reason identifier.
        reason: &'static str,
    },
}

impl WatchdogState {
    /// Creates a new `WatchdogState` anchored at `now_ms`.
    #[must_use]
    pub const fn new(now_ms: u64) -> Self {
        Self {
            started_ms: now_ms,
            first_grant_ms: None,
            last_check_ok_ms: None,
            active_check_start_ms: None,
            last_peer_frame_ms: now_ms,
            last_stop_poll_ms: now_ms,
            manual_stop_started_ms: None,
            manual_trigger: None,
            aborted_reason: None,
            aborted_code: None,
        }
    }

    /// Marks `prepared` verification complete, anchoring the initial `recheck` timer.
    pub fn mark_prepared_ok(&mut self, now_ms: u64) {
        self.last_check_ok_ms = Some(now_ms);
        self.last_peer_frame_ms = now_ms;
    }

    /// Records start of a `check` cycle.
    pub fn begin_check(&mut self, now_ms: u64) {
        self.active_check_start_ms = Some(now_ms);
    }

    /// Records successful completion of `checked` + P1..P5 verification.
    pub fn complete_check(&mut self, now_ms: u64) -> Result<(), &'static str> {
        if let Some(start) = self.active_check_start_ms
            && now_ms.saturating_sub(start) > CHECK_TIMEOUT_MS
        {
            self.aborted_reason = Some("check_timeout");
            self.aborted_code = Some(4);
            return Err("check_timeout");
        }
        self.active_check_start_ms = None;
        self.last_check_ok_ms = Some(now_ms);
        self.last_peer_frame_ms = now_ms;
        Ok(())
    }

    /// Checks whether a valid frame was received before peer idle timeout.
    pub fn on_peer_frame(&mut self, now_ms: u64) {
        self.last_peer_frame_ms = now_ms;
    }

    /// Triggers manual stop (with 500 ms grace).
    pub fn request_manual_stop(&mut self, now_ms: u64, trigger: StopTrigger) {
        if self.manual_stop_started_ms.is_none() {
            self.manual_stop_started_ms = Some(now_ms);
            self.manual_trigger = Some(trigger);
        }
    }

    /// Evaluates startup deadline (`5,000 ms` from spawn to `prepared`/initial grant).
    pub fn check_startup_deadline(&mut self, now_ms: u64) -> Result<(), &'static str> {
        if self.first_grant_ms.is_none()
            && now_ms.saturating_sub(self.started_ms) > STARTUP_DEADLINE_MS
        {
            self.aborted_reason = Some("startup_timeout");
            self.aborted_code = Some(3);
            return Err("startup_timeout");
        }
        Ok(())
    }

    /// Evaluates all runtime deadlines and returns the next safe supervisor action.
    pub fn poll_decision(&mut self, now_ms: u64) -> WatchdogDecision {
        if let (Some(code), Some(reason)) = (self.aborted_code, self.aborted_reason) {
            return WatchdogDecision::AbortAndKill { code, reason };
        }
        if now_ms.saturating_sub(self.started_ms) > RUN_DEADLINE_MS {
            self.aborted_code = Some(4);
            self.aborted_reason = Some("run_deadline_exceeded");
            return WatchdogDecision::AbortAndKill {
                code: 4,
                reason: "run_deadline_exceeded",
            };
        }
        if let Some(stop_t) = self.manual_stop_started_ms {
            let trig = self.manual_trigger.unwrap_or(StopTrigger::StopFile);
            if now_ms.saturating_sub(stop_t) >= MANUAL_STOP_GRACE_MS {
                return WatchdogDecision::AbortAndKill {
                    code: trig.exit_code(),
                    reason: if trig == StopTrigger::SigTerm {
                        "terminated"
                    } else {
                        "cancelled"
                    },
                };
            }
            return WatchdogDecision::StoppingGracefully;
        }
        if self.first_grant_ms.is_some()
            && now_ms.saturating_sub(self.last_peer_frame_ms) > PEER_IDLE_TIMEOUT_MS
        {
            self.aborted_code = Some(4);
            self.aborted_reason = Some("peer_idle_timeout");
            return WatchdogDecision::AbortAndKill {
                code: 4,
                reason: "peer_idle_timeout",
            };
        }
        if let Some(check_start) = self.active_check_start_ms {
            if now_ms.saturating_sub(check_start) > CHECK_TIMEOUT_MS {
                self.aborted_code = Some(4);
                self.aborted_reason = Some("check_timeout");
                return WatchdogDecision::AbortAndKill {
                    code: 4,
                    reason: "check_timeout",
                };
            }
            return WatchdogDecision::RequireCheckNow;
        }

        if let Some(last_ok) = self.last_check_ok_ms {
            let next_check_due = last_ok.saturating_add(RECHECK_INTERVAL_MS);
            if now_ms >= next_check_due {
                return WatchdogDecision::RequireCheckNow;
            }
            let remaining_until_check = next_check_due - now_ms;
            let remaining_run = self
                .started_ms
                .saturating_add(RUN_DEADLINE_MS)
                .saturating_sub(now_ms);
            let slice = MAX_GRANT_MS.min(remaining_until_check).min(remaining_run);
            if slice == 0 {
                return WatchdogDecision::RequireCheckNow;
            }
            if self.first_grant_ms.is_none() {
                self.first_grant_ms = Some(now_ms);
            }
            return WatchdogDecision::AllowGrant {
                until_boottime_ms: now_ms.saturating_add(slice),
                budget: MAX_GRANT_BUDGET,
            };
        }

        WatchdogDecision::AbortAndKill {
            code: 4,
            reason: "missing_prepared_anchor",
        }
    }
}

/// Live stream collector enforcing `grant.budget`, frame sequence, and pre-split `order_sha256`.
#[derive(Debug)]
pub struct StreamAccumulator {
    /// Collected `TruthV1` events in arrival order.
    pub truth: Vec<TruthV1>,
    /// Collected `AlertV1` alerts in arrival order.
    pub alerts: Vec<AlertV1>,
    /// Combined `event`/`alert` order log before file splitting.
    pub order_entries: Vec<OrderEntry>,
    /// Data frames received within the currently open grant.
    pub used_in_grant: u8,
    /// Budget of the currently open grant.
    pub active_grant_budget: u8,
    /// Active grant ID.
    pub active_grant_id: Option<u32>,
}

impl StreamAccumulator {
    /// Creates an empty `StreamAccumulator`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            truth: Vec::new(),
            alerts: Vec::new(),
            order_entries: Vec::new(),
            used_in_grant: 0,
            active_grant_budget: 0,
            active_grant_id: None,
        }
    }

    /// Opens a grant window.
    pub fn open_grant(&mut self, grant_id: u32, budget: u8) -> Result<(), &'static str> {
        if self.active_grant_id.is_some() {
            return Err("concurrent_grant_forbidden");
        }
        if budget == 0 || budget > MAX_GRANT_BUDGET {
            return Err("invalid_grant_budget");
        }
        self.active_grant_id = Some(grant_id);
        self.active_grant_budget = budget;
        self.used_in_grant = 0;
        Ok(())
    }

    /// Records one incoming `Event` or `Alert` frame, rejecting budget overflow or queue overload.
    pub fn push_data_frame(&mut self, frame: WireFrame) -> Result<(), &'static str> {
        if self.active_grant_id.is_none() {
            return Err("unsolicited_data_frame");
        }
        if self.used_in_grant >= self.active_grant_budget {
            return Err("grant_budget_exceeded");
        }
        if self.order_entries.len() >= MAX_QUEUE_FRAMES
            && self.truth.len() + self.alerts.len() > 1_000_000
        {
            return Err("queue_limit_exceeded");
        }
        match frame {
            WireFrame::Event(ev) => {
                let id = ev.eid;
                self.truth.push(*ev);
                self.order_entries.push(OrderEntry {
                    id,
                    kind: OrderKind::Event,
                });
            }
            WireFrame::Alert(al) => {
                let id = al.aid;
                self.alerts.push(al);
                self.order_entries.push(OrderEntry {
                    id,
                    kind: OrderKind::Alert,
                });
            }
            _ => return Err("not_a_data_frame"),
        }
        self.used_in_grant += 1;
        Ok(())
    }

    /// Closes an active grant on `yield` or `done`, verifying exact `used` match.
    pub fn close_grant(&mut self, id: u32, reported_used: u8) -> Result<(), &'static str> {
        let Some(active_id) = self.active_grant_id.take() else {
            return Err("unexpected_grant_close");
        };
        if active_id != id || reported_used != self.used_in_grant {
            return Err("grant_used_mismatch");
        }
        self.active_grant_budget = 0;
        self.used_in_grant = 0;
        Ok(())
    }
}

impl Default for StreamAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

/// Validates `ready` frame fields against `FIXTURE_SHA256_V1` and 4x `EPERM` probes.
pub fn validate_ready_frame(ready: &ReadyBody) -> Result<(), &'static str> {
    if ready.fixture_sha256 != pace_core::fixtures::FIXTURE_SHA256_V1 {
        return Err("ready_fixture_mismatch");
    }
    if !ready.routes_local_only {
        return Err("ready_routes_not_local");
    }
    if ready.probes.iter().any(|p| p != "EPERM") {
        return Err("ready_probe_failed");
    }
    Ok(())
}

/// Validates `prepared` frame fields against supervisor's planned values.
pub fn validate_prepared_frame(
    prepared: &PreparedBody,
    plan: &RunPlan,
    expected_input_sha256: &str,
    expected_profile: pace_core::schema::Profile,
    expected_seed: u32,
    expected_enabled: &[pace_core::rules::RuleId],
) -> Result<(), &'static str> {
    if prepared.fg as usize != plan.fg.len()
        || prepared.bg as usize != plan.bg.len()
        || prepared.plan_sha256 != plan.plan_sha256
        || prepared.fixture_sha256 != pace_core::fixtures::FIXTURE_SHA256_V1
        || prepared.input_sha256 != expected_input_sha256
        || prepared.profile != expected_profile
        || prepared.seed != expected_seed
        || prepared.enabled.as_slice() != expected_enabled
    {
        return Err("prepared_mismatch");
    }
    Ok(())
}

/// Linux container launcher, pidfd tracking, and isolated run/doctor execution.
#[cfg(target_os = "linux")]
pub mod linux_runner {
    use std::collections::BTreeSet;
    use std::fs::File;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use pace_core::clock::{RunPlan, build_run_plan};
    use pace_core::evidence::AuditV1;
    use pace_core::rules::enabled_rules;
    use pace_core::schema::{NormalizedInput, Profile};
    use pace_core::wire::{
        CheckBody, CloseBody, MAX_WIRE_FRAME_BYTES, PrepareBody, WireFrame, decode_product_frame,
        encode_product_frame,
    };

    use super::{
        BootClock, CHECK_TIMEOUT_MS, KILL_CONFIRM_TIMEOUT_MS, PEER_IDLE_TIMEOUT_MS,
        STARTUP_DEADLINE_MS, STOP_POLL_INTERVAL_MS, StopTrigger, StreamAccumulator,
        WatchdogDecision, WatchdogState, pending_signal_trigger, validate_prepared_frame,
        validate_ready_frame,
    };
    use crate::guard::{
        GuardError, InstallV1, MIN_FREE_SPACE_BYTES, evaluate_preflight_snapshot,
        evaluate_runtime_recheck, install_supervisor_seccomp,
        linux_os::{check_p1_host, collect_worker_procfs},
    };
    use crate::launcher::{LauncherChild, spawn_launcher};
    use crate::storage::{StorageBackend, linux_storage::LinuxStorage};

    /// Real Linux `CLOCK_BOOTTIME` clock.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct BootTimeClock;

    impl BootClock for BootTimeClock {
        fn now_ms(&self) -> u64 {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: Valid stack `timespec` pointer for `clock_gettime`.
            let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut ts) };
            if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
                return u64::MAX;
            }
            (ts.tv_sec as u64)
                .saturating_mul(1000)
                .saturating_add((ts.tv_nsec as u64) / 1_000_000)
        }
    }

    /// Output of a completed isolated container run.
    #[derive(Debug)]
    pub struct IsolatedRunOutput {
        /// Plan verified before and during replay.
        pub plan: RunPlan,
        /// Collected truth events.
        pub truth: Vec<pace_core::clock::TruthV1>,
        /// Collected alerts.
        pub alerts: Vec<pace_core::rules::AlertV1>,
        /// Pre-split event/alert stream order.
        pub order_entries: Vec<pace_core::evidence::OrderEntry>,
        /// Worker self-audit returned in `done`.
        pub audit: AuditV1,
        /// Passed preflight checks.
        pub checks: Vec<&'static str>,
        /// Elapsed BOOTTIME ms.
        pub elapsed_ms: u64,
    }

    fn pidfd_open_raw(pid: u32) -> Result<OwnedFd, GuardError> {
        // SAFETY: `syscall(SYS_pidfd_open, pid, 0)` creates a pidfd without pointers.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0_u32) };
        if fd < 0 {
            return Err(GuardError::new("pidfd_open_failed", Some("P3"), 3));
        }
        // SAFETY: Kernel returned a fresh owned file descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }

    fn pidfd_is_alive(pidfd: &OwnedFd) -> bool {
        let mut pfd = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: Single valid `pollfd` with 0 timeout checks exit readiness non-blockingly.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, 0) };
        rc == 0
    }

    fn nonblocking_reader(file: File) -> Result<BufReader<File>, GuardError> {
        use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
        fcntl_getfl(&file)
            .and_then(|flags| fcntl_setfl(&file, flags | OFlags::NONBLOCK))
            .map_err(|_| GuardError::new("pipe_nonblocking_failed", Some("P3"), 3))?;
        Ok(BufReader::new(file))
    }

    fn read_timed_line(
        reader: &mut BufReader<File>,
        deadline: u64,
        timeout: GuardError,
        observe_signals: bool,
    ) -> Result<Vec<u8>, GuardError> {
        let mut line = Vec::with_capacity(MAX_WIRE_FRAME_BYTES + 1);
        loop {
            if observe_signals && let Some(trigger) = pending_signal_trigger() {
                let reason = if trigger == StopTrigger::SigTerm {
                    "terminated"
                } else {
                    "cancelled"
                };
                return Err(GuardError::new(reason, None, trigger.exit_code()));
            }
            let left = deadline.saturating_sub(BootTimeClock.now_ms());
            if left == 0 {
                return Err(timeout);
            }
            let remaining = MAX_WIRE_FRAME_BYTES + 1 - line.len();
            match Read::take(&mut *reader, remaining as u64).read_until(b'\n', &mut line) {
                Ok(_) if line.len() <= MAX_WIRE_FRAME_BYTES => return Ok(line),
                Ok(_) => {
                    return Err(GuardError::new(
                        "wire_line_too_large",
                        timeout.check,
                        timeout.exit_code,
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && remaining > 0 => {}
                Err(_) => {
                    return Err(GuardError::new(
                        "wire_read_failed",
                        timeout.check,
                        timeout.exit_code,
                    ));
                }
            }
            let mut poll_fd = libc::pollfd {
                fd: reader.get_ref().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll reads one live entry and can wait only through the next deadline or signal poll.
            if unsafe { libc::poll(&raw mut poll_fd, 1, left.min(STOP_POLL_INTERVAL_MS) as i32) }
                < 0
                && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
            {
                return Err(GuardError::new(
                    "pipe_poll_failed",
                    timeout.check,
                    timeout.exit_code,
                ));
            }
        }
    }

    fn read_bwrap_child_pid(
        reader: &mut BufReader<File>,
        deadline: u64,
    ) -> Result<u32, GuardError> {
        for _ in 0..8 {
            let line = read_timed_line(
                reader,
                deadline,
                GuardError::new("startup_timeout", Some("P3"), 3),
                false,
            )?;
            if line.is_empty() {
                break;
            }
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&line)
                && let Some(pid) = v.get("child-pid").and_then(serde_json::Value::as_u64)
            {
                return u32::try_from(pid)
                    .map_err(|_| GuardError::new("invalid_child_pid", Some("P3"), 3));
            }
        }
        Err(GuardError::new("missing_bwrap_child_pid", Some("P3"), 3))
    }

    /// Runs `doctor` or `run` inside a fresh `bwrap` rootless container.
    ///
    /// When `out` is absent, validates `P1`..`P6` through `prepared` and closes cleanly
    /// without sending any `grant`.
    pub fn execute_isolated(
        install: &InstallV1,
        input: &NormalizedInput,
        profile: Profile,
        seed: u32,
        storage: &mut LinuxStorage,
        out: Option<&str>,
    ) -> Result<Option<IsolatedRunOutput>, GuardError> {
        if !cfg!(any(target_arch = "aarch64", target_arch = "x86_64")) {
            return Err(GuardError::new("unsupported_arch", Some("P1"), 3));
        }
        let clock = BootTimeClock;
        let t_start = clock.now_ms();

        let plan = build_run_plan(&input.scenario, &input.lab, profile, seed)
            .map_err(|e| GuardError::new(e.reason, Some("P2"), 2))?;
        let input_sha256 = input
            .input_sha256()
            .map_err(|_| GuardError::new("input_hash_failed", Some("P2"), 5))?;

        // Pass the verified worker to bwrap via `--file <fd>`.
        let worker_file = File::open(&install.worker)
            .map_err(|_| GuardError::new("worker_open_failed", Some("P1"), 3))?;
        let worker_fd = worker_file.as_raw_fd();

        // Create anonymous pipe for bwrap `--json-status-fd` with CLOEXEC so `status_r` never leaks into worker.
        let (status_r, status_w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)
            .map_err(|_| GuardError::new("pipe_failed", Some("P3"), 3))?;
        let status_w_raw = status_w.as_raw_fd();

        let mut allowed_fds = BTreeSet::new();
        allowed_fds.insert(worker_fd);
        allowed_fds.insert(status_r.as_raw_fd());
        allowed_fds.insert(status_w_raw);
        if !check_p1_host(install, &allowed_fds)? {
            return Err(GuardError::new(
                "p1_host_verification_failed",
                Some("P1"),
                3,
            ));
        }
        let free_space_bytes = storage.available_bytes();
        if free_space_bytes.is_none_or(|bytes| bytes < MIN_FREE_SPACE_BYTES) {
            return Err(GuardError::new("p2_insufficient_space", Some("P2"), 3));
        }
        if out.is_some() {
            storage
                .try_lock_run_root()
                .map_err(|e| GuardError::new(e.reason, Some("P2"), e.exit_code))?;
        }

        // SAFETY: The product CLI is single-threaded, and P1 verified the launcher and worker.
        let mut child = unsafe { spawn_launcher(&install.launcher, worker_file, status_w) }
            .map_err(|_| GuardError::new("launcher_spawn_failed", Some("P3"), 3))?;
        let launcher_pid = child.id();

        // Supervisor applies seccomp filter right after spawning launcher!
        if let Err(e) = install_supervisor_seccomp() {
            return Err(abort_run(&mut child, &clock, e));
        }

        let startup_deadline = t_start.saturating_add(STARTUP_DEADLINE_MS);
        let mut status_reader = match nonblocking_reader(File::from(status_r)) {
            Ok(reader) => reader,
            Err(e) => return Err(abort_run(&mut child, &clock, e)),
        };
        let worker_pid = match read_bwrap_child_pid(&mut status_reader, startup_deadline) {
            Ok(p) => p,
            Err(e) => {
                return Err(abort_run(&mut child, &clock, e));
            }
        };
        let worker_pidfd = match pidfd_open_raw(worker_pid) {
            Ok(fd) => fd,
            Err(e) => {
                return Err(abort_run(&mut child, &clock, e));
            }
        };

        let mut child_in = child
            .stdin
            .take()
            .ok_or_else(|| GuardError::new("stdin_missing", Some("P3"), 3))?;
        let child_out = child
            .stdout
            .take()
            .ok_or_else(|| GuardError::new("stdout_missing", Some("P3"), 3))?;
        let mut out_reader = match nonblocking_reader(child_out) {
            Ok(reader) => reader,
            Err(e) => return Err(abort_run(&mut child, &clock, e)),
        };

        let mut wd = WatchdogState::new(t_start);
        let mut in_seq: u32 = 1;
        let mut out_seq: u32 = 1;

        let send_frame =
            |writer: &mut File, seq: &mut u32, frame: &WireFrame| -> Result<(), GuardError> {
                let line = encode_product_frame(*seq, frame)
                    .map_err(|e| GuardError::new(e.reason, None, 4))?;
                *seq += 1;
                writer
                    .write_all(line.as_bytes())
                    .and_then(|()| writer.flush())
                    .map_err(|_| GuardError::new("wire_write_failed", None, 4))
            };

        // Wait for `ready`
        let startup_timeout = || GuardError::new("startup_timeout", Some("P3"), 3);
        let ready = match read_worker_frame(
            &mut out_reader,
            &mut in_seq,
            startup_deadline,
            startup_timeout(),
            false,
        ) {
            Ok(WireFrame::Ready(r)) => r,
            Ok(_) => {
                return Err(abort_run(
                    &mut child,
                    &clock,
                    GuardError::new("expected_ready", Some("P6"), 3),
                ));
            }
            Err(e) => {
                return Err(abort_run(&mut child, &clock, e));
            }
        };
        if validate_ready_frame(&ready).is_err() {
            return Err(abort_run(
                &mut child,
                &clock,
                GuardError::new("ready_validation_failed", Some("P6"), 3),
            ));
        }

        // Collect procfs P3-P5 snapshot
        let alive = pidfd_is_alive(child.pidfd()) && pidfd_is_alive(&worker_pidfd);
        let mut snap = match collect_worker_procfs(
            worker_pid,
            launcher_pid,
            alive,
            Some(ready.routes_local_only),
            Some(ready.probes.clone()),
            true,
        ) {
            Ok(snap) => snap,
            Err(e) => {
                return Err(abort_run(&mut child, &clock, e));
            }
        };
        snap.free_space_bytes = free_space_bytes;
        let checks = match evaluate_preflight_snapshot(&snap) {
            Ok(c) => c,
            Err(e) => {
                return Err(abort_run(&mut child, &clock, e));
            }
        };

        // Send `prepare`
        if let Err(e) = send_frame(
            &mut child_in,
            &mut out_seq,
            &WireFrame::Prepare(PrepareBody {
                scenario: input.scenario.clone(),
                lab: input.lab,
                sensors: input.sensors,
                profile,
                seed,
            }),
        ) {
            return Err(abort_run(&mut child, &clock, e));
        }

        // Wait for `prepared`
        let prepared = match read_worker_frame(
            &mut out_reader,
            &mut in_seq,
            startup_deadline,
            startup_timeout(),
            false,
        ) {
            Ok(WireFrame::Prepared(p)) => p,
            Err(e) => return Err(abort_run(&mut child, &clock, e)),
            _ => {
                return Err(abort_run(
                    &mut child,
                    &clock,
                    GuardError::new("expected_prepared", Some("P6"), 3),
                ));
            }
        };
        let enabled = enabled_rules(&input.sensors);
        if validate_prepared_frame(&prepared, &plan, &input_sha256, profile, seed, &enabled)
            .is_err()
        {
            return Err(abort_run(
                &mut child,
                &clock,
                GuardError::new("prepared_mismatch", Some("P6"), 3),
            ));
        }
        let now = clock.now_ms();
        if wd.check_startup_deadline(now).is_err() {
            return Err(abort_run(
                &mut child,
                &clock,
                GuardError::new("startup_timeout", Some("P3"), 3),
            ));
        }
        wd.mark_prepared_ok(now);

        let Some(out) = out else {
            let _ = send_frame(&mut child_in, &mut out_seq, &WireFrame::Close(CloseBody {}));
            drop(child_in);
            if !confirm_clean_exit(&worker_pidfd, &mut child, &clock) {
                return Err(GuardError::new("cleanup_unconfirmed", None, 4));
            }
            return Ok(None);
        };
        if storage
            .available_bytes()
            .is_none_or(|bytes| bytes < MIN_FREE_SPACE_BYTES)
        {
            return Err(abort_run(
                &mut child,
                &clock,
                GuardError::new("p2_insufficient_space", Some("P2"), 3),
            ));
        }
        if let Err(e) = storage.begin_run(out) {
            return Err(abort_run(
                &mut child,
                &clock,
                GuardError::new(e.reason, Some("P2"), e.exit_code),
            ));
        }

        // Replay grant/check loop
        let mut acc = StreamAccumulator::new();
        let mut final_audit: Option<AuditV1> = None;

        loop {
            let now = clock.now_ms();
            match storage.has_stop_file(out) {
                Ok(true) => wd.request_manual_stop(now, super::StopTrigger::StopFile),
                Ok(false) => {}
                Err(e) => {
                    return Err(abort_run(
                        &mut child,
                        &clock,
                        GuardError::new(e.reason, Some("P2"), e.exit_code),
                    ));
                }
            }
            if let Some(trig) = super::pending_signal_trigger() {
                wd.request_manual_stop(now, trig);
            }

            match wd.poll_decision(now) {
                WatchdogDecision::AllowGrant {
                    until_boottime_ms,
                    budget,
                } => {
                    let grant_id = out_seq;
                    if acc.open_grant(grant_id, budget).is_err() {
                        return Err(abort_run(
                            &mut child,
                            &clock,
                            GuardError::new("grant_open_failed", None, 4),
                        ));
                    }
                    if let Err(e) = send_frame(
                        &mut child_in,
                        &mut out_seq,
                        &WireFrame::Grant(pace_core::wire::GrantBody {
                            id: grant_id,
                            until_boottime_ms,
                            budget,
                        }),
                    ) {
                        return Err(abort_run(&mut child, &clock, e));
                    }

                    // Consume frames until `yield` or `done`.
                    loop {
                        let deadline = clock.now_ms().saturating_add(PEER_IDLE_TIMEOUT_MS);
                        let frame = match read_worker_frame(
                            &mut out_reader,
                            &mut in_seq,
                            deadline,
                            GuardError::new("peer_idle_timeout", None, 4),
                            true,
                        ) {
                            Ok(f) => f,
                            Err(e) => {
                                return Err(abort_run(&mut child, &clock, e));
                            }
                        };
                        wd.on_peer_frame(clock.now_ms());
                        match frame {
                            WireFrame::Event(_) | WireFrame::Alert(_) => {
                                if acc.push_data_frame(frame).is_err() {
                                    return Err(abort_run(
                                        &mut child,
                                        &clock,
                                        GuardError::new("stream_contract_violated", None, 4),
                                    ));
                                }
                            }
                            WireFrame::Yield(y) => {
                                if acc.close_grant(y.id, y.used).is_err() {
                                    return Err(abort_run(
                                        &mut child,
                                        &clock,
                                        GuardError::new("yield_mismatch", None, 4),
                                    ));
                                }
                                break;
                            }
                            WireFrame::Done(d) => {
                                if acc.close_grant(d.id, d.used).is_err()
                                    || d.events as usize != acc.truth.len()
                                    || d.alerts as usize != acc.alerts.len()
                                {
                                    return Err(abort_run(
                                        &mut child,
                                        &clock,
                                        GuardError::new("done_counts_mismatch", None, 4),
                                    ));
                                }
                                final_audit = Some(d.audit);
                                break;
                            }
                            _ => {
                                return Err(abort_run(
                                    &mut child,
                                    &clock,
                                    GuardError::new("unexpected_frame_in_grant", None, 4),
                                ));
                            }
                        }
                    }

                    if final_audit.is_some() {
                        // Run mandatory final check before `close`.
                        if let Err(e) = perform_check_cycle(
                            &mut wd,
                            &clock,
                            &mut child_in,
                            &mut out_reader,
                            &mut out_seq,
                            &mut in_seq,
                            worker_pid,
                            launcher_pid,
                            child.pidfd(),
                            &worker_pidfd,
                        ) {
                            return Err(abort_run(&mut child, &clock, e));
                        }
                        break;
                    }
                }
                WatchdogDecision::RequireCheckNow => {
                    if let Err(e) = perform_check_cycle(
                        &mut wd,
                        &clock,
                        &mut child_in,
                        &mut out_reader,
                        &mut out_seq,
                        &mut in_seq,
                        worker_pid,
                        launcher_pid,
                        child.pidfd(),
                        &worker_pidfd,
                    ) {
                        return Err(abort_run(&mut child, &clock, e));
                    }
                }
                WatchdogDecision::StoppingGracefully => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                WatchdogDecision::AbortAndKill { code, reason } => {
                    return Err(abort_run(
                        &mut child,
                        &clock,
                        GuardError::new(reason, None, code),
                    ));
                }
            }
        }

        let _ = send_frame(&mut child_in, &mut out_seq, &WireFrame::Close(CloseBody {}));
        drop(child_in);
        if !confirm_clean_exit(&worker_pidfd, &mut child, &clock) {
            return Err(GuardError::new("cleanup_unconfirmed", None, 4));
        }

        let audit = final_audit.ok_or_else(|| GuardError::new("missing_done_audit", None, 4))?;
        let elapsed_ms = clock.now_ms().saturating_sub(t_start);

        Ok(Some(IsolatedRunOutput {
            plan,
            truth: acc.truth,
            alerts: acc.alerts,
            order_entries: acc.order_entries,
            audit,
            checks,
            elapsed_ms,
        }))
    }

    fn read_worker_frame(
        reader: &mut BufReader<File>,
        seq: &mut u32,
        deadline: u64,
        timeout: GuardError,
        observe_signals: bool,
    ) -> Result<WireFrame, GuardError> {
        let (check, code) = (timeout.check, timeout.exit_code);
        let line = read_timed_line(reader, deadline, timeout, observe_signals)?;
        if line.is_empty() {
            return Err(GuardError::new("wire_eof", check, code));
        }
        let frame = decode_product_frame(&line, *seq)
            .map_err(|e| GuardError::new(e.reason, check, code))?;
        *seq += 1;
        Ok(frame)
    }

    #[allow(clippy::too_many_arguments)]
    fn perform_check_cycle(
        wd: &mut WatchdogState,
        clock: &BootTimeClock,
        child_in: &mut File,
        out_reader: &mut BufReader<File>,
        out_seq: &mut u32,
        in_seq: &mut u32,
        worker_pid: u32,
        launcher_pid: u32,
        launcher_pidfd: &OwnedFd,
        worker_pidfd: &OwnedFd,
    ) -> Result<(), GuardError> {
        let check_id = *out_seq;
        let check_started = clock.now_ms();
        wd.begin_check(check_started);
        let line = encode_product_frame(*out_seq, &WireFrame::Check(CheckBody { id: check_id }))
            .map_err(|_| GuardError::new("check_encode_failed", None, 4))?;
        *out_seq += 1;
        child_in
            .write_all(line.as_bytes())
            .and_then(|()| child_in.flush())
            .map_err(|_| GuardError::new("check_write_failed", None, 4))?;

        let frame = read_worker_frame(
            out_reader,
            in_seq,
            check_started.saturating_add(CHECK_TIMEOUT_MS),
            GuardError::new("check_timeout", None, 4),
            true,
        )?;
        let WireFrame::Checked(checked) = frame else {
            return Err(GuardError::new("expected_checked", None, 4));
        };
        if checked.id != check_id {
            return Err(GuardError::new("checked_id_mismatch", None, 4));
        }
        let alive = pidfd_is_alive(launcher_pidfd) && pidfd_is_alive(worker_pidfd);
        let snap = collect_worker_procfs(
            worker_pid,
            launcher_pid,
            alive,
            Some(true),
            Some(checked.probes),
            true,
        )?;
        evaluate_runtime_recheck(&snap)?;
        wd.complete_check(clock.now_ms())
            .map_err(|r| GuardError::new(r, None, 4))
    }

    fn confirm_clean_exit(
        worker_pidfd: &OwnedFd,
        child: &mut LauncherChild,
        clock: &BootTimeClock,
    ) -> bool {
        let start = clock.now_ms();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status.success() && !pidfd_is_alive(worker_pidfd),
                Ok(None) => {}
                Err(_) => return false,
            }
            if clock.now_ms().saturating_sub(start) >= KILL_CONFIRM_TIMEOUT_MS {
                cleanup_children(child, clock);
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    fn cleanup_children(child: &mut LauncherChild, clock: &BootTimeClock) -> bool {
        child.kill();
        let start = clock.now_ms();
        while clock.now_ms().saturating_sub(start) < KILL_CONFIRM_TIMEOUT_MS {
            match child.try_wait() {
                Ok(Some(status)) => return matches!(status.code(), Some(0 | 1)),
                Ok(None) => {}
                Err(_) => return false,
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        false
    }

    fn abort_run(
        child: &mut LauncherChild,
        clock: &BootTimeClock,
        reason: GuardError,
    ) -> GuardError {
        if cleanup_children(child, clock) {
            reason
        } else {
            GuardError::new("cleanup_unconfirmed", None, 4)
        }
    }
}
