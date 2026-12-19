//! Atomic exclusive output storage, `openat2` / `RENAME_NOREPLACE` commit protocol,
//! and strict `verify` / `stop` operations.

use std::collections::BTreeMap;
use std::fmt;

use pace_core::clock::{TruthV1, build_run_plan};
use pace_core::compare::VerifiedRun;
use pace_core::evidence::{LogHashesV1, ManifestCountsV1, ManifestV1, PartialV1, VersionsV1};
use pace_core::fixtures::FIXTURE_SHA256_V1;
use pace_core::matching::{
    canonical_jsonl_and_hash, verify_alerts_and_audit_independently, verify_truth_against_plan,
};
use pace_core::rules::AlertV1;
use pace_core::schema::{
    NormalizedInput, canonical_json_line, sha256_hex, validate_lab, validate_scenario,
    validate_sensors,
};
use pace_core::score::{ReportV1, compute_report, render_single_report_md};
use pace_core::wire::check_json_depth_and_unique_keys;

/// Maximum combined byte size across all read artifacts of a single run (`8 MiB`).
pub const MAX_VERIFY_TOTAL_BYTES: usize = 8 * 1024 * 1024;

/// Validates `--out` / `--base` / `--candidate` name against `^[a-z][a-z0-9-]{0,31}$`.
#[must_use]
pub fn is_valid_run_name(name: &str) -> bool {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 32 {
        return false;
    }
    if !b[0].is_ascii_lowercase() {
        return false;
    }
    b[1..]
        .iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// Structured storage/verification error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageError {
    /// Fixed machine-readable reason identifier.
    pub reason: &'static str,
    /// Exit code (`5` for I/O/existence, `6` for verification mismatch, `7` for not_active).
    pub exit_code: i32,
    /// Optional stream mismatch (`"fg"` or `"bg"`).
    pub stream: Option<&'static str>,
    /// Optional 1-based row index.
    pub index: Option<u32>,
    /// Optional mismatch field.
    pub field: Option<&'static str>,
}

impl StorageError {
    /// Creates a `StorageError`.
    #[must_use]
    pub const fn new(reason: &'static str, exit_code: i32) -> Self {
        Self {
            reason,
            exit_code,
            stream: None,
            index: None,
            field: None,
        }
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.reason)
    }
}

impl std::error::Error for StorageError {}

/// Abstract filesystem backend for testing commit/sync failure injection in `U` (`contracts`)
/// and executing `openat2`/`fsync`/`RENAME_NOREPLACE` in `L`.
pub trait StorageBackend {
    /// Creates the new run directory (`0700`), failing with `output_exists` if already present.
    fn create_run_dir(&mut self, name: &str) -> Result<(), StorageError>;
    /// Synchronizes parent `output_root` after creating the run directory.
    fn fsync_parent_root(&mut self) -> Result<(), StorageError>;
    /// Writes and fsyncs a file (`0600`) inside `<name>/`.
    fn write_and_sync_file(
        &mut self,
        dir: &str,
        file: &str,
        bytes: &[u8],
    ) -> Result<(), StorageError>;
    /// Synchronizes `<name>/` directory metadata before rename.
    fn fsync_run_dir(&mut self, dir: &str) -> Result<(), StorageError>;
    /// Atomically renames `COMPLETE.pending` -> `COMPLETE` with `RENAME_NOREPLACE`.
    fn rename_noreplace_complete(&mut self, dir: &str) -> Result<(), StorageError>;
    /// Synchronizes `<name>/` directory metadata after commit.
    fn fsync_run_dir_post_commit(&mut self, dir: &str) -> Result<(), StorageError>;
    /// Reads all artifacts from `<name>/` safely within `MAX_VERIFY_TOTAL_BYTES`.
    fn read_run_files(&self, dir: &str) -> Result<BTreeMap<String, Vec<u8>>, StorageError>;
    /// Checks whether `<name>/STOP` exists.
    fn has_stop_file(&self, dir: &str) -> Result<bool, StorageError>;
}

/// In-memory mock storage backend supporting fault injection on parent sync and post-commit sync.
#[derive(Debug, Default)]
pub struct MockStorage {
    /// Stored files mapped by `(dir, filename) -> bytes`.
    pub files: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    /// Inject failure on `fsync_parent_root`.
    pub fail_parent_fsync: bool,
    /// Inject failure on `fsync_run_dir_post_commit` (`durability_unknown`).
    pub fail_post_commit_fsync: bool,
    /// Inject failure on writing a specific filename.
    pub fail_write_file: Option<String>,
}

impl StorageBackend for MockStorage {
    fn create_run_dir(&mut self, name: &str) -> Result<(), StorageError> {
        if !is_valid_run_name(name) {
            return Err(StorageError::new("invalid_out_name", 2));
        }
        if self.files.contains_key(name) {
            return Err(StorageError::new("output_exists", 5));
        }
        self.files.insert(name.to_string(), BTreeMap::new());
        Ok(())
    }

    fn fsync_parent_root(&mut self) -> Result<(), StorageError> {
        if self.fail_parent_fsync {
            return Err(StorageError::new("parent_fsync_failed", 5));
        }
        Ok(())
    }

    fn write_and_sync_file(
        &mut self,
        dir: &str,
        file: &str,
        bytes: &[u8],
    ) -> Result<(), StorageError> {
        if self.fail_write_file.as_deref() == Some(file) {
            return Err(StorageError::new("write_failed", 5));
        }
        let d = self
            .files
            .get_mut(dir)
            .ok_or_else(|| StorageError::new("missing_run_dir", 5))?;
        d.insert(file.to_string(), bytes.to_vec());
        Ok(())
    }

    fn fsync_run_dir(&mut self, _dir: &str) -> Result<(), StorageError> {
        Ok(())
    }

    fn rename_noreplace_complete(&mut self, dir: &str) -> Result<(), StorageError> {
        let d = self
            .files
            .get_mut(dir)
            .ok_or_else(|| StorageError::new("missing_run_dir", 5))?;
        if d.contains_key("COMPLETE") {
            return Err(StorageError::new("complete_already_exists", 5));
        }
        let pending = d
            .remove("COMPLETE.pending")
            .ok_or_else(|| StorageError::new("missing_complete_pending", 5))?;
        d.insert("COMPLETE".to_string(), pending);
        Ok(())
    }

    fn fsync_run_dir_post_commit(&mut self, _dir: &str) -> Result<(), StorageError> {
        if self.fail_post_commit_fsync {
            return Err(StorageError::new("durability_unknown", 5));
        }
        Ok(())
    }

    fn read_run_files(&self, dir: &str) -> Result<BTreeMap<String, Vec<u8>>, StorageError> {
        let d = self
            .files
            .get(dir)
            .ok_or_else(|| StorageError::new("missing_run_dir", 6))?;
        let total: usize = d.values().map(Vec::len).sum();
        if total > MAX_VERIFY_TOTAL_BYTES {
            return Err(StorageError::new("artifacts_exceed_8mib", 6));
        }
        Ok(d.clone())
    }

    fn has_stop_file(&self, dir: &str) -> Result<bool, StorageError> {
        Ok(self.files.get(dir).is_some_and(|d| d.contains_key("STOP")))
    }
}

/// Complete validated artifacts ready for atomic persistence.
#[derive(Debug, Clone)]
pub struct PreparedArtifacts {
    /// Serialized `truth.jsonl`.
    pub truth_jsonl: Vec<u8>,
    /// Serialized `alerts.jsonl`.
    pub alerts_jsonl: Vec<u8>,
    /// Serialized `report.json`.
    pub report_json: Vec<u8>,
    /// Serialized `report.md`.
    pub report_md: Vec<u8>,
    /// Serialized `manifest.json`.
    pub manifest_json: Vec<u8>,
    /// `COMPLETE` content (`<manifest_sha256>\n`).
    pub complete_marker: Vec<u8>,
    /// Computed `ReportV1`.
    pub report: ReportV1,
}

/// Builds and verifies all run artifacts in memory before committing to storage.
#[allow(clippy::too_many_arguments)]
pub fn prepare_artifacts_for_commit(
    input: &NormalizedInput,
    profile: pace_core::schema::Profile,
    seed: u32,
    truth: &[TruthV1],
    alerts: &[AlertV1],
    order_entries: &[pace_core::evidence::OrderEntry],
    audit: pace_core::evidence::AuditV1,
    build: pace_core::evidence::BuildInfoV1,
    checks: Vec<&'static str>,
    timing: pace_core::evidence::TimingInfoV1,
) -> Result<PreparedArtifacts, StorageError> {
    let plan = build_run_plan(&input.scenario, &input.lab, profile, seed)
        .map_err(|_| StorageError::new("plan_build_failed", 6))?;
    verify_truth_against_plan(truth, &plan).map_err(|e| StorageError {
        reason: e.reason,
        exit_code: 6,
        stream: e.mismatch.as_ref().map(|m| m.stream),
        index: e.mismatch.as_ref().map(|m| m.index),
        field: e.mismatch.as_ref().map(|m| m.field),
    })?;
    let origins = verify_alerts_and_audit_independently(
        truth,
        alerts,
        &audit,
        &input.sensors,
        Some(order_entries),
    )
    .map_err(|e| StorageError::new(e.reason, 6))?;

    let report = compute_report(
        truth,
        alerts,
        &origins,
        &input.lab,
        &input.sensors,
        profile,
        seed,
    )
    .map_err(|_| StorageError::new("report_compute_failed", 5))?;
    let report_md_str = render_single_report_md(&report);

    let (truth_str, truth_sha256) =
        canonical_jsonl_and_hash(truth).map_err(|_| StorageError::new("truth_encode_failed", 5))?;
    let (alerts_str, alerts_sha256) = canonical_jsonl_and_hash(alerts)
        .map_err(|_| StorageError::new("alerts_encode_failed", 5))?;
    let report_json_str =
        canonical_json_line(&report).map_err(|_| StorageError::new("report_encode_failed", 5))?;
    let report_json_sha256 = sha256_hex(report_json_str.as_bytes());
    let report_md_sha256 = sha256_hex(report_md_str.as_bytes());
    let input_sha256 = input
        .input_sha256()
        .map_err(|_| StorageError::new("input_hash_failed", 5))?;

    let manifest = ManifestV1 {
        v: 1,
        state: "complete".to_string(),
        scenario: input.scenario.clone(),
        lab: input.lab,
        sensors: input.sensors,
        profile,
        seed,
        versions: VersionsV1::product_v1(),
        build,
        input_sha256,
        fixture_sha256: FIXTURE_SHA256_V1.to_string(),
        plan_sha256: plan.plan_sha256,
        logs: LogHashesV1 {
            truth_sha256,
            alerts_sha256,
            report_json_sha256,
            report_md_sha256,
        },
        counts: ManifestCountsV1 {
            fg: plan.fg.len() as u32,
            bg: plan.bg.len() as u32,
            alerts: alerts.len() as u32,
        },
        audit,
        checks: checks.into_iter().map(str::to_string).collect(),
        timing,
    };

    let manifest_json_str = canonical_json_line(&manifest)
        .map_err(|_| StorageError::new("manifest_encode_failed", 5))?;
    let manifest_sha256 = sha256_hex(manifest_json_str.as_bytes());
    let complete_marker = format!("{manifest_sha256}\n").into_bytes();

    Ok(PreparedArtifacts {
        truth_jsonl: truth_str.into_bytes(),
        alerts_jsonl: alerts_str.into_bytes(),
        report_json: report_json_str.into_bytes(),
        report_md: report_md_str.into_bytes(),
        manifest_json: manifest_json_str.into_bytes(),
        complete_marker,
        report,
    })
}

/// Persists artifacts strictly in §4 order:
/// create dir -> fsync parent -> logs -> reports -> manifest -> COMPLETE.pending -> fsync dir ->
/// RENAME_NOREPLACE -> post-commit fsync (`durability_unknown` with exit 5 while keeping `COMPLETE`).
pub fn commit_artifacts<S: StorageBackend>(
    storage: &mut S,
    dir: &str,
    artifacts: &PreparedArtifacts,
) -> Result<(), StorageError> {
    storage.create_run_dir(dir)?;
    storage.fsync_parent_root()?;
    if storage.has_stop_file(dir)? {
        return Err(StorageError::new("cancelled", 130));
    }
    storage.write_and_sync_file(dir, "truth.jsonl", &artifacts.truth_jsonl)?;
    storage.write_and_sync_file(dir, "alerts.jsonl", &artifacts.alerts_jsonl)?;
    storage.write_and_sync_file(dir, "report.json", &artifacts.report_json)?;
    storage.write_and_sync_file(dir, "report.md", &artifacts.report_md)?;
    storage.write_and_sync_file(dir, "manifest.json", &artifacts.manifest_json)?;
    storage.write_and_sync_file(dir, "COMPLETE.pending", &artifacts.complete_marker)?;
    storage.fsync_run_dir(dir)?;
    if storage.has_stop_file(dir)? {
        return Err(StorageError::new("cancelled", 130));
    }
    storage.rename_noreplace_complete(dir)?;
    storage.fsync_run_dir_post_commit(dir)?;
    Ok(())
}

/// Writes `partial.json` on abort before commit.
pub fn write_partial_marker<S: StorageBackend>(
    storage: &mut S,
    dir: &str,
    reason: &str,
    events: u32,
    alerts: u32,
) -> Result<(), StorageError> {
    let partial = PartialV1 {
        v: 1,
        state: "partial".to_string(),
        reason: reason.to_string(),
        events,
        alerts,
    };
    let line =
        canonical_json_line(&partial).map_err(|_| StorageError::new("partial_encode_failed", 5))?;
    storage.write_and_sync_file(dir, "partial.json", line.as_bytes())?;
    storage.fsync_run_dir(dir)
}

/// Verifies a completed run directory strictly from the read files (no re-opening paths).
pub fn verify_run_from_backend<S: StorageBackend>(
    storage: &S,
    dir: &str,
) -> Result<VerifiedRun, StorageError> {
    if !is_valid_run_name(dir) {
        return Err(StorageError::new("invalid_out_name", 2));
    }
    let files = storage.read_run_files(dir)?;
    verify_run_snapshot(&files)
}

pub(crate) fn verify_run_snapshot(
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<VerifiedRun, StorageError> {
    if files.contains_key("COMPLETE.pending") || files.contains_key("partial.json") {
        return Err(StorageError::new("incomplete_artifacts_present", 6));
    }
    let complete_bytes = files
        .get("COMPLETE")
        .ok_or_else(|| StorageError::new("missing_complete_marker", 6))?;
    let manifest_bytes = files
        .get("manifest.json")
        .ok_or_else(|| StorageError::new("missing_manifest", 6))?;
    let expected_complete = format!("{}\n", sha256_hex(manifest_bytes));
    if complete_bytes.as_slice() != expected_complete.as_bytes() {
        return Err(StorageError::new("complete_hash_mismatch", 6));
    }

    let manifest_text = std::str::from_utf8(manifest_bytes)
        .map_err(|_| StorageError::new("manifest_utf8_invalid", 6))?;
    check_json_depth_and_unique_keys(manifest_text.as_bytes())
        .map_err(|_| StorageError::new("manifest_json_invalid", 6))?;
    let manifest: ManifestV1 = serde_json::from_str(manifest_text)
        .map_err(|_| StorageError::new("manifest_schema_invalid", 6))?;

    if manifest.v != 1
        || manifest.state != "complete"
        || manifest.versions != VersionsV1::product_v1()
        || manifest.fixture_sha256 != FIXTURE_SHA256_V1
        || manifest.checks != ["P1", "P2", "P3", "P4", "P5", "P6"]
    {
        return Err(StorageError::new("manifest_contract_invalid", 6));
    }
    validate_scenario(&manifest.scenario)
        .and_then(|()| validate_lab(&manifest.lab))
        .and_then(|()| validate_sensors(&manifest.sensors))
        .map_err(|_| StorageError::new("manifest_input_invalid", 6))?;

    let input = NormalizedInput {
        lab: manifest.lab,
        scenario: manifest.scenario.clone(),
        sensors: manifest.sensors,
    };
    let expected_input_sha = input
        .input_sha256()
        .map_err(|_| StorageError::new("input_hash_failed", 6))?;
    if manifest.input_sha256 != expected_input_sha {
        return Err(StorageError::new("manifest_input_sha_mismatch", 6));
    }

    let plan = build_run_plan(
        &manifest.scenario,
        &manifest.lab,
        manifest.profile,
        manifest.seed,
    )
    .map_err(|_| StorageError::new("manifest_plan_invalid", 6))?;
    if manifest.plan_sha256 != plan.plan_sha256 {
        return Err(StorageError::new("manifest_plan_sha_mismatch", 6));
    }

    let truth_bytes = files
        .get("truth.jsonl")
        .ok_or_else(|| StorageError::new("missing_truth_jsonl", 6))?;
    let alerts_bytes = files
        .get("alerts.jsonl")
        .ok_or_else(|| StorageError::new("missing_alerts_jsonl", 6))?;
    let report_json_bytes = files
        .get("report.json")
        .ok_or_else(|| StorageError::new("missing_report_json", 6))?;
    let report_md_bytes = files
        .get("report.md")
        .ok_or_else(|| StorageError::new("missing_report_md", 6))?;

    if sha256_hex(truth_bytes) != manifest.logs.truth_sha256
        || sha256_hex(alerts_bytes) != manifest.logs.alerts_sha256
        || sha256_hex(report_json_bytes) != manifest.logs.report_json_sha256
        || sha256_hex(report_md_bytes) != manifest.logs.report_md_sha256
    {
        return Err(StorageError::new("artifact_hash_mismatch", 6));
    }

    let truth = parse_jsonl::<TruthV1>(truth_bytes)?;
    let alerts = parse_jsonl::<AlertV1>(alerts_bytes)?;
    if u32::try_from(plan.fg.len()).ok() != Some(manifest.counts.fg)
        || u32::try_from(plan.bg.len()).ok() != Some(manifest.counts.bg)
        || u32::try_from(alerts.len()).ok() != Some(manifest.counts.alerts)
    {
        return Err(StorageError::new("manifest_counts_mismatch", 6));
    }

    verify_truth_against_plan(&truth, &plan).map_err(|e| StorageError {
        reason: e.reason,
        exit_code: 6,
        stream: e.mismatch.as_ref().map(|m| m.stream),
        index: e.mismatch.as_ref().map(|m| m.index),
        field: e.mismatch.as_ref().map(|m| m.field),
    })?;
    let origins = verify_alerts_and_audit_independently(
        &truth,
        &alerts,
        &manifest.audit,
        &manifest.sensors,
        None,
    )
    .map_err(|e| StorageError::new(e.reason, 6))?;

    let recomputed_report = compute_report(
        &truth,
        &alerts,
        &origins,
        &manifest.lab,
        &manifest.sensors,
        manifest.profile,
        manifest.seed,
    )
    .map_err(|_| StorageError::new("report_recompute_failed", 6))?;

    let report_text = std::str::from_utf8(report_json_bytes)
        .map_err(|_| StorageError::new("report_json_utf8_invalid", 6))?;
    check_json_depth_and_unique_keys(report_text.as_bytes())
        .map_err(|_| StorageError::new("report_json_syntax_invalid", 6))?;
    let saved_report: ReportV1 = serde_json::from_str(report_text)
        .map_err(|_| StorageError::new("report_json_schema_invalid", 6))?;
    if saved_report != recomputed_report {
        return Err(StorageError::new("report_json_mismatch", 6));
    }

    let recomputed_md = render_single_report_md(&recomputed_report);
    if report_md_bytes.as_slice() != recomputed_md.as_bytes() {
        return Err(StorageError::new("report_md_mismatch", 6));
    }

    Ok(VerifiedRun {
        manifest,
        truth,
        alerts,
        origins,
        report: recomputed_report,
    })
}

fn parse_jsonl<T: for<'de> serde::Deserialize<'de>>(bytes: &[u8]) -> Result<Vec<T>, StorageError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.last().copied() != Some(b'\n') {
        return Err(StorageError::new("jsonl_missing_trailing_lf", 6));
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| StorageError::new("jsonl_invalid_utf8", 6))?;
    let mut rows = Vec::new();
    for line in text.lines() {
        check_json_depth_and_unique_keys(line.as_bytes())
            .map_err(|_| StorageError::new("jsonl_invalid_json", 6))?;
        let item: T =
            serde_json::from_str(line).map_err(|_| StorageError::new("jsonl_invalid_schema", 6))?;
        rows.push(item);
    }
    Ok(rows)
}

/// Linux `openat2` / `flock` / `RENAME_NOREPLACE` storage implementation.
#[cfg(target_os = "linux")]
pub mod linux_storage {
    use std::collections::BTreeMap;
    use std::fs::{self, File};
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::path::Path;

    use super::{MAX_VERIFY_TOTAL_BYTES, StorageBackend, StorageError, is_valid_run_name};

    const RESOLVE_NO_XDEV: u64 = 0x01;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;
    const RENAME_NOREPLACE: u32 = 1;

    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    fn openat2_raw(
        dir_fd: RawFd,
        rel_path: &str,
        flags: i32,
        mode: u32,
    ) -> Result<OwnedFd, StorageError> {
        let c_path = std::ffi::CString::new(rel_path)
            .map_err(|_| StorageError::new("invalid_rel_path", 5))?;
        let how = OpenHow {
            flags: (flags | libc::O_CLOEXEC) as u64,
            mode: u64::from(mode),
            resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV,
        };
        // SAFETY: Valid `c_path` and `OpenHow` stack struct for Linux `SYS_openat2`.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dir_fd,
                c_path.as_ptr(),
                &raw const how,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::EEXIST {
                return Err(StorageError::new("output_exists", 5));
            }
            if err == libc::ENOENT {
                return Err(StorageError::new("missing_run_dir", 6));
            }
            return Err(StorageError::new("openat2_failed", 5));
        }
        // SAFETY: Kernel returned a fresh owned file descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }

    fn fsync_fd(fd: RawFd) -> Result<(), StorageError> {
        // SAFETY: `fsync` on a valid open file descriptor.
        let rc = unsafe { libc::fsync(fd) };
        if rc != 0 {
            return Err(StorageError::new("fsync_failed", 5));
        }
        Ok(())
    }

    /// Linux `openat2`-anchored output root storage.
    #[derive(Debug)]
    pub struct LinuxStorage {
        root_fd: OwnedFd,
        run_fds: BTreeMap<String, OwnedFd>,
        active_lock: Option<OwnedFd>,
    }

    impl LinuxStorage {
        /// Opens `output_root` securely with `O_DIRECTORY | O_NOFOLLOW`.
        pub fn open_root(root: &Path) -> Result<Self, StorageError> {
            let c_root = std::ffi::CString::new(root.as_os_str().as_encoded_bytes())
                .map_err(|_| StorageError::new("invalid_output_root", 5))?;
            // SAFETY: Open directory FD without following symlinks.
            let fd = unsafe {
                libc::open(
                    c_root.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(StorageError::new("output_root_open_failed", 3));
            }
            // SAFETY: Valid fresh FD.
            let root_fd = unsafe { OwnedFd::from_raw_fd(fd) };
            Ok(Self {
                root_fd,
                run_fds: BTreeMap::new(),
                active_lock: None,
            })
        }

        /// Returns the available space for an unprivileged writer on the open output root.
        pub fn available_bytes(&self) -> Option<u64> {
            let stats = rustix::fs::fstatvfs(&self.root_fd).ok()?;
            stats.f_bavail.checked_mul(stats.f_frsize)
        }

        /// Locks the open output root for one run without creating anything in it.
        pub fn try_lock_run_root(&self) -> Result<(), StorageError> {
            // SAFETY: The open root FD stays live until the supervisor finishes.
            let rc =
                unsafe { libc::flock(self.root_fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                return Err(StorageError::new("busy", 3));
            }
            Ok(())
        }

        /// Starts a run after preflight and retains its active lock through commit or abort.
        pub fn begin_run(&mut self, name: &str) -> Result<(), StorageError> {
            let _commit_lock = self.lock_commit()?;
            self.active_lock = Some(self.try_lock_root_file(&format!(".{name}.active.lock"))?);
            self.create_run_dir(name)?;
            self.fsync_parent_root()
        }

        /// Reports whether this instance successfully opened a newly created run directory.
        pub fn has_open_run_dir(&self, name: &str) -> bool {
            self.run_fds.contains_key(name)
        }

        /// Acquires an exclusive non-blocking `flock` on `<lock_name>` under `output_root`.
        pub fn try_lock_root_file(&self, lock_name: &str) -> Result<OwnedFd, StorageError> {
            let fd = openat2_raw(
                self.root_fd.as_raw_fd(),
                lock_name,
                libc::O_RDWR | libc::O_CREAT,
                0o600,
            )?;
            // SAFETY: Valid open FD for non-blocking exclusive flock.
            let rc = unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                return Err(StorageError::new("busy", 3));
            }
            Ok(fd)
        }

        /// Acquires a blocking `flock` on `commit.lock` under `output_root`.
        pub fn lock_commit(&self) -> Result<OwnedFd, StorageError> {
            let fd = openat2_raw(
                self.root_fd.as_raw_fd(),
                ".commit.lock",
                libc::O_RDWR | libc::O_CREAT,
                0o600,
            )?;
            // SAFETY: Blocking flock on commit serialization lock.
            let rc = unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err(StorageError::new("commit_lock_failed", 5));
            }
            Ok(fd)
        }

        /// Executes `veil-pace stop --out <dir>` under `commit.lock`.
        pub fn request_stop(&self, dir: &str) -> Result<&'static str, StorageError> {
            if !is_valid_run_name(dir) {
                return Err(StorageError::new("invalid_out_name", 2));
            }
            let _commit = self.lock_commit()?;
            let dir_fd = match openat2_raw(
                self.root_fd.as_raw_fd(),
                dir,
                libc::O_RDONLY | libc::O_DIRECTORY,
                0,
            ) {
                Ok(fd) => fd,
                Err(_) => return Err(StorageError::new("not_active", 7)),
            };
            // If COMPLETE exists -> not_active (exit 7)
            if openat2_raw(dir_fd.as_raw_fd(), "COMPLETE", libc::O_RDONLY, 0).is_ok() {
                return Err(StorageError::new("not_active", 7));
            }
            // Probe non-blocking active lock; if we can acquire it, no active supervisor holds it!
            let active_name = format!(".{dir}.active.lock");
            if self.try_lock_root_file(&active_name).is_ok() {
                return Err(StorageError::new("not_active", 7));
            }
            // Active run: exclusively create `STOP`
            match openat2_raw(
                dir_fd.as_raw_fd(),
                "STOP",
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                0o600,
            ) {
                Ok(fd) => {
                    let _ = fsync_fd(fd.as_raw_fd());
                    let _ = fsync_fd(dir_fd.as_raw_fd());
                    Ok("requested")
                }
                Err(e) if e.reason == "output_exists" => Ok("already_requested"),
                Err(e) => Err(e),
            }
        }
    }

    impl StorageBackend for LinuxStorage {
        fn create_run_dir(&mut self, name: &str) -> Result<(), StorageError> {
            if !is_valid_run_name(name) {
                return Err(StorageError::new("invalid_out_name", 2));
            }
            let c_name = std::ffi::CString::new(name)
                .map_err(|_| StorageError::new("invalid_out_name", 2))?;
            // SAFETY: Create new directory `0700` strictly under `root_fd`.
            let rc = unsafe { libc::mkdirat(self.root_fd.as_raw_fd(), c_name.as_ptr(), 0o700) };
            if rc != 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                return Err(StorageError::new(
                    if err == libc::EEXIST {
                        "output_exists"
                    } else {
                        "mkdir_failed"
                    },
                    5,
                ));
            }
            let dir_fd = openat2_raw(
                self.root_fd.as_raw_fd(),
                name,
                libc::O_RDONLY | libc::O_DIRECTORY,
                0,
            )?;
            self.run_fds.insert(name.to_string(), dir_fd);
            Ok(())
        }

        fn fsync_parent_root(&mut self) -> Result<(), StorageError> {
            fsync_fd(self.root_fd.as_raw_fd())
        }

        fn write_and_sync_file(
            &mut self,
            dir: &str,
            file: &str,
            bytes: &[u8],
        ) -> Result<(), StorageError> {
            let dir_fd = self
                .run_fds
                .get(dir)
                .ok_or_else(|| StorageError::new("missing_run_dir", 5))?;
            let owned = openat2_raw(
                dir_fd.as_raw_fd(),
                file,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                0o600,
            )?;
            let raw = owned.as_raw_fd();
            // SAFETY: Wrap `OwnedFd` in `File` solely after extracting ownership.
            let mut f = File::from(owned);
            f.write_all(bytes)
                .map_err(|_| StorageError::new("write_failed", 5))?;
            f.sync_all()
                .map_err(|_| StorageError::new("fsync_failed", 5))?;
            let _ = raw;
            Ok(())
        }

        fn fsync_run_dir(&mut self, dir: &str) -> Result<(), StorageError> {
            let dir_fd = self
                .run_fds
                .get(dir)
                .ok_or_else(|| StorageError::new("missing_run_dir", 5))?;
            fsync_fd(dir_fd.as_raw_fd())
        }

        fn rename_noreplace_complete(&mut self, dir: &str) -> Result<(), StorageError> {
            let dir_fd = self
                .run_fds
                .get(dir)
                .ok_or_else(|| StorageError::new("missing_run_dir", 5))?;
            let old = std::ffi::CString::new("COMPLETE.pending")
                .map_err(|_| StorageError::new("rename_failed", 5))?;
            let new = std::ffi::CString::new("COMPLETE")
                .map_err(|_| StorageError::new("rename_failed", 5))?;
            // SAFETY: Atomic `renameat2(RENAME_NOREPLACE)` within `dir_fd`.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    dir_fd.as_raw_fd(),
                    old.as_ptr(),
                    dir_fd.as_raw_fd(),
                    new.as_ptr(),
                    RENAME_NOREPLACE,
                )
            };
            if rc != 0 {
                return Err(StorageError::new("rename_noreplace_failed", 5));
            }
            Ok(())
        }

        fn fsync_run_dir_post_commit(&mut self, dir: &str) -> Result<(), StorageError> {
            let dir_fd = self
                .run_fds
                .get(dir)
                .ok_or_else(|| StorageError::new("durability_unknown", 5))?;
            fsync_fd(dir_fd.as_raw_fd()).map_err(|_| StorageError::new("durability_unknown", 5))
        }

        fn read_run_files(&self, dir: &str) -> Result<BTreeMap<String, Vec<u8>>, StorageError> {
            let dir_fd = openat2_raw(
                self.root_fd.as_raw_fd(),
                dir,
                libc::O_RDONLY | libc::O_DIRECTORY,
                0,
            )?;
            let mut out = BTreeMap::new();
            let mut total: usize = 0;

            for name in [
                "COMPLETE",
                "COMPLETE.pending",
                "partial.json",
                "manifest.json",
                "truth.jsonl",
                "alerts.jsonl",
                "report.json",
                "report.md",
            ] {
                let fd = match openat2_raw(dir_fd.as_raw_fd(), name, libc::O_RDONLY, 0) {
                    Ok(f) => f,
                    Err(e) if e.reason == "missing_run_dir" => continue,
                    Err(e) => return Err(StorageError::new(e.reason, 6)),
                };
                // Check regular file + nlink == 1
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                // SAFETY: `fstat` on valid `fd` and stack `stat`.
                if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) } != 0 {
                    return Err(StorageError::new("artifact_fstat_failed", 6));
                }
                if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_nlink != 1 {
                    return Err(StorageError::new("artifact_not_unique_regular_file", 6));
                }
                let f = File::from(fd);
                let remaining = MAX_VERIFY_TOTAL_BYTES.saturating_sub(total);
                let mut buf = Vec::new();
                f.take((remaining + 1) as u64)
                    .read_to_end(&mut buf)
                    .map_err(|_| StorageError::new("artifact_read_failed", 6))?;
                total += buf.len();
                if total > MAX_VERIFY_TOTAL_BYTES {
                    return Err(StorageError::new("artifacts_exceed_8mib", 6));
                }
                out.insert(name.to_string(), buf);
            }
            let _ = fs::metadata("/");
            Ok(out)
        }

        fn has_stop_file(&self, dir: &str) -> Result<bool, StorageError> {
            let Some(dir_fd) = self.run_fds.get(dir) else {
                return Ok(false);
            };
            match openat2_raw(dir_fd.as_raw_fd(), "STOP", libc::O_PATH, 0) {
                Ok(_) => Ok(true),
                Err(e) if e.reason == "missing_run_dir" => Ok(false),
                Err(e) => Err(e),
            }
        }
    }
}
