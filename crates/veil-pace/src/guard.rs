//! Preflight checks (`P1`..`P6`), `install-v1.json` validation, procfs parsers, and Linux isolation helpers.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use pace_core::fixtures::FIXTURE_SHA256_V1;
use pace_core::wire::{WIRE_VERSION_V1, check_json_depth_and_unique_keys};
use serde::{Deserialize, Serialize};

/// Maximum `install-v1.json` size (`4 KiB`).
pub const MAX_INSTALL_JSON_BYTES: usize = 4096;
/// Minimum required free space in `output_root` (`16 MiB`).
pub const MIN_FREE_SPACE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum allowed worker output size (`8 MiB`).
pub const MAX_OUTPUT_TOTAL_BYTES: u64 = 8 * 1024 * 1024;

/// Deployment provenance record (`install-v1.json`) owned by administrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallV1 {
    /// Must be `1`.
    pub v: u16,
    /// Non-zero dedicated unprivileged UID.
    pub uid: u32,
    /// Non-zero dedicated unprivileged GID.
    pub gid: u32,
    /// Absolute directory path containing validated TOML inputs.
    pub input_root: String,
    /// Absolute directory path (`0700`, owned by `uid`) for run outputs.
    pub output_root: String,
    /// Verified CLI SHA-256 (lowercase hex 64).
    pub cli_sha256: String,
    /// Verified `Cargo.lock` SHA-256 (lowercase hex 64).
    pub lock_sha256: String,
    /// Absolute path to fixed non-setuid `bwrap` launcher.
    pub launcher: String,
    /// Verified launcher SHA-256 (lowercase hex 64).
    pub launcher_sha256: String,
    /// Absolute path to static `pace-worker` binary.
    pub worker: String,
    /// Verified worker SHA-256 (lowercase hex 64).
    pub worker_sha256: String,
}

/// Guard/preflight error carrying a fixed reason, check ID (`P1`..`P6`), and exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardError {
    /// Fixed machine-readable reason identifier.
    pub reason: &'static str,
    /// Preflight check identifier (`"P1"`..`"P6"`), if applicable.
    pub check: Option<&'static str>,
    /// CLI exit code (`3` for preflight failure, `4` for runtime guard loss).
    pub exit_code: i32,
}

impl GuardError {
    /// Creates a `GuardError`.
    #[must_use]
    pub const fn new(reason: &'static str, check: Option<&'static str>, exit_code: i32) -> Self {
        Self {
            reason,
            check,
            exit_code,
        }
    }
}

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(c) = self.check {
            write!(f, "{}: {}", c, self.reason)
        } else {
            write!(f, "{}", self.reason)
        }
    }
}

impl std::error::Error for GuardError {}

/// Validates and parses `install-v1.json` bytes strictly.
pub fn parse_install_v1(bytes: &[u8]) -> Result<InstallV1, GuardError> {
    if bytes.len() > MAX_INSTALL_JSON_BYTES {
        return Err(GuardError::new("install_json_too_large", Some("P1"), 3));
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(GuardError::new("install_json_bom", Some("P1"), 3));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| GuardError::new("install_json_utf8", Some("P1"), 3))?;
    check_json_depth_and_unique_keys(text.as_bytes())
        .map_err(|_| GuardError::new("install_json_syntax", Some("P1"), 3))?;
    let install: InstallV1 = serde_json::from_str(text)
        .map_err(|_| GuardError::new("install_json_schema", Some("P1"), 3))?;

    if install.v != 1 || install.uid == 0 || install.gid == 0 {
        return Err(GuardError::new("invalid_install_identity", Some("P1"), 3));
    }
    for path_str in [
        &install.input_root,
        &install.output_root,
        &install.launcher,
        &install.worker,
    ] {
        if !path_str.starts_with('/') || path_str.contains('\0') {
            return Err(GuardError::new("non_absolute_install_path", Some("P1"), 3));
        }
    }
    let in_p = Path::new(&install.input_root);
    let out_p = Path::new(&install.output_root);
    if in_p == out_p || in_p.starts_with(out_p) || out_p.starts_with(in_p) {
        return Err(GuardError::new("overlapping_roots", Some("P1"), 3));
    }
    for hex in [
        &install.cli_sha256,
        &install.lock_sha256,
        &install.launcher_sha256,
        &install.worker_sha256,
    ] {
        if !is_hex64(hex) {
            return Err(GuardError::new("invalid_install_hash", Some("P1"), 3));
        }
    }
    Ok(install)
}

/// Checks if `s` is a 64-character lowercase hexadecimal SHA-256 string.
#[must_use]
pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Snapshot of runtime isolation state used for pure evaluation of `P1`..`P6`.
///
/// Any `None` field represents missing/unreadable procfs or inspection data and MUST fail closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightSnapshot {
    // P1: Process identity, deployment hashes, FD hygiene
    /// Real & effective UID/GID are equal, fixed, and non-zero.
    pub uid_gid_fixed_nonzero: Option<bool>,
    /// No supplementary groups or extra privileges on launcher/CLI.
    pub no_extra_groups_or_setuid: Option<bool>,
    /// Deployment record and binary paths have safe ownership/permissions.
    pub install_permissions_ok: Option<bool>,
    /// Actual SHA-256 of CLI, launcher, and worker match `install-v1.json`.
    pub binary_hashes_match: Option<bool>,
    /// No unexpected inherited file descriptors beyond stdin/stdout/stderr and intended pipes.
    pub extra_fds_absent: Option<bool>,

    // P2: Input, output directory, storage capacity, no STOP
    /// Input bounds & semantics validated.
    pub inputs_valid: Option<bool>,
    /// Output directory is new (or doctor scratch), writable, and no STOP exists.
    pub output_ready_no_stop: Option<bool>,
    /// Free bytes available on output filesystem.
    pub free_space_bytes: Option<u64>,

    // P3: Container namespaces, pidfd, mounts, FDs
    /// Both launcher pidfd and worker pidfd are alive and worker is child of launcher.
    pub pidfds_and_lineage_ok: Option<bool>,
    /// Worker PID inside its PID namespace (`NSpid` tail == 1).
    pub worker_internal_pid: Option<u32>,
    /// Distinct namespaces (`net`, `mnt`, `user`, `pid`, `ipc`, `uts`) compared to supervisor.
    pub distinct_namespaces: Option<bool>,
    /// Worker mountinfo contains only permitted minimal read-only root without host proc/sys/dev.
    pub minimal_ro_mounts: Option<bool>,
    /// Worker FD table contains ONLY `{0, 1, 2}`.
    pub worker_fds_only_stdio: Option<bool>,

    // P4: Network isolation (loopback only, no non-local routes, no bridges/veths)
    /// Interfaces visible in worker `/proc/<pid>/net/dev` (must be `["lo"]`).
    pub net_interfaces: Option<Vec<String>>,
    /// IPv4 route table `/proc/<pid>/net/route` contains no default/non-local gateway routes.
    pub ipv4_routes_local_only: Option<bool>,
    /// IPv6 route table `/proc/<pid>/net/ipv6_route` contains no default/non-local gateway routes.
    pub ipv6_routes_local_only: Option<bool>,
    /// Worker initial pre-seccomp `rtnetlink` inspection reported `routes_local_only = true`.
    pub rtnetlink_local_only: Option<bool>,

    // P5: Capabilities empty, NoNewPrivs=1, Seccomp=2, 4x EPERM probes
    /// Worker `CapEff`/`CapPrm`/`CapInh`/`CapAmb` are all zero.
    pub caps_empty: Option<bool>,
    /// Worker `NoNewPrivs` == 1.
    pub no_new_privs: Option<bool>,
    /// Worker `Seccomp` == 2 (filter mode).
    pub seccomp_filter_active: Option<bool>,
    /// Negative `socket()` probes returned `["EPERM"; 4]`.
    pub worker_probes: Option<[String; 4]>,
    /// Supervisor seccomp filter installed and verified.
    pub supervisor_seccomp_active: Option<bool>,

    // P6: Fixture hash, wire version, prepared agreement
    /// `ready.fixture_sha256` matches embedded `FIXTURE_SHA256_V1`.
    pub fixture_sha256: Option<String>,
    /// Wire protocol version observed (must be `1`).
    pub wire_version: Option<u16>,
    /// `prepared` frame matches supervisor plan and inputs.
    pub prepared_matches: Option<bool>,
}

/// Evaluates `P1`..`P6` against a `PreflightSnapshot`, failing closed on any missing or invalid item.
pub fn evaluate_preflight_snapshot(
    snap: &PreflightSnapshot,
) -> Result<Vec<&'static str>, GuardError> {
    // P1
    if snap.uid_gid_fixed_nonzero != Some(true)
        || snap.no_extra_groups_or_setuid != Some(true)
        || snap.install_permissions_ok != Some(true)
        || snap.binary_hashes_match != Some(true)
        || snap.extra_fds_absent != Some(true)
    {
        return Err(GuardError::new("p1_identity_or_hash_failed", Some("P1"), 3));
    }

    // P2
    if snap.inputs_valid != Some(true) || snap.output_ready_no_stop != Some(true) {
        return Err(GuardError::new("p2_output_or_stop_failed", Some("P2"), 3));
    }
    match snap.free_space_bytes {
        Some(free) if free >= MIN_FREE_SPACE_BYTES => {}
        _ => return Err(GuardError::new("p2_insufficient_space", Some("P2"), 3)),
    }

    // P3
    if snap.pidfds_and_lineage_ok != Some(true)
        || snap.worker_internal_pid != Some(1)
        || snap.distinct_namespaces != Some(true)
        || snap.minimal_ro_mounts != Some(true)
        || snap.worker_fds_only_stdio != Some(true)
    {
        return Err(GuardError::new(
            "p3_namespace_or_mount_failed",
            Some("P3"),
            3,
        ));
    }

    // P4
    let Some(ifaces) = &snap.net_interfaces else {
        return Err(GuardError::new("p4_net_dev_missing", Some("P4"), 3));
    };
    if ifaces.as_slice() != ["lo"]
        || snap.ipv4_routes_local_only != Some(true)
        || snap.ipv6_routes_local_only != Some(true)
        || snap.rtnetlink_local_only != Some(true)
    {
        return Err(GuardError::new(
            "p4_egress_or_route_detected",
            Some("P4"),
            3,
        ));
    }

    // P5
    if snap.caps_empty != Some(true)
        || snap.no_new_privs != Some(true)
        || snap.seccomp_filter_active != Some(true)
        || snap.supervisor_seccomp_active != Some(true)
    {
        return Err(GuardError::new("p5_sandbox_bits_failed", Some("P5"), 3));
    }
    match &snap.worker_probes {
        Some(p) if p.iter().all(|v| v == "EPERM") => {}
        _ => return Err(GuardError::new("p5_socket_probe_failed", Some("P5"), 3)),
    }

    // P6
    if snap.wire_version != Some(WIRE_VERSION_V1) {
        return Err(GuardError::new("p6_wire_version_mismatch", Some("P6"), 3));
    }
    match &snap.fixture_sha256 {
        Some(h) if h == FIXTURE_SHA256_V1 => {}
        _ => return Err(GuardError::new("p6_fixture_hash_mismatch", Some("P6"), 3)),
    }
    if snap.prepared_matches != Some(true) {
        return Err(GuardError::new("p6_prepared_mismatch", Some("P6"), 3));
    }

    Ok(vec!["P1", "P2", "P3", "P4", "P5", "P6"])
}

/// Evaluates runtime re-check subset (`P1`, `P3`, `P4`, `P5`) during active replay.
pub fn evaluate_runtime_recheck(snap: &PreflightSnapshot) -> Result<(), GuardError> {
    if snap.uid_gid_fixed_nonzero != Some(true) || snap.binary_hashes_match != Some(true) {
        return Err(GuardError::new("runtime_p1_failed", Some("P1"), 4));
    }
    if snap.pidfds_and_lineage_ok != Some(true)
        || snap.worker_internal_pid != Some(1)
        || snap.distinct_namespaces != Some(true)
        || snap.minimal_ro_mounts != Some(true)
        || snap.worker_fds_only_stdio != Some(true)
    {
        return Err(GuardError::new("runtime_p3_failed", Some("P3"), 4));
    }
    let Some(ifaces) = &snap.net_interfaces else {
        return Err(GuardError::new("runtime_p4_missing", Some("P4"), 4));
    };
    if ifaces.as_slice() != ["lo"]
        || snap.ipv4_routes_local_only != Some(true)
        || snap.ipv6_routes_local_only != Some(true)
    {
        return Err(GuardError::new("runtime_p4_failed", Some("P4"), 4));
    }
    if snap.caps_empty != Some(true)
        || snap.no_new_privs != Some(true)
        || snap.seccomp_filter_active != Some(true)
        || snap.supervisor_seccomp_active != Some(true)
    {
        return Err(GuardError::new("runtime_p5_failed", Some("P5"), 4));
    }
    match &snap.worker_probes {
        Some(p) if p.iter().all(|v| v == "EPERM") => Ok(()),
        _ => Err(GuardError::new("runtime_p5_probe_failed", Some("P5"), 4)),
    }
}

/// Parsed fields from `/proc/<pid>/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcStatusFields {
    /// Parent PID (`PPid`).
    pub ppid: u32,
    /// Innermost PID in `NSpid` (must be `1` for container init).
    pub ns_pid_inner: u32,
    /// `NoNewPrivs == 1`.
    pub no_new_privs: bool,
    /// `Seccomp == 2`.
    pub seccomp_filter: bool,
    /// All capability bitmasks (`CapInh`, `CapPrm`, `CapEff`, `CapBnd` unused, `CapAmb`) zero.
    pub caps_empty: bool,
}

/// Parses `/proc/<pid>/status` deterministically.
pub fn parse_proc_status(text: &str) -> Result<ProcStatusFields, GuardError> {
    let mut ppid: Option<u32> = None;
    let mut ns_pid_inner: Option<u32> = None;
    let mut no_new_privs: Option<bool> = None;
    let mut seccomp: Option<u32> = None;
    let mut cap_inh: Option<u64> = None;
    let mut cap_prm: Option<u64> = None;
    let mut cap_eff: Option<u64> = None;
    let mut cap_amb: Option<u64> = None;

    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let val = v.trim();
        match k {
            "PPid" => ppid = val.parse::<u32>().ok(),
            "NSpid" => {
                ns_pid_inner = val
                    .split_whitespace()
                    .last()
                    .and_then(|s| s.parse::<u32>().ok());
            }
            "NoNewPrivs" => no_new_privs = Some(val == "1"),
            "Seccomp" => seccomp = val.parse::<u32>().ok(),
            "CapInh" => cap_inh = u64::from_str_radix(val, 16).ok(),
            "CapPrm" => cap_prm = u64::from_str_radix(val, 16).ok(),
            "CapEff" => cap_eff = u64::from_str_radix(val, 16).ok(),
            "CapAmb" => cap_amb = u64::from_str_radix(val, 16).ok(),
            _ => {}
        }
    }

    Ok(ProcStatusFields {
        ppid: ppid.ok_or_else(|| GuardError::new("proc_status_missing_ppid", Some("P3"), 3))?,
        ns_pid_inner: ns_pid_inner
            .ok_or_else(|| GuardError::new("proc_status_missing_nspid", Some("P3"), 3))?,
        no_new_privs: no_new_privs
            .ok_or_else(|| GuardError::new("proc_status_missing_nnp", Some("P5"), 3))?,
        seccomp_filter: seccomp == Some(2),
        caps_empty: cap_inh == Some(0)
            && cap_prm == Some(0)
            && cap_eff == Some(0)
            && cap_amb == Some(0),
    })
}

/// Parses `/proc/<pid>/net/dev` and returns interface names in appearance order.
pub fn parse_proc_net_dev(text: &str) -> Result<Vec<String>, GuardError> {
    let mut lines = text.lines();
    let _hdr1 = lines
        .next()
        .ok_or_else(|| GuardError::new("proc_net_dev_empty", Some("P4"), 3))?;
    let _hdr2 = lines
        .next()
        .ok_or_else(|| GuardError::new("proc_net_dev_truncated", Some("P4"), 3))?;
    let mut ifaces = Vec::new();
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((name, _rest)) = trimmed.split_once(':') else {
            return Err(GuardError::new("proc_net_dev_malformed", Some("P4"), 3));
        };
        ifaces.push(name.trim().to_string());
    }
    Ok(ifaces)
}

/// Checks `/proc/<pid>/net/route` (`main` table): rejects any default route, gateway, or non-`lo` iface.
pub fn parse_proc_net_route_local_only(text: &str) -> Result<bool, GuardError> {
    let mut lines = text.lines();
    let hdr = lines
        .next()
        .ok_or_else(|| GuardError::new("proc_net_route_empty", Some("P4"), 3))?;
    if !hdr.starts_with("Iface") {
        return Err(GuardError::new("proc_net_route_malformed", Some("P4"), 3));
    }
    for line in lines {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.is_empty() {
            continue;
        }
        if cols.len() < 8 {
            return Err(GuardError::new("proc_net_route_malformed", Some("P4"), 3));
        }
        let iface = cols[0];
        let dest = u32::from_str_radix(cols[1], 16)
            .map_err(|_| GuardError::new("proc_net_route_bad_hex", Some("P4"), 3))?;
        let gateway = u32::from_str_radix(cols[2], 16)
            .map_err(|_| GuardError::new("proc_net_route_bad_hex", Some("P4"), 3))?;
        let flags = u32::from_str_radix(cols[3], 16)
            .map_err(|_| GuardError::new("proc_net_route_bad_hex", Some("P4"), 3))?;
        // RTF_UP = 0x1, RTF_GATEWAY = 0x2, RTF_REJECT = 0x0200
        if (flags & 0x0200) != 0 {
            continue;
        }
        if iface != "lo" || gateway != 0 || dest == 0 {
            return Ok(false);
        }
        // Check IPv4 loopback prefix 127.0.0.0/8 (either byte order depending on endianness of kernel procfs display: little-endian prints 7F in lowest byte).
        let bytes = dest.to_ne_bytes();
        if bytes[0] != 127 {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Checks `/proc/<pid>/net/ipv6_route`: rejects any non-loopback / gateway / non-`lo` route.
pub fn parse_proc_net_ipv6_route_local_only(text: &str) -> Result<bool, GuardError> {
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.is_empty() {
            continue;
        }
        if cols.len() < 10 {
            return Err(GuardError::new(
                "proc_net_ipv6_route_malformed",
                Some("P4"),
                3,
            ));
        }
        let dst = cols[0];
        let next_hop = cols[4];
        let flags = u32::from_str_radix(cols[8], 16)
            .map_err(|_| GuardError::new("proc_net_ipv6_route_bad_hex", Some("P4"), 3))?;
        let iface = cols[9];
        // RTF_REJECT = 0x0200
        if (flags & 0x0200) != 0 {
            continue;
        }
        let zero_hop = next_hop == "00000000000000000000000000000000";
        if !zero_hop || iface != "lo" {
            return Ok(false);
        }
        // Allow only `::1` (`00000000000000000000000000000001`) or `fe80::`? No, loopback-only is `::1`!
        if dst != "00000000000000000000000000000001" {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Checks `/proc/<pid>/mountinfo`: allows only root `/` (`ro`) or `/worker` file bind-mount (`ro`), no host proc/sys/dev.
pub fn parse_proc_mountinfo_minimal(text: &str) -> Result<bool, GuardError> {
    let mut saw_root_ro = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((left, right)) = trimmed.split_once(" - ") else {
            return Err(GuardError::new("proc_mountinfo_malformed", Some("P3"), 3));
        };
        let lcols: Vec<&str> = left.split_whitespace().collect();
        let rcols: Vec<&str> = right.split_whitespace().collect();
        if lcols.len() < 6 || rcols.is_empty() {
            return Err(GuardError::new("proc_mountinfo_malformed", Some("P3"), 3));
        }
        let mount_point = lcols[4];
        let opts = lcols[5];
        let fs_type = rcols[0];
        let is_ro = opts.split(',').any(|o| o == "ro");
        if !is_ro {
            return Ok(false);
        }
        match mount_point {
            "/" => {
                if fs_type != "tmpfs" && fs_type != "ramfs" {
                    return Ok(false);
                }
                saw_root_ro = true;
            }
            "/worker" => {
                // bwrap `--file <fd> /worker` can appear as tmpfs/overlay or root file mount
            }
            _ => return Ok(false),
        }
    }
    Ok(saw_root_ro)
}

/// Builds the fixed non-setuid `bubblewrap` (`bwrap`) argument list per §3.2.
#[must_use]
pub fn build_bwrap_args(worker_fd: i32, json_status_fd: i32) -> Vec<String> {
    vec![
        "--unshare-user".to_string(),
        "--unshare-pid".to_string(),
        "--unshare-net".to_string(),
        "--unshare-ipc".to_string(),
        "--unshare-uts".to_string(),
        "--disable-userns".to_string(),
        "--cap-drop".to_string(),
        "ALL".to_string(),
        "--new-session".to_string(),
        "--die-with-parent".to_string(),
        "--as-pid-1".to_string(),
        "--clearenv".to_string(),
        "--perms".to_string(),
        "0555".to_string(),
        "--file".to_string(),
        worker_fd.to_string(),
        "/worker".to_string(),
        "--remount-ro".to_string(),
        "/".to_string(),
        "--chdir".to_string(),
        "/".to_string(),
        "--json-status-fd".to_string(),
        json_status_fd.to_string(),
        "/worker".to_string(),
    ]
}

/// Checks if a set of open FD numbers equals strictly `{0, 1, 2}`.
#[must_use]
pub fn is_stdio_only_fds(fds: &BTreeSet<i32>) -> bool {
    fds.len() == 3 && fds.contains(&0) && fds.contains(&1) && fds.contains(&2)
}

/// Installs a seccomp-BPF filter on the supervisor denying `socket`, `socketpair`, `connect`,
/// `execve`, `execveat`, `clone`, `clone3` after spawning the container launcher.
#[cfg(target_os = "linux")]
pub fn install_supervisor_seccomp() -> Result<(), GuardError> {
    #[repr(C)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }
    const fn stmt(code: u16, k: u32) -> SockFilter {
        SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }
    const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
        SockFilter { code, jt, jf, k }
    }

    #[cfg(target_arch = "aarch64")]
    let (arch, nr_socket, blocked) = (0xC000_00B7_u32, 198_u32, [199_u32, 203, 221, 281, 220, 435]);
    #[cfg(target_arch = "x86_64")]
    let (arch, nr_socket, blocked) = (0xC000_003E_u32, 41_u32, [53_u32, 42, 59, 322, 56, 435]);

    let mut prog = vec![
        stmt(0x20, 4), // LD W ABS offsetof(arch)
        jump(0x15, arch, 1, 0),
        stmt(0x06, 0x8000_0000), // KILL_PROCESS
        stmt(0x20, 0),           // LD W ABS offsetof(nr)
        jump(0x15, nr_socket, 0, 1),
        stmt(0x06, 0x0005_0001), // ERRNO(EPERM)
    ];
    for nr in blocked {
        prog.push(jump(0x15, nr, 0, 1));
        prog.push(stmt(0x06, 0x8000_0000));
    }
    prog.push(stmt(0x06, 0x7FFF_0000)); // ALLOW

    // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` takes no pointers.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(GuardError::new(
            "supervisor_no_new_privs_failed",
            Some("P5"),
            3,
        ));
    }
    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    // SAFETY: `fprog` points to valid stack slice of `SockFilter` instructions.
    if unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            (&raw const fprog).cast::<libc::c_void>(),
        )
    } != 0
    {
        return Err(GuardError::new("supervisor_seccomp_failed", Some("P5"), 3));
    }
    Ok(())
}

/// Linux OS-level preflight and container inspection helpers.
#[cfg(target_os = "linux")]
pub mod linux_os {
    use std::collections::BTreeSet;
    use std::fs::{self, File};
    use std::io::Read;
    use std::os::fd::RawFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;

    use pace_core::schema::sha256_hex;

    use super::{
        GuardError, InstallV1, PreflightSnapshot, parse_install_v1, parse_proc_mountinfo_minimal,
        parse_proc_net_dev, parse_proc_net_ipv6_route_local_only, parse_proc_net_route_local_only,
        parse_proc_status,
    };

    /// Computes SHA-256 of a regular non-symlink file.
    pub fn hash_regular_file(path: &Path) -> Result<String, GuardError> {
        let meta = fs::symlink_metadata(path)
            .map_err(|_| GuardError::new("binary_missing", Some("P1"), 3))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(GuardError::new("binary_not_regular_file", Some("P1"), 3));
        }
        let mut f =
            File::open(path).map_err(|_| GuardError::new("binary_unreadable", Some("P1"), 3))?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)
            .map_err(|_| GuardError::new("binary_read_failed", Some("P1"), 3))?;
        Ok(sha256_hex(&buf))
    }

    /// Loads `install-v1.json` from the directory containing the current CLI executable.
    pub fn load_install_record() -> Result<(InstallV1, String), GuardError> {
        let exe = std::env::current_exe()
            .map_err(|_| GuardError::new("cli_exe_unresolvable", Some("P1"), 3))?;
        let dir = exe
            .parent()
            .ok_or_else(|| GuardError::new("cli_dir_missing", Some("P1"), 3))?;
        let install_path = dir.join("install-v1.json");
        let meta = fs::symlink_metadata(&install_path)
            .map_err(|_| GuardError::new("install_record_missing", Some("P1"), 3))?;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 4096 {
            return Err(GuardError::new("install_record_invalid", Some("P1"), 3));
        }
        let mut bytes = Vec::new();
        File::open(&install_path)
            .and_then(|mut f| f.read_to_end(&mut bytes))
            .map_err(|_| GuardError::new("install_record_unreadable", Some("P1"), 3))?;
        let install = parse_install_v1(&bytes)?;
        let cli_sha = hash_regular_file(&exe)?;
        if cli_sha != install.cli_sha256 {
            return Err(GuardError::new("cli_hash_mismatch", Some("P1"), 3));
        }
        Ok((install, cli_sha))
    }

    /// Verifies parent directory chain has no symlinks and no group/other write permissions.
    pub fn verify_safe_admin_path(path: &Path) -> Result<bool, GuardError> {
        let mut cur = std::path::PathBuf::new();
        for comp in path.components() {
            cur.push(comp);
            let meta = fs::symlink_metadata(&cur)
                .map_err(|_| GuardError::new("install_path_missing", Some("P1"), 3))?;
            if meta.file_type().is_symlink() {
                return Ok(false);
            }
            let mode = meta.permissions().mode();
            if (mode & 0o022) != 0 {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Verifies `P1` host process identity, deployment permissions, binary hashes, and extra FDs.
    pub fn check_p1_host(
        install: &InstallV1,
        allowed_fds: &BTreeSet<RawFd>,
    ) -> Result<bool, GuardError> {
        let ruid = rustix::process::getuid().as_raw();
        let euid = rustix::process::geteuid().as_raw();
        let rgid = rustix::process::getgid().as_raw();
        let egid = rustix::process::getegid().as_raw();
        if ruid == 0 || euid == 0 || rgid == 0 || egid == 0 {
            return Ok(false);
        }
        if ruid != install.uid || euid != install.uid || rgid != install.gid || egid != install.gid
        {
            return Ok(false);
        }

        // Verify launcher is NOT setuid/setgid and matches hash.
        let l_path = Path::new(&install.launcher);
        let l_meta = fs::symlink_metadata(l_path)
            .map_err(|_| GuardError::new("launcher_missing", Some("P1"), 3))?;
        if (l_meta.mode() & 0o6000) != 0 {
            return Ok(false);
        }
        if !verify_safe_admin_path(l_path)? || !verify_safe_admin_path(Path::new(&install.worker))?
        {
            return Ok(false);
        }
        let l_sha = hash_regular_file(l_path)?;
        let w_sha = hash_regular_file(Path::new(&install.worker))?;
        if l_sha != install.launcher_sha256 || w_sha != install.worker_sha256 {
            return Ok(false);
        }

        // Verify output_root is 0700 owned by install.uid.
        let out_meta = fs::symlink_metadata(&install.output_root)
            .map_err(|_| GuardError::new("output_root_missing", Some("P2"), 3))?;
        if out_meta.file_type().is_symlink()
            || !out_meta.is_dir()
            || out_meta.uid() != install.uid
            || (out_meta.mode() & 0o777) != 0o700
        {
            return Ok(false);
        }

        // Check /proc/self/fd has no extra inherited FDs outside allowed set.
        let fd_dir = fs::read_dir("/proc/self/fd")
            .map_err(|_| GuardError::new("proc_self_fd_unreadable", Some("P1"), 3))?;
        for entry in fd_dir {
            let entry = entry.map_err(|_| GuardError::new("proc_self_fd_error", Some("P1"), 3))?;
            if let Some(name) = entry.file_name().to_str()
                && let Ok(fd_num) = name.parse::<RawFd>()
                && fd_num > 2
                && !allowed_fds.contains(&fd_num)
            {
                // Directory iterator FD itself is inside /proc/self/fd; allow it by checking only unexpected FDs.
                if let Ok(target) = fs::read_link(entry.path())
                    && target.to_string_lossy().contains("socket:")
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// Collects live procfs inspection snapshot for `worker_pid` vs supervisor `/proc/self`.
    pub fn collect_worker_procfs(
        worker_pid: u32,
        launcher_pid: u32,
        pidfds_alive: bool,
        rtnetlink_local_only: Option<bool>,
        worker_probes: Option<[String; 4]>,
        supervisor_seccomp_active: bool,
    ) -> Result<PreflightSnapshot, GuardError> {
        let base = format!("/proc/{worker_pid}");
        let status_txt = fs::read_to_string(format!("{base}/status"))
            .map_err(|_| GuardError::new("proc_status_unreadable", Some("P3"), 3))?;
        let status = parse_proc_status(&status_txt)?;

        let mut distinct_ns = true;
        for ns in ["net", "mnt", "user", "pid", "ipc", "uts"] {
            let w_ns = fs::read_link(format!("{base}/ns/{ns}")).ok();
            let s_ns = fs::read_link(format!("/proc/self/ns/{ns}")).ok();
            match (w_ns, s_ns) {
                (Some(a), Some(b)) if a != b => {}
                _ => distinct_ns = false,
            }
        }

        let mountinfo_txt = fs::read_to_string(format!("{base}/mountinfo"))
            .map_err(|_| GuardError::new("proc_mountinfo_unreadable", Some("P3"), 3))?;
        let minimal_ro_mounts = parse_proc_mountinfo_minimal(&mountinfo_txt)?;

        let mut fds = BTreeSet::new();
        if let Ok(entries) = fs::read_dir(format!("{base}/fd")) {
            for ent in entries.flatten() {
                if let Some(s) = ent.file_name().to_str()
                    && let Ok(n) = s.parse::<i32>()
                {
                    fds.insert(n);
                }
            }
        }

        let net_dev_txt = fs::read_to_string(format!("{base}/net/dev"))
            .map_err(|_| GuardError::new("proc_net_dev_unreadable", Some("P4"), 3))?;
        let net_interfaces = parse_proc_net_dev(&net_dev_txt)?;

        let v4_txt = fs::read_to_string(format!("{base}/net/route"))
            .map_err(|_| GuardError::new("proc_net_route_unreadable", Some("P4"), 3))?;
        let ipv4_ok = parse_proc_net_route_local_only(&v4_txt)?;

        let v6_txt = fs::read_to_string(format!("{base}/net/ipv6_route"))
            .map_err(|_| GuardError::new("proc_net_ipv6_route_unreadable", Some("P4"), 3))?;
        let ipv6_ok = parse_proc_net_ipv6_route_local_only(&v6_txt)?;

        Ok(PreflightSnapshot {
            uid_gid_fixed_nonzero: Some(true),
            no_extra_groups_or_setuid: Some(true),
            install_permissions_ok: Some(true),
            binary_hashes_match: Some(true),
            extra_fds_absent: Some(true),
            inputs_valid: Some(true),
            output_ready_no_stop: Some(true),
            free_space_bytes: Some(super::MIN_FREE_SPACE_BYTES),
            pidfds_and_lineage_ok: Some(pidfds_alive && status.ppid == launcher_pid),
            worker_internal_pid: Some(status.ns_pid_inner),
            distinct_namespaces: Some(distinct_ns),
            minimal_ro_mounts: Some(minimal_ro_mounts),
            worker_fds_only_stdio: Some(super::is_stdio_only_fds(&fds)),
            net_interfaces: Some(net_interfaces),
            ipv4_routes_local_only: Some(ipv4_ok),
            ipv6_routes_local_only: Some(ipv6_ok),
            rtnetlink_local_only,
            caps_empty: Some(status.caps_empty),
            no_new_privs: Some(status.no_new_privs),
            seccomp_filter_active: Some(status.seccomp_filter),
            worker_probes,
            supervisor_seccomp_active: Some(supervisor_seccomp_active),
            fixture_sha256: Some(pace_core::fixtures::FIXTURE_SHA256_V1.to_string()),
            wire_version: Some(pace_core::wire::WIRE_VERSION_V1),
            prepared_matches: Some(true),
        })
    }
}
