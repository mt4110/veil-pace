//! Linux syscall seccomp-BPF allowlist, rtnetlink local-only check, and negative socket probes.

use std::fmt;

/// Error returned during sandbox initialization or probing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxError {
    /// Fixed machine-readable reason identifier.
    pub reason: &'static str,
}

impl SandboxError {
    /// Creates a `SandboxError` with a fixed reason identifier.
    #[must_use]
    pub const fn new(reason: &'static str) -> Self {
        Self { reason }
    }
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.reason)
    }
}

impl std::error::Error for SandboxError {}

/// Supported Linux ABIs for seccomp cBPF generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetArch {
    /// `aarch64` (`AUDIT_ARCH_AARCH64 = 0xC000_00B7`).
    Aarch64,
    /// `x86_64` (`AUDIT_ARCH_X86_64 = 0xC000_003E`).
    X86_64,
}

impl TargetArch {
    /// Returns the Linux `AUDIT_ARCH_*` constant for this architecture.
    #[must_use]
    pub const fn audit_arch(self) -> u32 {
        match self {
            Self::Aarch64 => 0xC000_00B7,
            Self::X86_64 => 0xC000_003E,
        }
    }
}

/// Classic BPF instruction (`struct sock_filter`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    /// BPF opcode.
    pub code: u16,
    /// Jump-if-true offset.
    pub jt: u8,
    /// Jump-if-false offset.
    pub jf: u8,
    /// Immediate operand.
    pub k: u32,
}

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001; // SECCOMP_RET_ERRNO | EPERM (1)
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARG0_LO: u32 = 16;
const OFFSET_ARG2_LO: u32 = 32;
const OFFSET_ARG3_LO: u32 = 40;

const PROT_EXEC_FLAG: u32 = 0x04;
const MAP_ANONYMOUS_FLAG: u32 = 0x20;

const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Builds the strict seccomp-BPF program for `pace-worker` on the specified Linux ABI.
///
/// Enforces:
/// - exact `AUDIT_ARCH_*` check
/// - `socket()` -> `EPERM` (`SECCOMP_RET_ERRNO | 1`)
/// - `read()` restricted to `fd == 0`
/// - `write()` restricted to `fd == 1` or `fd == 2`
/// - `mmap()` requires `MAP_ANONYMOUS` and forbids `PROT_EXEC`
/// - `mprotect()` forbids `PROT_EXEC`
/// - remaining strictly enumerated pure computation / clock / signal / exit syscalls -> `ALLOW`
/// - everything else -> `SECCOMP_RET_KILL_PROCESS`
#[must_use]
pub fn build_worker_seccomp_bpf(arch: TargetArch) -> Vec<SockFilter> {
    let (
        nr_read,
        nr_write,
        nr_close,
        nr_exit,
        nr_exit_group,
        nr_clock_gettime,
        nr_rt_sigreturn,
        nr_brk,
        nr_mmap,
        nr_mprotect,
        nr_munmap,
        nr_mremap,
        nr_madvise,
        nr_futex,
        nr_nanosleep,
        nr_clock_nanosleep,
        nr_ppoll,
        nr_getrandom,
        nr_socket,
    ) = match arch {
        TargetArch::Aarch64 => (
            63_u32, 64, 57, 93, 94, 113, 139, 214, 222, 226, 215, 216, 233, 98, 101, 115, 73, 278,
            198,
        ),
        TargetArch::X86_64 => (
            0_u32, 1, 3, 60, 231, 228, 15, 12, 9, 10, 11, 25, 28, 202, 35, 230, 271, 318, 41,
        ),
    };

    let simple_allow = [
        nr_close,
        nr_exit,
        nr_exit_group,
        nr_clock_gettime,
        nr_rt_sigreturn,
        nr_brk,
        nr_munmap,
        nr_mremap,
        nr_madvise,
        nr_futex,
        nr_nanosleep,
        nr_clock_nanosleep,
        nr_ppoll,
        nr_getrandom,
    ];

    let mut prog = vec![
        // 0: load arch, kill if != arch.audit_arch()
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.audit_arch(), 1, 0),
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        // 3: load syscall number
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR),
        // socket() -> EPERM
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr_socket, 0, 1),
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO_EPERM),
        // read(fd=0) -> allow, else kill
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr_read, 0, 4),
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LO),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1),
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        // write(fd=1 or fd=2) -> allow, else kill
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr_write, 0, 5),
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LO),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, 1, 1, 0),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 1),
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        // mmap(prot without PROT_EXEC, flags has MAP_ANONYMOUS) -> allow
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr_mmap, 0, 6),
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG2_LO),
        bpf_jump(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC_FLAG, 3, 0),
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG3_LO),
        bpf_jump(BPF_JMP | BPF_JSET | BPF_K, MAP_ANONYMOUS_FLAG, 0, 1),
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        // mprotect(prot without PROT_EXEC) -> allow
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr_mprotect, 0, 4),
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG2_LO),
        bpf_jump(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC_FLAG, 1, 0),
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    ];

    // Simple allowlist
    for &nr in &simple_allow {
        prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
        prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    }

    // Default kill
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    prog
}

/// Builds the supervisor seccomp-BPF program denying socket/execve/clone after launcher spawn.
#[must_use]
pub fn build_supervisor_seccomp_bpf(arch: TargetArch) -> Vec<SockFilter> {
    let (nr_socket, nr_socketpair, nr_connect, nr_execve, nr_execveat, nr_clone, nr_clone3) =
        match arch {
            TargetArch::Aarch64 => (198_u32, 199, 203, 221, 281, 220, 435),
            TargetArch::X86_64 => (41_u32, 53, 42, 59, 322, 56, 435),
        };
    let mut prog = vec![
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.audit_arch(), 1, 0),
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr_socket, 0, 1),
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO_EPERM),
    ];

    for nr in [
        nr_socketpair,
        nr_connect,
        nr_execve,
        nr_execveat,
        nr_clone,
        nr_clone3,
    ] {
        prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
        prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    }
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    prog
}

/// Applies a compiled seccomp-BPF filter after setting `PR_SET_NO_NEW_PRIVS`.
#[cfg(target_os = "linux")]
pub fn install_seccomp_filter(prog: &[SockFilter]) -> Result<(), SandboxError> {
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }
    // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` takes no pointers and enables unprivileged seccomp.
    let rc_nnp = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc_nnp != 0 {
        return Err(SandboxError::new("no_new_privs_failed"));
    }
    let len = u16::try_from(prog.len()).map_err(|_| SandboxError::new("bpf_too_large"))?;
    let fprog = SockFprog {
        len,
        filter: prog.as_ptr(),
    };
    // SAFETY: `fprog` points to a valid immutable slice of `SockFilter` for the duration of the syscall.
    let rc_sec = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            (&raw const fprog).cast::<libc::c_void>(),
        )
    };
    if rc_sec != 0 {
        return Err(SandboxError::new("seccomp_install_failed"));
    }
    Ok(())
}

/// Runs the 4 required negative `socket()` probes (`AF_INET`, `AF_INET6`, `AF_UNIX`, `AF_PACKET`),
/// returning `["EPERM"; 4]` only when every probe fails with `EPERM`.
#[cfg(target_os = "linux")]
pub fn run_negative_socket_probes() -> [String; 4] {
    let families = [
        (libc::AF_INET, libc::SOCK_STREAM),
        (libc::AF_INET6, libc::SOCK_STREAM),
        (libc::AF_UNIX, libc::SOCK_STREAM),
        (libc::AF_PACKET, libc::SOCK_RAW),
    ];
    let mut out = [String::new(), String::new(), String::new(), String::new()];
    for (idx, &(domain, ty)) in families.iter().enumerate() {
        // SAFETY: `socket()` with fixed constants returns an fd on unexpected success or -1 with errno.
        let fd = unsafe { libc::socket(domain, ty, 0) };
        if fd >= 0 {
            // SAFETY: Close unexpected socket immediately.
            unsafe { libc::close(fd) };
            out[idx] = "OK".to_string();
        } else {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            out[idx] = if err == libc::EPERM {
                "EPERM".to_string()
            } else {
                format!("ERRNO_{err}")
            };
        }
    }
    out
}

/// Performs the pre-seccomp read-only `rtnetlink` inspection on Linux:
/// verifies ONLY loopback link (`lo` / `IFF_LOOPBACK`) and ONLY loopback/local/reject routes
/// across both IPv4 and IPv6, then closes the rtnetlink FD before returning.
/// Validates one parsed `RTM_NEWROUTE` netlink payload for local-only routing.
pub fn is_local_only_route_payload(
    family: u8,
    payload: &[u8],
    lo_idx: i32,
) -> Result<bool, SandboxError> {
    if payload.len() < 12 {
        return Err(SandboxError::new("rtnetlink_unexpected_route_msg"));
    }
    let rtm_family = payload[0];
    let rtm_dst_len = payload[1];
    let rtm_type = payload[7];
    if rtm_family != family {
        return Ok(false);
    }
    // Allow kernel reject/unreach/prohibit/blackhole routes (no egress)
    // RTN_UNREACHABLE=7, RTN_PROHIBIT=8, RTN_BLACKHOLE=6, RTN_THROW=9
    if matches!(rtm_type, 6..=9) {
        return Ok(true);
    }
    // Otherwise allow only RTN_UNICAST(1), RTN_LOCAL(2), RTN_BROADCAST(3) bound to `lo` and loopback address.
    if !matches!(rtm_type, 1..=3) {
        return Ok(false);
    }
    let attrs = parse_rtattrs(&payload[12..])?;
    let mut oif: Option<i32> = None;
    let mut has_gateway = false;
    let mut dst: Option<&[u8]> = None;
    for (rta_type, val) in attrs {
        match rta_type {
            1 => dst = Some(val), // RTA_DST
            4 if val.len() == 4 => {
                // RTA_OIF
                oif = Some(i32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
            }
            5 => has_gateway = true, // RTA_GATEWAY
            _ => {}
        }
    }
    if has_gateway || oif != Some(lo_idx) {
        return Ok(false);
    }
    if family == 2 {
        if let Some(d) = dst {
            if rtm_dst_len == 0 || d.len() != 4 || d[0] != 127 {
                return Ok(false);
            }
        } else {
            return Ok(false);
        }
    } else if family == 10 {
        if let Some(d) = dst {
            if rtm_dst_len == 0 || d.len() != 16 {
                return Ok(false);
            }
            let is_loopback_v6 = d[..15].iter().all(|&b| b == 0) && d[15] == 1;
            if !is_loopback_v6 {
                return Ok(false);
            }
        } else {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Performs the pre-seccomp read-only `rtnetlink` inspection on Linux:
/// verifies ONLY loopback link (`lo` / `IFF_LOOPBACK`) and ONLY loopback/local/reject routes
/// across both IPv4 and IPv6, then closes the rtnetlink FD before returning.
#[cfg(target_os = "linux")]
pub fn verify_rtnetlink_local_only() -> Result<bool, SandboxError> {
    // Netlink constants
    const RTM_GETLINK: u16 = 18;
    const RTM_NEWLINK: u16 = 16;
    const RTM_GETROUTE: u16 = 26;
    const RTM_NEWROUTE: u16 = 24;
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_DUMP: u16 = 0x300;
    const NLMSG_DONE: u16 = 3;
    const NLMSG_ERROR: u16 = 2;

    // SAFETY: Open a read-only NETLINK_ROUTE socket, query links + routes, and always close it before returning.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(SandboxError::new("rtnetlink_open_failed"));
    }

    let check = (|| -> Result<bool, SandboxError> {
        let mut lo_index: Option<i32> = None;

        // 1) Dump all links (AF_UNSPEC)
        let links = netlink_dump(fd, RTM_GETLINK, libc::AF_UNSPEC as u8, 1)?;
        for (nl_type, payload) in links {
            if nl_type != RTM_NEWLINK || payload.len() < 16 {
                return Err(SandboxError::new("rtnetlink_unexpected_link_msg"));
            }
            let ifi_index = i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
            let ifi_flags = u32::from_ne_bytes([payload[8], payload[9], payload[10], payload[11]]);
            if (ifi_flags & (libc::IFF_LOOPBACK as u32)) == 0 {
                return Ok(false);
            }
            if lo_index.is_some() {
                return Ok(false);
            }
            lo_index = Some(ifi_index);
        }

        let Some(lo_idx) = lo_index else {
            return Ok(false);
        };

        // 2) Dump all routes across AF_INET and AF_INET6 (all tables!)
        for (seq_base, family) in [(2_u32, libc::AF_INET as u8), (3_u32, libc::AF_INET6 as u8)] {
            let routes = netlink_dump(fd, RTM_GETROUTE, family, seq_base)?;
            for (nl_type, payload) in routes {
                if nl_type != RTM_NEWROUTE {
                    return Err(SandboxError::new("rtnetlink_unexpected_route_msg"));
                }
                if !is_local_only_route_payload(family, &payload, lo_idx)? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    })();

    // SAFETY: Close the rtnetlink socket before seccomp/P5.
    unsafe { libc::close(fd) };
    let _ = (NLM_F_REQUEST, NLM_F_DUMP, NLMSG_DONE, NLMSG_ERROR);
    check
}

#[cfg(target_os = "linux")]
fn netlink_dump(
    fd: libc::c_int,
    nlmsg_type: u16,
    family: u8,
    seq: u32,
) -> Result<Vec<(u16, Vec<u8>)>, SandboxError> {
    #[repr(C)]
    struct Req {
        len: u32,
        ty: u16,
        flags: u16,
        seq: u32,
        pid: u32,
        family: u8,
        pad: [u8; 3],
    }
    let req = Req {
        len: std::mem::size_of::<Req>() as u32,
        ty: nlmsg_type,
        flags: 1 | 0x300, // NLM_F_REQUEST | NLM_F_DUMP
        seq,
        pid: 0,
        family,
        pad: [0; 3],
    };
    // SAFETY: Send fixed stack request buffer to valid netlink fd.
    let sent = unsafe {
        libc::send(
            fd,
            (&raw const req).cast::<libc::c_void>(),
            std::mem::size_of::<Req>(),
            0,
        )
    };
    if sent < 0 {
        return Err(SandboxError::new("rtnetlink_send_failed"));
    }

    let mut out = Vec::new();
    let mut buf = [0_u8; 16384];
    loop {
        // SAFETY: Receive netlink response into stack buffer.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len(), 0) };
        if n <= 0 {
            return Err(SandboxError::new("rtnetlink_recv_failed"));
        }
        let n = n as usize;
        let mut off = 0usize;
        while off + 16 <= n {
            let nl_len =
                u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
            let nl_ty = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
            let nl_flags = u16::from_ne_bytes([buf[off + 6], buf[off + 7]]);
            if nl_len < 16 || off + nl_len > n {
                return Err(SandboxError::new("rtnetlink_truncated_msg"));
            }
            if (nl_flags & 0x0008) != 0 {
                // NLM_F_DUMP_INTR
                return Err(SandboxError::new("rtnetlink_dump_interrupted"));
            }
            if nl_ty == 3 {
                // NLMSG_DONE
                return Ok(out);
            }
            if nl_ty == 2 {
                // NLMSG_ERROR
                return Err(SandboxError::new("rtnetlink_kernel_error"));
            }
            out.push((nl_ty, buf[off + 16..off + nl_len].to_vec()));
            let aligned = (nl_len + 3) & !3;
            off += aligned;
        }
    }
}

fn parse_rtattrs(mut data: &[u8]) -> Result<Vec<(u16, &[u8])>, SandboxError> {
    let mut out = Vec::new();
    while data.len() >= 4 {
        let len = u16::from_ne_bytes([data[0], data[1]]) as usize;
        let rta_type = u16::from_ne_bytes([data[2], data[3]]) & 0x7FFF;
        if len < 4 || len > data.len() {
            return Err(SandboxError::new("rtnetlink_bad_attr"));
        }
        out.push((rta_type, &data[4..len]));
        let aligned = ((len + 3) & !3).min(data.len());
        data = &data[aligned..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{
        MAP_ANONYMOUS_FLAG, PROT_EXEC_FLAG, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO_EPERM,
        SECCOMP_RET_KILL_PROCESS, SockFilter, TargetArch, build_supervisor_seccomp_bpf,
        build_worker_seccomp_bpf, is_local_only_route_payload,
    };

    fn eval_cbpf(prog: &[SockFilter], arch: u32, nr: u32, args: [u32; 4]) -> u32 {
        let mut pc = 0usize;
        let mut reg_a = 0u32;
        while pc < prog.len() {
            let ins = prog[pc];
            let class = ins.code & 0x07;
            match class {
                0x00 => {
                    // BPF_LD | BPF_W | BPF_ABS
                    reg_a = match ins.k {
                        0 => nr,
                        4 => arch,
                        16 => args[0],
                        24 => args[1],
                        32 => args[2],
                        40 => args[3],
                        _ => 0,
                    };
                    pc += 1;
                }
                0x05 => {
                    // BPF_JMP
                    let cond = match ins.code & 0xF0 {
                        0x10 => reg_a == ins.k,
                        0x40 => (reg_a & ins.k) != 0,
                        _ => false,
                    };
                    let skip = if cond { ins.jt } else { ins.jf } as usize;
                    pc += 1 + skip;
                }
                0x06 => return ins.k, // BPF_RET
                _ => return SECCOMP_RET_KILL_PROCESS,
            }
        }
        SECCOMP_RET_KILL_PROCESS
    }

    #[test]
    fn seccomp_bpf_programs_validate_target_arches_and_branches() {
        for arch in [TargetArch::Aarch64, TargetArch::X86_64] {
            let w = build_worker_seccomp_bpf(arch);
            let s = build_supervisor_seccomp_bpf(arch);
            assert!(w.len() > 20);
            assert!(s.len() > 8);
            assert_eq!(w[1].k, arch.audit_arch());
            assert_eq!(s[1].k, arch.audit_arch());

            let (
                nr_read,
                nr_write,
                nr_mmap,
                nr_mprotect,
                nr_clock,
                nr_getrandom,
                nr_socket,
                nr_openat,
            ) = match arch {
                TargetArch::Aarch64 => (63, 64, 222, 226, 113, 278, 198, 56),
                TargetArch::X86_64 => (0, 1, 9, 10, 228, 318, 41, 257),
            };

            assert_eq!(
                eval_cbpf(&w, arch.audit_arch(), nr_socket, [2, 1, 0, 0]),
                SECCOMP_RET_ERRNO_EPERM
            );
            assert_eq!(
                eval_cbpf(&w, arch.audit_arch(), nr_read, [0, 0, 0, 0]),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval_cbpf(&w, arch.audit_arch(), nr_read, [3, 0, 0, 0]),
                SECCOMP_RET_KILL_PROCESS
            );
            assert_eq!(
                eval_cbpf(&w, arch.audit_arch(), nr_write, [1, 0, 0, 0]),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval_cbpf(&w, arch.audit_arch(), nr_write, [2, 0, 0, 0]),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval_cbpf(&w, arch.audit_arch(), nr_write, [3, 0, 0, 0]),
                SECCOMP_RET_KILL_PROCESS
            );
            assert_eq!(
                eval_cbpf(
                    &w,
                    arch.audit_arch(),
                    nr_mmap,
                    [0, 4096, 3, MAP_ANONYMOUS_FLAG | 0x02]
                ),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval_cbpf(
                    &w,
                    arch.audit_arch(),
                    nr_mmap,
                    [0, 4096, 3 | PROT_EXEC_FLAG, MAP_ANONYMOUS_FLAG]
                ),
                SECCOMP_RET_KILL_PROCESS
            );
            assert_eq!(
                eval_cbpf(&w, arch.audit_arch(), nr_mmap, [0, 4096, 3, 0x02]),
                SECCOMP_RET_KILL_PROCESS
            );
            assert_eq!(
                eval_cbpf(&w, arch.audit_arch(), nr_mprotect, [0, 4096, 1, 0]),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval_cbpf(
                    &w,
                    arch.audit_arch(),
                    nr_mprotect,
                    [0, 4096, PROT_EXEC_FLAG, 0]
                ),
                SECCOMP_RET_KILL_PROCESS
            );
            assert_eq!(
                eval_cbpf(&w, arch.audit_arch(), nr_clock, [0; 4]),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval_cbpf(&w, arch.audit_arch(), nr_getrandom, [0; 4]),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval_cbpf(&w, arch.audit_arch(), nr_openat, [0; 4]),
                SECCOMP_RET_KILL_PROCESS
            );
            assert_eq!(
                eval_cbpf(&w, 0xDEAD_BEEF, nr_clock, [0; 4]),
                SECCOMP_RET_KILL_PROCESS
            );
        }
    }

    #[test]
    fn rtnetlink_route_payload_uses_rtm_type_offset_7_and_rejects_default_route() {
        let mut ipv4_local = vec![
            2, 8, 0, 0, // family=2, dst_len=8
            255, 2, 254, 2, // table=255, proto=2, scope=254(HOST), type=2(RTN_LOCAL)
            0, 0, 0, 0, // flags
        ];
        // RTA_DST (1): 127.0.0.0
        ipv4_local.extend_from_slice(&[8, 0, 1, 0, 127, 0, 0, 0]);
        // RTA_OIF (4): 1
        ipv4_local.extend_from_slice(&[8, 0, 4, 0, 1, 0, 0, 0]);
        assert_eq!(is_local_only_route_payload(2, &ipv4_local, 1), Ok(true));

        // IPv4 default route (dst_len=0, no RTA_DST) on lo must be rejected!
        let mut ipv4_default = vec![2, 0, 0, 0, 254, 2, 0, 1, 0, 0, 0, 0];
        ipv4_default.extend_from_slice(&[8, 0, 4, 0, 1, 0, 0, 0]);
        assert_eq!(is_local_only_route_payload(2, &ipv4_default, 1), Ok(false));

        // IPv6 ::1 with scope=0 (RT_SCOPE_UNIVERSE) and type=2 (RTN_LOCAL)
        let mut ipv6_local = vec![10, 128, 0, 0, 255, 2, 0, 2, 0, 0, 0, 0];
        ipv6_local.extend_from_slice(&[20, 0, 1, 0]);
        ipv6_local.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ipv6_local.extend_from_slice(&[8, 0, 4, 0, 1, 0, 0, 0]);
        assert_eq!(is_local_only_route_payload(10, &ipv6_local, 1), Ok(true));
    }
}
