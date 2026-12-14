//! Standalone static worker entrypoint (`pace-worker`).

#[cfg(target_os = "linux")]
mod linux_main {
    use std::io::{self, BufRead, BufReader, Write};

    use pace_core::fixtures::fixture_v1_jsonl_and_hash;
    use pace_core::wire::{
        CheckedBody, ReadyBody, WIRE_VERSION_V1, WireFrame, decode_product_frame,
        encode_product_frame,
    };
    use pace_worker::replay::ReplaySession;
    use pace_worker::sandbox::{
        TargetArch, build_worker_seccomp_bpf, install_seccomp_filter, run_negative_socket_probes,
        verify_rtnetlink_local_only,
    };

    fn boottime_ms() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `clock_gettime(CLOCK_BOOTTIME, &mut ts)` writes a valid stack `timespec`.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut ts) };
        if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
            return u64::MAX;
        }
        (ts.tv_sec as u64)
            .saturating_mul(1000)
            .saturating_add((ts.tv_nsec as u64) / 1_000_000)
    }

    fn current_arch() -> Option<TargetArch> {
        #[cfg(target_arch = "aarch64")]
        {
            Some(TargetArch::Aarch64)
        }
        #[cfg(target_arch = "x86_64")]
        {
            Some(TargetArch::X86_64)
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            None
        }
    }

    pub fn run() -> i32 {
        let Some(arch) = current_arch() else {
            eprintln!("unsupported_arch");
            return 3;
        };

        // Step 1 (P4 before P5): read-only rtnetlink check, closing netlink FD immediately.
        let routes_local_only = match verify_rtnetlink_local_only() {
            Ok(true) => true,
            _ => {
                eprintln!("routes_not_local_only");
                return 3;
            }
        };

        // Step 2 (P5): install no_new_privs + seccomp allowlist BEFORE reading any external frame.
        let bpf = build_worker_seccomp_bpf(arch);
        if let Err(err) = install_seccomp_filter(&bpf) {
            eprintln!("{}", err.reason);
            return 3;
        }

        // Step 3: run negative socket probes and verify fixture-v1.
        let probes = run_negative_socket_probes();
        if probes.iter().any(|p| p != "EPERM") {
            eprintln!("socket_probe_not_eperm");
            return 3;
        }

        let (_, fixture_sha256) = match fixture_v1_jsonl_and_hash() {
            Ok(f) => f,
            Err(_) => {
                eprintln!("fixture_gen_failed");
                return 5;
            }
        };

        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut reader = BufReader::new(stdin.lock());
        let mut writer = stdout.lock();
        let mut in_seq: u32 = 1;
        let mut out_seq: u32 = 1;

        let mut send = |frame: &WireFrame| -> Result<(), ()> {
            let line = encode_product_frame(out_seq, frame).map_err(|_| ())?;
            out_seq += 1;
            writer.write_all(line.as_bytes()).map_err(|_| ())?;
            writer.flush().map_err(|_| ())
        };

        // Send `ready`.
        if send(&WireFrame::Ready(ReadyBody {
            fixture_sha256: fixture_sha256.clone(),
            routes_local_only,
            probes,
        }))
        .is_err()
        {
            return 4;
        }

        // Expect `prepare`.
        let mut buf = Vec::with_capacity(8192);
        buf.clear();
        if reader.read_until(b'\n', &mut buf).unwrap_or(0) == 0 {
            return 4;
        }
        let prep = match decode_product_frame(&buf, in_seq) {
            Ok(WireFrame::Prepare(p)) => {
                in_seq += 1;
                p
            }
            _ => return 4,
        };

        let (mut session, prepared) = match ReplaySession::prepare(&prep, fixture_sha256) {
            Ok(res) => res,
            Err(_) => return 2,
        };
        if send(&WireFrame::Prepared(prepared)).is_err() {
            return 4;
        }

        let mut done_sent = false;
        loop {
            buf.clear();
            let n = match reader.read_until(b'\n', &mut buf) {
                Ok(n) => n,
                Err(_) => return 4,
            };
            if n == 0 {
                // Control EOF without close -> abort without proceeding.
                return 4;
            }
            let frame = match decode_product_frame(&buf, in_seq) {
                Ok(f) => {
                    in_seq += 1;
                    f
                }
                Err(_) => return 4,
            };
            match frame {
                WireFrame::Grant(g) if !done_sent => {
                    let frames = match session.step_grant(
                        g.id,
                        g.budget,
                        g.until_boottime_ms,
                        boottime_ms,
                    ) {
                        Ok(f) => f,
                        Err(_) => return 5,
                    };
                    for f in &frames {
                        if matches!(f, WireFrame::Done(_)) {
                            done_sent = true;
                        }
                        if send(f).is_err() {
                            return 4;
                        }
                    }
                }
                WireFrame::Check(c) => {
                    let p = run_negative_socket_probes();
                    if send(&WireFrame::Checked(CheckedBody {
                        id: c.id,
                        probes: p,
                    }))
                    .is_err()
                    {
                        return 4;
                    }
                }
                WireFrame::Close(_) => {
                    let _ = WIRE_VERSION_V1;
                    return 0;
                }
                _ => return 4,
            }
        }
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("pace-worker requires Linux");
        std::process::ExitCode::from(3)
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::Write as _;
        let code = linux_main::run();
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        // SAFETY: Terminate immediately with `exit_group` so Rust std teardown does not invoke `sigaltstack` under seccomp.
        unsafe { libc::_exit(code) }
    }
}
