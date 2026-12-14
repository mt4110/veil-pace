//! Isolated `T` fixture supervisor binary (`test-supervisor`) used strictly by `T` tests
//! (`stop`, `guard_loss`, `controls`) against `test-worker` inside the same `bwrap` isolation.

use clap::{Parser, ValueEnum};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum TestRuleArg {
    Always,
    Never,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SyncPointArg {
    None,
    PauseBeforePid,
    PauseBeforeReady,
    PauseAfterFirstEvent,
    PauseBeforeCommit,
    StallWatchdog,
    CorruptChecked,
    StallPipe,
    DropLastDelivery,
    SkipFinish,
}

#[derive(Debug, Parser)]
#[command(name = "test-supervisor", about = "Isolated T fixture supervisor")]
struct Cli {
    #[arg(long, value_enum)]
    rule: TestRuleArg,
    #[arg(long, default_value = "human")]
    profile: String,
    #[arg(long, default_value_t = 7)]
    seed: u32,
    #[arg(long)]
    out: String,
    #[arg(long, value_enum, default_value_t = SyncPointArg::None)]
    fault: SyncPointArg,
}

#[cfg(target_os = "linux")]
mod linux_sup {
    use std::fs::File;
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Command, ExitCode, Stdio};

    use pace_core::clock::{TruthV1, build_run_plan};
    use pace_core::evidence::{CollectionState, OrderEntry, OrderKind, compute_order_sha256};
    use pace_core::fixtures::FIXTURE_SHA256_V1;
    use pace_core::schema::{LabV1, Profile, SensorsV1, canonical_json_line, parse_scenario_toml};
    use pace_core::wire::{
        CheckBody, CloseBody, GrantBody, ReadyBody, WIRE_VERSION_TEST, WireEnvelope,
        encode_wire_line, validate_wire_line_syntax,
    };
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};
    use veil_pace::guard::{
        InstallV1, build_bwrap_args, install_supervisor_seccomp,
        linux_os::{collect_worker_procfs, hash_regular_file},
        parse_install_v1,
    };
    use veil_pace::storage::{StorageBackend, linux_storage::LinuxStorage};
    use veil_pace::supervisor::{
        BootClock, WatchdogDecision, WatchdogState, linux_runner::BootTimeClock,
    };

    use super::{SyncPointArg, TestRuleArg};

    #[derive(Serialize)]
    struct TestPrepBody {
        scenario: pace_core::schema::ScenarioV1,
        lab: LabV1,
        sensors: SensorsV1,
        profile: Profile,
        seed: u32,
        rule: &'static str,
        fault: &'static str,
    }

    #[derive(Deserialize)]
    struct TestDelivery {
        rule: String,
        received: u32,
        observations_sha256: String,
        finished: bool,
    }

    #[derive(Deserialize)]
    struct TestAudit {
        order_sha256: String,
        deliveries: Vec<TestDelivery>,
        collection: CollectionState,
    }

    #[derive(Deserialize)]
    struct TestDone {
        id: u32,
        used: u8,
        end_ms: u64,
        events: u32,
        alerts: u32,
        truth_sha256: String,
        alerts_sha256: String,
        audit: TestAudit,
    }

    fn load_deployed_install() -> Option<InstallV1> {
        let cli_path = std::env::var_os("VEIL_PACE_BIN")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| Path::new("/opt/veil-pace/bin/veil-pace").to_path_buf());
        let install_path = cli_path.parent()?.join("install-v1.json");
        let meta = std::fs::symlink_metadata(&install_path).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 4096 {
            return None;
        }
        let bytes = std::fs::read(&install_path).ok()?;
        let install = parse_install_v1(&bytes).ok()?;
        let cli_sha = hash_regular_file(&cli_path).ok()?;
        if cli_sha != install.cli_sha256 {
            return None;
        }
        Some(install)
    }

    pub fn run(cli: super::Cli) -> ExitCode {
        let Some(install) = load_deployed_install() else {
            return ExitCode::from(3);
        };
        let profile = match cli.profile.as_str() {
            "human" => Profile::Human,
            "ai_burst" => Profile::AiBurst,
            "ai_sustained" => Profile::AiSustained,
            _ => return ExitCode::from(2),
        };
        let rule_str = match cli.rule {
            TestRuleArg::Always => "always",
            TestRuleArg::Never => "never",
        };
        let fault_str = match cli.fault {
            SyncPointArg::None => "none",
            SyncPointArg::PauseBeforePid => "pause_before_pid",
            SyncPointArg::PauseBeforeReady => "pause_before_ready",
            SyncPointArg::PauseAfterFirstEvent => "pause_after_first_event",
            SyncPointArg::PauseBeforeCommit => "pause_before_commit",
            SyncPointArg::StallWatchdog => "stall_watchdog",
            SyncPointArg::CorruptChecked => "corrupt_checked",
            SyncPointArg::StallPipe => "stall_pipe",
            SyncPointArg::DropLastDelivery => "drop_last_delivery",
            SyncPointArg::SkipFinish => "skip_finish",
        };

        let Ok(scenario) =
            parse_scenario_toml(include_bytes!("../../../../examples/boundary.toml"))
        else {
            return ExitCode::from(5);
        };
        let lab = LabV1::default();
        let sensors = SensorsV1::default();
        let Ok(plan) = build_run_plan(&scenario, &lab, profile, cli.seed) else {
            return ExitCode::from(2);
        };

        let mut storage = match LinuxStorage::open_root(Path::new(&install.output_root)) {
            Ok(s) => s,
            Err(_) => return ExitCode::from(3),
        };
        if storage.create_run_dir(&cli.out).is_err() || storage.fsync_parent_root().is_err() {
            return ExitCode::from(5);
        }

        let test_worker = std::env::var_os("VEIL_PACE_TEST_WORKER")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::current_exe()
                    .ok()
                    .and_then(|exe| exe.parent().map(|p| p.join("test-worker")))
            })
            .unwrap_or_else(|| Path::new("/opt/veil-pace/test-bin/test-worker").to_path_buf());
        let Ok(worker_file) = File::open(&test_worker) else {
            return ExitCode::from(3);
        };
        let worker_fd = worker_file.as_raw_fd();
        let Ok((status_r, status_w)) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)
        else {
            return ExitCode::from(3);
        };
        let status_w_raw = status_w.as_raw_fd();
        let bwrap_args = build_bwrap_args(worker_fd, status_w_raw);
        let mut cmd = Command::new(&install.launcher);
        cmd.args(&bwrap_args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        // SAFETY: Clears FD_CLOEXEC only for explicit worker/status FDs.
        unsafe {
            cmd.pre_exec(move || {
                if libc::fcntl(worker_fd, libc::F_SETFD, 0) != 0
                    || libc::fcntl(status_w_raw, libc::F_SETFD, 0) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let Ok(mut child) = cmd.spawn() else {
            return ExitCode::from(3);
        };
        drop(worker_file);
        drop(status_w);

        let launcher_pid = child.id();
        // SAFETY: Valid pid for `pidfd_open`.
        let l_fd =
            unsafe { libc::syscall(libc::SYS_pidfd_open, launcher_pid as libc::pid_t, 0_u32) };
        if l_fd < 0 {
            let _ = child.kill();
            let _ = child.wait();
            return ExitCode::from(3);
        }
        // SAFETY: Fresh owned fd.
        let launcher_pidfd = unsafe { OwnedFd::from_raw_fd(l_fd as RawFd) };
        if install_supervisor_seccomp().is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return ExitCode::from(3);
        }

        if matches!(cli.fault, SyncPointArg::PauseBeforePid) {
            let _ = child.kill();
            let _ = child.wait();
            return ExitCode::from(130);
        }

        let mut status_reader = BufReader::new(File::from(status_r));
        let mut line = String::new();
        let mut worker_pid = None;
        for _ in 0..8 {
            line.clear();
            if status_reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line)
                && let Some(p) = v.get("child-pid").and_then(serde_json::Value::as_u64)
            {
                worker_pid = u32::try_from(p).ok();
                break;
            }
        }
        let Some(w_pid) = worker_pid else {
            let _ = child.kill();
            let _ = child.wait();
            return ExitCode::from(3);
        };
        // SAFETY: Valid worker pid for `pidfd_open`.
        let w_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, w_pid as libc::pid_t, 0_u32) };
        if w_fd < 0 {
            let _ = child.kill();
            let _ = child.wait();
            return ExitCode::from(3);
        }
        // SAFETY: Fresh owned fd.
        let _worker_pidfd = unsafe { OwnedFd::from_raw_fd(w_fd as RawFd) };

        if matches!(cli.fault, SyncPointArg::PauseBeforeReady) {
            let _ = child.kill();
            let _ = child.wait();
            return ExitCode::from(130);
        }

        let Some(mut child_in) = child.stdin.take() else {
            return ExitCode::from(4);
        };
        let Some(child_out) = child.stdout.take() else {
            return ExitCode::from(4);
        };
        let mut out_reader = BufReader::new(child_out);
        let mut in_seq = 1_u32;
        let mut out_seq = 1_u32;
        let mut buf = Vec::with_capacity(8192);

        if out_reader.read_until(b'\n', &mut buf).unwrap_or(0) == 0 {
            let _ = child.kill();
            let _ = child.wait();
            return ExitCode::from(4);
        }
        let Ok(raw) = validate_wire_line_syntax(&buf) else {
            let _ = child.kill();
            let _ = child.wait();
            return ExitCode::from(4);
        };
        let Ok(ready_env) = serde_json::from_str::<WireEnvelope<ReadyBody>>(raw) else {
            let _ = child.kill();
            let _ = child.wait();
            return ExitCode::from(4);
        };
        if ready_env.v != WIRE_VERSION_TEST
            || ready_env.seq != in_seq
            || ready_env.body.fixture_sha256 != FIXTURE_SHA256_V1
            || !ready_env.body.routes_local_only
            || ready_env.body.probes.iter().any(|p| p != "EPERM")
        {
            let _ = child.kill();
            let _ = child.wait();
            return ExitCode::from(3);
        }
        in_seq += 1;

        if collect_worker_procfs(
            w_pid,
            launcher_pid,
            true,
            Some(true),
            Some(ready_env.body.probes),
            true,
        )
        .is_err()
        {
            let _ = child.kill();
            let _ = child.wait();
            return ExitCode::from(3);
        }

        let Ok(prep_line) = encode_wire_line(
            WIRE_VERSION_TEST,
            out_seq,
            "prepare",
            &TestPrepBody {
                scenario,
                lab,
                sensors,
                profile,
                seed: cli.seed,
                rule: rule_str,
                fault: fault_str,
            },
        ) else {
            return ExitCode::from(4);
        };
        out_seq += 1;
        if child_in
            .write_all(prep_line.as_bytes())
            .and_then(|()| child_in.flush())
            .is_err()
        {
            return ExitCode::from(4);
        }

        buf.clear();
        if out_reader.read_until(b'\n', &mut buf).unwrap_or(0) == 0 {
            return ExitCode::from(4);
        }
        in_seq += 1;

        let clock = BootTimeClock;
        let mut wd = WatchdogState::new(clock.now_ms());
        wd.mark_prepared_ok(clock.now_ms());

        let mut truth_rows: Vec<TruthV1> = Vec::new();
        let mut alert_vals: Vec<serde_json::Value> = Vec::new();
        let mut order: Vec<OrderEntry> = Vec::new();
        let mut done_opt: Option<TestDone> = None;
        let mut forced_corrupt_check = matches!(cli.fault, SyncPointArg::CorruptChecked);

        loop {
            let now = clock.now_ms();
            let decision = if forced_corrupt_check {
                forced_corrupt_check = false;
                WatchdogDecision::RequireCheckNow
            } else {
                wd.poll_decision(now)
            };
            match decision {
                WatchdogDecision::AllowGrant {
                    until_boottime_ms,
                    budget,
                } => {
                    let gid = out_seq;
                    let Ok(gl) = encode_wire_line(
                        WIRE_VERSION_TEST,
                        out_seq,
                        "grant",
                        &GrantBody {
                            id: gid,
                            until_boottime_ms,
                            budget,
                        },
                    ) else {
                        return ExitCode::from(4);
                    };
                    out_seq += 1;
                    if child_in
                        .write_all(gl.as_bytes())
                        .and_then(|()| child_in.flush())
                        .is_err()
                    {
                        return ExitCode::from(4);
                    }
                    loop {
                        buf.clear();
                        if out_reader.read_until(b'\n', &mut buf).unwrap_or(0) == 0 {
                            let _ = child.kill();
                            let _ = child.wait();
                            return ExitCode::from(4);
                        }
                        let Ok(r) = validate_wire_line_syntax(&buf) else {
                            let _ = child.kill();
                            let _ = child.wait();
                            return ExitCode::from(4);
                        };
                        let Ok(env) = serde_json::from_str::<WireEnvelope<serde_json::Value>>(r)
                        else {
                            let _ = child.kill();
                            let _ = child.wait();
                            return ExitCode::from(4);
                        };
                        if env.v != WIRE_VERSION_TEST || env.seq != in_seq {
                            return ExitCode::from(4);
                        }
                        in_seq += 1;
                        wd.on_peer_frame(clock.now_ms());
                        match env.kind.as_str() {
                            "event" => {
                                let Ok(ev) = serde_json::from_value::<TruthV1>(env.body) else {
                                    return ExitCode::from(4);
                                };
                                order.push(OrderEntry {
                                    id: ev.eid,
                                    kind: OrderKind::Event,
                                });
                                truth_rows.push(ev);
                                if matches!(cli.fault, SyncPointArg::PauseAfterFirstEvent) {
                                    let _ = child.kill();
                                    let _ = child.wait();
                                    return ExitCode::from(130);
                                }
                            }
                            "alert" => {
                                let aid = env.body["aid"].as_u64().unwrap_or(0) as u32;
                                order.push(OrderEntry {
                                    id: aid,
                                    kind: OrderKind::Alert,
                                });
                                alert_vals.push(env.body);
                            }
                            "yield" => break,
                            "done" => {
                                let Ok(d) = serde_json::from_value::<TestDone>(env.body) else {
                                    return ExitCode::from(4);
                                };
                                done_opt = Some(d);
                                break;
                            }
                            _ => return ExitCode::from(4),
                        }
                    }
                    if done_opt.is_some() {
                        break;
                    }
                }
                WatchdogDecision::RequireCheckNow => {
                    let cid = out_seq;
                    wd.begin_check(now);
                    let Ok(cl) = encode_wire_line(
                        WIRE_VERSION_TEST,
                        out_seq,
                        "check",
                        &CheckBody { id: cid },
                    ) else {
                        return ExitCode::from(4);
                    };
                    out_seq += 1;
                    if child_in
                        .write_all(cl.as_bytes())
                        .and_then(|()| child_in.flush())
                        .is_err()
                    {
                        return ExitCode::from(4);
                    }
                    buf.clear();
                    if out_reader.read_until(b'\n', &mut buf).unwrap_or(0) == 0 {
                        return ExitCode::from(4);
                    }
                    let Ok(r) = validate_wire_line_syntax(&buf) else {
                        return ExitCode::from(4);
                    };
                    let Ok(env) =
                        serde_json::from_str::<WireEnvelope<pace_core::wire::CheckedBody>>(r)
                    else {
                        return ExitCode::from(4);
                    };
                    in_seq += 1;
                    if env.body.probes.iter().any(|p| p != "EPERM") {
                        let _ = child.kill();
                        let _ = child.wait();
                        return ExitCode::from(4);
                    }
                    if wd.complete_check(clock.now_ms()).is_err() {
                        return ExitCode::from(4);
                    }
                }
                WatchdogDecision::AbortAndKill { code, .. } => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return ExitCode::from(code as u8);
                }
                WatchdogDecision::StoppingGracefully => {}
            }
        }

        if matches!(cli.fault, SyncPointArg::PauseBeforeCommit) {
            let _ = child.kill();
            let _ = child.wait();
            return ExitCode::from(130);
        }

        let Some(done) = done_opt else {
            return ExitCode::from(4);
        };
        let _ = (
            done.id,
            done.used,
            done.end_ms,
            done.events,
            done.alerts,
            done.truth_sha256,
            done.alerts_sha256,
            done.audit.collection,
        );
        if done.audit.deliveries.len() != 1
            || !done.audit.deliveries[0].finished
            || done.audit.deliveries[0].received != truth_rows.len() as u32
            || done.audit.deliveries[0].rule != rule_str
        {
            let _ = child.kill();
            let _ = child.wait();
            return ExitCode::from(6);
        }
        // Verify independent observation hash & order_sha256
        let mut obs_h = Sha256::new();
        for r in &truth_rows {
            let obs = pace_core::rules::Observation {
                eid: r.eid,
                t_ms: r.t_ms,
                kind: r.kind,
                target: r.target,
                slot: r.slot,
                result: r.result,
            };
            if let Ok(ol) = canonical_json_line(&obs) {
                obs_h.update(ol.as_bytes());
            }
        }
        let obs_hex: String = {
            use std::fmt::Write as _;
            let mut s = String::with_capacity(64);
            for b in obs_h.finalize() {
                let _ = write!(s, "{b:02x}");
            }
            s
        };
        if obs_hex != done.audit.deliveries[0].observations_sha256
            || compute_order_sha256(&order).ok().as_deref() != Some(&done.audit.order_sha256)
        {
            return ExitCode::from(6);
        }

        if let Ok(cl) = encode_wire_line(WIRE_VERSION_TEST, out_seq, "close", &CloseBody {}) {
            let _ = child_in.write_all(cl.as_bytes());
            let _ = child_in.flush();
        }
        drop(child_in);
        let _ = child.wait();
        let _ = (launcher_pidfd, plan);

        let cov_num = if matches!(cli.rule, TestRuleArg::Always) {
            2
        } else {
            0
        };
        let bg_fa = if matches!(cli.rule, TestRuleArg::Always) {
            4
        } else {
            0
        };
        let report_obj = serde_json::json!({
            "v": WIRE_VERSION_TEST,
            "rule": rule_str,
            "all": { "coverage": [cov_num, 2], "false_alerts": bg_fa },
            "alerts": alert_vals.len()
        });
        let _ = storage.write_and_sync_file(
            &cli.out,
            "report.json",
            serde_json::to_string(&report_obj)
                .unwrap_or_default()
                .as_bytes(),
        );
        ExitCode::SUCCESS
    }
}

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cli;
        eprintln!("test-supervisor requires Linux");
        std::process::ExitCode::from(3)
    }
    #[cfg(target_os = "linux")]
    {
        linux_sup::run(cli)
    }
}
