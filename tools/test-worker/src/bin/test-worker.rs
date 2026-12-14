//! Isolated `T` fixture worker binary (`test-worker`) supporting `always`/`never`
//! control sensors and deterministic synchronization / fault modes strictly for `T` tests.

#[cfg(target_os = "linux")]
mod linux_test_worker {
    use std::io::{self, BufRead, BufReader, Write};

    use pace_core::clock::{Stream, TruthAction, TruthV1, build_run_plan};
    use pace_core::evidence::{OrderEntry, OrderKind, compute_order_sha256};
    use pace_core::fixtures::fixture_v1_jsonl_and_hash;
    use pace_core::rules::Observation;
    use pace_core::schema::{LabV1, Profile, ScenarioV1, SensorsV1, canonical_json_line};
    use pace_core::wire::{
        CheckedBody, CloseBody, GrantBody, ReadyBody, WIRE_VERSION_TEST, WireEnvelope, YieldBody,
        check_json_depth_and_unique_keys, encode_wire_line, validate_wire_line_syntax,
    };
    use pace_worker::adapters::StubMachine;
    use pace_worker::sandbox::{
        TargetArch, build_worker_seccomp_bpf, install_seccomp_filter, run_negative_socket_probes,
        verify_rtnetlink_local_only,
    };
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum TestRule {
        Always,
        Never,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum TestFault {
        None,
        PauseAfterFirstEvent,
        PauseBeforeCommit,
        StallWatchdog,
        CorruptChecked,
        StallPipe,
        DropLastDelivery,
        SkipFinish,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TestPrepare {
        scenario: ScenarioV1,
        lab: LabV1,
        sensors: SensorsV1,
        profile: Profile,
        seed: u32,
        rule: TestRule,
        fault: TestFault,
    }

    #[derive(Debug, Serialize)]
    struct TestPrepared {
        fg: u32,
        bg: u32,
        plan_sha256: String,
        fixture_sha256: String,
        profile: Profile,
        seed: u32,
        enabled: [TestRule; 1],
    }

    #[derive(Debug, Serialize)]
    struct TestAlert {
        v: u16,
        aid: u32,
        t_ms: u64,
        sensor: TestRule,
        rule: TestRule,
        class: &'static str,
        target: pace_core::catalog::Target,
        severity: &'static str,
        evidence: Vec<u32>,
    }

    #[derive(Debug, Serialize)]
    struct TestDelivery {
        rule: TestRule,
        received: u32,
        observations_sha256: String,
        finished: bool,
    }

    #[derive(Debug, Serialize)]
    struct TestAudit {
        order_sha256: String,
        deliveries: Vec<TestDelivery>,
        collection: pace_core::evidence::CollectionState,
    }

    #[derive(Debug, Serialize)]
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

    fn hex_sha(h: &Sha256) -> String {
        use std::fmt::Write as _;
        let mut s = String::with_capacity(64);
        for b in h.clone().finalize() {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    pub fn run() -> i32 {
        let Some(arch) = current_arch() else {
            return 3;
        };
        if !matches!(verify_rtnetlink_local_only(), Ok(true)) {
            return 3;
        }
        let bpf = build_worker_seccomp_bpf(arch);
        if install_seccomp_filter(&bpf).is_err() {
            return 3;
        }
        let probes = run_negative_socket_probes();
        if probes.iter().any(|p| p != "EPERM") {
            return 3;
        }
        let Ok((_, fixture_sha256)) = fixture_v1_jsonl_and_hash() else {
            return 5;
        };

        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut reader = BufReader::new(stdin.lock());
        let mut writer = stdout.lock();
        let mut in_seq = 1_u32;
        let mut out_seq = 1_u32;

        macro_rules! send {
            ($kind:expr, $body:expr) => {{
                let Ok(line) = encode_wire_line(WIRE_VERSION_TEST, out_seq, $kind, &$body) else {
                    return 4;
                };
                out_seq += 1;
                if writer
                    .write_all(line.as_bytes())
                    .and_then(|()| writer.flush())
                    .is_err()
                {
                    return 4;
                }
            }};
        }

        send!(
            "ready",
            ReadyBody {
                fixture_sha256: fixture_sha256.clone(),
                routes_local_only: true,
                probes,
            }
        );

        let mut buf = Vec::with_capacity(8192);
        if reader.read_until(b'\n', &mut buf).unwrap_or(0) == 0 {
            return 4;
        }
        let Ok(raw) = validate_wire_line_syntax(&buf) else {
            return 4;
        };
        let _ = check_json_depth_and_unique_keys(raw.as_bytes());
        let Ok(env) = serde_json::from_str::<WireEnvelope<TestPrepare>>(raw) else {
            return 4;
        };
        if env.v != WIRE_VERSION_TEST || env.seq != in_seq || env.kind != "prepare" {
            return 4;
        }
        in_seq += 1;
        let prep = env.body;
        let Ok(plan) = build_run_plan(&prep.scenario, &prep.lab, prep.profile, prep.seed) else {
            return 2;
        };
        send!(
            "prepared",
            TestPrepared {
                fg: plan.fg.len() as u32,
                bg: plan.bg.len() as u32,
                plan_sha256: plan.plan_sha256.clone(),
                fixture_sha256,
                profile: prep.profile,
                seed: prep.seed,
                enabled: [prep.rule],
            }
        );

        let Ok(mut stubs) = StubMachine::new() else {
            return 5;
        };
        let mut truth_h = Sha256::new();
        let mut alerts_h = Sha256::new();
        let mut obs_h = Sha256::new();
        let mut order = Vec::new();
        let mut received = 0_u32;
        let mut next_aid = 1_u32;
        let mut fg_i = 0usize;
        let mut bg_i = 0usize;
        let mut next_eid = 1_u32;
        let mut pending_alerts: Vec<TestAlert> = Vec::new();
        let mut events_sent = 0_u32;
        let mut alerts_sent = 0_u32;

        loop {
            buf.clear();
            let n = reader.read_until(b'\n', &mut buf).unwrap_or(0);
            if n == 0 {
                return 4;
            }
            let Ok(raw) = validate_wire_line_syntax(&buf) else {
                return 4;
            };
            let Ok(env) = serde_json::from_str::<WireEnvelope<serde_json::Value>>(raw) else {
                return 4;
            };
            if env.v != WIRE_VERSION_TEST || env.seq != in_seq {
                return 4;
            }
            in_seq += 1;

            match env.kind.as_str() {
                "grant" => {
                    let Ok(g) = serde_json::from_value::<GrantBody>(env.body) else {
                        return 4;
                    };
                    if prep.fault == TestFault::StallWatchdog {
                        std::thread::sleep(std::time::Duration::from_millis(1_500));
                        return 4;
                    }
                    if prep.fault == TestFault::StallPipe {
                        let big = "x".repeat(16384);
                        let _ = writer.write_all(big.as_bytes());
                        return 4;
                    }

                    let mut used = 0_u8;
                    let mut done_sent = false;
                    while used < g.budget {
                        let next_bg = plan.bg.get(bg_i).map(|b| b.t_ms);
                        let next_fg = plan.fg.get(fg_i).map(|f| f.t_ms);
                        let next_ev = match (next_bg, next_fg) {
                            (Some(b), Some(f)) => Some(b.min(f)),
                            (Some(b), None) => Some(b),
                            (None, Some(f)) => Some(f),
                            (None, None) => None,
                        };
                        let next_al = pending_alerts.first().map(|a| a.t_ms);
                        match (next_ev, next_al) {
                            (Some(et), Some(at)) if at < et => {
                                let al = pending_alerts.remove(0);
                                if let Ok(line) = canonical_json_line(&al) {
                                    alerts_h.update(line.as_bytes());
                                }
                                order.push(OrderEntry {
                                    id: al.aid,
                                    kind: OrderKind::Alert,
                                });
                                send!("alert", al);
                                alerts_sent += 1;
                                used += 1;
                            }
                            (Some(_), _) => {
                                let take_bg = match (next_bg, next_fg) {
                                    (Some(b), Some(f)) => b <= f,
                                    (Some(_), None) => true,
                                    (None, Some(_)) => false,
                                    (None, None) => unreachable!(),
                                };
                                let row = if take_bg {
                                    let b = &plan.bg[bg_i];
                                    bg_i += 1;
                                    let Ok(res) =
                                        stubs.execute_trial(TruthAction::Office, b.slot, 1)
                                    else {
                                        return 5;
                                    };
                                    let eid = next_eid;
                                    next_eid += 1;
                                    TruthV1 {
                                        v: 1,
                                        eid,
                                        t_ms: b.t_ms,
                                        stream: Stream::Bg,
                                        index: b.index,
                                        stage: None,
                                        attack: None,
                                        action: TruthAction::Office,
                                        slot: b.slot,
                                        attempt: 1,
                                        target: pace_core::catalog::Target::Desk,
                                        kind: pace_core::catalog::Kind::Connect,
                                        result: res,
                                    }
                                } else {
                                    let f = &plan.fg[fg_i];
                                    fg_i += 1;
                                    let act = TruthAction::from(f.action);
                                    let Ok(res) = stubs.execute_trial(act, f.slot, f.attempt)
                                    else {
                                        return 5;
                                    };
                                    let eid = next_eid;
                                    next_eid += 1;
                                    TruthV1 {
                                        v: 1,
                                        eid,
                                        t_ms: f.t_ms,
                                        stream: Stream::Fg,
                                        index: f.p,
                                        stage: Some(f.stage),
                                        attack: f.attack.map(str::to_string),
                                        action: act,
                                        slot: f.slot,
                                        attempt: f.attempt,
                                        target: f.target,
                                        kind: f.kind,
                                        result: res,
                                    }
                                };
                                let obs = Observation {
                                    eid: row.eid,
                                    t_ms: row.t_ms,
                                    kind: row.kind,
                                    target: row.target,
                                    slot: row.slot,
                                    result: row.result,
                                };
                                if let Ok(ol) = canonical_json_line(&obs) {
                                    obs_h.update(ol.as_bytes());
                                }
                                received += 1;
                                if prep.rule == TestRule::Always {
                                    let aid = next_aid;
                                    next_aid += 1;
                                    pending_alerts.push(TestAlert {
                                        v: WIRE_VERSION_TEST,
                                        aid,
                                        t_ms: row.t_ms + u64::from(prep.sensors.delivery_ms),
                                        sensor: TestRule::Always,
                                        rule: TestRule::Always,
                                        class: "content",
                                        target: row.target,
                                        severity: "low",
                                        evidence: vec![row.eid],
                                    });
                                    pending_alerts.sort_by_key(|a| (a.t_ms, a.aid));
                                }
                                if let Ok(tl) = canonical_json_line(&row) {
                                    truth_h.update(tl.as_bytes());
                                }
                                order.push(OrderEntry {
                                    id: row.eid,
                                    kind: OrderKind::Event,
                                });
                                send!("event", row);
                                events_sent += 1;
                                used += 1;
                                if prep.fault == TestFault::PauseAfterFirstEvent && events_sent == 1
                                {
                                    break;
                                }
                            }
                            (None, Some(_)) => {
                                let al = pending_alerts.remove(0);
                                if let Ok(line) = canonical_json_line(&al) {
                                    alerts_h.update(line.as_bytes());
                                }
                                order.push(OrderEntry {
                                    id: al.aid,
                                    kind: OrderKind::Alert,
                                });
                                send!("alert", al);
                                alerts_sent += 1;
                                used += 1;
                            }
                            (None, None) => {
                                let rec = if prep.fault == TestFault::DropLastDelivery {
                                    received.saturating_sub(1)
                                } else {
                                    received
                                };
                                let finished = prep.fault != TestFault::SkipFinish;
                                let order_sha256 = compute_order_sha256(&order).unwrap_or_default();
                                send!(
                                    "done",
                                    TestDone {
                                        id: g.id,
                                        used,
                                        end_ms: prep.lab.horizon_ms
                                            + u64::from(prep.sensors.delivery_ms),
                                        events: events_sent,
                                        alerts: alerts_sent,
                                        truth_sha256: hex_sha(&truth_h),
                                        alerts_sha256: hex_sha(&alerts_h),
                                        audit: TestAudit {
                                            order_sha256,
                                            deliveries: vec![TestDelivery {
                                                rule: prep.rule,
                                                received: rec,
                                                observations_sha256: hex_sha(&obs_h),
                                                finished,
                                            }],
                                            collection: stubs.collection_state(),
                                        },
                                    }
                                );
                                done_sent = true;
                                break;
                            }
                        }
                    }
                    if !done_sent {
                        send!("yield", YieldBody { id: g.id, used });
                    }
                }
                "check" => {
                    let Ok(c) = serde_json::from_value::<pace_core::wire::CheckBody>(env.body)
                    else {
                        return 4;
                    };
                    if prep.fault == TestFault::CorruptChecked {
                        send!(
                            "checked",
                            CheckedBody {
                                id: c.id,
                                probes: [
                                    "OK".into(),
                                    "EPERM".into(),
                                    "EPERM".into(),
                                    "EPERM".into(),
                                ],
                            }
                        );
                    } else {
                        let p = run_negative_socket_probes();
                        send!(
                            "checked",
                            CheckedBody {
                                id: c.id,
                                probes: p
                            }
                        );
                    }
                }
                "close" => {
                    let _ = CloseBody {};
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
        eprintln!("test-worker requires Linux");
        std::process::ExitCode::from(3)
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::Write as _;
        let code = linux_test_worker::run();
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        // SAFETY: Terminate immediately with `exit_group` so Rust std teardown does not invoke `sigaltstack` under seccomp.
        unsafe { libc::_exit(code) }
    }
}
