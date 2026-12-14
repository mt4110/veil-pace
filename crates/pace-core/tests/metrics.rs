//! Unit tests for `metrics` and `compare` (U target: `pace-core --test metrics`).

use std::error::Error;

use pace_core::catalog::Stage;
use pace_core::clock::{Stream, TruthAction, build_run_plan};
use pace_core::compare::{
    AggregateClass, FiredSide, HitKind, VerifiedRun, compare_runs, compare_single_pair,
    render_pair_md, summarize_dist,
};
use pace_core::evidence::{
    AuditV1, BuildInfoV1, CollectionState, LogHashesV1, ManifestCountsV1, ManifestV1, OrderEntry,
    OrderKind, TimingInfoV1, VersionsV1, compute_order_sha256,
};
use pace_core::matching::{canonical_jsonl_and_hash, verify_alerts_and_audit_independently};
use pace_core::rules::{Observation, SensorEngine};
use pace_core::schema::{
    LabV1, NoiseMode, NormalizedInput, Profile, ScenarioV1, SensorsV1, parse_lab_toml,
    parse_scenario_toml, parse_sensors_toml,
};
use pace_core::score::compute_report;

fn simulate_verified_run(
    scenario: &ScenarioV1,
    lab: &LabV1,
    sensors: &SensorsV1,
    profile: Profile,
    seed: u32,
) -> Result<VerifiedRun, Box<dyn Error>> {
    let plan = build_run_plan(scenario, lab, profile, seed)?;
    let mut engine = SensorEngine::new(sensors)?;
    let mut alerts = Vec::new();
    let mut order = Vec::new();
    let mut i = 0usize;
    while i < plan.truth.len() {
        let t = plan.truth[i].t_ms;
        for al in engine.pop_due_alerts(t.saturating_sub(1))? {
            order.push(OrderEntry {
                id: al.aid,
                kind: OrderKind::Alert,
            });
            alerts.push(al);
        }
        while i < plan.truth.len() && plan.truth[i].t_ms == t {
            let row = &plan.truth[i];
            engine.on_observation(&Observation {
                eid: row.eid,
                t_ms: row.t_ms,
                kind: row.kind,
                target: row.target,
                slot: row.slot,
                result: row.result,
            })?;
            order.push(OrderEntry {
                id: row.eid,
                kind: OrderKind::Event,
            });
            i += 1;
        }
        for al in engine.pop_due_alerts(t)? {
            order.push(OrderEntry {
                id: al.aid,
                kind: OrderKind::Alert,
            });
            alerts.push(al);
        }
    }
    while let Some(next_t) = engine.next_alert_ms() {
        for al in engine.pop_due_alerts(next_t)? {
            order.push(OrderEntry {
                id: al.aid,
                kind: OrderKind::Alert,
            });
            alerts.push(al);
        }
    }
    let deliveries = engine.finish()?;
    let order_sha256 = compute_order_sha256(&order)?;
    let mut count = None;
    let mut sample_ids = Vec::new();
    let mut receipt = None;
    for row in &plan.truth {
        match row.action {
            TruthAction::CountRows => count = Some(4),
            TruthAction::SampleRows => sample_ids = vec![1, 2],
            TruthAction::Deliver => receipt = Some(2),
            _ => {}
        }
    }
    let audit = AuditV1 {
        order_sha256,
        deliveries,
        collection: CollectionState {
            count,
            sample_ids,
            receipt,
        },
    };
    let origins =
        verify_alerts_and_audit_independently(&plan.truth, &alerts, &audit, sensors, Some(&order))?;
    let report = compute_report(&plan.truth, &alerts, &origins, lab, sensors, profile, seed)?;
    let input_sha256 = NormalizedInput {
        lab: *lab,
        scenario: scenario.clone(),
        sensors: *sensors,
    }
    .input_sha256()?;
    let (_, truth_sha256) = canonical_jsonl_and_hash(&plan.truth)?;
    let (_, alerts_sha256) = canonical_jsonl_and_hash(&alerts)?;
    let manifest = ManifestV1 {
        v: 1,
        state: "complete".to_string(),
        scenario: scenario.clone(),
        lab: *lab,
        sensors: *sensors,
        profile,
        seed,
        versions: VersionsV1::product_v1(),
        build: BuildInfoV1 {
            version: "0.1.0".to_string(),
            arch: "aarch64".to_string(),
            cli_sha256: "0".repeat(64),
            worker_sha256: "0".repeat(64),
            launcher_sha256: "0".repeat(64),
            lock_sha256: "0".repeat(64),
        },
        input_sha256,
        fixture_sha256: pace_core::fixtures::FIXTURE_SHA256_V1.to_string(),
        plan_sha256: plan.plan_sha256,
        logs: LogHashesV1 {
            truth_sha256,
            alerts_sha256,
            report_json_sha256: "0".repeat(64),
            report_md_sha256: "0".repeat(64),
        },
        counts: ManifestCountsV1 {
            fg: plan.fg.len() as u32,
            bg: plan.bg.len() as u32,
            alerts: alerts.len() as u32,
        },
        audit,
        checks: vec![
            "P1".into(),
            "P2".into(),
            "P3".into(),
            "P4".into(),
            "P5".into(),
            "P6".into(),
        ],
        timing: TimingInfoV1 {
            started_utc: "2026-12-14T00:00:00Z".to_string(),
            ended_utc: "2026-12-14T00:00:01Z".to_string(),
            elapsed_ms: 10,
        },
    };
    Ok(VerifiedRun {
        manifest,
        truth: plan.truth,
        alerts,
        origins,
        report,
    })
}

#[test]
fn boundary_seed7_pair_matches_section_11_numbers_and_markdown() -> Result<(), Box<dyn Error>> {
    let scenario = parse_scenario_toml(include_bytes!("../../../examples/boundary.toml"))?;
    let lab = parse_lab_toml(include_bytes!("../../../examples/lab.toml"))?;
    let sensors = parse_sensors_toml(include_bytes!("../../../examples/sensors.toml"))?;

    let base = simulate_verified_run(&scenario, &lab, &sensors, Profile::Human, 7)?;
    let cand = simulate_verified_run(&scenario, &lab, &sensors, Profile::AiBurst, 7)?;

    let pair = compare_single_pair(&base, &cand)?;
    assert!(!pair.same_timeline);
    assert_eq!(pair.coverage, [[1, 2], [2, 2]]);
    assert_eq!(pair.early, [[1, 1], [0, 1]]);
    assert_eq!(pair.false_alerts, [1, 1]);
    assert_eq!(pair.stages.len(), 2);
    assert_eq!(pair.stages[0].stage, Stage::S3);
    assert_eq!(pair.stages[0].hit, HitKind::Both);
    assert_eq!(pair.stages[0].ttd_delta_ms, Some(0));
    assert_eq!(pair.stages[0].lead_delta_ms, Some(-5800));
    assert_eq!(pair.stages[1].stage, Stage::S4);
    assert_eq!(pair.stages[1].hit, HitKind::CandidateOnly);
    assert_eq!(pair.stages[1].ttd_delta_ms, None);
    assert_eq!(pair.stages[1].lead_delta_ms, None);

    assert_eq!(pair.witnesses.len(), 1);
    let w = &pair.witnesses[0];
    assert_eq!(w.fired_in, FiredSide::Candidate);
    assert_eq!(w.indices, vec![2, 3, 4]);
    assert_eq!(w.window_ms, 1000);
    assert_eq!(w.base_span_ms, 5817);
    assert_eq!(w.candidate_span_ms, 216);

    let md = render_pair_md(&base, &cand, &pair)?;
    assert!(md.contains("| S3 | 500 ms | 500 ms | +5,500 ms | −300 ms |"));
    assert!(md.contains("| S4 | 未検知 | 716 ms | 次なし | 次なし |"));
    assert!(md.contains("検知は 1/2 → 2/2（+50 pt）"));
    assert_eq!(
        md,
        include_str!("../../../tests/golden/boundary-seed7-pair.md")
    );
    assert_eq!(
        pace_core::schema::canonical_json_line(&pair)?,
        include_str!("../../../tests/golden/boundary-seed7-pair.json")
    );
    Ok(())
}

#[test]
fn lead_zero_is_not_early_and_single_stage_and_off_noise() -> Result<(), Box<dyn Error>> {
    // delivery_ms = 6000 on boundary human => S3 alert arrives at 6000 = N => lead_ms = 0, before_next = false!
    let scenario = parse_scenario_toml(include_bytes!("../../../examples/boundary.toml"))?;
    let lab = LabV1 {
        schema_version: 1,
        horizon_ms: 60_000,
        noise: NoiseMode::Off,
    };
    let sensors = SensorsV1 {
        delivery_ms: 6000,
        ..Default::default()
    };
    let run = simulate_verified_run(&scenario, &lab, &sensors, Profile::Human, 7)?;
    assert_eq!(run.report.bg, 0);
    assert_eq!(run.report.all.affected_bg, [0, 0]);
    assert_eq!(run.report.all.stages[0].lead_ms, Some(0));
    assert_eq!(run.report.all.stages[0].before_next, Some(false));
    assert_eq!(run.report.all.early, [0, 1]);

    // 1-stage run (`decoy_read` only): `early = [0, 0]`, `next_ms = None`, `same_timeline = true` across paces.
    let single_s = ScenarioV1 {
        schema_version: 1,
        actions: vec![pace_core::catalog::Action::DecoyRead],
    };
    let s_h = simulate_verified_run(&single_s, &lab, &SensorsV1::default(), Profile::Human, 7)?;
    let s_b = simulate_verified_run(&single_s, &lab, &SensorsV1::default(), Profile::AiBurst, 7)?;
    assert_eq!(s_h.report.all.early, [0, 0]);
    assert_eq!(s_h.report.all.stages[0].next_ms, None);
    let pair = compare_single_pair(&s_h, &s_b)?;
    assert!(pair.same_timeline);
    Ok(())
}

#[test]
fn quantile_counterexample_and_window_6074_seeds_7_8_9() -> Result<(), Box<dyn Error>> {
    // §17.2 quantile check: [-20, 0, 10, 90] => n=4, p50=0, p90=90
    let d = summarize_dist(&[-20, 0, 10, 90]);
    assert_eq!(d.n, 4);
    assert_eq!(d.single_ms, None);
    assert_eq!(d.p50_ms, Some(0));
    assert_eq!(d.p90_ms, Some(90));

    // §17.4 repeated additional 6 runs: boundary with failures.window_ms = 6074 on seeds 7, 8, 9
    let scenario = parse_scenario_toml(include_bytes!("../../../examples/boundary.toml"))?;
    let lab = parse_lab_toml(include_bytes!("../../../examples/lab.toml"))?;
    let mut sensors = parse_sensors_toml(include_bytes!("../../../examples/sensors.toml"))?;
    sensors.failures.window_ms = 6074;

    // Deliberately pass out-of-order seeds [9, 7, 8] to verify ascending seed sorting.
    let bases = vec![
        simulate_verified_run(&scenario, &lab, &sensors, Profile::Human, 9)?,
        simulate_verified_run(&scenario, &lab, &sensors, Profile::Human, 7)?,
        simulate_verified_run(&scenario, &lab, &sensors, Profile::Human, 8)?,
    ];
    let cands = vec![
        simulate_verified_run(&scenario, &lab, &sensors, Profile::AiBurst, 8)?,
        simulate_verified_run(&scenario, &lab, &sensors, Profile::AiBurst, 9)?,
        simulate_verified_run(&scenario, &lab, &sensors, Profile::AiBurst, 7)?,
    ];

    let comp = compare_runs(&bases, &cands)?;
    let seeds: Vec<u32> = comp.pairs.iter().map(|p| p.seed).collect();
    assert_eq!(seeds, vec![7, 8, 9]);

    let s4_all = comp
        .aggregate
        .iter()
        .find(|a| a.stage == Stage::S4 && a.class == AggregateClass::All)
        .ok_or("missing S4 all")?;
    assert_eq!(s4_all.both, 2);
    assert_eq!(s4_all.candidate_only, 1);
    assert_eq!(s4_all.delta_ttd.n, 2);
    assert_eq!(s4_all.delta_ttd.p50_ms, Some(-5884));
    assert_eq!(s4_all.delta_ttd.p90_ms, Some(-5601));

    // Duplicate seed rejected
    let dup_bases = vec![
        simulate_verified_run(&scenario, &lab, &sensors, Profile::Human, 7)?,
        simulate_verified_run(&scenario, &lab, &sensors, Profile::Human, 7)?,
    ];
    let dup_cands = vec![
        simulate_verified_run(&scenario, &lab, &sensors, Profile::AiBurst, 7)?,
        simulate_verified_run(&scenario, &lab, &sensors, Profile::AiBurst, 8)?,
    ];
    assert!(compare_runs(&dup_bases, &dup_cands).is_err());

    // Retry ordering mismatch rejected even when final state matches (§17.2)
    let mut alt = simulate_verified_run(&scenario, &lab, &sensors, Profile::AiBurst, 7)?;
    // Swap p=2 and p=3 foreground actions/slots while leaving total counts identical.
    let fg_positions: Vec<usize> = alt
        .truth
        .iter()
        .enumerate()
        .filter(|(_, r)| r.stream == Stream::Fg)
        .map(|(i, _)| i)
        .collect();
    let p2 = fg_positions[1];
    let p3 = fg_positions[2];
    let tmp_slot = alt.truth[p2].slot;
    alt.truth[p2].slot = alt.truth[p3].slot;
    alt.truth[p3].slot = tmp_slot;
    let base7 = simulate_verified_run(&scenario, &lab, &sensors, Profile::Human, 7)?;
    assert!(compare_single_pair(&base7, &alt).is_err());

    Ok(())
}

#[test]
fn overnight_seed7_all_three_profiles_match_section_17_4_table() -> Result<(), Box<dyn Error>> {
    let scenario = parse_scenario_toml(include_bytes!("../../../examples/overnight.toml"))?;
    let day = parse_lab_toml(include_bytes!("../../../examples/day.toml"))?;
    let sensors = parse_sensors_toml(include_bytes!("../../../examples/sensors.toml"))?;

    let h = simulate_verified_run(&scenario, &day, &sensors, Profile::Human, 7)?;
    let b = simulate_verified_run(&scenario, &day, &sensors, Profile::AiBurst, 7)?;
    let s = simulate_verified_run(&scenario, &day, &sensors, Profile::AiSustained, 7)?;

    let detected_stages = |r: &VerifiedRun| -> Vec<Stage> {
        r.report
            .all
            .stages
            .iter()
            .filter(|st| st.detected)
            .map(|st| st.stage)
            .collect()
    };

    assert_eq!(detected_stages(&h), vec![Stage::S3]);
    assert_eq!(
        detected_stages(&b),
        vec![Stage::S1, Stage::S3, Stage::S4, Stage::S5]
    );
    assert_eq!(
        detected_stages(&s),
        vec![Stage::S1, Stage::S3, Stage::S4, Stage::S5]
    );

    assert_eq!(h.report.all.false_alerts, 24);
    assert_eq!(b.report.all.false_alerts, 24);
    assert_eq!(s.report.all.false_alerts, 24);
    assert_eq!(h.report.all.coverage, [1, 8]);
    assert_eq!(b.report.all.coverage, [4, 8]);
    assert_eq!(s.report.all.coverage, [4, 8]);
    Ok(())
}
