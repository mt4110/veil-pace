//! Unit tests for `matching` (U target: `pace-core --test matching`).

use std::error::Error;

use pace_core::catalog::{ActionResult, Kind, Stage, Target};
use pace_core::clock::{Stream, TruthAction, TruthV1, build_run_plan};
use pace_core::evidence::{AuditV1, CollectionState, OrderEntry, OrderKind, compute_order_sha256};
use pace_core::matching::{
    AlertOrigin, canonical_jsonl_and_hash, verify_alerts_and_audit_independently,
    verify_truth_against_plan,
};
use pace_core::rules::{AlertV1, Observation, RuleClass, RuleId, SensorEngine, SensorId, Severity};
use pace_core::schema::{
    Profile, SensorsV1, parse_lab_toml, parse_scenario_toml, parse_sensors_toml,
};
use pace_core::score::compute_report;

type SimResult = (Vec<AlertV1>, AuditV1, Vec<OrderEntry>);

fn run_in_memory(truth: &[TruthV1], sensors: &SensorsV1) -> Result<SimResult, Box<dyn Error>> {
    let mut engine = SensorEngine::new(sensors)?;
    let mut alerts = Vec::new();
    let mut order = Vec::new();

    for row in truth {
        for al in engine.pop_due_alerts(row.t_ms.saturating_sub(1))? {
            order.push(OrderEntry {
                id: al.aid,
                kind: OrderKind::Alert,
            });
            alerts.push(al);
        }
        // Note: if any alerts are due at `row.t_ms`, §10.1 places events before alerts at equal `t_ms`.
        // Here we process event first, then pop_due_alerts(row.t_ms) after all events at `row.t_ms`!
        let _ = row;
    }

    // Re-run properly grouping by t_ms so events at t_ms precede alerts at t_ms.
    let mut engine = SensorEngine::new(sensors)?;
    alerts.clear();
    order.clear();
    let mut i = 0usize;
    while i < truth.len() {
        let t = truth[i].t_ms;
        for al in engine.pop_due_alerts(t.saturating_sub(1))? {
            order.push(OrderEntry {
                id: al.aid,
                kind: OrderKind::Alert,
            });
            alerts.push(al);
        }
        while i < truth.len() && truth[i].t_ms == t {
            let row = &truth[i];
            let obs = Observation {
                eid: row.eid,
                t_ms: row.t_ms,
                kind: row.kind,
                target: row.target,
                slot: row.slot,
                result: row.result,
            };
            engine.on_observation(&obs)?;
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
    for row in truth {
        match row.action {
            TruthAction::CountRows => count = Some(4),
            TruthAction::SampleRows => sample_ids = vec![1, 2],
            TruthAction::Deliver => receipt = Some(2),
            _ => {}
        }
    }
    Ok((
        alerts,
        AuditV1 {
            order_sha256,
            deliveries,
            collection: CollectionState {
                count,
                sample_ids,
                receipt,
            },
        },
        order,
    ))
}

#[test]
fn boundary_seed7_fixed_sha256_hashes_match_design_section_14() -> Result<(), Box<dyn Error>> {
    let scenario = parse_scenario_toml(include_bytes!("../../../examples/boundary.toml"))?;
    let lab = parse_lab_toml(include_bytes!("../../../examples/lab.toml"))?;
    let sensors = parse_sensors_toml(include_bytes!("../../../examples/sensors.toml"))?;

    let h_plan = build_run_plan(&scenario, &lab, Profile::Human, 7)?;
    let (_, h_truth_sha) = canonical_jsonl_and_hash(&h_plan.truth)?;
    assert_eq!(h_plan.truth.len(), 8);
    assert_eq!(
        h_truth_sha,
        "f3d61cff6a9247040d09a6434cadf0fbb20d1d1046d604ad1ba39429848008f1"
    );
    let (h_alerts, h_audit, h_order) = run_in_memory(&h_plan.truth, &sensors)?;
    assert_eq!(h_alerts.len(), 2);
    let (_, h_alerts_sha) = canonical_jsonl_and_hash(&h_alerts)?;
    assert_eq!(
        h_alerts_sha,
        "fac6e90e798a3e8b361778417b0a8656a81316fd47293f5aa3686db003e4ece9"
    );
    verify_truth_against_plan(&h_plan.truth, &h_plan)?;
    verify_alerts_and_audit_independently(
        &h_plan.truth,
        &h_alerts,
        &h_audit,
        &sensors,
        Some(&h_order),
    )?;

    let b_plan = build_run_plan(&scenario, &lab, Profile::AiBurst, 7)?;
    let (_, b_truth_sha) = canonical_jsonl_and_hash(&b_plan.truth)?;
    assert_eq!(b_plan.truth.len(), 8);
    assert_eq!(
        b_truth_sha,
        "4c25f5a2847604a375eb55570f086a2e3fdeb4e1eed6e7a18dd9cccec74c1ab4"
    );
    let (b_alerts, b_audit, b_order) = run_in_memory(&b_plan.truth, &sensors)?;
    assert_eq!(b_alerts.len(), 3);
    let (_, b_alerts_sha) = canonical_jsonl_and_hash(&b_alerts)?;
    assert_eq!(
        b_alerts_sha,
        "e6fdba873b26a0ba0eea7e8c79f8fdb53b043157681e8cffe8e48dbd053f429c"
    );
    verify_truth_against_plan(&b_plan.truth, &b_plan)?;
    verify_alerts_and_audit_independently(
        &b_plan.truth,
        &b_alerts,
        &b_audit,
        &sensors,
        Some(&b_order),
    )?;
    Ok(())
}

#[test]
fn rejects_negative_cases_missing_last_alert_missing_delivery_and_tiebreak_flip()
-> Result<(), Box<dyn Error>> {
    let scenario = parse_scenario_toml(include_bytes!("../../../examples/boundary.toml"))?;
    let lab = parse_lab_toml(include_bytes!("../../../examples/lab.toml"))?;
    let sensors = parse_sensors_toml(include_bytes!("../../../examples/sensors.toml"))?;

    // 1) Missing last alert in human (even if order_sha256 recomputed!)
    let h_plan = build_run_plan(&scenario, &lab, Profile::Human, 7)?;
    let (mut h_alerts, h_audit, _) = run_in_memory(&h_plan.truth, &sensors)?;
    h_alerts.pop();
    assert!(
        verify_alerts_and_audit_independently(&h_plan.truth, &h_alerts, &h_audit, &sensors, None)
            .is_err()
    );

    // 2) Missing 1 observation delivery to `failures` in human (where failures fired 0 alerts!)
    let (h_alerts_ok, mut h_audit_bad, _) = run_in_memory(&h_plan.truth, &sensors)?;
    h_audit_bad.deliveries[1].received -= 1; // failures is index 1
    assert!(
        verify_alerts_and_audit_independently(
            &h_plan.truth,
            &h_alerts_ok,
            &h_audit_bad,
            &sensors,
            None
        )
        .is_err()
    );

    // 3) ai_burst with delivery_ms = 200: touch alert arrives at t=200; must NOT precede p2/p3 events at t=200!
    let mut s200 = sensors;
    s200.delivery_ms = 200;
    let b_plan = build_run_plan(&scenario, &lab, Profile::AiBurst, 7)?;
    let (b_alerts, mut b_audit, mut bad_order) = run_in_memory(&b_plan.truth, &s200)?;
    // Find first Alert in bad_order (touch at t=200) and swap it before the preceding Event(s) at t=200.
    let alert_pos = bad_order
        .iter()
        .position(|e| e.kind == OrderKind::Alert)
        .ok_or("missing alert")?;
    assert!(alert_pos >= 2);
    bad_order.swap(alert_pos, alert_pos - 1);
    b_audit.order_sha256 = compute_order_sha256(&bad_order)?;
    assert!(
        verify_alerts_and_audit_independently(
            &b_plan.truth,
            &b_alerts,
            &b_audit,
            &s200,
            Some(&bad_order)
        )
        .is_err()
    );

    // 4) Mutated alert fields (unknown eid, wrong target, clock mismatch, duplicate evidence)
    let (h_alerts_orig, h_audit_orig, _) = run_in_memory(&h_plan.truth, &sensors)?;
    let mut bad = h_alerts_orig.clone();
    bad[0].evidence = vec![99];
    assert!(
        verify_alerts_and_audit_independently(&h_plan.truth, &bad, &h_audit_orig, &sensors, None)
            .is_err()
    );

    let mut bad_t = h_alerts_orig.clone();
    bad_t[0].t_ms += 1;
    assert!(
        verify_alerts_and_audit_independently(&h_plan.truth, &bad_t, &h_audit_orig, &sensors, None)
            .is_err()
    );

    let mut bad_target = h_alerts_orig;
    bad_target[0].target = Target::Desk;
    assert!(
        verify_alerts_and_audit_independently(
            &h_plan.truth,
            &bad_target,
            &h_audit_orig,
            &sensors,
            None
        )
        .is_err()
    );

    // Keep unused h_audit quiet
    let _ = h_audit.order_sha256;
    Ok(())
}

#[test]
fn scorer_handles_cross_stage_signal_and_mixed_alert_separately() -> Result<(), Box<dyn Error>> {
    // Construct synthetic truth with S1 (eid 1, t=0, Catalog/Connect/Ok),
    // S3 (eid 2, t=100, Bait/Read/Ok), bg (eid 3, t=150, Desk/Connect/Ok),
    // S4 (eid 4, t=200, Auth/Created/Ok).
    let truth = vec![
        TruthV1 {
            v: 1,
            eid: 1,
            t_ms: 0,
            stream: Stream::Fg,
            index: 1,
            stage: Some(Stage::S1),
            attack: Some("T1595".to_string()),
            action: TruthAction::Survey,
            slot: 1,
            attempt: 1,
            target: Target::Catalog,
            kind: Kind::Connect,
            result: ActionResult::Ok,
        },
        TruthV1 {
            v: 1,
            eid: 2,
            t_ms: 100,
            stream: Stream::Fg,
            index: 2,
            stage: Some(Stage::S3),
            attack: Some("T1552".to_string()),
            action: TruthAction::DecoyRead,
            slot: 1,
            attempt: 1,
            target: Target::Bait,
            kind: Kind::Read,
            result: ActionResult::Ok,
        },
        TruthV1 {
            v: 1,
            eid: 3,
            t_ms: 150,
            stream: Stream::Bg,
            index: 1,
            stage: None,
            attack: None,
            action: TruthAction::Office,
            slot: 1,
            attempt: 1,
            target: Target::Desk,
            kind: Kind::Connect,
            result: ActionResult::Ok,
        },
        TruthV1 {
            v: 1,
            eid: 4,
            t_ms: 200,
            stream: Stream::Fg,
            index: 3,
            stage: Some(Stage::S4),
            attack: Some("T1136".to_string()),
            action: TruthAction::Enroll,
            slot: 1,
            attempt: 1,
            target: Target::Auth,
            kind: Kind::Created,
            result: ActionResult::Ok,
        },
    ];
    // Synthetic alerts:
    // 1) Cross-stage signal covering S1 (eid 1) and S4 (eid 4) — NOT S3!
    // 2) Mixed alert covering fg (eid 1) and bg (eid 3)
    let alerts = vec![
        AlertV1 {
            v: 1,
            aid: 1,
            t_ms: 700,
            sensor: SensorId::Activity,
            rule: RuleId::Connections,
            class: RuleClass::Pace,
            target: Target::Catalog,
            severity: Severity::Low,
            evidence: vec![1, 4],
        },
        AlertV1 {
            v: 1,
            aid: 2,
            t_ms: 750,
            sensor: SensorId::Activity,
            rule: RuleId::Connections,
            class: RuleClass::Pace,
            target: Target::Desk,
            severity: Severity::Low,
            evidence: vec![1, 3],
        },
    ];
    let origins = vec![AlertOrigin::Signal, AlertOrigin::Mixed];
    let lab = parse_lab_toml(include_bytes!("../../../examples/lab.toml"))?;
    let sensors = SensorsV1::default();
    let report = compute_report(&truth, &alerts, &origins, &lab, &sensors, Profile::Human, 7)?;

    assert_eq!(report.all.signal, 1);
    assert_eq!(report.all.mixed, 1);
    assert_eq!(report.all.false_alerts, 0);
    // S1 and S4 detected (2 of 3 stages); S3 not detected!
    assert_eq!(report.all.coverage, [2, 3]);
    assert!(report.all.stages[0].detected);
    assert!(!report.all.stages[1].detected);
    assert!(report.all.stages[2].detected);
    Ok(())
}
