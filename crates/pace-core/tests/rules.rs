//! Unit tests for `rules` (U target: `pace-core --test rules`).

use std::error::Error;

use pace_core::catalog::{ActionResult, Kind, Target};
use pace_core::rules::{Observation, RuleId, SensorEngine};
use pace_core::schema::SensorsV1;

#[test]
fn window_boundary_1000_vs_1001_and_no_reuse() -> Result<(), Box<dyn Error>> {
    let sensors = SensorsV1::default();
    let mut engine = SensorEngine::new(&sensors)?;

    for (eid, t_ms) in [(1_u32, 0_u64), (2, 500), (3, 1000)] {
        engine.on_observation(&Observation {
            eid,
            t_ms,
            kind: Kind::Decision,
            target: Target::Auth,
            slot: eid as u16,
            result: ActionResult::Denied,
        })?;
    }
    let alerts = engine.pop_due_alerts(2000)?;
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, RuleId::Failures);
    assert_eq!(alerts[0].t_ms, 1500);
    assert_eq!(alerts[0].evidence, vec![1, 2, 3]);

    for (eid, t_ms) in [(4_u32, 1100_u64), (5, 1200)] {
        engine.on_observation(&Observation {
            eid,
            t_ms,
            kind: Kind::Decision,
            target: Target::Auth,
            slot: 1,
            result: ActionResult::Denied,
        })?;
    }
    assert!(engine.pop_due_alerts(3000)?.is_empty());

    engine.on_observation(&Observation {
        eid: 6,
        t_ms: 2101,
        kind: Kind::Decision,
        target: Target::Auth,
        slot: 2,
        result: ActionResult::Denied,
    })?;
    assert!(engine.pop_due_alerts(5000)?.is_empty());
    Ok(())
}

#[test]
fn failures_resets_on_ok_and_targets_are_isolated() -> Result<(), Box<dyn Error>> {
    let sensors = SensorsV1 {
        delivery_ms: 0,
        ..Default::default()
    };
    let mut engine = SensorEngine::new(&sensors)?;

    for (eid, t_ms, res) in [
        (1_u32, 100_u64, ActionResult::Denied),
        (2, 200, ActionResult::Denied),
        (3, 300, ActionResult::Ok),
        (4, 400, ActionResult::Denied),
    ] {
        engine.on_observation(&Observation {
            eid,
            t_ms,
            kind: Kind::Decision,
            target: Target::Auth,
            slot: 1,
            result: res,
        })?;
    }
    assert!(engine.pop_due_alerts(1000)?.is_empty());

    for (eid, t_ms, target) in [
        (5_u32, 500_u64, Target::Catalog),
        (6, 510, Target::Desk),
        (7, 520, Target::Catalog),
        (8, 530, Target::Desk),
    ] {
        engine.on_observation(&Observation {
            eid,
            t_ms,
            kind: Kind::Connect,
            target,
            slot: 1,
            result: ActionResult::Ok,
        })?;
    }
    assert!(engine.pop_due_alerts(1000)?.is_empty());

    engine.on_observation(&Observation {
        eid: 9,
        t_ms: 540,
        kind: Kind::Connect,
        target: Target::Catalog,
        slot: 3,
        result: ActionResult::Ok,
    })?;
    let alerts = engine.pop_due_alerts(540)?;
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, RuleId::Connections);
    assert_eq!(alerts[0].target, Target::Catalog);
    assert_eq!(alerts[0].t_ms, 540);
    assert_eq!(alerts[0].evidence, vec![5, 7, 9]);
    Ok(())
}

#[test]
fn zero_alerts_still_records_full_delivery_receipts() -> Result<(), Box<dyn Error>> {
    let sensors = SensorsV1::default();
    let mut engine = SensorEngine::new(&sensors)?;
    engine.on_observation(&Observation {
        eid: 1,
        t_ms: 10,
        kind: Kind::Heartbeat,
        target: Target::Sink,
        slot: 1,
        result: ActionResult::Ok,
    })?;
    let deliveries = engine.finish()?;
    assert_eq!(deliveries.len(), 5);
    let first_hash = &deliveries[0].observations_sha256;
    for d in &deliveries {
        assert_eq!(d.received, 1);
        assert!(d.finished);
        assert_eq!(&d.observations_sha256, first_hash);
    }
    Ok(())
}
