//! Unit tests for watchdog deadlines, stream accumulator, and ready/prepared checks (U target: `veil-pace --test watchdog`).

use std::error::Error;

use pace_core::catalog::{ActionResult, Kind, Stage, Target};
use pace_core::clock::{Stream, TruthAction, TruthV1, build_run_plan};
use pace_core::fixtures::FIXTURE_SHA256_V1;
use pace_core::rules::{RuleId, enabled_rules};
use pace_core::schema::{LabV1, NormalizedInput, Profile, SensorsV1, parse_scenario_toml};
use pace_core::wire::{PreparedBody, ReadyBody, WireFrame};
use veil_pace::supervisor::{
    BootClock, FakeClock, StopTrigger, StreamAccumulator, WatchdogDecision, WatchdogState,
    resolve_exit_priority, validate_prepared_frame, validate_ready_frame,
};

#[test]
fn watchdog_enforces_grant_recheck_check_idle_stop_and_run_deadlines() -> Result<(), Box<dyn Error>>
{
    let clock = FakeClock::new(1000);
    let mut wd = WatchdogState::new(clock.now_ms());

    clock.advance(5000);
    assert!(wd.check_startup_deadline(clock.now_ms()).is_ok());
    clock.advance(1);
    assert!(wd.check_startup_deadline(clock.now_ms()).is_err());

    let clock = FakeClock::new(10_000);
    let mut wd = WatchdogState::new(clock.now_ms());
    wd.mark_prepared_ok(clock.now_ms());

    match wd.poll_decision(clock.now_ms()) {
        WatchdogDecision::AllowGrant {
            until_boottime_ms,
            budget,
        } => {
            assert_eq!(until_boottime_ms, 10_100);
            assert_eq!(budget, 64);
        }
        other => return Err(format!("unexpected decision: {other:?}").into()),
    }

    clock.advance(250);
    assert_eq!(
        wd.poll_decision(clock.now_ms()),
        WatchdogDecision::RequireCheckNow
    );

    wd.begin_check(clock.now_ms());
    clock.advance(250);
    assert!(wd.complete_check(clock.now_ms()).is_ok());

    wd.begin_check(clock.now_ms());
    clock.advance(251);
    assert!(wd.complete_check(clock.now_ms()).is_err());
    match wd.poll_decision(clock.now_ms()) {
        WatchdogDecision::AbortAndKill { code, reason } => {
            assert_eq!(code, 4);
            assert_eq!(reason, "check_timeout");
        }
        other => return Err(format!("unexpected decision: {other:?}").into()),
    }

    let clock2 = FakeClock::new(0);
    let mut wd2 = WatchdogState::new(0);
    wd2.mark_prepared_ok(0);
    assert!(matches!(
        wd2.poll_decision(0),
        WatchdogDecision::AllowGrant { .. }
    ));
    clock2.advance(1001);
    match wd2.poll_decision(clock2.now_ms()) {
        WatchdogDecision::AbortAndKill { code, reason } => {
            assert_eq!(code, 4);
            assert_eq!(reason, "peer_idle_timeout");
        }
        other => return Err(format!("unexpected decision: {other:?}").into()),
    }

    let mut wd3 = WatchdogState::new(0);
    wd3.mark_prepared_ok(0);
    wd3.request_manual_stop(100, StopTrigger::SigTerm);
    assert_eq!(wd3.poll_decision(599), WatchdogDecision::StoppingGracefully);
    match wd3.poll_decision(600) {
        WatchdogDecision::AbortAndKill { code, .. } => assert_eq!(code, 143),
        other => return Err(format!("unexpected decision: {other:?}").into()),
    }

    let mut wd4 = WatchdogState::new(0);
    wd4.mark_prepared_ok(59_999);
    assert!(matches!(
        wd4.poll_decision(60_000),
        WatchdogDecision::RequireCheckNow
    ));
    match wd4.poll_decision(60_001) {
        WatchdogDecision::AbortAndKill { code, reason } => {
            assert_eq!(code, 4);
            assert_eq!(reason, "run_deadline_exceeded");
        }
        other => return Err(format!("unexpected decision: {other:?}").into()),
    }

    assert_eq!(resolve_exit_priority(&[130, 5, 4]), 4);
    assert_eq!(resolve_exit_priority(&[143, 5, 2]), 5);
    assert_eq!(resolve_exit_priority(&[130, 2]), 130);
    assert_eq!(resolve_exit_priority(&[2, 3]), 2);
    Ok(())
}

#[test]
fn stream_accumulator_and_ready_prepared_validators() -> Result<(), Box<dyn Error>> {
    let mut acc = StreamAccumulator::new();
    let sample_ev = TruthV1 {
        v: 1,
        eid: 1,
        t_ms: 0,
        stream: Stream::Fg,
        index: 1,
        stage: Some(Stage::S3),
        attack: Some("T1552".into()),
        action: TruthAction::DecoyRead,
        slot: 1,
        attempt: 1,
        target: Target::Bait,
        kind: Kind::Read,
        result: ActionResult::Ok,
    };
    // Unsolicited data frame before grant rejected
    assert!(
        acc.push_data_frame(WireFrame::Event(Box::new(sample_ev.clone())))
            .is_err()
    );

    acc.open_grant(10, 1)?;
    assert!(acc.open_grant(11, 1).is_err());
    acc.push_data_frame(WireFrame::Event(Box::new(sample_ev.clone())))?;
    // Exceeding budget rejected
    assert!(
        acc.push_data_frame(WireFrame::Event(Box::new(sample_ev)))
            .is_err()
    );
    // Mismatched used count rejected
    assert!(acc.close_grant(10, 0).is_err());

    let ready_ok = ReadyBody {
        fixture_sha256: FIXTURE_SHA256_V1.into(),
        routes_local_only: true,
        probes: [
            "EPERM".into(),
            "EPERM".into(),
            "EPERM".into(),
            "EPERM".into(),
        ],
    };
    assert!(validate_ready_frame(&ready_ok).is_ok());

    let mut ready_bad = ready_ok;
    ready_bad.routes_local_only = false;
    assert!(validate_ready_frame(&ready_bad).is_err());

    let scenario = parse_scenario_toml(include_bytes!("../../../examples/boundary.toml"))?;
    let lab = LabV1::default();
    let sensors = SensorsV1::default();
    let plan = build_run_plan(&scenario, &lab, Profile::Human, 7)?;
    let input_sha = NormalizedInput {
        lab,
        scenario,
        sensors,
    }
    .input_sha256()?;
    let enabled = enabled_rules(&sensors);
    let prep_ok = PreparedBody {
        fg: 4,
        bg: 4,
        plan_sha256: plan.plan_sha256.clone(),
        fixture_sha256: FIXTURE_SHA256_V1.into(),
        input_sha256: input_sha.clone(),
        profile: Profile::Human,
        seed: 7,
        enabled: enabled.clone(),
    };
    assert!(
        validate_prepared_frame(&prep_ok, &plan, &input_sha, Profile::Human, 7, &enabled).is_ok()
    );
    let mut prep_bad = prep_ok;
    prep_bad.enabled = vec![RuleId::Touch];
    assert!(
        validate_prepared_frame(&prep_bad, &plan, &input_sha, Profile::Human, 7, &enabled).is_err()
    );
    Ok(())
}
