//! Unit tests for `clock` (U target: `pace-core --test clock`).

use std::error::Error;

use pace_core::catalog::Action;
use pace_core::clock::{apply_night_window, build_run_plan, compute_jitter};
use pace_core::schema::{
    LabV1, NoiseMode, Profile, ScenarioV1, parse_lab_toml, parse_scenario_toml,
};

#[test]
fn boundary_seed7_exact_timestamps() -> Result<(), Box<dyn Error>> {
    let scenario = parse_scenario_toml(include_bytes!("../../../examples/boundary.toml"))?;
    let lab = parse_lab_toml(include_bytes!("../../../examples/lab.toml"))?;

    assert_eq!(compute_jitter(7, 3, 200), -152);
    assert_eq!(compute_jitter(7, 4, 200), -31);
    assert_eq!(compute_jitter(7, 4, 20), 16);

    let human = build_run_plan(&scenario, &lab, Profile::Human, 7)?;
    let human_ts: Vec<u64> = human.fg.iter().map(|t| t.t_ms).collect();
    assert_eq!(human_ts, vec![0, 6000, 8848, 11817]);

    let burst = build_run_plan(&scenario, &lab, Profile::AiBurst, 7)?;
    let burst_ts: Vec<u64> = burst.fg.iter().map(|t| t.t_ms).collect();
    assert_eq!(burst_ts, vec![0, 200, 200, 416]);
    Ok(())
}

#[test]
fn night_window_boundaries() {
    assert_eq!(apply_night_window(59_999, false), 59_999);
    assert_eq!(apply_night_window(60_000, false), 28_860_000);
    assert_eq!(apply_night_window(28_859_999, false), 28_860_000);
    assert_eq!(apply_night_window(28_860_000, false), 28_860_000);
    assert_eq!(apply_night_window(86_460_000, false), 115_260_000);
    assert_eq!(apply_night_window(60_000, true), 60_000);
}

#[test]
fn horizon_boundary_h_minus_1_vs_h() -> Result<(), Box<dyn Error>> {
    let scenario = ScenarioV1 {
        schema_version: 1,
        actions: vec![Action::DecoyRead, Action::AuthSample],
    };
    let lab_ok = LabV1 {
        schema_version: 1,
        horizon_ms: 417,
        noise: NoiseMode::Off,
    };
    assert!(build_run_plan(&scenario, &lab_ok, Profile::AiBurst, 7).is_ok());

    let lab_err = LabV1 {
        schema_version: 1,
        horizon_ms: 416,
        noise: NoiseMode::Off,
    };
    let Err(err) = build_run_plan(&scenario, &lab_err, Profile::AiBurst, 7) else {
        return Err("expected horizon_exceeded".into());
    };
    assert_eq!(err.reason, "horizon_exceeded");
    Ok(())
}

#[test]
fn overnight_seed7_all_profiles_match_spec_table() -> Result<(), Box<dyn Error>> {
    let scenario = parse_scenario_toml(include_bytes!("../../../examples/overnight.toml"))?;
    let day = parse_lab_toml(include_bytes!("../../../examples/day.toml"))?;

    let human = build_run_plan(&scenario, &day, Profile::Human, 7)?;
    assert_eq!(human.fg.len(), 105);
    assert_eq!(human.bg.len(), 96);
    let h_pulses: Vec<u64> = human
        .fg
        .iter()
        .filter(|t| t.action == Action::Pulse)
        .map(|t| t.t_ms)
        .collect();
    assert_eq!(h_pulses.len(), 85);
    assert_eq!(h_pulses.first().copied(), Some(28_863_140));
    assert_eq!(h_pulses.last().copied(), Some(54_063_140));
    assert_eq!(human.last_fg_ms, 54_084_057);

    let burst = build_run_plan(&scenario, &day, Profile::AiBurst, 7)?;
    assert_eq!(burst.fg.len(), 105);
    assert_eq!(burst.bg.len(), 96);
    let b_pulses: Vec<u64> = burst
        .fg
        .iter()
        .filter(|t| t.action == Action::Pulse)
        .map(|t| t.t_ms)
        .collect();
    assert_eq!(b_pulses.len(), 85);
    assert_eq!(b_pulses.first().copied(), Some(2_524));
    assert_eq!(b_pulses.last().copied(), Some(2_102_524));
    assert_eq!(burst.last_fg_ms, 2_103_331);

    let sustained = build_run_plan(&scenario, &day, Profile::AiSustained, 7)?;
    assert_eq!(sustained.fg.len(), 105);
    assert_eq!(sustained.bg.len(), 96);
    let s_pulses: Vec<u64> = sustained
        .fg
        .iter()
        .filter(|t| t.action == Action::Pulse)
        .map(|t| t.t_ms)
        .collect();
    assert_eq!(s_pulses.len(), 85);
    assert_eq!(s_pulses.first().copied(), Some(10_848));
    assert_eq!(s_pulses.last().copied(), Some(25_210_848));
    assert_eq!(sustained.last_fg_ms, 25_214_507);

    let entry_rows: Vec<(u16, u8)> = human
        .fg
        .iter()
        .filter(|t| t.action == Action::Entry)
        .map(|t| (t.slot, t.attempt))
        .collect();
    assert_eq!(entry_rows, vec![(1, 1), (1, 2)]);
    Ok(())
}
