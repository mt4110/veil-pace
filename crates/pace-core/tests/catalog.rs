//! Unit tests for `catalog` and `fixtures` (U target: `pace-core --test catalog`).

use std::error::Error;

use pace_core::catalog::CATALOG_V1;
use pace_core::clock::build_run_plan;
use pace_core::fixtures::{
    FIXTURE_COUNT_V1, FIXTURE_SHA256_V1, fixture_v1_jsonl_and_hash, generate_fixture_v1,
};
use pace_core::schema::{
    Profile, ScenarioV1, parse_lab_toml, parse_scenario_toml, validate_scenario,
};

#[test]
fn accepts_2047_of_4096_table_order_subsets() {
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    for mask in 0_u16..4096_u16 {
        let mut actions = Vec::new();
        for (bit, spec) in CATALOG_V1.iter().enumerate() {
            if (mask & (1_u16 << bit)) != 0 {
                actions.push(spec.action);
            }
        }
        let s = ScenarioV1 {
            schema_version: 1,
            actions,
        };
        if validate_scenario(&s).is_ok() {
            accepted += 1;
        } else {
            rejected += 1;
        }
    }
    assert_eq!(accepted, 2047);
    assert_eq!(rejected, 2049);
}

#[test]
fn day_seed7_foreground_projection_matches_across_all_three_profiles() -> Result<(), Box<dyn Error>>
{
    let scenario = parse_scenario_toml(include_bytes!("../../../examples/overnight.toml"))?;
    let day = parse_lab_toml(include_bytes!("../../../examples/day.toml"))?;

    let h = build_run_plan(&scenario, &day, Profile::Human, 7)?;
    let b = build_run_plan(&scenario, &day, Profile::AiBurst, 7)?;
    let s = build_run_plan(&scenario, &day, Profile::AiSustained, 7)?;

    let proj = |plan: &pace_core::clock::RunPlan| -> Vec<_> {
        plan.fg
            .iter()
            .map(|t| {
                (
                    t.p, t.stage, t.attack, t.action, t.slot, t.attempt, t.target, t.kind, t.result,
                )
            })
            .collect()
    };

    assert_eq!(proj(&h), proj(&b));
    assert_eq!(proj(&h), proj(&s));
    assert_eq!(h.fg.len(), 105);
    Ok(())
}

#[test]
fn fixture_v1_matches_108_records_and_fixed_sha256() -> Result<(), Box<dyn Error>> {
    let records = generate_fixture_v1();
    assert_eq!(records.len(), FIXTURE_COUNT_V1);
    let (_jsonl, hash) = fixture_v1_jsonl_and_hash()?;
    assert_eq!(hash, FIXTURE_SHA256_V1);
    Ok(())
}
