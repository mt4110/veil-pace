use std::error::Error;

use serde_json::{Value, json};

use crate::clock::{TruthV1, build_run_plan};
use crate::compare::VerifiedRun;
use crate::evidence::{
    AuditV1, BuildInfoV1, CollectionState, LogHashesV1, ManifestCountsV1, ManifestV1, TimingInfoV1,
    VersionsV1,
};
use crate::matching::{AlertOrigin, verify_truth_against_plan};
use crate::schema::{
    LabV1, NormalizedInput, Profile, SensorsV1, parse_lab_toml, parse_scenario_toml,
};
use crate::score::compute_report;

use super::*;

const OVERNIGHT: &[u8] = include_bytes!("../../../../examples/overnight.toml");
const DAY: &[u8] = include_bytes!("../../../../examples/day.toml");
const BOUNDARY: &[u8] = include_bytes!("../../../../examples/boundary.toml");
const WINDOWS: [u32; 6] = [100, 250, 500, 1000, 2000, 3000];

fn synthetic_run(
    scenario: &[u8],
    lab: LabV1,
    profile: Profile,
    seed: u32,
    sensors: SensorsV1,
) -> Result<VerifiedRun, Box<dyn Error>> {
    let input = NormalizedInput {
        scenario: parse_scenario_toml(scenario)?,
        lab,
        sensors,
    };
    let plan = build_run_plan(&input.scenario, &lab, profile, seed)?;
    verify_truth_against_plan(&plan.truth, &plan)?;
    let (alerts, deliveries) = detect(&plan.truth, &sensors, lab.horizon_ms)?;
    let origins = alerts
        .iter()
        .map(|a| {
            if a.evidence
                .iter()
                .all(|eid| plan.truth[*eid as usize - 1].stream == Stream::Bg)
            {
                AlertOrigin::Background
            } else {
                AlertOrigin::Signal
            }
        })
        .collect::<Vec<_>>();
    let report = compute_report(
        &plan.truth,
        &alerts,
        &origins,
        &lab,
        &sensors,
        profile,
        seed,
    )?;
    let manifest = ManifestV1 {
        v: 1,
        state: "complete".into(),
        scenario: input.scenario.clone(),
        lab,
        sensors,
        profile,
        seed,
        input_sha256: input.input_sha256()?,
        plan_sha256: plan.plan_sha256,
        fixture_sha256: crate::fixtures::FIXTURE_SHA256_V1.into(),
        versions: VersionsV1::product_v1(),
        build: BuildInfoV1 {
            version: "0.1.0".into(),
            arch: "x86_64".into(),
            cli_sha256: "0".repeat(64),
            worker_sha256: "1".repeat(64),
            launcher_sha256: "2".repeat(64),
            lock_sha256: "3".repeat(64),
        },
        logs: LogHashesV1 {
            truth_sha256: String::new(),
            alerts_sha256: String::new(),
            report_json_sha256: String::new(),
            report_md_sha256: String::new(),
        },
        counts: ManifestCountsV1 {
            fg: u32::try_from(plan.fg.len())?,
            bg: u32::try_from(plan.bg.len())?,
            alerts: u32::try_from(alerts.len())?,
        },
        audit: AuditV1 {
            deliveries,
            order_sha256: String::new(),
            collection: CollectionState {
                count: None,
                sample_ids: Vec::new(),
                receipt: None,
            },
        },
        checks: ["P1", "P2", "P3", "P4", "P5", "P6"]
            .map(str::to_owned)
            .to_vec(),
        timing: TimingInfoV1 {
            started_utc: String::new(),
            ended_utc: String::new(),
            elapsed_ms: 0,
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

fn detect(
    truth: &[TruthV1],
    sensors: &SensorsV1,
    horizon: u64,
) -> Result<(Vec<crate::rules::AlertV1>, Vec<crate::rules::Delivery>), SchemaError> {
    let mut engine = SensorEngine::new(sensors)?;
    for row in truth {
        engine.on_observation(&observation(row, row.eid))?;
    }
    let alerts = engine.pop_due_alerts(horizon + u64::from(sensors.delivery_ms))?;
    Ok((alerts, engine.finish()?))
}

fn case_for(run: &VerifiedRun) -> StudyCase {
    let m = &run.manifest;
    StudyCase {
        schema_version: 1,
        profile: m.profile,
        seed: m.seed,
        input_sha256: m.input_sha256.clone(),
        plan_sha256: m.plan_sha256.clone(),
        build: m.build.clone(),
        expected_manifest_sha256: None,
        windows_ms: WINDOWS.to_vec(),
        response_ms: vec![0, 100, 113, 250, 313, 500, 1000],
        expect: None,
    }
}

fn timing_at(value: &Value, rule: &str, width: u32) -> Result<Value, Box<dyn Error>> {
    Ok(value["timing"]
        .as_array()
        .ok_or("timing array")?
        .iter()
        .find(|r| r["window_ms"] == width && r["rule"] == rule)
        .ok_or("timing row")?
        .clone())
}

#[test]
fn seed_seven_full_study_matches_hand_computed_evidence() -> Result<(), Box<dyn Error>> {
    let lab = parse_lab_toml(DAY)?;
    for (profile, leads) in [
        (Profile::Human, [None, None, Some(21423), Some(21423)]),
        (
            Profile::AiBurst,
            [Some(-104), Some(113), Some(-887), Some(-1104)],
        ),
        (
            Profile::AiSustained,
            [Some(1389), Some(2273), Some(1273), Some(389)],
        ),
    ] {
        let run = synthetic_run(OVERNIGHT, lab, profile, 7, SensorsV1::default())?;
        let value = serde_json::to_value(Study::analyze(&run, &case_for(&run), "", "test")?)?;
        for (rule, lead) in TimingRule::ALL.into_iter().zip(leads) {
            assert_eq!(
                timing_at(&value, rule.label(), 1000)?["score"]["lead_ms"],
                json!(lead)
            );
        }
        assert_eq!(
            value["controls"]["mixed_run"]["affected_bg"],
            json!([72, 96])
        );
        assert_eq!(value["controls"]["background_only"]["alerts"], 24);
        assert_eq!(
            value["checks"]["applicable_stages"],
            json!(["S1", "S3", "S4", "S5"])
        );
        if profile != Profile::AiBurst {
            continue;
        }
        let ids = |rows: &Value, key: &str| -> Vec<Value> {
            rows.as_array()
                .into_iter()
                .flatten()
                .map(|d| d[key].clone())
                .collect()
        };
        assert_eq!(
            ids(&value["observed"], "eid"),
            vec![json!(5), json!(106), json!(108), json!(109)]
        );
        for (rule, arrival, ids) in [
            ("count3", 2209, vec![10, 11, 12]),
            ("gap2", 1992, vec![10, 11]),
            ("fixed", 2992, vec![10]),
            ("quiet", 3209, vec![12]),
        ] {
            let row = timing_at(&value, rule, 1000)?;
            assert_eq!(row["alerts"][0]["arrival_ms"], arrival);
            assert_eq!(row["alerts"][0]["evidence"], json!(ids));
            assert_eq!(
                row["baseline_match"],
                if rule == "count3" {
                    "matched"
                } else {
                    "not_applicable"
                }
            );
        }
        let entries = value["policy"].as_array().ok_or("policy array")?;
        for (id, delay, expected, first) in [
            ("baseline", None, vec![], None),
            ("least", None, vec![106, 108, 109], Some(106)),
            ("revoke", Some(250), vec![16, 18, 106, 108, 109], Some(16)),
            (
                "least_revoke",
                Some(250),
                vec![16, 18, 106, 108, 109],
                Some(16),
            ),
            ("revoke", Some(500), vec![18, 106, 108, 109], Some(18)),
            ("revoke", Some(113), vec![16, 18, 106, 108, 109], Some(16)),
            ("revoke", Some(313), vec![18, 106, 108, 109], Some(18)),
        ] {
            let row = entries
                .iter()
                .find(|row| row["policy_id"] == id && row["response_ms"] == json!(delay))
                .ok_or("policy")?;
            let decisions = row["decisions"].as_array().ok_or("decisions array")?;
            let actual: Vec<_> = decisions
                .iter()
                .filter(|d| d["would_deny"] == true)
                .map(|d| d["eid"].clone())
                .collect();
            assert_eq!(json!(actual), json!(expected));
            assert_eq!(row["first_divergence_eid"], json!(first));
            if first == Some(16) {
                assert_eq!(decisions[15]["after_divergence"], false);
                assert_eq!(decisions[16]["after_divergence"], true);
            }
        }
    }
    Ok(())
}

#[test]
fn outcome_boundaries_and_disabled_legacy_baseline() -> Result<(), Box<dyn Error>> {
    for (scenario, profile, outcome) in [
        (BOUNDARY, Profile::AiBurst, "terminal_hit"),
        (BOUNDARY, Profile::Human, "miss"),
        (
            b"schema_version = 1\nactions = [\"survey\"]\n".as_slice(),
            Profile::AiBurst,
            "stage_absent",
        ),
        (
            b"schema_version = 1\nactions = [\"enroll\", \"marker\"]\n".as_slice(),
            Profile::AiBurst,
            "no_target",
        ),
    ] {
        let run = synthetic_run(scenario, LabV1::default(), profile, 7, SensorsV1::default())?;
        let value = serde_json::to_value(Study::analyze(&run, &case_for(&run), "", "test")?)?;
        let timing = timing_at(&value, "count3", 1000)?;
        assert_eq!(timing["score"]["outcome"], outcome);
        assert!(timing["score"]["before_next"].is_null());
        assert!(timing["score"]["lead_ms"].is_null());
    }
    let mut sensors = SensorsV1::default();
    sensors.failures.enabled = false;
    sensors.connections.enabled = false;
    sensors.creation.enabled = false;
    sensors.jobs.enabled = false;
    let run = synthetic_run(
        OVERNIGHT,
        parse_lab_toml(DAY)?,
        Profile::AiBurst,
        7,
        sensors,
    )?;
    let value = serde_json::to_value(Study::analyze(&run, &case_for(&run), "", "test")?)?;
    assert_eq!(
        timing_at(&value, "count3", 1000)?["baseline_match"],
        "not_applicable"
    );
    assert_eq!(value["controls"]["background_only"]["alerts"], 0);
    assert_eq!(value["controls"]["connections"][3]["desk_alerts"], 24);
    Ok(())
}

#[derive(Default)]
struct Aggregate {
    detected: usize,
    early: usize,
    ties: usize,
    late: usize,
    miss: usize,
    alerts: usize,
    lead: Vec<i64>,
    ttd: Vec<i64>,
}

#[test]
#[ignore = "run the 1,800-run acceptance sweep in release mode"]
fn reproduce_and_confirm_seed_sweeps() -> Result<(), Box<dyn Error>> {
    let dist = |sample: &[i64]| {
        let mut ordered = sample.to_vec();
        ordered.sort_unstable();
        (!ordered.is_empty()).then(|| {
            [
                ordered[0],
                ordered[ordered.len().div_ceil(2) - 1],
                ordered[(ordered.len() * 9).div_ceil(10) - 1],
                ordered[ordered.len() - 1],
            ]
        })
    };
    let lab = parse_lab_toml(DAY)?;
    let delays = [0, 100, 250, 500, 1000];
    for start in [0, 300] {
        for profile in [Profile::Human, Profile::AiBurst, Profile::AiSustained] {
            let mut summaries = std::collections::BTreeMap::<(u32, &str), Aggregate>::new();
            let mut policy_counts = [[0; 4]; 5];
            for seed in start..start + 300 {
                let mut sensors = SensorsV1::default();
                sensors.creation.enabled = false;
                sensors.connections.enabled = false;
                sensors.jobs.enabled = false;
                let run = synthetic_run(OVERNIGHT, lab, profile, seed, sensors)?;
                let rows: Vec<_> = run.truth.iter().map(|r| observation(r, r.eid)).collect();
                let policy = policy::policies(&run.truth, &run.alerts, &delays)?;
                for (i, policy) in policy.iter().skip(2).step_by(2).enumerate() {
                    let value = serde_json::to_value(policy)?;
                    for j in 0..2 {
                        let request = &value["first_requests"][j];
                        let slack = request["slack_ms"].as_i64().ok_or("response slack")?;
                        assert_eq!(request["would_deny"], slack > 0);
                        policy_counts[i][j] += usize::from(slack > 0);
                        policy_counts[i][j + 2] += usize::from(slack == 0);
                    }
                }
                for width in WINDOWS {
                    for rule in TimingRule::ALL {
                        let trial = timing::analyze(
                            &run.truth,
                            &rows,
                            rule,
                            width,
                            sensors.delivery_ms,
                            lab.horizon_ms,
                        )?;
                        if let Some(k) = rule.count() {
                            sensors.failures.count = u8::try_from(k)?;
                            sensors.failures.window_ms = width;
                            let (alerts, _) = detect(&run.truth, &sensors, lab.horizon_ms)?;
                            assert!(
                                trial.evidence().eq(alerts
                                    .iter()
                                    .filter(|a| a.rule == RuleId::Failures)
                                    .map(|a| (a.t_ms, a.evidence.as_slice())))
                            );
                        }
                        let row = summaries.entry((width, rule.label())).or_default();
                        row.alerts += trial.evidence().count();
                        match trial.score.outcome {
                            Outcome::Early => row.early += 1,
                            Outcome::Tie => row.ties += 1,
                            Outcome::Late => row.late += 1,
                            Outcome::Miss => row.miss += 1,
                            _ => return Err("overnight S4 and next stage must be present".into()),
                        }
                        if let Some(ttd) = trial.score.ttd_ms {
                            row.detected += 1;
                            row.ttd.push(i64::try_from(ttd)?);
                        }
                        if let Some(lead) = trial.score.lead() {
                            row.lead.push(lead);
                        }
                    }
                }
            }
            if start == 0 {
                let expected = if profile == Profile::AiBurst {
                    [
                        [300, 300, 0, 0],
                        [150, 300, 11, 0],
                        [0, 300, 0, 0],
                        [0, 0, 0, 0],
                        [0, 0, 0, 0],
                    ]
                } else {
                    [[300, 300, 0, 0]; 5]
                };
                assert_eq!(policy_counts, expected);
            }
            let response = json!({"seed_start":start,"profile":profile,"response_ms":delays,"counts":policy_counts});
            println!("study_response {response}");
            for ((width, mode), row) in summaries {
                assert_eq!(row.early + row.ties + row.late, row.detected);
                assert_eq!(row.detected + row.miss, 300);
                assert_eq!(row.detected, row.lead.len());
                assert_eq!(row.detected, row.ttd.len());
                if start == 0
                    && profile == Profile::AiBurst
                    && width == 100
                    && matches!(mode, "fixed" | "quiet")
                {
                    assert_eq!([row.early, row.ties, row.late], [150, 11, 139]);
                }
                let report = json!({ "seed_start": start, "profile": profile, "width": width, "mode": mode,
                    "n": 300, "alerts": row.alerts, "early": row.early, "ties": row.ties, "late": row.late, "miss": row.miss,
                    "detected": row.detected, "lead": dist(&row.lead), "ttd": dist(&row.ttd) });
                println!("study_sweep {report}");
            }
        }
    }
    Ok(())
}

#[test]
fn case_validation_with_optional_fields_and_limits() -> Result<(), Box<dyn Error>> {
    let run = synthetic_run(
        BOUNDARY,
        LabV1::default(),
        Profile::AiBurst,
        7,
        SensorsV1::default(),
    )?;
    let mut case = case_for(&run);
    let serialize = |case: &StudyCase| toml::to_string(case);
    let original = serialize(&case)?;
    assert!(StudyCase::parse(original.as_bytes()).is_ok());
    assert!(StudyCase::parse(format!("unknown = 1\n{original}").as_bytes()).is_err());
    assert!(StudyCase::parse(format!("seed = 7\n{original}").as_bytes()).is_err());
    for bad in [
        vec![],
        vec![0],
        vec![3_600_001],
        vec![2, 1],
        vec![1, 1],
        (1..=9).collect(),
    ] {
        case.windows_ms = bad;
        assert!(StudyCase::parse(serialize(&case)?.as_bytes()).is_err());
    }
    case.windows_ms = vec![1, 2, 3, 4, 5, 6, 1000, 3_600_000];
    for bad in [
        vec![],
        vec![60_001],
        vec![2, 1],
        vec![2, 2],
        (0..=8).collect(),
    ] {
        case.response_ms = bad;
        assert!(StudyCase::parse(serialize(&case)?.as_bytes()).is_err());
    }
    case.response_ms = vec![0, 1, 2, 3, 4, 5, 6, 60_000];
    case.expected_manifest_sha256 = Some("A".repeat(64));
    assert!(StudyCase::parse(serialize(&case)?.as_bytes()).is_err());
    case.expected_manifest_sha256 = Some("a".repeat(64));
    case.expect = Some(Expectation {
        rule: TimingRule::Count3,
        window_ms: 1000,
        outcome: Outcome::TerminalHit,
        ttd_ms: Some(0),
        background_alerts: 1,
    });
    assert!(StudyCase::parse(serialize(&case)?.as_bytes()).is_ok());
    let expected = case.expect.as_mut().ok_or("expect")?;
    expected.ttd_ms = None;
    assert!(StudyCase::parse(serialize(&case)?.as_bytes()).is_err());
    let expected = case.expect.as_mut().ok_or("expect")?;
    expected.ttd_ms = Some(0);
    expected.outcome = Outcome::Miss;
    assert!(StudyCase::parse(serialize(&case)?.as_bytes()).is_err());
    Ok(())
}

#[test]
fn verified_budget_uses_the_validated_study_and_disables_touch() -> Result<(), Box<dyn Error>> {
    let mut sensors = SensorsV1::default();
    sensors.touch.enabled = false;
    let run = synthetic_run(
        OVERNIGHT,
        parse_lab_toml(DAY)?,
        Profile::AiBurst,
        7,
        sensors,
    )?;
    let mut case = case_for(&run);
    case.windows_ms = vec![1000, 2000];
    case.response_ms = vec![112, 113, 114];
    let value = serde_json::to_value(budget::verified_report(&run, &case, "manifest", "test")?)?;
    assert_eq!(value["semantics"], "verified_trace_budget");
    let rows = value["rows"].as_array().ok_or("budget rows")?;
    assert_eq!(rows.len(), 54);
    for row in &rows[..6] {
        assert_eq!(row["rule"], "touch");
        assert!(row["window_ms"].is_null());
        assert_eq!(row["budget_state"], "disabled");
        assert_eq!(row["trials"], 0);
    }
    for (r, slack) in [(112, 1), (113, 0), (114, -1)] {
        let row = rows
            .iter()
            .find(|row| {
                row["rule"] == "gap2"
                    && row["window_ms"] == 1000
                    && row["response_ms"] == r
                    && row["operation"] == "job_start"
            })
            .ok_or("gap2 job")?;
        assert_eq!(row["detail"]["effect_slack_ms"], slack);
    }
    case.expect = Some(Expectation {
        rule: TimingRule::Gap2,
        window_ms: 1000,
        outcome: Outcome::Late,
        ttd_ms: Some(500),
        background_alerts: 24,
    });
    assert!(matches!(
        budget::verified_report(&run, &case, "manifest", "test"),
        Err("study_expectation_mismatch")
    ));
    case.expect = None;
    case.windows_ms = vec![1, 2, 3, 4, 5, 6, 1000, 3_600_000];
    case.response_ms = vec![0, 112, 113, 114, 115, 200, 1000, 60_000];
    let full = serde_json::to_value(budget::verified_report(&run, &case, "manifest", "test")?)?;
    assert_eq!(
        full["rows"].as_array().ok_or("full budget rows")?.len(),
        528
    );
    assert!(canonical_json_line(&full)?.len() < 2 * 1024 * 1024);
    case.expected_manifest_sha256 = Some("a".repeat(64));
    assert!(matches!(
        budget::verified_report(&run, &case, "manifest", "test"),
        Err("study_manifest_mismatch")
    ));
    Ok(())
}
