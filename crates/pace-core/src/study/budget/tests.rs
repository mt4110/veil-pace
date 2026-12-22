use super::*;
use crate::schema::{parse_lab_toml, parse_scenario_toml};

fn opts() -> Options {
    Options {
        profile: Profile::AiBurst,
        seed: 7,
        runs: 1,
        window_ms: 1000,
        delays: Delays::Fixed {
            delivery_ms: 500,
            response_ms: 100,
        },
        goal_pct: 95,
        deadline: Operation::JobStart,
        require: None,
    }
}

const OVERNIGHT: &[u8] = include_bytes!("../../../../../examples/overnight.toml");
const DAY: &[u8] = include_bytes!("../../../../../examples/day.toml");

#[test]
fn paired_and_missing_samples_preserve_weights_and_denominators() -> Result<(), SchemaError> {
    let scenario = parse_scenario_toml(OVERNIGHT)?;
    let lab = parse_lab_toml(DAY)?;
    let check = |pairs: &str, rest: &str, lost: u32, early| -> Result<(), SchemaError> {
        let mut options = opts();
        options.delays = Delays::Samples(LatencySamples::parse(format!(
            "schema_version=1\npairs_ms={pairs}\nunconfirmed_delivery_ms={rest}\nundelivered={lost}\n"
        ).as_bytes())?);
        let report = simulate(scenario.clone(), lab, &options).map_err(assess_test)?;
        assert_eq!(report.rows[5].effect.early, early);
        assert_eq!(report.rows[5].trials, options.delays.len());
        assert_eq!(report.rows[5].budget_state, "not_fixed");
        assert!(report.rows[5].detail.is_none());
        Ok(())
    };
    check("[[400,50],[500,150]]", "[]", 0, 1)?;
    check("[[500,150],[400,50]]", "[]", 0, 1)?;
    check("[[400,50],[500,150],[400,50]]", "[]", 0, 2)?;
    check("[[400,150],[500,50]]", "[]", 0, 2)?;
    check("[]", "[0,500]", 0, 0)?;
    check("[]", "[]", 256, 0)?;
    for suffix in [
        "pairs_ms=[]\nunconfirmed_delivery_ms=[]\nundelivered=0\n",
        "pairs_ms=[]\nunconfirmed_delivery_ms=[]\nundelivered=257\n",
        "pairs_ms=[[1,2,3]]\nunconfirmed_delivery_ms=[]\nundelivered=0\n",
        "pairs_ms=[[1,60001]]\nunconfirmed_delivery_ms=[]\nundelivered=0\n",
        "pairs_ms=[[-1,2]]\nunconfirmed_delivery_ms=[]\nundelivered=0\n",
        "pairs_ms=[]\nunconfirmed_delivery_ms=[]\nundelivered=1\nschema_version=1\n",
    ] {
        assert!(LatencySamples::parse(format!("schema_version=1\n{suffix}").as_bytes()).is_err());
    }
    Ok(())
}

fn assess_test(e: BudgetError) -> SchemaError {
    SchemaError::new(e.reason, None, None)
}

#[test]
fn deadline_source_and_missing_operation_are_independent() -> Result<(), SchemaError> {
    let lab = parse_lab_toml(DAY)?;
    let mut options = opts();
    options.profile = Profile::Human;
    let report = simulate(parse_scenario_toml(OVERNIGHT)?, lab, &options).map_err(assess_test)?;
    for i in [3, 5] {
        assert_eq!(report.rows[i].effect.no_trigger, 1);
        assert_eq!(report.rows[i].missing_trigger.no_match, 1);
        assert!(
            report.rows[i]
                .detail
                .as_ref()
                .and_then(|d| d.arrival_ms)
                .is_none()
        );
    }
    for i in [7, 9] {
        assert_eq!(
            report.rows[i]
                .detail
                .as_ref()
                .and_then(|d| d.notification_slack_ms),
            Some(21423)
        );
    }
    options.profile = Profile::AiSustained;
    let report = simulate(parse_scenario_toml(OVERNIGHT)?, lab, &options).map_err(assess_test)?;
    for (i, lead) in [(3, 1389), (5, 2273), (7, 1273), (9, 389)] {
        assert_eq!(
            report.rows[i]
                .detail
                .as_ref()
                .and_then(|d| d.notification_slack_ms),
            Some(lead)
        );
    }
    for (script, missing) in [
        ("schema_version=1\nactions=[\"enroll\",\"marker\"]\n", false),
        ("schema_version=1\nactions=[\"survey\"]\n", true),
    ] {
        let report = simulate(parse_scenario_toml(script.as_bytes())?, lab, &options)
            .map_err(assess_test)?;
        for row in report.rows {
            assert_eq!(row.trials, usize::from(!missing));
            assert_eq!(row.missing_trigger.source_absent, usize::from(!missing));
            assert_eq!(row.goal.achieved, None.or((!missing).then_some(false)));
        }
    }
    Ok(())
}

fn dates(c: Option<u64>, t: Option<u64>) -> PlanDates {
    PlanDates {
        seed: 7,
        deadlines: [
            None,
            t.map(|requested_ms| Deadline {
                requested_ms,
                spans_night: false,
            }),
        ],
        triggers: std::array::from_fn(|_| {
            c.map_or(First::Missing("no_match"), |decision_ms| {
                First::Trigger(Trigger {
                    decision_ms,
                    evidence: vec![1],
                    origin: Origin::Signal,
                })
            })
        }),
    }
}

#[test]
fn goal_bounds_and_delay_invariants() -> Check<()> {
    let trials = [
        dates(Some(1), Some(3)),
        dates(Some(2), Some(3)),
        dates(None, Some(3)),
    ];
    for (p, k, limit) in [
        (1, 1, Some(1)),
        (66, 2, Some(0)),
        (67, 3, None),
        (100, 3, None),
    ] {
        for response_ms in 0..=3 {
            let row = summarize(
                &trials,
                2,
                1,
                1,
                &Delays::Fixed {
                    delivery_ms: 0,
                    response_ms,
                },
                p,
            )?;
            assert_eq!(row.goal.required, k);
            assert_eq!(row.max_response_ms, limit);
            assert_eq!(
                row.goal.achieved,
                Some(limit.is_some_and(|r| r >= u64::from(response_ms)))
            );
        }
    }
    let trials = [dates(Some(1), None)];
    let row = summarize(
        &trials,
        2,
        1,
        1,
        &Delays::Fixed {
            delivery_ms: 0,
            response_ms: 0,
        },
        95,
    )?;
    assert_eq!(row.goal.early_share, None);
    let trigger = Trigger {
        decision_ms: 10,
        evidence: vec![],
        origin: Origin::Signal,
    };
    let mut last = Outcome::Early;
    for delay in 0..=4 {
        let a = measure(Some(&trigger), Some(14), Some(delay), Some(4 - delay))?;
        assert_eq!(a.outcome(true), Outcome::Tie);
        let b = measure(Some(&trigger), Some(14), Some(delay), Some(delay))?;
        assert!(!(last != Outcome::Early && b.outcome(true) == Outcome::Early));
        last = b.outcome(true);
    }
    assert!(
        measure(
            Some(&Trigger {
                decision_ms: u64::MAX,
                ..trigger
            }),
            Some(14),
            Some(1),
            Some(0)
        )
        .is_err()
    );
    Ok(())
}

pub(in crate::study) fn verify_ordering(decision: u64) -> Check<()> {
    let trigger = Trigger {
        decision_ms: decision,
        evidence: vec![],
        origin: Origin::Signal,
    };
    for d in [0, 1, 3] {
        for r in [0, 1, 3] {
            for due in 0..=11 {
                let detail = measure(Some(&trigger), Some(due), Some(d), Some(r))?;
                let mut events = [(due, 0), (decision + u64::from(d + r), 1)];
                events.sort_unstable();
                assert_eq!(detail.outcome(true) == Outcome::Early, events[0].1 == 1);
                assert_eq!(
                    detail.outcome(true) == Outcome::Tie,
                    events[0].0 == events[1].0
                );
            }
        }
    }
    Ok(())
}
