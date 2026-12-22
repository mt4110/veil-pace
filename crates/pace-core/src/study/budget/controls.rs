use std::{
    collections::{BTreeMap, VecDeque},
    fmt::Write as _,
};

use serde::Serialize;

use crate::{
    catalog::{ActionResult, Kind, Target},
    rules::Observation,
};

use super::{Check, TimingRule, timing::control_groups};

const WINDOW: u32 = 1000;
const DELIVERY: u32 = 500;
const HORIZON: u64 = 5000;
const SERVICE: u64 = 100;
const CAPACITY: usize = 3;
const LEGITIMATE_REQUEST: u64 = 1700;

struct Case {
    name: &'static str,
    failures: &'static [(u64, char)],
    legitimate: &'static [char],
}

const CASES: [Case; 8] = [
    Case {
        name: "empty",
        failures: &[],
        legitimate: &['A'],
    },
    Case {
        name: "single",
        failures: &[(0, 'A')],
        legitimate: &['A'],
    },
    Case {
        name: "retry",
        failures: &[(0, 'A'), (1000, 'A')],
        legitimate: &['A'],
    },
    Case {
        name: "outside",
        failures: &[(0, 'A'), (1001, 'A')],
        legitimate: &['A'],
    },
    Case {
        name: "repeat",
        failures: &[(0, 'A'), (0, 'A'), (217, 'A')],
        legitimate: &['A'],
    },
    Case {
        name: "parallel",
        failures: &[(0, 'A'), (0, 'B'), (0, 'C')],
        legitimate: &['A', 'B', 'C'],
    },
    Case {
        name: "interleave",
        failures: &[(0, 'A'), (50, 'B'), (1000, 'A')],
        legitimate: &['A', 'B'],
    },
    Case {
        name: "load",
        failures: &[(0, 'A'), (0, 'B'), (0, 'C'), (0, 'D'), (100, 'E')],
        legitimate: &['A', 'B', 'C', 'D', 'E'],
    },
];

#[derive(Debug, PartialEq, Eq, Serialize)]
struct Notice {
    key: Option<char>,
    members: Vec<u32>,
    arrival_ms: u64,
    start_ms: Option<u64>,
    wait_ms: Option<u64>,
    finish_ms: Option<u64>,
    queue_full: Option<bool>,
}

fn notices(events: &[(u64, char)], keyed: bool, rule: TimingRule) -> Check<Vec<Notice>> {
    let mut partitions: BTreeMap<Option<char>, (Vec<Observation>, Vec<u32>)> = BTreeMap::new();
    for ((time, key), eid) in events.iter().zip(1_u32..) {
        let (rows, ids) = partitions.entry(keyed.then_some(*key)).or_default();
        rows.push(Observation {
            eid: rows.len() as u32 + 1,
            t_ms: *time,
            kind: Kind::Decision,
            target: Target::Auth,
            slot: 1,
            result: ActionResult::Denied,
        });
        ids.push(eid);
    }
    let mut notices = Vec::new();
    for (key, (rows, ids)) in partitions {
        for (first, last, arrival_ms) in control_groups(&rows, rule, WINDOW, DELIVERY, HORIZON)? {
            let members = ids
                .get(first as usize - 1..last as usize)
                .ok_or("budget_control_group")?;
            notices.push(Notice {
                key,
                members: members.to_vec(),
                arrival_ms,
                start_ms: None,
                wait_ms: None,
                finish_ms: None,
                queue_full: None,
            });
        }
    }
    notices.sort_by_key(|n| (n.arrival_ms, n.members.last().copied()));
    Ok(notices)
}

fn service(notices: &mut [Notice]) {
    let mut finishes = VecDeque::new();
    for n in notices {
        while finishes.front().is_some_and(|&t| t <= n.arrival_ms) {
            finishes.pop_front();
        }
        let full = finishes.len() == CAPACITY;
        n.queue_full = Some(full);
        if !full {
            let start = finishes.back().copied().unwrap_or(n.arrival_ms);
            let finish = start + SERVICE;
            n.start_ms = Some(start);
            n.wait_ms = Some(start - n.arrival_ms);
            n.finish_ms = Some(finish);
            finishes.push_back(finish);
        }
    }
}

fn denied(notices: &[Notice], keys: &[char], at: u64) -> usize {
    keys.iter()
        .filter(|&&key| {
            notices
                .iter()
                .any(|n| n.key == Some(key) && n.finish_ms.is_some_and(|t| t < at))
        })
        .count()
}

#[derive(Serialize)]
struct QueueCounts {
    offered: usize,
    completed: usize,
    queue_full: usize,
    failed: usize,
    unfinished: usize,
}

fn counts(notices: &[Notice]) -> Check<QueueCounts> {
    let completed = notices
        .iter()
        .filter(|n| n.finish_ms.is_some_and(|t| t <= HORIZON))
        .count();
    let queue_full = notices
        .iter()
        .filter(|n| n.queue_full == Some(true))
        .count();
    let unfinished = notices
        .iter()
        .filter(|n| n.finish_ms.is_some_and(|t| t > HORIZON))
        .count();
    if completed + queue_full + unfinished != notices.len() {
        return Err("budget_control_queue_mismatch");
    }
    Ok(QueueCounts {
        offered: notices.len(),
        completed,
        queue_full,
        failed: 0,
        unfinished,
    })
}

#[derive(Serialize)]
struct Comparison {
    case: &'static str,
    scope: &'static str,
    rule: TimingRule,
    notices: Vec<Notice>,
    unmatched: usize,
    queue: Option<QueueCounts>,
    legitimate_requests: usize,
    legitimate_request_ms: u64,
    would_deny_legitimate: Option<usize>,
    notification_only_denied: usize,
    recovery_ms: Option<u64>,
}

#[derive(Serialize)]
struct SharedQueue {
    normal_keys: usize,
    deadline_ms: u64,
    target: Notice,
    target_slack_ms: Option<i64>,
    queue: QueueCounts,
    legitimate_denied: usize,
}

fn compare(case: &Case, keyed: bool, rule: TimingRule) -> Check<Comparison> {
    let mut notices = notices(case.failures, keyed, rule)?;
    let unmatched = case
        .failures
        .len()
        .checked_sub(notices.iter().map(|n| n.members.len()).sum())
        .ok_or("budget_control_group_mismatch")?;
    let (queue, would_deny_legitimate) = if keyed {
        service(&mut notices);
        (
            Some(counts(&notices)?),
            Some(denied(&notices, case.legitimate, LEGITIMATE_REQUEST)),
        )
    } else {
        (None, None)
    };
    Ok(Comparison {
        case: case.name,
        scope: if keyed { "key" } else { "all" },
        rule,
        notices,
        unmatched,
        queue,
        legitimate_requests: case.legitimate.len(),
        legitimate_request_ms: LEGITIMATE_REQUEST,
        would_deny_legitimate,
        notification_only_denied: 0,
        recovery_ms: None,
    })
}

fn shared_queue(keys: usize) -> Check<SharedQueue> {
    // F and the preceding normal keys share the same FIFO. Their labels are evaluated after service.
    let mut events = vec![(1492, 'F'), (1492, 'F'), (1709, 'F')];
    let normals = ['A', 'B', 'C'];
    for (key, offset) in normals.into_iter().take(keys).zip([0, 10, 20]) {
        events.extend([(700 + offset, key), (1450 + offset, key)]);
    }
    events.sort_by_key(|e| e.0);
    let mut notices = notices(&events, true, TimingRule::Gap2)?;
    service(&mut notices);
    let queue = counts(&notices)?;
    let deadline_ms = 2105;
    let legitimate_denied = denied(&notices, &normals[..keys], deadline_ms);
    let target = notices
        .into_iter()
        .find(|n| n.key == Some('F'))
        .ok_or("budget_control_target")?;
    let target_slack_ms = target
        .finish_ms
        .map(|e| super::timing::difference(deadline_ms, e))
        .transpose()?;
    Ok(SharedQueue {
        normal_keys: keys,
        deadline_ms,
        target,
        target_slack_ms,
        queue,
        legitimate_denied,
    })
}

/// Fixed normal-operation and queue comparisons.
#[derive(Serialize)]
pub struct ControlsReport {
    budget_version: u16,
    semantics: &'static str,
    fixture_version: u16,
    unit: &'static str,
    window_ms: u32,
    delivery_ms: u32,
    horizon_ms: u64,
    service_ms: u64,
    capacity: usize,
    comparisons: Vec<Comparison>,
    shared_queue: Vec<SharedQueue>,
}

impl ControlsReport {
    /// Evaluates the built-in synthetic controls using the study rules.
    pub fn evaluate() -> Check<Self> {
        let mut comparisons = Vec::new();
        for case in &CASES {
            for keyed in [false, true] {
                for rule in TimingRule::ALL {
                    comparisons.push(compare(case, keyed, rule)?);
                }
            }
        }
        let shared_queue = (0..=3).map(shared_queue).collect::<Check<_>>()?;
        Ok(Self {
            budget_version: 1,
            semantics: "synthetic_controls",
            fixture_version: 1,
            unit: "virtual_ms",
            window_ms: WINDOW,
            delivery_ms: DELIVERY,
            horizon_ms: HORIZON,
            service_ms: SERVICE,
            capacity: CAPACITY,
            comparisons,
            shared_queue,
        })
    }

    /// Presents the same controls as a text table.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = format!(
            "Dry run · normal-auth controls · virtual ms\nWindow {} · delivery {} · FIFO {} slots (including service), {} ms per notice\n\n",
            self.window_ms, self.delivery_ms, self.capacity, self.service_ms
        );
        out.push_str(
            "Case        Scope Rule    Notices Unmatched Full  Legitimate denied (hypothetical)\n",
        );
        for c in &self.comparisons {
            let _ = writeln!(
                out,
                "{:<11} {:<5} {:<7} {:>7} {:>9} {:>4}  {}/{}",
                c.case,
                c.scope,
                c.rule.label(),
                c.notices.len(),
                c.unmatched,
                super::fmt_opt(c.queue.as_ref().map(|q| q.queue_full)),
                super::fmt_opt(c.would_deny_legitimate),
                c.legitimate_requests
            );
        }
        out.push_str("\nShared FIFO · same target notification · job deadline 2105 ms\n");
        for c in &self.shared_queue {
            let effect = if c.target.queue_full == Some(true) {
                "queue_full".into()
            } else {
                super::fmt_opt(c.target.finish_ms)
            };
            let _ = writeln!(
                out,
                "{} normal key(s) · target at {} · effect {} · slack {} · legitimate denied {}/{}",
                c.normal_keys,
                c.target.arrival_ms,
                effect,
                super::fmt_opt(c.target_slack_ms),
                c.legitimate_denied,
                c.normal_keys
            );
        }
        out.push_str("\n— = unavailable. Ties do not deny. Recovery is unobserved.\n");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_success_resets_the_production_window_but_does_not_reset_gap2() -> Check<()> {
        use crate::{
            rules::{RuleId, SensorEngine},
            schema::SensorsV1,
        };
        let mut sensors = SensorsV1::default();
        sensors.failures.count = 2;
        let mut engine = SensorEngine::new(&sensors).map_err(|e| e.reason)?;
        let observations = [0, 500, 900]
            .into_iter()
            .zip(1..)
            .map(|(t_ms, eid)| Observation {
                eid,
                t_ms,
                kind: Kind::Decision,
                target: Target::Auth,
                slot: 1,
                result: if eid == 2 {
                    ActionResult::Ok
                } else {
                    ActionResult::Denied
                },
            })
            .collect::<Vec<_>>();
        for obs in &observations {
            engine.on_observation(obs).map_err(|e| e.reason)?;
        }
        let alerts = engine
            .pop_due_alerts(HORIZON + u64::from(DELIVERY))
            .map_err(|e| e.reason)?;
        engine.finish().map_err(|e| e.reason)?;
        assert!(alerts.iter().all(|a| a.rule != RuleId::Failures));
        assert_eq!(
            control_groups(&observations, TimingRule::Gap2, WINDOW, DELIVERY, HORIZON)?
                .collect::<Vec<_>>(),
            [(1, 3, 1400)]
        );
        Ok(())
    }

    #[test]
    fn hand_computed_normal_controls_and_label_independence() -> Check<()> {
        let report = ControlsReport::evaluate()?;
        let expected = [
            ([0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0]),
            ([0, 0, 1, 1], [0, 0, 1, 1], [0, 0, 1, 1]),
            ([0, 1, 1, 1], [0, 1, 1, 1], [0, 1, 1, 0]),
            ([0, 0, 2, 2], [0, 0, 2, 2], [0, 0, 1, 1]),
            ([1, 1, 1, 1], [1, 1, 1, 1], [1, 1, 1, 0]),
            ([1, 1, 1, 1], [0, 0, 3, 3], [0, 0, 1, 1]),
            ([1, 1, 1, 1], [0, 1, 2, 2], [0, 1, 1, 1]),
            ([1, 2, 1, 1], [0, 0, 5, 5], [0, 0, 1, 1]),
        ];
        assert_eq!(report.comparisons.len(), 64);
        for (rows, (global, keyed, denied)) in report.comparisons.chunks_exact(8).zip(expected) {
            for i in 0..4 {
                assert_eq!(rows[i].notices.len(), global[i]);
                assert_eq!(rows[i].would_deny_legitimate, None);
                assert_eq!(rows[i + 4].notices.len(), keyed[i]);
                assert_eq!(rows[i + 4].would_deny_legitimate, Some(denied[i]));
            }
        }
        let load = &CASES[7];
        let original = compare(load, true, TimingRule::Quiet)?;
        let no_legitimate = compare(
            &Case {
                legitimate: &[],
                ..*load
            },
            true,
            TimingRule::Quiet,
        )?;
        assert_eq!(original.notices, no_legitimate.notices);
        assert_eq!(no_legitimate.would_deny_legitimate, Some(0));
        assert_eq!(
            original
                .notices
                .iter()
                .map(|n| n.finish_ms)
                .collect::<Vec<_>>(),
            [Some(1600), Some(1700), Some(1800), None, Some(1900)]
        );
        assert_eq!(original.notices[4].wait_ms, Some(200));
        Ok(())
    }
}
