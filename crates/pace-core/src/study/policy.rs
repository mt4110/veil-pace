use std::collections::BTreeSet;

use serde::Serialize;

use crate::catalog::{Kind, Target};
use crate::clock::TruthV1;
use crate::fixtures::generate_fixture_v1;
use crate::rules::{AlertV1, RuleId};

use super::timing::{Check, add, difference};

type Resource = (Kind, Target);
const REVOCABLE: [Resource; 5] = [
    (Kind::Created, Target::Auth),
    (Kind::JobStart, Target::Render),
    (Kind::Lookup, Target::Peer),
    (Kind::Sample, Target::Table),
    (Kind::Receipt, Target::Sink),
];

#[derive(Clone, Copy)]
struct Request {
    eid: u32,
    t_ms: u64,
    resource: Resource,
    slot: u16,
}

#[derive(Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    Allow,
    Unknown,
    Scope,
    Revoked,
}

#[derive(Serialize)]
struct Decision {
    eid: u32,
    would_deny: bool,
    reason: Reason,
    slack_ms: Option<i64>,
    after_divergence: bool,
}

#[derive(Serialize)]
struct FirstRequest {
    kind: Kind,
    target: Target,
    eid: Option<u32>,
    first_requested_ms: Option<u64>,
    trigger_ms: Option<u64>,
    effective_ms: Option<u64>,
    slack_ms: Option<i64>,
    would_deny: Option<bool>,
    reason: Option<Reason>,
    after_divergence: Option<bool>,
}

#[derive(Default, Eq, PartialEq, Serialize)]
struct Counts {
    total: usize,
    allowed: usize,
    would_deny: usize,
    unknown: usize,
    scope: usize,
    revoked: usize,
    through_first_denial: usize,
}

#[derive(Serialize)]
pub(super) struct Policy {
    policy_id: &'static str,
    response_ms: Option<u32>,
    trigger_ms: Option<u64>,
    effective_ms: Option<u64>,
    trigger_state: &'static str,
    first_divergence_eid: Option<u32>,
    counts: Counts,
    decisions: Vec<Decision>,
    first_requests: Vec<FirstRequest>,
}

fn scope_restricted(resource: Resource) -> bool {
    matches!(
        resource,
        (Kind::Lookup, Target::Peer)
            | (Kind::Sample, Target::Table)
            | (Kind::Receipt, Target::Sink)
    )
}

#[derive(Clone, Copy)]
struct PolicySpec {
    id: &'static str,
    least: bool,
    response_ms: Option<u32>,
}

type Fixture = BTreeSet<(Kind, Target, u16)>;

fn evaluate(
    requests: &[Request],
    valid: &Fixture,
    spec: PolicySpec,
    first_touch: Option<u64>,
) -> Check<Policy> {
    let trigger = spec.response_ms.and(first_touch);
    let effective = trigger
        .zip(spec.response_ms)
        .map(|(t, r)| add(t, u64::from(r)))
        .transpose()?;
    let mut revoked = false;
    let mut first_divergence = None;
    let mut counts = Counts::default();
    let mut decisions = Vec::with_capacity(requests.len());
    for request in requests {
        let (kind, target) = request.resource;
        let known = valid.contains(&(kind, target, request.slot));
        let revocable = REVOCABLE.contains(&request.resource);
        revoked |= effective.is_some_and(|time| time < request.t_ms);
        let reason = if !known {
            counts.unknown += 1;
            Reason::Unknown
        } else if spec.least && scope_restricted(request.resource) {
            counts.scope += 1;
            Reason::Scope
        } else if revoked && revocable {
            counts.revoked += 1;
            Reason::Revoked
        } else {
            counts.allowed += 1;
            Reason::Allow
        };
        let would_deny = reason != Reason::Allow;
        if known && would_deny && first_divergence.is_none() {
            first_divergence = Some(request.eid);
        }
        counts.total += 1;
        if counts.would_deny == 0 {
            counts.through_first_denial += 1;
        }
        counts.would_deny += usize::from(would_deny);
        decisions.push(Decision {
            eid: request.eid,
            would_deny,
            reason,
            slack_ms: effective
                .filter(|_| revocable && known)
                .map(|time| difference(request.t_ms, time))
                .transpose()?,
            after_divergence: first_divergence.is_some_and(|eid| request.eid > eid),
        });
    }
    // Set-based reference, evaluated against individual requests without carrying
    // a mutable revocation state across them.
    let reference: Vec<_> = requests
        .iter()
        .map(|request| {
            let (kind, target) = request.resource;
            if valid.get(&(kind, target, request.slot)).is_none() {
                Reason::Unknown
            } else if spec.least && REVOCABLE[2..].contains(&request.resource) {
                Reason::Scope
            } else if REVOCABLE.contains(&request.resource)
                && first_touch.zip(spec.response_ms).is_some_and(|(a, r)| {
                    request
                        .t_ms
                        .checked_sub(a)
                        .is_some_and(|delta| delta > u64::from(r))
                })
            {
                Reason::Revoked
            } else {
                Reason::Allow
            }
        })
        .collect();
    let count = |reason| reference.iter().filter(|&&actual| actual == reason).count();
    let expected_counts = Counts {
        total: reference.len(),
        allowed: count(Reason::Allow),
        would_deny: reference.len() - count(Reason::Allow),
        unknown: count(Reason::Unknown),
        scope: count(Reason::Scope),
        revoked: count(Reason::Revoked),
        through_first_denial: reference
            .iter()
            .position(|r| *r != Reason::Allow)
            .map_or(reference.len(), |i| i + 1),
    };
    let expected_divergence = requests
        .iter()
        .zip(&reference)
        .find(|(_, reason)| matches!(reason, Reason::Scope | Reason::Revoked))
        .map(|(r, _)| r.eid);
    for ((request, decision), reason) in requests.iter().zip(&decisions).zip(&reference) {
        let expected_slack = match (trigger, spec.response_ms, reason) {
            (Some(touch), Some(delay), reason)
                if *reason != Reason::Unknown && REVOCABLE.contains(&request.resource) =>
            {
                Some(
                    difference(request.t_ms, touch)?
                        .checked_sub(i64::from(delay))
                        .ok_or("study_time_overflow")?,
                )
            }
            _ => None,
        };
        if decision.reason != *reason
            || decision.would_deny != (*reason != Reason::Allow)
            || decision.slack_ms != expected_slack
            || decision.after_divergence != expected_divergence.is_some_and(|eid| request.eid > eid)
        {
            return Err("study_policy_mismatch");
        }
    }
    if counts != expected_counts || first_divergence != expected_divergence {
        return Err("study_policy_mismatch");
    }

    let first_requests = REVOCABLE
        .iter()
        .map(|&(kind, target)| {
            let matched = requests
                .iter()
                .zip(&decisions)
                .find(|(r, _)| r.resource == (kind, target));
            FirstRequest {
                kind,
                target,
                eid: matched.map(|(r, _)| r.eid),
                first_requested_ms: matched.map(|(r, _)| r.t_ms),
                trigger_ms: matched.and(trigger),
                effective_ms: matched.and(effective),
                slack_ms: matched.and_then(|(_, d)| d.slack_ms),
                would_deny: matched.map(|(_, d)| d.would_deny),
                reason: matched.map(|(_, d)| d.reason),
                after_divergence: matched.map(|(_, d)| d.after_divergence),
            }
        })
        .collect();
    Ok(Policy {
        policy_id: spec.id,
        response_ms: spec.response_ms,
        trigger_ms: trigger,
        effective_ms: effective,
        trigger_state: match (spec.response_ms, trigger) {
            (None, _) => "disabled",
            (_, None) => "no_trigger",
            _ => "scheduled",
        },
        first_divergence_eid: first_divergence,
        counts,
        decisions,
        first_requests,
    })
}

impl Policy {
    pub(super) fn summary(&self) -> String {
        let response = self
            .response_ms
            .map_or_else(|| String::from("—"), |r| format!("{r} ms"));
        format!(
            "{} · response {} · {} · hypothetical denials {}/{}",
            self.policy_id, response, self.trigger_state, self.counts.would_deny, self.counts.total
        )
    }
}

pub(super) fn policies(
    truth: &[TruthV1],
    alerts: &[AlertV1],
    responses: &[u32],
) -> Check<Vec<Policy>> {
    let requests: Vec<_> = truth
        .iter()
        .map(|r| Request {
            eid: r.eid,
            t_ms: r.t_ms,
            resource: (r.kind, r.target),
            slot: r.slot,
        })
        .collect();
    let valid = generate_fixture_v1()
        .into_iter()
        .map(|r| (r.kind, r.target, r.slot))
        .collect();
    let touch = alerts
        .iter()
        .filter(|a| a.rule == RuleId::Touch)
        .map(|a| a.t_ms)
        .min();
    let initial = [
        PolicySpec {
            id: "baseline",
            least: false,
            response_ms: None,
        },
        PolicySpec {
            id: "least",
            least: true,
            response_ms: None,
        },
    ];
    let reactive = responses.iter().flat_map(|&r| {
        [
            PolicySpec {
                id: "revoke",
                least: false,
                response_ms: Some(r),
            },
            PolicySpec {
                id: "least_revoke",
                least: true,
                response_ms: Some(r),
            },
        ]
    });
    initial
        .into_iter()
        .chain(reactive)
        .map(|spec| evaluate(&requests, &valid, spec, touch))
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_office_and_labeled_hypothetical_requests() -> Check<()> {
        let fixture = generate_fixture_v1()
            .into_iter()
            .map(|r| (r.kind, r.target, r.slot))
            .collect();
        let labeled = [
            ((Kind::Connect, Target::Desk), true),
            ((Kind::Created, Target::Auth), true),
            ((Kind::JobStart, Target::Render), true),
            ((Kind::Sample, Target::Table), true),
            ((Kind::Receipt, Target::Sink), true),
            ((Kind::Lookup, Target::Peer), false),
            ((Kind::Sample, Target::Table), false),
            ((Kind::Receipt, Target::Sink), false),
        ];
        for least in [false, true] {
            for response_ms in [None, Some(0)] {
                let mut counts = [0, 0];
                for (resource, allow) in labeled {
                    let req = Request {
                        eid: 1,
                        t_ms: 0,
                        resource,
                        slot: 1,
                    };
                    let result = evaluate(
                        &[req],
                        &fixture,
                        PolicySpec {
                            id: "fixture",
                            least,
                            response_ms,
                        },
                        None,
                    )?;
                    let allowed = !result.decisions[0].would_deny;
                    counts[0] += usize::from(allow && !allowed);
                    counts[1] += usize::from(!allow && allowed);
                }
                assert_eq!(counts, if least { [2, 0] } else { [0, 3] });
            }
        }
        for slot in 1..=5 {
            let req = Request {
                eid: 1,
                t_ms: 0,
                resource: (Kind::Connect, Target::Desk),
                slot,
            };
            let result = evaluate(
                &[req],
                &fixture,
                PolicySpec {
                    id: "fixture",
                    least: true,
                    response_ms: None,
                },
                None,
            )?;
            assert_eq!(result.decisions[0].would_deny, slot == 5);
        }
        Ok(())
    }
}
