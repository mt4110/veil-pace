use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::catalog::{ActionResult, Kind, Stage, Target};
use crate::clock::{Stream, TruthV1};
use crate::rules::Observation;
use crate::schema::canonical_json_line;

pub(super) type Check<T> = Result<T, &'static str>;

/// Timing rule applied to authentication failures.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimingRule {
    /// Three failures in a window.
    Count3,
    /// Two failures in a window.
    Gap2,
    /// Deadline anchored to the first failure.
    Fixed,
    /// Deadline anchored to the last failure.
    Quiet,
}

impl TimingRule {
    pub(super) const ALL: [Self; 4] = [Self::Count3, Self::Gap2, Self::Fixed, Self::Quiet];

    pub(super) const fn count(self) -> Option<usize> {
        match self {
            Self::Count3 => Some(3),
            Self::Gap2 => Some(2),
            _ => None,
        }
    }

    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Count3 => "count3",
            Self::Gap2 => "gap2",
            Self::Fixed => "fixed",
            Self::Quiet => "quiet",
        }
    }
}

/// Classification of the first signal for S4.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Arrival before the next stage.
    Early,
    /// Arrival at the next stage.
    Tie,
    /// Arrival after the next stage.
    Late,
    /// No signal arrived.
    Miss,
    /// Signal arrived for the last stage.
    TerminalHit,
    /// S4 ran without an eligible observation.
    NoTarget,
    /// S4 did not run.
    StageAbsent,
}

impl Outcome {
    pub(super) const fn hit(self) -> bool {
        matches!(
            self,
            Self::Early | Self::Tie | Self::Late | Self::TerminalHit
        )
    }

    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Early => "early",
            Self::Tie => "tie",
            Self::Late => "late",
            Self::Miss => "miss",
            Self::TerminalHit => "terminal_hit",
            Self::NoTarget => "no_target",
            Self::StageAbsent => "stage_absent",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Origin {
    Signal,
    Background,
    Mixed,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct Alert {
    id: usize,
    first_eid: u32,
    last_eid: u32,
    matched_count: usize,
    evidence: Vec<u32>,
    anchor_ms: u64,
    decision_ms: u64,
    arrival_ms: u64,
    origin: Origin,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
pub(super) struct Score {
    stage: Stage,
    start_ms: Option<u64>,
    next_ms: Option<u64>,
    pub(super) outcome: Outcome,
    first_alert_id: Option<usize>,
    pub(super) ttd_ms: Option<u64>,
    lead_ms: Option<i64>,
    before_next: Option<bool>,
    signal_count: usize,
    background_count: usize,
    mixed_count: usize,
}

#[derive(Serialize)]
pub(super) struct Timing {
    pub(super) rule: TimingRule,
    pub(super) window_ms: u32,
    received: usize,
    observations_sha256: String,
    finished: bool,
    pub(super) baseline_match: &'static str,
    target_events: usize,
    pending_at_end: usize,
    pending_events: usize,
    unmatched_events: usize,
    alerts: Vec<Alert>,
    pub(super) score: Score,
}

impl Timing {
    pub(super) fn first_decision(&self) -> Option<(u64, &[u32], Origin)> {
        self.alerts
            .first()
            .map(|a| (a.decision_ms, a.evidence.as_slice(), a.origin))
    }

    pub(super) fn no_trigger(&self) -> &'static str {
        if self.target_events == 0 {
            "source_absent"
        } else if self.pending_at_end > 0 {
            "pending"
        } else {
            "no_match"
        }
    }

    pub(super) fn evidence(&self) -> impl Iterator<Item = (u64, &[u32])> {
        self.alerts
            .iter()
            .map(|a| (a.arrival_ms, a.evidence.as_slice()))
    }

    pub(super) fn summary(&self) -> String {
        format!(
            "{} {} ms: {} · TTD {} ms · lead {} ms · signal {} · background {} · mixed {} · pending {}",
            self.rule.label(),
            self.window_ms,
            self.score.outcome.label(),
            display(self.score.ttd_ms),
            display(self.score.lead_ms),
            self.score.signal_count,
            self.score.background_count,
            self.score.mixed_count,
            self.pending_events
        )
    }
}

fn display(value: Option<impl std::fmt::Display>) -> String {
    value.map_or_else(|| "—".to_owned(), |value| value.to_string())
}

pub(super) fn observation(row: &TruthV1, eid: u32) -> Observation {
    Observation {
        eid,
        t_ms: row.t_ms,
        kind: row.kind,
        target: row.target,
        slot: row.slot,
        result: row.result,
    }
}

fn eligible(obs: &Observation) -> bool {
    (obs.kind, obs.target, obs.result) == (Kind::Decision, Target::Auth, ActionResult::Denied)
}

#[derive(Debug, Eq, PartialEq)]
struct Finding {
    first_eid: u32,
    last_eid: u32,
    matched_count: usize,
    evidence: Vec<u32>,
    anchor_ms: u64,
    decision_ms: u64,
    arrival_ms: u64,
}

#[derive(Default, Debug, Eq, PartialEq)]
struct Scan {
    received: usize,
    hash: String,
    target_events: usize,
    unmatched: usize,
    pending: usize,
    findings: Vec<Finding>,
}

fn finding(
    group: &[&Observation],
    rule: TimingRule,
    decision: u64,
    delivery: u64,
) -> Check<Finding> {
    let first = group.first().ok_or("study_empty_group")?;
    let last = group.last().ok_or("study_empty_group")?;
    let (evidence, anchor_ms) = match rule {
        TimingRule::Fixed => (vec![first.eid], first.t_ms),
        TimingRule::Quiet => (vec![last.eid], last.t_ms),
        _ => (group.iter().map(|row| row.eid).collect(), last.t_ms),
    };
    Ok(Finding {
        first_eid: first.eid,
        last_eid: last.eid,
        matched_count: group.len(),
        evidence,
        anchor_ms,
        decision_ms: decision,
        arrival_ms: add(decision, delivery)?,
    })
}

pub(super) fn add(left: u64, right: u64) -> Check<u64> {
    left.checked_add(right).ok_or("study_time_overflow")
}

pub(super) fn difference(left: u64, right: u64) -> Check<i64> {
    i64::try_from(i128::from(left) - i128::from(right)).map_err(|_| "study_time_overflow")
}

fn online(
    rows: &[Observation],
    rule: TimingRule,
    width: u64,
    delivery: u64,
    horizon: u64,
) -> Check<Scan> {
    let mut scan = Scan::default();
    let mut hasher = Sha256::new();
    let mut group = VecDeque::<&Observation>::new();
    let mut deadline = None;
    let mut previous = 0;
    for row in rows {
        scan.received += 1;
        if usize::try_from(row.eid).ok() != Some(scan.received)
            || row.t_ms < previous
            || row.t_ms >= horizon
        {
            return Err("study_invalid_observation_order");
        }
        previous = row.t_ms;
        hasher.update(canonical_json_line(row).map_err(|e| e.reason)?);
        if let Some(due) = deadline
            && due < row.t_ms
        {
            scan.findings
                .push(finding(group.make_contiguous(), rule, due, delivery)?);
            group.clear();
            deadline = None;
        }
        if !eligible(row) {
            continue;
        }
        scan.target_events += 1;
        if let Some(count) = rule.count() {
            while group.front().is_some_and(|old| row.t_ms - old.t_ms > width) {
                group.pop_front();
                scan.unmatched += 1;
            }
            group.push_back(row);
            if group.len() == count {
                scan.findings
                    .push(finding(group.make_contiguous(), rule, row.t_ms, delivery)?);
                group.clear();
            }
        } else {
            if group.is_empty() || rule == TimingRule::Quiet {
                deadline = Some(add(row.t_ms, width)?);
            }
            group.push_back(row);
        }
    }
    if let Some(due) = deadline {
        if due <= horizon {
            scan.findings
                .push(finding(group.make_contiguous(), rule, due, delivery)?);
        } else {
            scan.pending = group.len();
        }
    } else {
        scan.unmatched += group.len();
    }
    use std::fmt::Write as _;
    for byte in hasher.finalize() {
        let _ = write!(scan.hash, "{byte:02x}");
    }
    Ok(scan)
}

// Interval scan over the filtered observations. The main scan maintains a
// queue/deadline and consumes the complete stream as it arrives.
fn reference(
    rows: &[Observation],
    rule: TimingRule,
    width: u64,
    delivery: u64,
    horizon: u64,
) -> Check<Scan> {
    let (_, hash) = crate::matching::canonical_jsonl_and_hash(rows).map_err(|e| e.reason)?;
    let targets: Vec<_> = rows.iter().filter(|row| eligible(row)).collect();
    let mut scan = Scan {
        received: rows.len(),
        hash,
        target_events: targets.len(),
        ..Scan::default()
    };
    let mut start = 0;
    while start < targets.len() {
        let first = targets[start];
        let mut end = start;
        let decision = match rule.count() {
            Some(count) => {
                end = start + count - 1;
                let Some(last) = targets
                    .get(end)
                    .filter(|last| last.t_ms - first.t_ms <= width)
                else {
                    scan.unmatched += 1;
                    start += 1;
                    continue;
                };
                last.t_ms
            }
            None => {
                let mut anchor = first;
                while let Some(next) = targets
                    .get(end + 1)
                    .filter(|next| next.t_ms - anchor.t_ms <= width)
                {
                    end += 1;
                    if rule == TimingRule::Quiet {
                        anchor = next;
                    }
                }
                add(anchor.t_ms, width)?
            }
        };
        if decision > horizon {
            scan.pending = end - start + 1;
            break;
        }
        let last = targets[end];
        let anchor = if rule == TimingRule::Fixed {
            first
        } else {
            last
        };
        let evidence = if rule.count().is_some() {
            targets[start..=end].iter().map(|row| row.eid).collect()
        } else {
            vec![anchor.eid]
        };
        scan.findings.push(Finding {
            first_eid: first.eid,
            last_eid: last.eid,
            matched_count: end - start + 1,
            evidence,
            anchor_ms: anchor.t_ms,
            decision_ms: decision,
            arrival_ms: add(decision, delivery)?,
        });
        start = end + 1;
    }
    Ok(scan)
}

fn attached_alert(id: usize, f: Finding, origin: Origin) -> Alert {
    Alert {
        id,
        first_eid: f.first_eid,
        last_eid: f.last_eid,
        matched_count: f.matched_count,
        evidence: f.evidence,
        anchor_ms: f.anchor_ms,
        decision_ms: f.decision_ms,
        arrival_ms: f.arrival_ms,
        origin,
    }
}

fn classify(group: impl Iterator<Item = Stream>) -> Origin {
    let (fg, bg) = group.fold((false, false), |(fg, bg), stream| {
        (fg || stream == Stream::Fg, bg || stream == Stream::Bg)
    });
    match (fg, bg) {
        (true, true) => Origin::Mixed,
        (true, false) => Origin::Signal,
        _ => Origin::Background,
    }
}

fn score(s: Option<u64>, n: Option<u64>, has_target: bool, alerts: &[Alert]) -> Check<Score> {
    let hit = alerts.iter().find(|alert| alert.origin == Origin::Signal);
    let mut result = Score {
        stage: Stage::S4,
        start_ms: s,
        next_ms: n,
        outcome: Outcome::StageAbsent,
        first_alert_id: None,
        ttd_ms: None,
        lead_ms: None,
        before_next: None,
        signal_count: 0,
        background_count: 0,
        mixed_count: 0,
    };
    for alert in alerts {
        match alert.origin {
            Origin::Signal => result.signal_count += 1,
            Origin::Background => result.background_count += 1,
            Origin::Mixed => result.mixed_count += 1,
        }
    }
    if let Some(start) = s {
        result.outcome = if !has_target {
            Outcome::NoTarget
        } else if let Some(first) = hit {
            result.first_alert_id = Some(first.id);
            result.ttd_ms = Some(first.arrival_ms.checked_sub(start).ok_or("study_bad_ttd")?);
            if let Some(next) = n {
                let lead = difference(next, first.arrival_ms)?;
                result.lead_ms = Some(lead);
                result.before_next = Some(lead > 0);
                match lead.cmp(&0) {
                    std::cmp::Ordering::Greater => Outcome::Early,
                    std::cmp::Ordering::Equal => Outcome::Tie,
                    std::cmp::Ordering::Less => Outcome::Late,
                }
            } else {
                Outcome::TerminalHit
            }
        } else {
            result.before_next = n.map(|_| false);
            Outcome::Miss
        };
    }
    Ok(result)
}

fn reference_score(truth: &[TruthV1], alerts: &[Alert]) -> Check<Score> {
    let mut starts = std::collections::BTreeMap::new();
    let mut target = false;
    for row in truth.iter().filter(|row| row.stream == Stream::Fg) {
        if let Some(stage) = row.stage {
            starts.entry(stage).or_insert(row.t_ms);
            target |= stage == Stage::S4
                && row.result == ActionResult::Denied
                && row.kind == Kind::Decision
                && row.target == Target::Auth;
        }
    }
    let start = starts.get(&Stage::S4).copied();
    let next = start.and_then(|_| {
        starts
            .range((
                std::ops::Bound::Excluded(Stage::S4),
                std::ops::Bound::Unbounded,
            ))
            .next()
            .map(|(_, time)| *time)
    });
    let first = alerts
        .iter()
        .filter(|a| a.origin == Origin::Signal)
        .min_by_key(|a| (a.arrival_ms, a.id));
    let outcome = match (start, target, first, next) {
        (None, _, _, _) => Outcome::StageAbsent,
        (_, false, _, _) => Outcome::NoTarget,
        (_, _, None, _) => Outcome::Miss,
        (_, _, Some(_), None) => Outcome::TerminalHit,
        (_, _, Some(alert), Some(next)) if alert.arrival_ms < next => Outcome::Early,
        (_, _, Some(alert), Some(next)) if alert.arrival_ms == next => Outcome::Tie,
        _ => Outcome::Late,
    };
    let lead_ms = next
        .zip(first)
        .map(|(n, a)| difference(n, a.arrival_ms))
        .transpose()?;
    let ttd_ms = start
        .zip(first)
        .map(|(s, a)| a.arrival_ms.checked_sub(s).ok_or("study_bad_ttd"))
        .transpose()?;
    Ok(Score {
        stage: Stage::S4,
        start_ms: start,
        next_ms: next,
        outcome,
        first_alert_id: first.map(|a| a.id),
        ttd_ms,
        lead_ms,
        before_next: (target && next.is_some()).then_some(outcome == Outcome::Early),
        signal_count: alerts.iter().filter(|a| a.origin == Origin::Signal).count(),
        background_count: alerts
            .iter()
            .filter(|a| a.origin == Origin::Background)
            .count(),
        mixed_count: alerts.iter().filter(|a| a.origin == Origin::Mixed).count(),
    })
}

fn checked_scans(
    rows: &[Observation],
    rule: TimingRule,
    width: u32,
    delivery: u32,
    horizon: u64,
) -> Check<(Scan, Scan)> {
    let (width, delivery) = (u64::from(width), u64::from(delivery));
    let actual = online(rows, rule, width, delivery, horizon)?;
    let expected = reference(rows, rule, width, delivery, horizon)?;
    if actual != expected
        || actual.target_events
            != actual.pending
                + actual.unmatched
                + actual
                    .findings
                    .iter()
                    .map(|f| f.matched_count)
                    .sum::<usize>()
    {
        return Err("study_timing_mismatch");
    }
    Ok((actual, expected))
}

pub(super) fn control_groups(
    rows: &[Observation],
    rule: TimingRule,
    width: u32,
    delivery: u32,
    horizon: u64,
) -> Check<impl Iterator<Item = (u32, u32, u64)>> {
    Ok(checked_scans(rows, rule, width, delivery, horizon)?
        .0
        .findings
        .into_iter()
        .map(|f| (f.first_eid, f.last_eid, f.arrival_ms)))
}

pub(super) fn background_count(
    rows: &[Observation],
    rule: TimingRule,
    width: u32,
    delivery: u32,
    horizon: u64,
) -> Check<usize> {
    Ok(checked_scans(rows, rule, width, delivery, horizon)?
        .0
        .findings
        .len())
}

pub(super) fn analyze(
    truth: &[TruthV1],
    rows: &[Observation],
    rule: TimingRule,
    width: u32,
    delivery: u32,
    horizon: u64,
) -> Check<Timing> {
    let (actual, expected) = checked_scans(rows, rule, width, delivery, horizon)?;
    if truth
        .iter()
        .zip(rows)
        .any(|(t, row)| eligible(row) && t.stream == Stream::Fg && t.stage != Some(Stage::S4))
    {
        return Err("study_unexpected_target_stage");
    }
    let targets = truth
        .iter()
        .zip(rows)
        .filter(|(_, row)| eligible(row))
        .collect::<Vec<_>>();
    let alerts: Vec<_> = actual
        .findings
        .into_iter()
        .enumerate()
        .map(|(i, f)| {
            let origin = classify(
                targets
                    .iter()
                    .filter(|(t, _)| (f.first_eid..=f.last_eid).contains(&t.eid))
                    .map(|(t, _)| t.stream),
            );
            attached_alert(i + 1, f, origin)
        })
        .collect();
    let reference_alerts: Vec<_> = expected
        .findings
        .into_iter()
        .enumerate()
        .map(|(i, f)| {
            let range = (f.first_eid as usize - 1)..(f.last_eid as usize);
            let streams = truth[range.clone()]
                .iter()
                .zip(&rows[range])
                .filter(|(_, row)| eligible(row))
                .map(|(t, _)| t.stream);
            attached_alert(i + 1, f, classify(streams))
        })
        .collect();
    let mut fg = truth
        .iter()
        .filter(|t| t.stream == Stream::Fg)
        .skip_while(|t| t.stage != Some(Stage::S4));
    let start = fg.next().map(|t| t.t_ms);
    let next = fg.find(|t| t.stage != Some(Stage::S4)).map(|t| t.t_ms);
    let score = score(
        start,
        next,
        targets.iter().any(|(t, _)| t.stream == Stream::Fg),
        &alerts,
    )?;
    if alerts != reference_alerts || score != reference_score(truth, &reference_alerts)? {
        return Err("study_score_mismatch");
    }
    Ok(Timing {
        rule,
        window_ms: width,
        received: actual.received,
        observations_sha256: actual.hash,
        finished: true,
        baseline_match: "not_applicable",
        target_events: actual.target_events,
        pending_at_end: usize::from(actual.pending != 0),
        pending_events: actual.pending,
        unmatched_events: actual.unmatched,
        alerts,
        score,
    })
}

#[cfg(test)]
impl Score {
    pub(super) const fn lead(&self) -> Option<i64> {
        self.lead_ms
    }
}

impl Timing {
    pub(super) fn receipt(&self) -> (usize, &str) {
        (self.received, &self.observations_sha256)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn observations(times: &[u64]) -> Vec<Observation> {
        times
            .iter()
            .zip(1..)
            .map(|(&t_ms, eid)| Observation {
                eid,
                t_ms,
                kind: Kind::Decision,
                target: Target::Auth,
                slot: 1,
                result: ActionResult::Denied,
            })
            .collect()
    }

    fn visit(times: &mut Vec<u64>) -> Check<usize> {
        let rows = observations(times);
        for rule in TimingRule::ALL {
            for delivery in [0, 1, 3] {
                let (scan, _) = checked_scans(&rows, rule, 2, delivery, 8)?;
                if delivery == 0 {
                    for finding in &scan.findings {
                        super::super::budget::tests::verify_ordering(finding.decision_ms)?;
                    }
                }
                let mut interleaved = rows.clone();
                interleaved.extend([0, 4, 7].map(|t_ms| Observation {
                    eid: 0,
                    t_ms,
                    kind: Kind::Connect,
                    target: Target::Desk,
                    slot: 1,
                    result: ActionResult::Ok,
                }));
                interleaved.sort_by_key(|row| (row.t_ms, row.eid));
                let mut by_eid = Vec::new();
                for (row, eid) in interleaved.iter_mut().zip(1..u32::MAX) {
                    by_eid.push(std::mem::replace(&mut row.eid, eid));
                }
                let (extra, _) = checked_scans(&interleaved, rule, 2, delivery, 8)?;
                assert_eq!(extra.received, scan.received + 3);
                assert_eq!(extra.unmatched, scan.unmatched);
                assert_eq!(extra.pending, scan.pending);
                let mut findings = extra.findings;
                for finding in &mut findings {
                    finding.first_eid = by_eid[finding.first_eid as usize - 1];
                    finding.last_eid = by_eid[finding.last_eid as usize - 1];
                    for eid in &mut finding.evidence {
                        *eid = by_eid[*eid as usize - 1];
                    }
                }
                assert_eq!(scan.findings, findings);
            }
        }
        let mut count = 1;
        if times.len() < 5 {
            for t in times.last().copied().unwrap_or(0)..8 {
                times.push(t);
                count += visit(times)?;
                times.pop();
            }
        }
        Ok(count)
    }

    #[test]
    fn exhaustive_small_timelines_and_interleaving() -> Check<()> {
        assert_eq!(visit(&mut Vec::new())?, 1287);
        Ok(())
    }

    #[test]
    fn inclusive_deadline_and_right_censoring() -> Check<()> {
        let rows = observations(&[0, 1000, 1000]);
        let (fixed, _) = checked_scans(&rows, TimingRule::Fixed, 1000, 500, 1500)?;
        assert_eq!(fixed.findings[0].arrival_ms, 1500);
        assert_eq!(fixed.findings[0].evidence, [1]);
        assert_eq!(fixed.findings[0].last_eid, 3);
        let (quiet, _) = checked_scans(&rows, TimingRule::Quiet, 1000, 500, 1500)?;
        assert_eq!(quiet.pending, 3);
        assert!(quiet.findings.is_empty());
        let (exact, _) = checked_scans(&observations(&[4000]), TimingRule::Quiet, 1000, 500, 5000)?;
        assert_eq!(exact.findings[0].arrival_ms, 5500);
        let (partial, _) = checked_scans(
            &observations(&[0, 2500, 4999]),
            TimingRule::Quiet,
            1000,
            500,
            5000,
        )?;
        assert_eq!(partial.pending, 1);
        assert_eq!(partial.findings.len(), 2);
        assert!(matches!(
            checked_scans(
                &observations(&[u64::MAX - 1]),
                TimingRule::Quiet,
                1000,
                0,
                u64::MAX
            ),
            Err("study_time_overflow")
        ));
        assert!(matches!(
            checked_scans(&observations(&[1, 0]), TimingRule::Fixed, 1000, 0, 20),
            Err("study_invalid_observation_order")
        ));
        Ok(())
    }
}
