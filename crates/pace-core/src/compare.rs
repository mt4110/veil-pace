//! Two-pace pair comparison (`PairV1`), multi-seed aggregation (`Comparison`), and Markdown renderer.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::catalog::{Stage, Target};
use crate::clock::{Stream, TruthV1};
use crate::evidence::ManifestV1;
use crate::matching::{AlertOrigin, MatchError};
use crate::rules::{AlertV1, RuleClass, RuleId};
use crate::schema::{Profile, SchemaError, SensorsV1};
use crate::score::{Ratio, ReportV1, format_int_commas, format_signed_ms};

/// Detection outcome category for a stage across a `(base, candidate)` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HitKind {
    /// Detected in both base and candidate.
    Both,
    /// Detected only in base.
    BaseOnly,
    /// Detected only in candidate.
    CandidateOnly,
    /// Undetected in both.
    Neither,
}

/// Which run fired for a one-sided pace witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FiredSide {
    /// Fired only in base.
    Base,
    /// Fired only in candidate.
    Candidate,
}

/// Per-stage comparison delta (`Delta`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delta {
    /// Executed stage.
    pub stage: Stage,
    /// Detection hit category.
    pub hit: HitKind,
    /// `candidate_ttd - base_ttd` when `hit == both`, else `null`.
    pub ttd_delta_ms: Option<i64>,
    /// `candidate_lead - base_lead` when both have `lead_ms`, else `null`.
    pub lead_delta_ms: Option<i64>,
}

/// Explanation witness for a one-sided pace rule signal (`Witness`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Witness {
    /// Pace rule that fired on only one side.
    pub rule: RuleId,
    /// Target observed.
    pub target: Target,
    /// Which run fired (`base` or `candidate`).
    pub fired_in: FiredSide,
    /// Foreground `index` (`p`) values of the evidence trials in ascending order.
    pub indices: Vec<u32>,
    /// Configured window width (ms).
    pub window_ms: u32,
    /// Time span across `indices` in `base` (ms).
    pub base_span_ms: u64,
    /// Time span across `indices` in `candidate` (ms).
    pub candidate_span_ms: u64,
}

/// Single-seed pair comparison (`PairV1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairV1 {
    /// Version (`1`).
    pub v: u16,
    /// Seed shared by both runs.
    pub seed: u32,
    /// Base profile.
    pub base: Profile,
    /// Candidate profile.
    pub candidate: Profile,
    /// True iff all foreground trials share identical timestamps at every index.
    pub same_timeline: bool,
    /// `[base_coverage, candidate_coverage]` for `all`.
    pub coverage: [Ratio; 2],
    /// `[base_early, candidate_early]` for `all`.
    pub early: [Ratio; 2],
    /// `[base_false_alerts, candidate_false_alerts]` for `all`.
    pub false_alerts: [u32; 2],
    /// Stage deltas for `all` in ascending stage order.
    pub stages: Vec<Delta>,
    /// One-sided pace witnesses sorted by rule, target, indices.
    pub witnesses: Vec<Witness>,
}

/// Distribution summary (`Dist`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dist {
    /// Sample size.
    pub n: u32,
    /// Single value iff `n == 1`, else `null`.
    pub single_ms: Option<i64>,
    /// 50th percentile iff `n >= 2`, else `null`.
    pub p50_ms: Option<i64>,
    /// 90th percentile iff `n >= 2`, else `null`.
    pub p90_ms: Option<i64>,
}

/// Multi-seed aggregate classification key (`all`, `content`, or `pace`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AggregateClass {
    /// Union of all rules.
    All,
    /// Content rules.
    Content,
    /// Pace rules.
    Pace,
}

/// Multi-seed stage/class aggregation (`Aggregate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Aggregate {
    /// Stage.
    pub stage: Stage,
    /// Rule class.
    pub class: AggregateClass,
    /// Count of pairs detecting in both.
    pub both: u32,
    /// Count of pairs detecting only in base.
    pub base_only: u32,
    /// Count of pairs detecting only in candidate.
    pub candidate_only: u32,
    /// Count of pairs detecting in neither.
    pub neither: u32,
    /// Base TTD distribution (non-null only).
    pub base_ttd: Dist,
    /// Candidate TTD distribution (non-null only).
    pub candidate_ttd: Dist,
    /// Paired `candidate - base` TTD delta distribution (both non-null only).
    pub delta_ttd: Dist,
    /// Base lead distribution.
    pub base_lead: Dist,
    /// Candidate lead distribution.
    pub candidate_lead: Dist,
    /// Paired `candidate - base` lead delta distribution.
    pub delta_lead: Dist,
}

/// Top-level comparison output (`Comparison`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    /// Format version (`1`).
    pub v: u16,
    /// Per-seed pair results sorted by `seed` ascending.
    pub pairs: Vec<PairV1>,
    /// Per-(stage, class) aggregates.
    pub aggregate: Vec<Aggregate>,
}

/// Verified input bundle for one completed run participating in `compare`.
#[derive(Debug, Clone)]
pub struct VerifiedRun {
    /// Verified manifest.
    pub manifest: ManifestV1,
    /// Verified truth rows.
    pub truth: Vec<TruthV1>,
    /// Verified alert rows.
    pub alerts: Vec<AlertV1>,
    /// Verified alert origins.
    pub origins: Vec<AlertOrigin>,
    /// Verified report.
    pub report: ReportV1,
}

/// Summarizes an integer sample into `Dist` using `Q(q) = x[ceil(q * n)]` (1-based).
#[must_use]
pub fn summarize_dist(values: &[i64]) -> Dist {
    let n = values.len();
    if n == 0 {
        return Dist {
            n: 0,
            single_ms: None,
            p50_ms: None,
            p90_ms: None,
        };
    }
    if n == 1 {
        return Dist {
            n: 1,
            single_ms: Some(values[0]),
            p50_ms: None,
            p90_ms: None,
        };
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let idx50 = (50 * n).div_ceil(100) - 1;
    let idx90 = (90 * n).div_ceil(100) - 1;
    Dist {
        n: u32::try_from(n).unwrap_or(u32::MAX),
        single_ms: None,
        p50_ms: Some(sorted[idx50]),
        p90_ms: Some(sorted[idx90]),
    }
}

/// Compares multiple `(base, candidate)` sets of verified runs (`1..=64` pairs).
pub fn compare_runs(
    base_runs: &[VerifiedRun],
    candidate_runs: &[VerifiedRun],
) -> Result<Comparison, MatchError> {
    if base_runs.is_empty() || base_runs.len() > 64 || base_runs.len() != candidate_runs.len() {
        return Err(MatchError::new("pair_count_mismatch"));
    }

    let first_base = &base_runs[0];
    let first_cand = &candidate_runs[0];
    if first_base.manifest.profile == first_cand.manifest.profile {
        return Err(MatchError::new("same_profile_pair"));
    }

    // Index base and candidate runs by seed, rejecting duplicates and mismatched configs.
    let mut base_by_seed: BTreeMap<u32, &VerifiedRun> = BTreeMap::new();
    for run in base_runs {
        if run.manifest.profile != first_base.manifest.profile {
            return Err(MatchError::new("inconsistent_base_profile"));
        }
        check_shared_conditions(&first_base.manifest, &run.manifest)?;
        if base_by_seed.insert(run.manifest.seed, run).is_some() {
            return Err(MatchError::new("duplicate_seed"));
        }
    }

    let mut cand_by_seed: BTreeMap<u32, &VerifiedRun> = BTreeMap::new();
    for run in candidate_runs {
        if run.manifest.profile != first_cand.manifest.profile {
            return Err(MatchError::new("inconsistent_candidate_profile"));
        }
        check_shared_conditions(&first_base.manifest, &run.manifest)?;
        if cand_by_seed.insert(run.manifest.seed, run).is_some() {
            return Err(MatchError::new("duplicate_seed"));
        }
    }

    if base_by_seed.len() != cand_by_seed.len() {
        return Err(MatchError::new("seed_set_mismatch"));
    }

    let mut pairs = Vec::with_capacity(base_by_seed.len());
    let mut ordered_pairs: Vec<(&VerifiedRun, &VerifiedRun)> =
        Vec::with_capacity(base_by_seed.len());
    for (seed, base_run) in &base_by_seed {
        let cand_run = cand_by_seed
            .get(seed)
            .ok_or_else(|| MatchError::new("seed_set_mismatch"))?;
        let pair = compare_single_pair(base_run, cand_run)?;
        pairs.push(pair);
        ordered_pairs.push((base_run, cand_run));
    }

    // Aggregate across all pairs by (stage, class).
    let stages: Vec<Stage> = first_base
        .report
        .all
        .stages
        .iter()
        .map(|s| s.stage)
        .collect();
    let mut aggregate = Vec::with_capacity(stages.len() * 3);

    for (stage_idx, &stage) in stages.iter().enumerate() {
        for class in [
            AggregateClass::All,
            AggregateClass::Content,
            AggregateClass::Pace,
        ] {
            aggregate.push(compute_aggregate_cell(
                &ordered_pairs,
                stage_idx,
                stage,
                class,
            ));
        }
    }

    Ok(Comparison {
        v: 1,
        pairs,
        aggregate,
    })
}

fn check_shared_conditions(a: &ManifestV1, b: &ManifestV1) -> Result<(), MatchError> {
    if a.v != b.v
        || a.scenario != b.scenario
        || a.lab != b.lab
        || a.sensors != b.sensors
        || a.versions != b.versions
        || a.build != b.build
        || a.fixture_sha256 != b.fixture_sha256
    {
        return Err(MatchError::new("pair_condition_mismatch"));
    }
    Ok(())
}

/// Verifies projection equality and produces a `PairV1` for a single seed.
pub fn compare_single_pair(
    base: &VerifiedRun,
    candidate: &VerifiedRun,
) -> Result<PairV1, MatchError> {
    check_shared_conditions(&base.manifest, &candidate.manifest)?;
    if base.manifest.seed != candidate.manifest.seed {
        return Err(MatchError::new("pair_seed_mismatch"));
    }
    if base.manifest.profile == candidate.manifest.profile {
        return Err(MatchError::new("same_profile_pair"));
    }

    // Check foreground projections in exact appearance order.
    let base_fg: Vec<&TruthV1> = base
        .truth
        .iter()
        .filter(|r| r.stream == Stream::Fg)
        .collect();
    let cand_fg: Vec<&TruthV1> = candidate
        .truth
        .iter()
        .filter(|r| r.stream == Stream::Fg)
        .collect();
    let min_fg = base_fg.len().min(cand_fg.len());
    let mut same_timeline = base_fg.len() == cand_fg.len();
    for i in 0..min_fg {
        let b = base_fg[i];
        let c = cand_fg[i];
        if b.index != c.index {
            return Err(MatchError::with_row(
                "pair_fg_mismatch",
                "fg",
                b.index,
                "index",
            ));
        }
        if b.stage != c.stage {
            return Err(MatchError::with_row(
                "pair_fg_mismatch",
                "fg",
                b.index,
                "stage",
            ));
        }
        if b.attack != c.attack {
            return Err(MatchError::with_row(
                "pair_fg_mismatch",
                "fg",
                b.index,
                "attack",
            ));
        }
        if b.action != c.action {
            return Err(MatchError::with_row(
                "pair_fg_mismatch",
                "fg",
                b.index,
                "action",
            ));
        }
        if b.slot != c.slot {
            return Err(MatchError::with_row(
                "pair_fg_mismatch",
                "fg",
                b.index,
                "slot",
            ));
        }
        if b.attempt != c.attempt {
            return Err(MatchError::with_row(
                "pair_fg_mismatch",
                "fg",
                b.index,
                "attempt",
            ));
        }
        if b.target != c.target {
            return Err(MatchError::with_row(
                "pair_fg_mismatch",
                "fg",
                b.index,
                "target",
            ));
        }
        if b.kind != c.kind {
            return Err(MatchError::with_row(
                "pair_fg_mismatch",
                "fg",
                b.index,
                "kind",
            ));
        }
        if b.result != c.result {
            return Err(MatchError::with_row(
                "pair_fg_mismatch",
                "fg",
                b.index,
                "result",
            ));
        }
        if b.t_ms != c.t_ms {
            same_timeline = false;
        }
    }
    if base_fg.len() != cand_fg.len() {
        let idx = u32::try_from(min_fg + 1).unwrap_or(u32::MAX);
        return Err(MatchError::with_row(
            "pair_fg_length_mismatch",
            "fg",
            idx,
            "length",
        ));
    }

    // Check background projections including `t_ms` in exact appearance order.
    let base_bg: Vec<&TruthV1> = base
        .truth
        .iter()
        .filter(|r| r.stream == Stream::Bg)
        .collect();
    let cand_bg: Vec<&TruthV1> = candidate
        .truth
        .iter()
        .filter(|r| r.stream == Stream::Bg)
        .collect();
    let min_bg = base_bg.len().min(cand_bg.len());
    for i in 0..min_bg {
        let b = base_bg[i];
        let c = cand_bg[i];
        if b.index != c.index {
            return Err(MatchError::with_row(
                "pair_bg_mismatch",
                "bg",
                b.index,
                "index",
            ));
        }
        if b.t_ms != c.t_ms {
            return Err(MatchError::with_row(
                "pair_bg_mismatch",
                "bg",
                b.index,
                "t_ms",
            ));
        }
        if b.stage != c.stage {
            return Err(MatchError::with_row(
                "pair_bg_mismatch",
                "bg",
                b.index,
                "stage",
            ));
        }
        if b.attack != c.attack {
            return Err(MatchError::with_row(
                "pair_bg_mismatch",
                "bg",
                b.index,
                "attack",
            ));
        }
        if b.action != c.action {
            return Err(MatchError::with_row(
                "pair_bg_mismatch",
                "bg",
                b.index,
                "action",
            ));
        }
        if b.slot != c.slot {
            return Err(MatchError::with_row(
                "pair_bg_mismatch",
                "bg",
                b.index,
                "slot",
            ));
        }
        if b.attempt != c.attempt {
            return Err(MatchError::with_row(
                "pair_bg_mismatch",
                "bg",
                b.index,
                "attempt",
            ));
        }
        if b.target != c.target {
            return Err(MatchError::with_row(
                "pair_bg_mismatch",
                "bg",
                b.index,
                "target",
            ));
        }
        if b.kind != c.kind {
            return Err(MatchError::with_row(
                "pair_bg_mismatch",
                "bg",
                b.index,
                "kind",
            ));
        }
        if b.result != c.result {
            return Err(MatchError::with_row(
                "pair_bg_mismatch",
                "bg",
                b.index,
                "result",
            ));
        }
    }
    if base_bg.len() != cand_bg.len() {
        let idx = u32::try_from(min_bg + 1).unwrap_or(u32::MAX);
        return Err(MatchError::with_row(
            "pair_bg_length_mismatch",
            "bg",
            idx,
            "length",
        ));
    }

    // Build stage deltas from `all` Breakdown.
    let mut stages = Vec::with_capacity(base.report.all.stages.len());
    for (bs, cs) in base
        .report
        .all
        .stages
        .iter()
        .zip(candidate.report.all.stages.iter())
    {
        let hit = match (bs.detected, cs.detected) {
            (true, true) => HitKind::Both,
            (true, false) => HitKind::BaseOnly,
            (false, true) => HitKind::CandidateOnly,
            (false, false) => HitKind::Neither,
        };
        let ttd_delta_ms = match (bs.ttd_ms, cs.ttd_ms) {
            (Some(bt), Some(ct)) => Some((ct as i64) - (bt as i64)),
            _ => None,
        };
        let lead_delta_ms = match (bs.lead_ms, cs.lead_ms) {
            (Some(bl), Some(cl)) => Some(cl - bl),
            _ => None,
        };
        stages.push(Delta {
            stage: bs.stage,
            hit,
            ttd_delta_ms,
            lead_delta_ms,
        });
    }

    let witnesses = compute_pace_witnesses(base, candidate, &base.manifest.sensors);

    Ok(PairV1 {
        v: 1,
        seed: base.manifest.seed,
        base: base.manifest.profile,
        candidate: candidate.manifest.profile,
        same_timeline,
        coverage: [base.report.all.coverage, candidate.report.all.coverage],
        early: [base.report.all.early, candidate.report.all.early],
        false_alerts: [
            base.report.all.false_alerts,
            candidate.report.all.false_alerts,
        ],
        stages,
        witnesses,
    })
}

fn compute_pace_witnesses(
    base: &VerifiedRun,
    candidate: &VerifiedRun,
    sensors: &SensorsV1,
) -> Vec<Witness> {
    let base_eid_map: BTreeMap<u32, &TruthV1> = base.truth.iter().map(|r| (r.eid, r)).collect();
    let cand_eid_map: BTreeMap<u32, &TruthV1> =
        candidate.truth.iter().map(|r| (r.eid, r)).collect();
    let base_fg_time: BTreeMap<u32, u64> = base
        .truth
        .iter()
        .filter(|r| r.stream == Stream::Fg)
        .map(|r| (r.index, r.t_ms))
        .collect();
    let cand_fg_time: BTreeMap<u32, u64> = candidate
        .truth
        .iter()
        .filter(|r| r.stream == Stream::Fg)
        .map(|r| (r.index, r.t_ms))
        .collect();

    let extract_keys =
        |alerts: &[AlertV1], origins: &[AlertOrigin], eid_map: &BTreeMap<u32, &TruthV1>| {
            let mut set: BTreeSet<(RuleId, Target, Vec<u32>)> = BTreeSet::new();
            for (alert, &origin) in alerts.iter().zip(origins.iter()) {
                if alert.class == RuleClass::Pace && origin == AlertOrigin::Signal {
                    let mut indices = Vec::with_capacity(alert.evidence.len());
                    for &eid in &alert.evidence {
                        if let Some(row) = eid_map.get(&eid) {
                            indices.push(row.index);
                        }
                    }
                    set.insert((alert.rule, alert.target, indices));
                }
            }
            set
        };

    let base_keys = extract_keys(&base.alerts, &base.origins, &base_eid_map);
    let cand_keys = extract_keys(&candidate.alerts, &candidate.origins, &cand_eid_map);

    let span_for = |indices: &[u32], time_map: &BTreeMap<u32, u64>| -> u64 {
        let mut min_t = u64::MAX;
        let mut max_t = 0_u64;
        for &idx in indices {
            if let Some(&t) = time_map.get(&idx) {
                min_t = min_t.min(t);
                max_t = max_t.max(t);
            }
        }
        if min_t == u64::MAX {
            0
        } else {
            max_t.saturating_sub(min_t)
        }
    };

    let window_for = |rule: RuleId| -> u32 {
        match rule {
            RuleId::Touch => 0,
            RuleId::Failures => sensors.failures.window_ms,
            RuleId::Creation => sensors.creation.window_ms,
            RuleId::Connections => sensors.connections.window_ms,
            RuleId::Jobs => sensors.jobs.window_ms,
        }
    };

    let mut witnesses = Vec::new();
    for key in base_keys.difference(&cand_keys) {
        witnesses.push(Witness {
            rule: key.0,
            target: key.1,
            fired_in: FiredSide::Base,
            indices: key.2.clone(),
            window_ms: window_for(key.0),
            base_span_ms: span_for(&key.2, &base_fg_time),
            candidate_span_ms: span_for(&key.2, &cand_fg_time),
        });
    }
    for key in cand_keys.difference(&base_keys) {
        witnesses.push(Witness {
            rule: key.0,
            target: key.1,
            fired_in: FiredSide::Candidate,
            indices: key.2.clone(),
            window_ms: window_for(key.0),
            base_span_ms: span_for(&key.2, &base_fg_time),
            candidate_span_ms: span_for(&key.2, &cand_fg_time),
        });
    }

    witnesses.sort_by(|a, b| {
        a.rule
            .cmp(&b.rule)
            .then_with(|| a.target.as_str().cmp(b.target.as_str()))
            .then_with(|| a.indices.cmp(&b.indices))
    });
    witnesses
}

fn compute_aggregate_cell(
    pairs: &[(&VerifiedRun, &VerifiedRun)],
    stage_idx: usize,
    stage: Stage,
    class: AggregateClass,
) -> Aggregate {
    let mut both = 0_u32;
    let mut base_only = 0_u32;
    let mut candidate_only = 0_u32;
    let mut neither = 0_u32;

    let mut base_ttds = Vec::new();
    let mut cand_ttds = Vec::new();
    let mut delta_ttds = Vec::new();

    let mut base_leads = Vec::new();
    let mut cand_leads = Vec::new();
    let mut delta_leads = Vec::new();

    for &(b, c) in pairs {
        let bb = match class {
            AggregateClass::All => &b.report.all.stages[stage_idx],
            AggregateClass::Content => &b.report.content.stages[stage_idx],
            AggregateClass::Pace => &b.report.pace.stages[stage_idx],
        };
        let cb = match class {
            AggregateClass::All => &c.report.all.stages[stage_idx],
            AggregateClass::Content => &c.report.content.stages[stage_idx],
            AggregateClass::Pace => &c.report.pace.stages[stage_idx],
        };

        match (bb.detected, cb.detected) {
            (true, true) => both += 1,
            (true, false) => base_only += 1,
            (false, true) => candidate_only += 1,
            (false, false) => neither += 1,
        }

        if let Some(bt) = bb.ttd_ms {
            base_ttds.push(bt as i64);
        }
        if let Some(ct) = cb.ttd_ms {
            cand_ttds.push(ct as i64);
        }
        if let (Some(bt), Some(ct)) = (bb.ttd_ms, cb.ttd_ms) {
            delta_ttds.push((ct as i64) - (bt as i64));
        }

        if let Some(bl) = bb.lead_ms {
            base_leads.push(bl);
        }
        if let Some(cl) = cb.lead_ms {
            cand_leads.push(cl);
        }
        if let (Some(bl), Some(cl)) = (bb.lead_ms, cb.lead_ms) {
            delta_leads.push(cl - bl);
        }
    }

    Aggregate {
        stage,
        class,
        both,
        base_only,
        candidate_only,
        neither,
        base_ttd: summarize_dist(&base_ttds),
        candidate_ttd: summarize_dist(&cand_ttds),
        delta_ttd: summarize_dist(&delta_ttds),
        base_lead: summarize_dist(&base_leads),
        candidate_lead: summarize_dist(&cand_leads),
        delta_lead: summarize_dist(&delta_leads),
    }
}

/// Formats percentage-point difference rounded half-away-from-zero to 1 decimal place, trimming `.0`.
#[must_use]
pub fn format_pt_delta(base: Ratio, candidate: Ratio) -> String {
    if base[1] == 0 || candidate[1] == 0 {
        return "対象なし".to_string();
    }
    // Tenths of a percentage point: (c_num / c_den - b_num / b_den) * 1000
    let num = i128::from(candidate[0]) * i128::from(base[1])
        - i128::from(base[0]) * i128::from(candidate[1]);
    let den = i128::from(base[1]) * i128::from(candidate[1]);
    let scaled = num * 1000;
    let neg = scaled < 0;
    let abs_scaled = scaled.unsigned_abs();
    let abs_den = den.unsigned_abs();
    // Half away from zero: (abs_scaled + abs_den / 2) / abs_den
    let tenths = (abs_scaled + abs_den / 2) / abs_den;
    let whole = tenths / 10;
    let frac = tenths % 10;
    let sign = if tenths == 0 {
        ""
    } else if neg {
        "−"
    } else {
        "+"
    };
    if frac == 0 {
        format!("{sign}{whole} pt")
    } else {
        format!("{sign}{whole}.{frac} pt")
    }
}

/// Renders a single-seed pair comparison into Japanese Markdown matching §11.1.
pub fn render_pair_md(
    base: &VerifiedRun,
    candidate: &VerifiedRun,
    pair: &PairV1,
) -> Result<String, SchemaError> {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# veil-pace · {} → {}",
        pair.base.as_str(),
        pair.candidate.as_str()
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "seed {} · 仮想時計 · 観測 {} ms · 配送 {} ms · 背景 {}",
        pair.seed,
        format_int_commas(base.report.horizon_ms as i64),
        format_int_commas(i64::from(base.report.delivery_ms)),
        base.report.noise.as_str()
    );
    let _ = writeln!(
        out,
        "前景 {}件の順序・結果と背景 {}件の時刻が一致。",
        base.report.fg, base.report.bg
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| 段階 | {} の TTD | {} の TTD | {} の余裕 | {} の余裕 |",
        pair.base.as_str(),
        pair.candidate.as_str(),
        pair.base.as_str(),
        pair.candidate.as_str()
    );
    let _ = writeln!(out, "|---|---:|---:|---:|---:|");

    for (bs, cs) in base
        .report
        .all
        .stages
        .iter()
        .zip(candidate.report.all.stages.iter())
    {
        let b_ttd = match bs.ttd_ms {
            Some(v) => format!("{} ms", format_int_commas(v as i64)),
            None => "未検知".to_string(),
        };
        let c_ttd = match cs.ttd_ms {
            Some(v) => format!("{} ms", format_int_commas(v as i64)),
            None => "未検知".to_string(),
        };
        let b_lead = match (bs.next_ms, bs.lead_ms) {
            (None, _) => "次なし".to_string(),
            (Some(_), Some(l)) => format_signed_ms(l),
            (Some(_), None) => "未検知".to_string(),
        };
        let c_lead = match (cs.next_ms, cs.lead_ms) {
            (None, _) => "次なし".to_string(),
            (Some(_), Some(l)) => format_signed_ms(l),
            (Some(_), None) => "未検知".to_string(),
        };
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            bs.stage.as_str(),
            b_ttd,
            c_ttd,
            b_lead,
            c_lead
        );
    }

    let _ = writeln!(out);
    let cov_delta = format_pt_delta(pair.coverage[0], pair.coverage[1]);
    let _ = writeln!(
        out,
        "検知は {}/{} → {}/{}（{}）。次段階より先に届いたのは {}/{} → {}/{}。",
        pair.coverage[0][0],
        pair.coverage[0][1],
        pair.coverage[1][0],
        pair.coverage[1][1],
        cov_delta,
        pair.early[0][0],
        pair.early[0][1],
        pair.early[1][0],
        pair.early[1][1]
    );
    let _ = writeln!(
        out,
        "接触ルールは {}/{} → {}/{}、時間ルールは {}/{} → {}/{}。",
        base.report.content.coverage[0],
        base.report.content.coverage[1],
        candidate.report.content.coverage[0],
        candidate.report.content.coverage[1],
        base.report.pace.coverage[0],
        base.report.pace.coverage[1],
        candidate.report.pace.coverage[0],
        candidate.report.pace.coverage[1]
    );
    if base.report.bg == 0 {
        let _ = writeln!(
            out,
            "背景だけの誤報は {}件 → {}件（対象なし）、混在は {}件 → {}件。",
            pair.false_alerts[0],
            pair.false_alerts[1],
            base.report.all.mixed,
            candidate.report.all.mixed
        );
    } else {
        let _ = writeln!(
            out,
            "背景だけの誤報は {}件（証拠 {}/{}）→ {}件（証拠 {}/{}）、混在は {}件 → {}件。",
            pair.false_alerts[0],
            base.report.all.affected_bg[0],
            base.report.all.affected_bg[1],
            pair.false_alerts[1],
            candidate.report.all.affected_bg[0],
            candidate.report.all.affected_bg[1],
            base.report.all.mixed,
            candidate.report.all.mixed
        );
    }

    if !pair.witnesses.is_empty() {
        let _ = writeln!(out);
        for w in &pair.witnesses {
            let idx_desc =
                if let (Some(&first), Some(&last)) = (w.indices.first(), w.indices.last()) {
                    if w.indices.len() == 1 {
                        format!("#{first}")
                    } else {
                        format!("#{first}〜#{last}")
                    }
                } else {
                    String::new()
                };
            let _ = writeln!(
                out,
                "{} の {}（{}）が参照した前景 {} の幅は {} ms → {} ms（窓 {} ms）。",
                w.target.as_str(),
                w.rule.as_str(),
                match w.fired_in {
                    FiredSide::Base => pair.base.as_str(),
                    FiredSide::Candidate => pair.candidate.as_str(),
                },
                idx_desc,
                format_int_commas(w.base_span_ms as i64),
                format_int_commas(w.candidate_span_ms as i64),
                format_int_commas(i64::from(w.window_ms))
            );
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "この設定での単回の合成観測。実環境の検知率や対応成功を示さない。"
    );
    Ok(out)
}

/// Renders a multi-seed `Comparison` into Japanese Markdown.
pub fn render_comparison_md(
    runs: &[(&VerifiedRun, &VerifiedRun)],
    comparison: &Comparison,
) -> Result<String, SchemaError> {
    if comparison.pairs.len() == 1 && runs.len() == 1 {
        return render_pair_md(runs[0].0, runs[0].1, &comparison.pairs[0]);
    }
    let mut out = String::new();
    let first = &comparison.pairs[0];
    let _ = writeln!(
        out,
        "# veil-pace · {} → {}（{}ペア）",
        first.base.as_str(),
        first.candidate.as_str(),
        comparison.pairs.len()
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## 集計（全ルール）");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| 段階 | both | base_only | candidate_only | neither | delta_ttd (n/p50/p90) | delta_lead (n/p50/p90) |"
    );
    let _ = writeln!(out, "|---|---:|---:|---:|---:|---|---|");
    for agg in comparison
        .aggregate
        .iter()
        .filter(|a| a.class == AggregateClass::All)
    {
        let fmt_dist = |d: &Dist| -> String {
            if d.n == 0 {
                "0 / null / null".to_string()
            } else if d.n == 1 {
                format!("1 / {} / null", d.single_ms.unwrap_or(0))
            } else {
                format!(
                    "{} / {} / {}",
                    d.n,
                    d.p50_ms.unwrap_or(0),
                    d.p90_ms.unwrap_or(0)
                )
            }
        };
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} |",
            agg.stage.as_str(),
            agg.both,
            agg.base_only,
            agg.candidate_only,
            agg.neither,
            fmt_dist(&agg.delta_ttd),
            fmt_dist(&agg.delta_lead)
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "この設定での合成観測の反復比較。実環境の検知率や対応成功を示さない。"
    );
    Ok(out)
}
