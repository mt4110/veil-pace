//! Offline comparison of notification and response deadlines.
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::catalog::{ActionResult, Kind, Target};
use crate::clock::{DAY_MS, NIGHT_START_OFFSET_MS, Stream, TruthV1, build_run_plan};
use crate::rules::{AlertV1, RuleId, SensorEngine};
use crate::schema::{
    MAX_DELIVERY_MS, MAX_WINDOW_MS, NormalizedInput, Profile, SchemaError, SensorsV1,
    canonical_json_line, check_strict_toml_subset, sha256_hex, validate_lab, validate_scenario,
};

use super::{
    Study, StudyCase,
    timing::{self, Check, Origin, Timing, TimingRule},
};

mod controls;
#[cfg(test)]
pub(super) mod tests;
pub use controls::ControlsReport;

const MAX_RUNS: u32 = 300;
const MAX_SAMPLES: usize = 256;

/// First notification source in the response comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceRule {
    /// Existing decoy observation.
    Touch,
    /// Three authentication failures.
    Count3,
    /// Two authentication failures.
    Gap2,
    /// Timer from the first failure.
    Fixed,
    /// Timer from the last failure.
    Quiet,
}

impl SourceRule {
    const ALL: [Self; 5] = [
        Self::Touch,
        Self::Count3,
        Self::Gap2,
        Self::Fixed,
        Self::Quiet,
    ];
    const fn label(self) -> &'static str {
        match self {
            Self::Touch => "touch",
            Self::Count3 => "count3",
            Self::Gap2 => "gap2",
            Self::Fixed => "fixed",
            Self::Quiet => "quiet",
        }
    }
}

/// Operation whose first request sets the deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// First synthetic account creation.
    Created,
    /// First synthetic job start.
    JobStart,
}

impl Operation {
    const ALL: [Self; 2] = [Self::Created, Self::JobStart];
    const fn resource(self) -> (Kind, Target) {
        match self {
            Self::Created => (Kind::Created, Target::Auth),
            Self::JobStart => (Kind::JobStart, Target::Render),
        }
    }
}

/// Paired latency observations, with explicit missing outcomes.
#[derive(Debug, Serialize)]
pub struct LatencySamples {
    schema_version: u16,
    pairs_ms: Vec<[u32; 2]>,
    unconfirmed_delivery_ms: Vec<u32>,
    undelivered: usize,
}

impl LatencySamples {
    /// Parses a bounded, closed, numeric-only TOML file.
    pub fn parse(bytes: &[u8]) -> Result<Self, SchemaError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawSamples {
            schema_version: u16,
            pairs_ms: Vec<Vec<u32>>,
            unconfirmed_delivery_ms: Vec<u32>,
            undelivered: usize,
        }
        let raw = check_strict_toml_subset(bytes, 4)?;
        let raw: RawSamples = toml::from_str(raw)
            .map_err(|_| SchemaError::new("budget_invalid_latency_schema", None, None))?;
        let pairs_ms = raw
            .pairs_ms
            .into_iter()
            .map(|pair| {
                <[u32; 2]>::try_from(pair)
                    .map_err(|_| SchemaError::new("budget_invalid_latency_pair", None, None))
            })
            .collect::<Result<_, _>>()?;
        let samples = Self {
            schema_version: raw.schema_version,
            pairs_ms,
            unconfirmed_delivery_ms: raw.unconfirmed_delivery_ms,
            undelivered: raw.undelivered,
        };
        if samples.schema_version != 1
            || samples.undelivered > MAX_SAMPLES
            || !(1..=MAX_SAMPLES).contains(&samples.len())
            || samples
                .pairs_ms
                .iter()
                .flatten()
                .chain(&samples.unconfirmed_delivery_ms)
                .any(|n| *n > MAX_DELIVERY_MS)
        {
            return Err(SchemaError::new("budget_invalid_latency_range", None, None));
        }
        Ok(samples)
    }

    fn len(&self) -> usize {
        self.pairs_ms.len() + self.unconfirmed_delivery_ms.len() + self.undelivered
    }

    fn sample(&self, index: usize) -> (Option<u32>, Option<u32>) {
        if let Some(&[d, r]) = self.pairs_ms.get(index) {
            (Some(d), Some(r))
        } else {
            (
                self.unconfirmed_delivery_ms
                    .get(index - self.pairs_ms.len())
                    .copied(),
                None,
            )
        }
    }
}

/// Delay settings used in each synthetic trial.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Delays {
    /// One pair of fixed delays.
    Fixed {
        /// Decision-to-arrival delay.
        delivery_ms: u32,
        /// Arrival-to-effect delay.
        response_ms: u32,
    },
    /// Apply every sample to every plan.
    Samples(LatencySamples),
}

impl Delays {
    fn parts(&self) -> (Option<u32>, Option<u32>) {
        match self {
            Self::Fixed {
                delivery_ms,
                response_ms,
            } => (Some(*delivery_ms), Some(*response_ms)),
            Self::Samples(_) => (None, None),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Fixed { .. } => 1,
            Self::Samples(samples) => samples.len(),
        }
    }

    fn sample(&self, index: usize) -> (Option<u32>, Option<u32>) {
        match self {
            Self::Fixed { .. } => self.parts(),
            Self::Samples(samples) => samples.sample(index),
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Fixed { .. } => "fixed_assumptions",
            Self::Samples(s) if s.undelivered == 0 && s.unconfirmed_delivery_ms.is_empty() => {
                "confirmed_samples_only"
            }
            Self::Samples(_) => "samples_with_explicit_missing_outcomes",
        }
    }
}

/// Bounded dry-run settings.
#[derive(Debug, Serialize)]
pub struct Options {
    /// Synthetic pace profile.
    pub profile: Profile,
    /// First seed.
    pub seed: u32,
    /// Number of consecutive seeds.
    pub runs: u32,
    /// Authentication window in milliseconds.
    pub window_ms: u32,
    /// Delay model.
    pub delays: Delays,
    /// Minimum percentage of strictly early responses.
    pub goal_pct: u32,
    /// Deadline used when a goal is required.
    pub deadline: Operation,
    /// Optional single source whose goal must be met.
    pub require: Option<SourceRule>,
}

/// Diagnostic category for the command boundary.
#[derive(Debug)]
pub struct BudgetError {
    /// Fixed diagnostic identifier.
    pub reason: &'static str,
    /// CLI exit code.
    pub code: i32,
}

impl BudgetError {
    const fn input(reason: &'static str) -> Self {
        Self { reason, code: 2 }
    }
    const fn analysis(reason: &'static str) -> Self {
        Self { reason, code: 6 }
    }
}

#[derive(Clone)]
struct Trigger {
    decision_ms: u64,
    evidence: Vec<u32>,
    origin: Origin,
}

#[derive(Clone)]
enum First {
    Trigger(Trigger),
    Missing(&'static str),
    Disabled,
}

fn auth_first(t: &Timing) -> First {
    t.first_decision().map_or_else(
        || First::Missing(t.no_trigger()),
        |(decision_ms, evidence, origin)| {
            First::Trigger(Trigger {
                decision_ms,
                evidence: evidence.to_vec(),
                origin,
            })
        },
    )
}

fn touch_first(truth: &[TruthV1], alerts: &[AlertV1], sensors: SensorsV1) -> Check<First> {
    if !sensors.touch.enabled {
        return Ok(First::Disabled);
    }
    let Some(alert) = alerts.iter().find(|a| a.rule == RuleId::Touch) else {
        return Ok(First::Missing("source_absent"));
    };
    let [eid] = *alert.evidence.as_slice() else {
        return Err("budget_invalid_touch");
    };
    let row = truth
        .get(eid.saturating_sub(1) as usize)
        .filter(|t| t.eid == eid)
        .ok_or("budget_invalid_touch")?;
    let decision_ms = alert
        .t_ms
        .checked_sub(u64::from(sensors.delivery_ms))
        .ok_or("budget_invalid_touch")?;
    if row.t_ms != decision_ms {
        return Err("budget_invalid_touch");
    }
    Ok(First::Trigger(Trigger {
        decision_ms,
        evidence: alert.evidence.clone(),
        origin: if row.stream == Stream::Fg {
            Origin::Signal
        } else {
            Origin::Background
        },
    }))
}

#[derive(Clone, Copy)]
struct Deadline {
    requested_ms: u64,
    spans_night: bool,
}

fn deadlines(truth: &[TruthV1], profile: Profile) -> [Option<Deadline>; 2] {
    Operation::ALL.map(|operation| {
        let i = truth.iter().position(|t| {
            (t.kind, t.target) == operation.resource() && t.result == ActionResult::Ok
        })?;
        let t = truth[i].t_ms;
        let prior = truth[..i].iter().rfind(|row| row.stream == Stream::Fg);
        let spans_night = profile == Profile::Human
            && prior.is_some_and(|row| {
                let start = row.t_ms / DAY_MS * DAY_MS + NIGHT_START_OFFSET_MS;
                let next = if start <= row.t_ms {
                    start + DAY_MS
                } else {
                    start
                };
                next <= t
            });
        Some(Deadline {
            requested_ms: t,
            spans_night,
        })
    })
}

struct PlanDates {
    seed: u32,
    deadlines: [Option<Deadline>; 2],
    triggers: [First; 5],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    NoTrigger,
    Undelivered,
    Unconfirmed,
    Early,
    Tie,
    Late,
}

fn classify(slack: i64) -> Outcome {
    match slack.cmp(&0) {
        std::cmp::Ordering::Greater => Outcome::Early,
        std::cmp::Ordering::Equal => Outcome::Tie,
        std::cmp::Ordering::Less => Outcome::Late,
    }
}

#[derive(Default, Serialize)]
struct Counts {
    early: usize,
    tie: usize,
    late: usize,
    no_trigger: usize,
    undelivered: usize,
    unconfirmed: usize,
}

impl Counts {
    fn add(&mut self, outcome: Outcome) {
        *match outcome {
            Outcome::Early => &mut self.early,
            Outcome::Tie => &mut self.tie,
            Outcome::Late => &mut self.late,
            Outcome::NoTrigger => &mut self.no_trigger,
            Outcome::Undelivered => &mut self.undelivered,
            Outcome::Unconfirmed => &mut self.unconfirmed,
        } += 1;
    }

    fn total(&self) -> usize {
        self.early + self.tie + self.late + self.no_trigger + self.undelivered + self.unconfirmed
    }
}

#[derive(Default, Serialize)]
struct Missing {
    source_absent: usize,
    no_match: usize,
    pending: usize,
}

#[derive(Default, Serialize)]
struct Origins {
    signal: usize,
    background: usize,
    mixed: usize,
}

#[derive(Serialize)]
struct Detail {
    decision_ms: Option<u64>,
    evidence: Vec<u32>,
    origin: Option<Origin>,
    requested_ms: Option<u64>,
    arrival_ms: Option<u64>,
    effective_ms: Option<u64>,
    notification_slack_ms: Option<i64>,
    effect_slack_ms: Option<i64>,
}

fn measure(
    trigger: Option<&Trigger>,
    requested_ms: Option<u64>,
    d: Option<u32>,
    r: Option<u32>,
) -> Check<Detail> {
    let decision_ms = trigger.map(|t| t.decision_ms);
    let arrival_ms = decision_ms
        .zip(d)
        .map(|(c, d)| timing::add(c, u64::from(d)))
        .transpose()?;
    let effective_ms = arrival_ms
        .zip(r)
        .map(|(a, r)| timing::add(a, u64::from(r)))
        .transpose()?;
    let slack = |time| {
        requested_ms
            .zip(time)
            .map(|(t, u)| timing::difference(t, u))
            .transpose()
    };
    Ok(Detail {
        decision_ms,
        requested_ms,
        arrival_ms,
        effective_ms,
        evidence: Vec::new(),
        origin: None,
        notification_slack_ms: slack(arrival_ms)?,
        effect_slack_ms: slack(effective_ms)?,
    })
}

impl Detail {
    fn outcome(&self, effect: bool) -> Outcome {
        if self.decision_ms.is_none() {
            Outcome::NoTrigger
        } else if self.arrival_ms.is_none() {
            Outcome::Undelivered
        } else if effect {
            self.effect_slack_ms.map_or(Outcome::Unconfirmed, classify)
        } else {
            self.notification_slack_ms
                .map_or(Outcome::Unconfirmed, classify)
        }
    }
}

#[derive(Serialize)]
struct Goal {
    pct: u32,
    required: usize,
    achieved: Option<bool>,
    early_share: Option<f64>,
}

#[derive(Serialize)]
struct FailedTrial {
    seed: u32,
    sample_index: usize,
    outcome: Outcome,
}

#[derive(Serialize)]
struct Row {
    rule: SourceRule,
    operation: Operation,
    window_ms: Option<u32>,
    delivery_ms: Option<u32>,
    response_ms: Option<u32>,
    plans: usize,
    samples_per_plan: usize,
    absent_plans: usize,
    preceding_gap_spans_night_plans: usize,
    trials: usize,
    notification: Counts,
    effect: Counts,
    missing_trigger: Missing,
    trigger_origins: Origins,
    goal: Goal,
    max_response_ms: Option<u64>,
    max_configurable_response_ms: Option<u64>,
    budget_state: &'static str,
    detail: Option<Detail>,
    first_failed_trial: Option<FailedTrial>,
}

fn summarize(
    dates: &[PlanDates],
    src: usize,
    op: usize,
    width: u32,
    delays: &Delays,
    pct: u32,
) -> Check<Row> {
    let (delivery_ms, response_ms) = delays.parts();
    let samples_per_plan = delays.len();
    let single_fixed = dates.len() == 1 && delivery_ms.is_some();
    let mut row = Row {
        rule: SourceRule::ALL[src],
        operation: Operation::ALL[op],
        window_ms: (src != 0).then_some(width),
        delivery_ms,
        response_ms,
        plans: dates.len(),
        samples_per_plan,
        absent_plans: 0,
        preceding_gap_spans_night_plans: 0,
        trials: 0,
        notification: Counts::default(),
        effect: Counts::default(),
        missing_trigger: Missing::default(),
        trigger_origins: Origins::default(),
        goal: Goal {
            pct,
            required: 0,
            achieved: None,
            early_share: None,
        },
        max_response_ms: None,
        max_configurable_response_ms: None,
        budget_state: "not_applicable",
        detail: None,
        first_failed_trial: None,
    };
    let mut bounds = Vec::new();
    let mut enabled = false;
    for date in dates {
        let deadline = date.deadlines[op];
        if deadline.is_none() {
            row.absent_plans += 1;
        }
        let trigger = match &date.triggers[src] {
            First::Disabled => continue,
            First::Missing(_) => None,
            First::Trigger(t) => Some(t),
        };
        enabled = true;
        if single_fixed {
            let mut detail = measure(
                trigger,
                deadline.map(|t| t.requested_ms),
                delivery_ms,
                response_ms,
            )?;
            if let Some(trigger) = trigger {
                detail.evidence.clone_from(&trigger.evidence);
                detail.origin = Some(trigger.origin);
            }
            row.detail = Some(detail);
        }
        let Some(deadline) = deadline else { continue };
        row.preceding_gap_spans_night_plans += usize::from(deadline.spans_night);
        if let Some(t) = trigger {
            *match t.origin {
                Origin::Signal => &mut row.trigger_origins.signal,
                Origin::Background => &mut row.trigger_origins.background,
                Origin::Mixed => &mut row.trigger_origins.mixed,
            } += 1;
        } else if let First::Missing(reason) = date.triggers[src] {
            *match reason {
                "source_absent" => &mut row.missing_trigger.source_absent,
                "no_match" => &mut row.missing_trigger.no_match,
                "pending" => &mut row.missing_trigger.pending,
                _ => return Err("budget_unknown_trigger_state"),
            } += samples_per_plan;
        }
        for index in 0..samples_per_plan {
            let (d, r) = delays.sample(index);
            let trial = measure(trigger, Some(deadline.requested_ms), d, r)?;
            let outcome = trial.outcome(true);
            row.notification.add(trial.outcome(false));
            row.effect.add(outcome);
            if delivery_ms.is_some()
                && let Some(slack) = trial.notification_slack_ms
                && slack > 0
            {
                bounds.push((slack - 1) as u64);
            }
            if outcome != Outcome::Early && row.first_failed_trial.is_none() {
                row.first_failed_trial = Some(FailedTrial {
                    seed: date.seed,
                    sample_index: index,
                    outcome,
                });
            }
        }
    }
    if !enabled {
        row.budget_state = "disabled";
        return Ok(row);
    }
    let n = (row.plans - row.absent_plans) * samples_per_plan;
    row.trials = n;
    if row.notification.total() != n
        || row.effect.total() != n
        || row.effect.early > row.notification.early
    {
        return Err("budget_inconsistent_counts");
    }
    if n == 0 {
        return Ok(row);
    }
    row.goal.required = (pct as usize * n).div_ceil(100);
    row.goal.achieved = Some(row.effect.early >= row.goal.required);
    row.goal.early_share = Some(row.effect.early as f64 / n as f64);
    row.budget_state = if delivery_ms.is_none() {
        "not_fixed"
    } else if bounds.len() < row.goal.required {
        "unreachable"
    } else {
        let (_, &mut max, _) =
            bounds.select_nth_unstable_by(row.goal.required - 1, |a, b| b.cmp(a));
        row.max_response_ms = Some(max);
        row.max_configurable_response_ms = Some(max.min(u64::from(MAX_DELIVERY_MS)));
        "reachable"
    };
    Ok(row)
}

#[derive(Serialize)]
struct Source {
    analyzer_version: String,
    profile: Profile,
    seed: u32,
    runs: u32,
    input_sha256: String,
    plan_sha256: Vec<String>,
    parameters_sha256: String,
    manifest_sha256: Option<String>,
    case_sha256: Option<String>,
    horizon_ms: u64,
    unit: &'static str,
    delay_model: &'static str,
    assumptions: &'static [&'static str],
}

/// Shared report for dry-run and verified replay analysis.
#[derive(Serialize)]
pub struct Report {
    budget_version: u16,
    semantics: &'static str,
    source: Source,
    rows: Vec<Row>,
}

fn assess_error(e: SchemaError) -> BudgetError {
    BudgetError::input(e.reason)
}

/// Evaluates a consecutive range of synthetic plans without starting a replay.
pub fn simulate(
    scenario: crate::schema::ScenarioV1,
    lab: crate::schema::LabV1,
    opts: &Options,
) -> Result<Report, BudgetError> {
    let Some(last) = opts.seed.checked_add(opts.runs.saturating_sub(1)) else {
        return Err(BudgetError::input("budget_seed_overflow"));
    };
    let (d, r) = opts.delays.parts();
    if !(1..=MAX_RUNS).contains(&opts.runs)
        || !(1..=MAX_WINDOW_MS).contains(&opts.window_ms)
        || !(1..=100).contains(&opts.goal_pct)
        || [d, r].into_iter().flatten().any(|x| x > MAX_DELIVERY_MS)
    {
        return Err(BudgetError::input("budget_option_out_of_range"));
    }
    validate_scenario(&scenario).map_err(assess_error)?;
    validate_lab(&lab).map_err(assess_error)?;
    // Compute rule decisions with zero delivery. The delay model is applied to those decisions once.
    let sensors = SensorsV1 {
        delivery_ms: 0,
        ..SensorsV1::default()
    };
    let input = NormalizedInput {
        lab,
        scenario,
        sensors: SensorsV1 {
            delivery_ms: d.unwrap_or(0),
            ..sensors
        },
    };
    let mut dates = Vec::new();
    let mut hashes = Vec::new();
    for seed in opts.seed..=last {
        let plan =
            build_run_plan(&input.scenario, &lab, opts.profile, seed).map_err(assess_error)?;
        hashes.push(plan.plan_sha256);
        let rows: Vec<_> = plan
            .truth
            .iter()
            .map(|r| timing::observation(r, r.eid))
            .collect();
        let mut engine =
            SensorEngine::new(&sensors).map_err(|e| BudgetError::analysis(e.reason))?;
        for obs in &rows {
            engine
                .on_observation(obs)
                .map_err(|e| BudgetError::analysis(e.reason))?;
        }
        let alerts = engine
            .pop_due_alerts(lab.horizon_ms)
            .map_err(|e| BudgetError::analysis(e.reason))?;
        let receipts = engine
            .finish()
            .map_err(|e| BudgetError::analysis(e.reason))?;
        crate::matching::check_planned_detections(&plan.truth, &sensors, &alerts, &receipts)
            .map_err(|e| BudgetError::analysis(e.reason))?;
        let mut triggers = std::array::from_fn(|_| First::Missing("source_absent"));
        triggers[0] = touch_first(&plan.truth, &alerts, sensors).map_err(BudgetError::analysis)?;
        for (slot, rule) in triggers[1..].iter_mut().zip(TimingRule::ALL) {
            let result =
                timing::analyze(&plan.truth, &rows, rule, opts.window_ms, 0, lab.horizon_ms)
                    .map_err(BudgetError::analysis)?;
            *slot = auth_first(&result);
        }
        dates.push(PlanDates {
            seed,
            deadlines: deadlines(&plan.truth, opts.profile),
            triggers,
        });
    }
    let mut rows = Vec::new();
    for src in 0..SourceRule::ALL.len() {
        for op in 0..Operation::ALL.len() {
            let row = summarize(&dates, src, op, opts.window_ms, &opts.delays, opts.goal_pct)
                .map_err(BudgetError::analysis)?;
            if opts.require == Some(row.rule) && opts.deadline == row.operation {
                match row.goal.achieved {
                    Some(true) => {}
                    Some(false) => return Err(BudgetError::analysis("budget_goal_not_met")),
                    None => return Err(BudgetError::analysis("budget_goal_not_applicable")),
                }
            }
            rows.push(row);
        }
    }
    Ok(Report {
        budget_version: 1,
        semantics: "synthetic_plan_budget",
        source: Source {
            analyzer_version: env!("CARGO_PKG_VERSION").into(),
            profile: opts.profile,
            seed: opts.seed,
            runs: opts.runs,
            input_sha256: input.input_sha256().map_err(assess_error)?,
            plan_sha256: hashes,
            parameters_sha256: sha256_hex(
                canonical_json_line(opts).map_err(assess_error)?.as_bytes(),
            ),
            manifest_sha256: None,
            case_sha256: None,
            horizon_ms: lab.horizon_ms,
            unit: "virtual_ms",
            delay_model: opts.delays.label(),
            assumptions: &ASSUMPTIONS,
        },
        rows,
    })
}

const ASSUMPTIONS: [&str; 5] = [
    "first notification per source, each deadline evaluated independently",
    "authorization check at operation start, request wins ties",
    "distinct events at the same timestamp count separately",
    "office background has no normal auth failures",
    "each latency sample is applied to each plan, with no later retries",
];

/// Performs all existing study validations before calculating operation budgets.
pub fn verified_report(
    run: &crate::compare::VerifiedRun,
    case: &StudyCase,
    manifest_sha256: &str,
    analyzer_version: &str,
) -> Check<Report> {
    let study = Study::analyze(run, case, manifest_sha256, analyzer_version)?;
    let touch = touch_first(&run.truth, &run.alerts, run.manifest.sensors)?;
    let deadlines = deadlines(&run.truth, study.source.profile);
    let mut rows = Vec::new();
    for src in 0..SourceRule::ALL.len() {
        let widths: &[u32] = if src == 0 { &[0] } else { &case.windows_ms };
        for &width in widths {
            let trigger = if src == 0 {
                touch.clone()
            } else {
                let t = study
                    .timing
                    .iter()
                    .find(|t| t.rule == TimingRule::ALL[src - 1] && t.window_ms == width)
                    .ok_or("budget_missing_window")?;
                auth_first(t)
            };
            let mut triggers = std::array::from_fn(|_| First::Disabled);
            triggers[src] = trigger;
            let plan = PlanDates {
                seed: study.source.seed,
                deadlines,
                triggers,
            };
            for &response_ms in &case.response_ms {
                let delays = Delays::Fixed {
                    delivery_ms: study.source.delivery_ms,
                    response_ms,
                };
                for op in 0..Operation::ALL.len() {
                    rows.push(summarize(
                        std::slice::from_ref(&plan),
                        src,
                        op,
                        width,
                        &delays,
                        95,
                    )?);
                }
            }
        }
    }
    Ok(Report {
        budget_version: 1,
        semantics: "verified_trace_budget",
        source: Source {
            analyzer_version: study.source.analyzer_version.into(),
            profile: study.source.profile,
            seed: study.source.seed,
            runs: 1,
            input_sha256: study.source.input_sha256.into(),
            plan_sha256: vec![study.source.plan_sha256.into()],
            parameters_sha256: study.source.case_sha256.clone(),
            manifest_sha256: Some(study.source.manifest_sha256.into()),
            case_sha256: Some(study.source.case_sha256.clone()),
            horizon_ms: study.source.horizon_ms,
            unit: "virtual_ms",
            delay_model: "fixed_assumptions",
            assumptions: &ASSUMPTIONS,
        },
        rows,
    })
}

impl Report {
    /// Renders the deadlines and outcomes for interactive use.
    #[must_use]
    pub fn render_text(&self) -> String {
        let source = &self.source;
        let origin = if self.semantics == "verified_trace_budget" {
            "Verified trace budget"
        } else {
            "Dry run · synthetic plan"
        };
        let mut out = format!(
            "{origin} · virtual ms · no enforcement\n{} · seed {} · {} plan(s) · {}\n\n",
            source.profile.as_str(),
            source.seed,
            source.runs,
            source.delay_model
        );
        if let Some(row) = self.rows.iter().find(|r| r.window_ms.is_some()) {
            let _ = writeln!(
                out,
                "Window {} ms · delivery {} ms · response {} ms",
                fmt_opt(row.window_ms),
                fmt_opt(row.delivery_ms),
                fmt_opt(row.response_ms)
            );
        }
        for row in &self.rows {
            let _ = write!(
                out,
                "{:<6} {:<9} W={} D={} R={}  ",
                row.rule.label(),
                row.operation.resource().0.as_str(),
                fmt_opt(row.window_ms),
                fmt_opt(row.delivery_ms),
                fmt_opt(row.response_ms)
            );
            if row.trials == 0 {
                let _ = writeln!(out, "{} (0/0)", row.budget_state);
                continue;
            }
            if let Some(detail) = &row.detail {
                let _ = writeln!(
                    out,
                    "request {} · notified {} · effect {} · effect slack {} · max R {} ({}) · {:?}",
                    fmt_opt(detail.requested_ms),
                    fmt_opt(detail.arrival_ms),
                    fmt_opt(detail.effective_ms),
                    detail
                        .effect_slack_ms
                        .map_or_else(|| "—".into(), |s| format!("{s:+}")),
                    fmt_opt(row.max_response_ms),
                    row.budget_state,
                    detail.outcome(true)
                );
            } else {
                let _ = writeln!(
                    out,
                    "notify early {}/{} · effect early {}/{} · tie {} · late {} · no trigger {} · undelivered {} · unconfirmed {} · max R {} ({}) · goal {}% {} · night gaps {}",
                    row.notification.early,
                    row.trials,
                    row.effect.early,
                    row.trials,
                    row.effect.tie,
                    row.effect.late,
                    row.effect.no_trigger,
                    row.effect.undelivered,
                    row.effect.unconfirmed,
                    fmt_opt(row.max_response_ms),
                    row.budget_state,
                    row.goal.pct,
                    if row.goal.achieved == Some(true) {
                        "met"
                    } else {
                        "unmet"
                    },
                    row.preceding_gap_spans_night_plans
                );
            }
        }
        if source.delay_model == "confirmed_samples_only" {
            out.push_str("\nConditional on confirmed samples. Check the original denominator.\n");
        }
        if source.delay_model != "fixed_assumptions" {
            out.push_str("\nEffect timing uses confirmation. Late confirmation does not establish late application.\n");
        }
        out.push_str("\nTies do not win. gap2 counts distinct events at the same timestamp.\nOffice has no normal auth failures. Try veil-pace dry-run --controls.\n");
        out
    }
}

fn fmt_opt(value: Option<impl std::fmt::Display>) -> String {
    value.map_or_else(|| "—".into(), |v| v.to_string())
}
