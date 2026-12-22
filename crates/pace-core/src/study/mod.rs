//! Read-only analysis of a previously verified synthetic run.

pub mod budget;
mod policy;
#[cfg(test)]
mod tests;
mod timing;

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::catalog::{Action, ActionResult, Kind, Stage, Target};
use crate::clock::{Stream, TruthV1};
use crate::compare::VerifiedRun;
use crate::evidence::BuildInfoV1;
use crate::rules::{Observation, RuleId, SensorEngine};
use crate::schema::{
    MAX_DELIVERY_MS, MAX_HORIZON_MS, MAX_WINDOW_MS, Profile, SchemaError, canonical_json_line,
    check_strict_toml_subset, sha256_hex,
};

use timing::{Check, observation};

pub use timing::{Outcome, TimingRule};

/// Admin-selected comparison parameters and evidence identifiers.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StudyCase {
    schema_version: u16,
    profile: Profile,
    seed: u32,
    input_sha256: String,
    plan_sha256: String,
    expected_manifest_sha256: Option<String>,
    windows_ms: Vec<u32>,
    response_ms: Vec<u32>,
    build: BuildInfoV1,
    expect: Option<Expectation>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Expectation {
    rule: TimingRule,
    window_ms: u32,
    outcome: Outcome,
    ttd_ms: Option<u64>,
    background_alerts: u32,
}

fn is_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_list(values: &[u32], min: u32, max: u32) -> bool {
    (1..=8).contains(&values.len())
        && values.iter().all(|&v| (min..=max).contains(&v))
        && values.windows(2).all(|w| w[0] < w[1])
}

impl StudyCase {
    /// Parses and validates the closed TOML case schema.
    pub fn parse(bytes: &[u8]) -> Result<Self, SchemaError> {
        let fail = |reason| SchemaError::new(reason, None, None);
        let text = check_strict_toml_subset(bytes, 4)?;
        let case: Self = toml::from_str(text).map_err(|_| fail("study_case_schema_invalid"))?;
        if case.schema_version != 1 {
            return Err(fail("study_case_version_invalid"));
        }
        let hashes = [
            &case.input_sha256,
            &case.plan_sha256,
            &case.build.cli_sha256,
            &case.build.worker_sha256,
            &case.build.launcher_sha256,
            &case.build.lock_sha256,
        ];
        if !hashes.iter().all(|hash| is_hash(hash))
            || case
                .expected_manifest_sha256
                .as_deref()
                .is_some_and(|h| !is_hash(h))
            || !matches!(case.build.arch.as_str(), "x86_64" | "aarch64")
            || case.build.version.is_empty()
        {
            return Err(fail("study_case_build_or_hash_invalid"));
        }
        if !valid_list(&case.windows_ms, 1, MAX_WINDOW_MS)
            || !valid_list(&case.response_ms, 0, MAX_DELIVERY_MS)
        {
            return Err(fail("study_case_ranges_invalid"));
        }
        if let Some(expect) = &case.expect
            && (!case.windows_ms.contains(&expect.window_ms)
                || expect.ttd_ms.is_some() != expect.outcome.hit()
                || expect
                    .ttd_ms
                    .is_some_and(|t| t > MAX_HORIZON_MS + u64::from(MAX_DELIVERY_MS)))
        {
            return Err(fail("study_case_expect_invalid"));
        }
        Ok(case)
    }
}

#[derive(Serialize)]
struct Source<'a> {
    manifest_sha256: &'a str,
    case_sha256: String,
    input_sha256: &'a str,
    plan_sha256: &'a str,
    profile: Profile,
    seed: u32,
    horizon_ms: u64,
    delivery_ms: u32,
    declared_build_match: bool,
    manifest_pinned: bool,
    analyzer_version: &'a str,
}

#[derive(Serialize)]
struct Observed {
    kind: Kind,
    target: Target,
    stage: Stage,
    seen: bool,
    eid: Option<u32>,
    t_ms: Option<u64>,
}

#[derive(Serialize)]
struct MixedRun {
    background_alerts: u32,
    affected_bg: [u32; 2],
    mixed_alerts: u32,
}

#[derive(Serialize)]
struct BackgroundOnly {
    events: usize,
    alerts: usize,
    affected_bg: [usize; 2],
}

#[derive(Serialize)]
struct Connections {
    window_ms: u32,
    desk_alerts: usize,
    catalog_alerts: usize,
}

#[derive(Serialize)]
struct AuthControl {
    window_ms: u32,
    rule: TimingRule,
    background_only_alerts: usize,
}

#[derive(Serialize)]
struct Controls {
    mixed_run: MixedRun,
    background_only: BackgroundOnly,
    connections: Vec<Connections>,
    auth: Vec<AuthControl>,
}

#[derive(Serialize)]
struct Checks {
    independent_match: bool,
    expectations: &'static str,
    coverage: [u32; 2],
    applicable_stages: Vec<Stage>,
    observed_count: usize,
}

/// Deterministic result of a study. Serialize with the existing canonical encoder.
#[derive(Serialize)]
pub struct Study<'a> {
    study_version: u16,
    semantics: &'static str,
    source: Source<'a>,
    timing: Vec<timing::Timing>,
    controls: Controls,
    observed: Vec<Observed>,
    policy: Vec<policy::Policy>,
    checks: Checks,
}

fn controls(run: &VerifiedRun, case: &StudyCase) -> Check<(Controls, Vec<Observation>)> {
    let background_rows: Vec<_> = run
        .truth
        .iter()
        .filter(|r| r.stream == Stream::Bg)
        .collect();
    let background: Vec<_> = background_rows
        .iter()
        .zip(1_u32..)
        .map(|(r, eid)| observation(r, eid))
        .collect();
    let sensors = run.manifest.sensors;
    let mut engine = SensorEngine::new(&sensors).map_err(|e| e.reason)?;
    for row in &background {
        engine.on_observation(row).map_err(|e| e.reason)?;
    }
    let alerts = engine
        .pop_due_alerts(run.manifest.lab.horizon_ms + u64::from(sensors.delivery_ms))
        .map_err(|e| e.reason)?;
    engine.finish().map_err(|e| e.reason)?;
    let affected = alerts
        .iter()
        .flat_map(|a| &a.evidence)
        .map(|eid| background_rows[*eid as usize - 1].eid)
        .collect::<BTreeSet<_>>();
    let desk = connection_times(background_rows.into_iter(), Target::Desk);
    let catalog = connection_times(
        run.truth.iter().filter(|r| r.stream == Stream::Fg),
        Target::Catalog,
    );
    let cfg = sensors.connections;
    let mut expected = Vec::new();
    if cfg.enabled {
        expected = connection_reference(&desk, u64::from(cfg.window_ms), usize::from(cfg.count));
    }
    if alerts
        .iter()
        .any(|a| a.rule != RuleId::Connections || a.target != Target::Desk)
        || !alerts.iter().map(|a| (a.t_ms, &a.evidence)).eq(expected
            .iter()
            .map(|group| (group.0 + u64::from(sensors.delivery_ms), &group.1)))
    {
        return Err("study_background_mismatch");
    }
    let connections = case
        .windows_ms
        .iter()
        .map(|&window_ms| {
            let width = u64::from(window_ms);
            let desk_alerts = connection_count(&desk, width);
            let catalog_alerts = connection_count(&catalog, width);
            if desk_alerts != connection_reference(&desk, width, 3).len()
                || catalog_alerts != connection_reference(&catalog, width, 3).len()
            {
                return Err("study_connections_mismatch");
            }
            Ok(Connections {
                window_ms,
                desk_alerts,
                catalog_alerts,
            })
        })
        .collect::<Check<_>>()?;
    Ok((
        Controls {
            mixed_run: MixedRun {
                background_alerts: run.report.all.false_alerts,
                affected_bg: run.report.all.affected_bg,
                mixed_alerts: run.report.all.mixed,
            },
            background_only: BackgroundOnly {
                events: background.len(),
                alerts: alerts.len(),
                affected_bg: [affected.len(), background.len()],
            },
            connections,
            auth: Vec::new(),
        },
        background,
    ))
}

fn connection_times<'a>(
    rows: impl Iterator<Item = &'a TruthV1>,
    target: Target,
) -> Vec<(u64, u32)> {
    rows.zip(1_u32..)
        .filter(|(r, _)| (r.kind, r.target, r.result) == (Kind::Connect, target, ActionResult::Ok))
        .map(|(row, eid)| (row.t_ms, eid))
        .collect()
}

fn connection_reference(times: &[(u64, u32)], width: u64, count: usize) -> Vec<(u64, Vec<u32>)> {
    let mut start = 0;
    let mut result = Vec::new();
    while let Some(group) = times.get(start..start + count) {
        let end = group[count - 1].0;
        if end - group[0].0 <= width {
            result.push((end, group.iter().map(|(_, eid)| *eid).collect()));
            start += count;
        } else {
            start += 1;
        }
    }
    result
}

fn connection_count(times: &[(u64, u32)], width: u64) -> usize {
    let mut queue = std::collections::VecDeque::new();
    let mut count = 0;
    for &(time, _) in times {
        while queue.front().is_some_and(|old| time - old > width) {
            queue.pop_front();
        }
        queue.push_back(time);
        if queue.len() == 3 {
            count += 1;
            queue.clear();
        }
    }
    count
}

impl<'a> Study<'a> {
    /// Applies case admission, independent comparisons, and optional expectations.
    pub fn analyze(
        run: &'a VerifiedRun,
        case: &StudyCase,
        manifest_sha256: &'a str,
        analyzer_version: &'a str,
    ) -> Check<Self> {
        let manifest = &run.manifest;
        for (matches, reason) in [
            (case.profile == manifest.profile, "study_profile_mismatch"),
            (case.seed == manifest.seed, "study_seed_mismatch"),
            (
                case.input_sha256 == manifest.input_sha256,
                "study_input_mismatch",
            ),
            (
                case.plan_sha256 == manifest.plan_sha256,
                "study_plan_mismatch",
            ),
            (case.build == manifest.build, "study_build_mismatch"),
            (
                case.expected_manifest_sha256
                    .as_deref()
                    .is_none_or(|hash| hash == manifest_sha256),
                "study_manifest_mismatch",
            ),
        ] {
            if !matches {
                return Err(reason);
            }
        }
        let source = Source {
            manifest_sha256,
            case_sha256: sha256_hex(canonical_json_line(case).map_err(|e| e.reason)?.as_bytes()),
            input_sha256: &manifest.input_sha256,
            plan_sha256: &manifest.plan_sha256,
            profile: manifest.profile,
            seed: manifest.seed,
            horizon_ms: manifest.lab.horizon_ms,
            delivery_ms: manifest.sensors.delivery_ms,
            declared_build_match: true,
            manifest_pinned: case.expected_manifest_sha256.is_some(),
            analyzer_version,
        };
        let observations: Vec<_> = run.truth.iter().map(|r| observation(r, r.eid)).collect();
        let (mut controls, background) = controls(run, case)?;
        let mut timing = Vec::new();
        let failures = manifest.sensors.failures;
        for &width in &case.windows_ms {
            for rule in TimingRule::ALL {
                let mut row = timing::analyze(
                    &run.truth,
                    &observations,
                    rule,
                    width,
                    source.delivery_ms,
                    source.horizon_ms,
                )?;
                if manifest.audit.deliveries.iter().any(|receipt| {
                    !receipt.finished
                        || (
                            receipt.received as usize,
                            receipt.observations_sha256.as_str(),
                        ) != row.receipt()
                }) {
                    return Err("study_receipt_mismatch");
                }
                if failures.enabled
                    && failures.window_ms == width
                    && rule.count() == Some(usize::from(failures.count))
                {
                    let legacy = run
                        .alerts
                        .iter()
                        .filter(|a| a.rule == RuleId::Failures)
                        .map(|a| (a.t_ms, a.evidence.as_slice()));
                    if !row.evidence().eq(legacy) {
                        return Err("study_baseline_mismatch");
                    }
                    row.baseline_match = "matched";
                }
                controls.auth.push(AuthControl {
                    window_ms: width,
                    rule,
                    background_only_alerts: timing::background_count(
                        &background,
                        rule,
                        width,
                        source.delivery_ms,
                        source.horizon_ms,
                    )?,
                });
                timing.push(row);
            }
        }
        let observed: Vec<_> = [
            (Action::Entry, Stage::S2),
            (Action::LinkedRead, Stage::S6),
            (Action::SampleRows, Stage::S7),
            (Action::Deliver, Stage::S8),
        ]
        .into_iter()
        .map(|(action, stage)| {
            let spec = action.spec();
            let row = run.truth.iter().find(|r| {
                r.stage == Some(stage)
                    && (r.kind, r.target, r.result) == (spec.kind, spec.target, ActionResult::Ok)
            });
            Observed {
                kind: spec.kind,
                target: spec.target,
                stage,
                seen: row.is_some(),
                eid: row.map(|r| r.eid),
                t_ms: row.map(|r| r.t_ms),
            }
        })
        .collect();
        let policy = policy::policies(&run.truth, &run.alerts, &case.response_ms)?;
        let expectations = if let Some(expected) = &case.expect {
            if expected.background_alerts != controls.mixed_run.background_alerts
                || !timing.iter().any(|r| {
                    r.rule == expected.rule
                        && r.window_ms == expected.window_ms
                        && r.score.outcome == expected.outcome
                        && r.score.ttd_ms == expected.ttd_ms
                })
            {
                return Err("study_expectation_mismatch");
            }
            "matched"
        } else {
            "absent"
        };
        let enabled = manifest.sensors;
        let applicable_stages = manifest
            .scenario
            .actions
            .iter()
            .filter(|a| match a {
                Action::Survey => enabled.connections.enabled,
                Action::DecoyRead => enabled.touch.enabled,
                Action::AuthSample => enabled.failures.enabled,
                Action::Enroll => enabled.creation.enabled,
                Action::Marker => enabled.jobs.enabled,
                _ => false,
            })
            .map(|a| a.spec().stage)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let checks = Checks {
            independent_match: true,
            expectations,
            coverage: run.report.all.coverage,
            applicable_stages,
            observed_count: observed.iter().filter(|r| r.seen).count(),
        };
        Ok(Self {
            study_version: 1,
            semantics: "verified_trace_reanalysis",
            source,
            timing,
            controls,
            observed,
            policy,
            checks,
        })
    }

    /// Summarizes the same result as the JSON format.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut output = format!(
            "Verified synthetic trace · {} · seed {} · horizon {} ms · delivery {} ms\nManifest {}\nCase {}\n",
            self.source.profile.as_str(),
            self.source.seed,
            self.source.horizon_ms,
            self.source.delivery_ms,
            self.source.manifest_sha256,
            self.source.case_sha256
        );
        output.push_str(
            "S4 timing · TTD from stage start · lead until next stage · — where unavailable\n",
        );
        for row in &self.timing {
            let _ = writeln!(output, "{}", row.summary());
        }
        let _ = writeln!(
            output,
            "Background alerts in original run {} · mixed {} · background-only {} ({}/{} observations affected)",
            self.controls.mixed_run.background_alerts,
            self.controls.mixed_run.mixed_alerts,
            self.controls.background_only.alerts,
            self.controls.background_only.affected_bg[0],
            self.controls.background_only.affected_bg[1]
        );
        for row in &self.controls.connections {
            let _ = writeln!(
                output,
                "Connection count3 · {} ms · desk {} · catalog {}",
                row.window_ms, row.desk_alerts, row.catalog_alerts
            );
        }
        for row in &self.observed {
            let _ = writeln!(
                output,
                "{:?} {:?}/{:?} · {}",
                row.stage,
                row.kind,
                row.target,
                row.t_ms
                    .map_or_else(|| "unobserved".into(), |ms| format!("{ms} ms"))
            );
        }
        output.push_str(
            "Hypothetical policy decisions · verified touch arrival plus response delay\n",
        );
        for row in &self.policy {
            let _ = writeln!(output, "{}", row.summary());
        }
        let _ = writeln!(
            output,
            "Independent comparison passed · expectations {}",
            self.checks.expectations
        );
        output
    }
}
