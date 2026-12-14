//! Scoring metrics (`ReportV1`, `Breakdown`, `StageResult`) and single-run Markdown rendering.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::catalog::Stage;
use crate::clock::{Stream, TruthV1};
use crate::matching::AlertOrigin;
use crate::rules::{AlertV1, RuleClass};
use crate::schema::{LabV1, NoiseMode, Profile, SchemaError, SensorsV1};

/// Integer `[numerator, denominator]` ratio (`[0, 0]` when denominator is 0).
pub type Ratio = [u32; 2];

/// Per-stage detection and lead-time metrics (`StageResult`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageResult {
    /// Executed stage identifier.
    pub stage: Stage,
    /// First foreground trial timestamp `F` in this stage (ms).
    pub start_ms: u64,
    /// First foreground trial timestamp `N` in the next executed stage, or `null`.
    pub next_ms: Option<u64>,
    /// Observable length `H + D - F` (ms).
    pub observed_ms: u64,
    /// Whether any `signal` alert covered this stage.
    pub detected: bool,
    /// Earliest `signal` alert `aid` covering this stage, or `null`.
    pub aid: Option<u32>,
    /// Time to detect `A - F` (ms), or `null` if undetected.
    pub ttd_ms: Option<u64>,
    /// Lead time `N - A` (ms), or `null` if undetected or no next stage.
    pub lead_ms: Option<i64>,
    /// `Some(A < N)` if `next_ms` exists (`Some(false)` if undetected and `next_ms` exists), or `null`.
    pub before_next: Option<bool>,
}

/// Aggregated metrics for one rule class (`all`, `content`, or `pace`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Breakdown {
    /// `[detected_stages, executed_stages]`.
    pub coverage: Ratio,
    /// `[early_stages, stages_with_next]`.
    pub early: Ratio,
    /// Stage-by-stage results in ascending stage order.
    pub stages: Vec<StageResult>,
    /// Count of `signal` alerts in this class.
    pub signal: u32,
    /// Count of pure `background` alerts in this class.
    pub false_alerts: u32,
    /// `[unique_affected_bg_eids, total_bg_eids]`.
    pub affected_bg: Ratio,
    /// Count of `mixed` alerts in this class.
    pub mixed: u32,
}

/// Complete single-run score report (`ReportV1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportV1 {
    /// Report version (`1`).
    pub v: u16,
    /// Pace profile.
    pub profile: Profile,
    /// Jitter seed.
    pub seed: u32,
    /// Configured virtual horizon in ms.
    pub horizon_ms: u64,
    /// Configured delivery latency in ms.
    pub delivery_ms: u32,
    /// Background noise mode.
    pub noise: NoiseMode,
    /// Foreground trial count.
    pub fg: u32,
    /// Background trial count.
    pub bg: u32,
    /// Union of all rules.
    pub all: Breakdown,
    /// Content rules only.
    pub content: Breakdown,
    /// Pace rules only.
    pub pace: Breakdown,
}

/// Computes `ReportV1` from verified `truth`, `alerts`, and `origins`.
pub fn compute_report(
    truth: &[TruthV1],
    alerts: &[AlertV1],
    origins: &[AlertOrigin],
    lab: &LabV1,
    sensors: &SensorsV1,
    profile: Profile,
    seed: u32,
) -> Result<ReportV1, SchemaError> {
    if alerts.len() != origins.len() {
        return Err(SchemaError::new("origin_length_mismatch", None, None));
    }

    let by_eid: BTreeMap<u32, &TruthV1> = truth.iter().map(|t| (t.eid, t)).collect();

    // Collect executed stages in ascending order with their start timestamp `F`.
    let mut stage_starts: BTreeMap<Stage, u64> = BTreeMap::new();
    let mut fg_count: u32 = 0;
    let mut bg_count: u32 = 0;

    for row in truth {
        match row.stream {
            Stream::Fg => {
                fg_count += 1;
                if let Some(st) = row.stage {
                    stage_starts.entry(st).or_insert(row.t_ms);
                }
            }
            Stream::Bg => {
                bg_count += 1;
            }
        }
    }

    let ordered_stages: Vec<(Stage, u64)> = stage_starts.into_iter().collect();
    let end_obs = lab
        .horizon_ms
        .checked_add(u64::from(sensors.delivery_ms))
        .ok_or_else(|| SchemaError::new("observed_ms_overflow", None, None))?;

    let all = compute_breakdown(
        None,
        &ordered_stages,
        end_obs,
        bg_count,
        &by_eid,
        alerts,
        origins,
    )?;
    let content = compute_breakdown(
        Some(RuleClass::Content),
        &ordered_stages,
        end_obs,
        bg_count,
        &by_eid,
        alerts,
        origins,
    )?;
    let pace = compute_breakdown(
        Some(RuleClass::Pace),
        &ordered_stages,
        end_obs,
        bg_count,
        &by_eid,
        alerts,
        origins,
    )?;

    Ok(ReportV1 {
        v: 1,
        profile,
        seed,
        horizon_ms: lab.horizon_ms,
        delivery_ms: sensors.delivery_ms,
        noise: lab.noise,
        fg: fg_count,
        bg: bg_count,
        all,
        content,
        pace,
    })
}

fn compute_breakdown(
    filter_class: Option<RuleClass>,
    ordered_stages: &[(Stage, u64)],
    end_obs: u64,
    bg_count: u32,
    by_eid: &BTreeMap<u32, &TruthV1>,
    alerts: &[AlertV1],
    origins: &[AlertOrigin],
) -> Result<Breakdown, SchemaError> {
    let mut signal_count: u32 = 0;
    let mut false_alerts: u32 = 0;
    let mut mixed_count: u32 = 0;
    let mut affected_bg_eids: BTreeSet<u32> = BTreeSet::new();

    // Earliest signal alert per stage: Stage -> (t_ms, aid)
    let mut earliest_by_stage: BTreeMap<Stage, (u64, u32)> = BTreeMap::new();

    for (alert, &origin) in alerts.iter().zip(origins.iter()) {
        if let Some(cls) = filter_class
            && alert.class != cls
        {
            continue;
        }
        match origin {
            AlertOrigin::Signal => {
                signal_count += 1;
                let mut touched_stages: BTreeSet<Stage> = BTreeSet::new();
                for &eid in &alert.evidence {
                    if let Some(row) = by_eid.get(&eid)
                        && let Some(st) = row.stage
                    {
                        touched_stages.insert(st);
                    }
                }
                for st in touched_stages {
                    let entry = earliest_by_stage
                        .entry(st)
                        .or_insert((alert.t_ms, alert.aid));
                    if (alert.t_ms, alert.aid) < *entry {
                        *entry = (alert.t_ms, alert.aid);
                    }
                }
            }
            AlertOrigin::Background => {
                false_alerts += 1;
                for &eid in &alert.evidence {
                    affected_bg_eids.insert(eid);
                }
            }
            AlertOrigin::Mixed => {
                mixed_count += 1;
            }
        }
    }

    let mut stage_results = Vec::with_capacity(ordered_stages.len());
    let mut detected_stages: u32 = 0;
    let mut early_stages: u32 = 0;
    let mut stages_with_next: u32 = 0;

    for (idx, &(stage, start_ms)) in ordered_stages.iter().enumerate() {
        let next_ms = ordered_stages.get(idx + 1).map(|&(_, n)| n);
        if next_ms.is_some() {
            stages_with_next += 1;
        }
        let observed_ms = end_obs.saturating_sub(start_ms);

        let (detected, aid, ttd_ms, lead_ms, before_next) =
            if let Some(&(a_ms, a_id)) = earliest_by_stage.get(&stage) {
                detected_stages += 1;
                let ttd = a_ms
                    .checked_sub(start_ms)
                    .ok_or_else(|| SchemaError::new("negative_ttd", None, None))?;
                let (lead, early) = if let Some(n_ms) = next_ms {
                    let l = i64::try_from(n_ms)
                        .and_then(|n| i64::try_from(a_ms).map(|a| n - a))
                        .map_err(|_| SchemaError::new("lead_overflow", None, None))?;
                    let is_early = a_ms < n_ms;
                    if is_early {
                        early_stages += 1;
                    }
                    (Some(l), Some(is_early))
                } else {
                    (None, None)
                };
                (true, Some(a_id), Some(ttd), lead, early)
            } else {
                (false, None, None, None, next_ms.map(|_| false))
            };

        stage_results.push(StageResult {
            stage,
            start_ms,
            next_ms,
            observed_ms,
            detected,
            aid,
            ttd_ms,
            lead_ms,
            before_next,
        });
    }

    let total_stages = u32::try_from(ordered_stages.len())
        .map_err(|_| SchemaError::new("stage_overflow", None, None))?;
    let affected_unique = u32::try_from(affected_bg_eids.len())
        .map_err(|_| SchemaError::new("bg_overflow", None, None))?;

    Ok(Breakdown {
        coverage: [detected_stages, total_stages],
        early: [early_stages, stages_with_next],
        stages: stage_results,
        signal: signal_count,
        false_alerts,
        affected_bg: if bg_count == 0 {
            [0, 0]
        } else {
            [affected_unique, bg_count]
        },
        mixed: mixed_count,
    })
}

/// Formats an integer with ASCII thousands commas (and Unicode minus `−` for negatives).
#[must_use]
pub fn format_int_commas(n: i64) -> String {
    let neg = n < 0;
    let abs_str = n.unsigned_abs().to_string();
    let mut rev = String::with_capacity(abs_str.len() + abs_str.len() / 3);
    for (idx, ch) in abs_str.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            rev.push(',');
        }
        rev.push(ch);
    }
    let formatted: String = rev.chars().rev().collect();
    if neg {
        format!("−{formatted}")
    } else {
        formatted
    }
}

/// Formats a signed lead value with explicit `+` / `−` sign.
#[must_use]
pub fn format_signed_ms(n: i64) -> String {
    if n > 0 {
        format!("+{} ms", format_int_commas(n))
    } else if n < 0 {
        format!("{} ms", format_int_commas(n))
    } else {
        "0 ms".to_string()
    }
}

/// Renders a single-run `ReportV1` into Japanese Markdown following §11.1 structure.
#[must_use]
pub fn render_single_report_md(report: &ReportV1) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# veil-pace · {}", report.profile.as_str());
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "seed {} · 仮想時計 · 観測 {} ms · 配送 {} ms · 背景 {}",
        report.seed,
        format_int_commas(report.horizon_ms as i64),
        format_int_commas(i64::from(report.delivery_ms)),
        report.noise.as_str()
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "| 段階 | TTD | 余裕 | 状態 |");
    let _ = writeln!(out, "|---|---:|---:|---|");
    for st in &report.all.stages {
        let ttd_str = match st.ttd_ms {
            Some(v) => format!("{} ms", format_int_commas(v as i64)),
            None => "未検知".to_string(),
        };
        let lead_str = match (st.next_ms, st.lead_ms) {
            (None, _) => "次なし".to_string(),
            (Some(_), Some(l)) => format_signed_ms(l),
            (Some(_), None) => "未検知".to_string(),
        };
        let state_str = if st.detected { "検知" } else { "未検知" };
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} |",
            st.stage.as_str(),
            ttd_str,
            lead_str,
            state_str
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "検知は {}/{}。次段階より先に届いたのは {}/{}。",
        report.all.coverage[0], report.all.coverage[1], report.all.early[0], report.all.early[1]
    );
    let _ = writeln!(
        out,
        "接触ルールは {}/{}、時間ルールは {}/{}。",
        report.content.coverage[0],
        report.content.coverage[1],
        report.pace.coverage[0],
        report.pace.coverage[1]
    );
    if report.bg == 0 {
        let _ = writeln!(
            out,
            "背景だけの誤報は 0件（対象なし）、混在は {}件。",
            report.all.mixed
        );
    } else {
        let _ = writeln!(
            out,
            "背景だけの誤報は {}件（証拠 {}/{}）、混在は {}件。",
            report.all.false_alerts,
            report.all.affected_bg[0],
            report.all.affected_bg[1],
            report.all.mixed
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "この設定での単回の合成観測。実環境の検知率や対応成功を示さない。"
    );
    out
}
