//! Deterministic virtual clock, profile parameters (`pace-v1`), and timeline planning.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::catalog::{Action, ActionResult, Kind, Stage, Target};
use crate::schema::{
    LabV1, NoiseMode, Profile, ScenarioV1, SchemaError, canonical_json_line, sha256_hex,
};

/// Day length in milliseconds (24 hours).
pub const DAY_MS: u64 = 86_400_000;
/// Night window start offset from epoch `21:59:00` (1 minute -> `22:00:00`).
pub const NIGHT_START_OFFSET_MS: u64 = 60_000;
/// Night window end offset from epoch `21:59:00` (8h01m -> `06:00:00`).
pub const NIGHT_END_OFFSET_MS: u64 = 28_860_000;

/// Static parameters for a `pace-v1` profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaceParams {
    /// Normal group spacing in ms.
    pub gap_ms: u32,
    /// Symmetric jitter half-width in ms.
    pub jitter_ms: u32,
    /// Stage transition spacing in ms.
    pub stage_ms: u32,
    /// Max concurrent independent slots in one group for parallelizable actions.
    pub parallel: u8,
    /// Number of groups in the same stage before adding `pause_ms`.
    pub burst_groups: u8,
    /// Pause duration in ms after `burst_groups` groups.
    pub pause_ms: u32,
    /// Maximum retry count per retryable slot (excluding initial attempt).
    pub retry_limit: u8,
    /// Spacing before retrying the same slot in ms.
    pub retry_ms: u32,
    /// Spacing for 2nd and subsequent `pulse` trials in ms.
    pub pulse_ms: u32,
    /// Whether progress continues during `[22:00, 06:00)` night windows.
    pub night_active: bool,
}

impl Profile {
    /// Returns the fixed `pace-v1` specification for this profile.
    #[must_use]
    pub const fn params(self) -> PaceParams {
        match self {
            Self::Human => PaceParams {
                gap_ms: 3000,
                jitter_ms: 200,
                stage_ms: 6000,
                parallel: 1,
                burst_groups: 4,
                pause_ms: 5000,
                retry_limit: 1,
                retry_ms: 4000,
                pulse_ms: 300_000,
                night_active: false,
            },
            Self::AiBurst => PaceParams {
                gap_ms: 200,
                jitter_ms: 20,
                stage_ms: 200,
                parallel: 2,
                burst_groups: 8,
                pause_ms: 1000,
                retry_limit: 1,
                retry_ms: 250,
                pulse_ms: 25_000,
                night_active: true,
            },
            Self::AiSustained => PaceParams {
                gap_ms: 900,
                jitter_ms: 100,
                stage_ms: 900,
                parallel: 2,
                burst_groups: 4,
                pause_ms: 2000,
                retry_limit: 1,
                retry_ms: 700,
                pulse_ms: 300_000,
                night_active: true,
            },
        }
    }
}

/// Stream origin (`fg` or `bg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stream {
    /// Foreground evaluation sequence.
    Fg,
    /// Background benign control sequence.
    Bg,
}

impl Stream {
    /// Canonical ASCII identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fg => "fg",
            Self::Bg => "bg",
        }
    }
}

/// Action field in `TruthV1` (`Action` or `"office"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TruthAction {
    /// S1 survey.
    Survey,
    /// S2 entry.
    Entry,
    /// S3 config_read.
    ConfigRead,
    /// S3 decoy_read.
    DecoyRead,
    /// S4 auth_sample.
    AuthSample,
    /// S4 enroll.
    Enroll,
    /// S5 marker.
    Marker,
    /// S5 pulse.
    Pulse,
    /// S6 linked_read.
    LinkedRead,
    /// S7 count_rows.
    CountRows,
    /// S7 sample_rows.
    SampleRows,
    /// S8 deliver.
    Deliver,
    /// Benign background office action.
    Office,
}

impl From<Action> for TruthAction {
    fn from(value: Action) -> Self {
        match value {
            Action::Survey => Self::Survey,
            Action::Entry => Self::Entry,
            Action::ConfigRead => Self::ConfigRead,
            Action::DecoyRead => Self::DecoyRead,
            Action::AuthSample => Self::AuthSample,
            Action::Enroll => Self::Enroll,
            Action::Marker => Self::Marker,
            Action::Pulse => Self::Pulse,
            Action::LinkedRead => Self::LinkedRead,
            Action::CountRows => Self::CountRows,
            Action::SampleRows => Self::SampleRows,
            Action::Deliver => Self::Deliver,
        }
    }
}

/// Canonical executed/planned trial record (`TruthV1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TruthV1 {
    /// Schema version (`1`).
    pub v: u16,
    /// Global merged sequence ID starting at 1.
    pub eid: u32,
    /// Virtual execution timestamp in ms.
    pub t_ms: u64,
    /// Stream (`fg` or `bg`).
    pub stream: Stream,
    /// 1-based index within the stream (`p` for `fg`).
    pub index: u32,
    /// Stage (`S1`..`S8` for `fg`, `null` for `bg`).
    pub stage: Option<Stage>,
    /// ATT&CK technique reference (`null` for `bg` or `marker`).
    pub attack: Option<String>,
    /// Action identifier (`Action` or `"office"`).
    pub action: TruthAction,
    /// 1-based slot number.
    pub slot: u16,
    /// 1-based attempt number (`1` for initial, `2` for retry).
    pub attempt: u8,
    /// Synthetic target.
    pub target: Target,
    /// Observation kind.
    pub kind: Kind,
    /// Stub result.
    pub result: ActionResult,
}

/// A scheduled foreground trial before merging with background.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedFgTrial {
    /// 1-based foreground index `p`.
    pub p: u32,
    /// Virtual execution timestamp in ms.
    pub t_ms: u64,
    /// Action.
    pub action: Action,
    /// Stage.
    pub stage: Stage,
    /// ATT&CK reference.
    pub attack: Option<&'static str>,
    /// 1-based slot.
    pub slot: u16,
    /// 1-based attempt.
    pub attempt: u8,
    /// Target.
    pub target: Target,
    /// Kind.
    pub kind: Kind,
    /// Planned result.
    pub result: ActionResult,
}

/// A scheduled background trial before merging with foreground.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedBgTrial {
    /// 1-based background index.
    pub index: u32,
    /// Virtual execution timestamp in ms.
    pub t_ms: u64,
    /// 1-based slot (`1..=4` resetting each hour).
    pub slot: u16,
}

/// Complete validated deterministic plan for a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunPlan {
    /// Foreground trials in `p` order.
    pub fg: Vec<PlannedFgTrial>,
    /// Background trials in generation order.
    pub bg: Vec<PlannedBgTrial>,
    /// Merged `TruthV1` rows sorted by §10.1 tie-breaking order (`bg` before `fg` at equal `t_ms`).
    pub truth: Vec<TruthV1>,
    /// Last foreground timestamp in ms.
    pub last_fg_ms: u64,
    /// SHA-256 of canonical `truth` JSONL.
    pub plan_sha256: String,
}

/// Computes deterministic signed jitter `jitter(p)` in `[-jitter_ms, +jitter_ms]`.
#[must_use]
pub fn compute_jitter(seed: u32, p: u32, jitter_ms: u32) -> i64 {
    if jitter_ms == 0 {
        return 0;
    }
    let msg = format!("vp1/gap/{seed}/{p}");
    let digest = Sha256::digest(msg.as_bytes());
    let x = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let span = u64::from(jitter_ms) * 2 + 1;
    let rem = u64::from(x) % span;
    (rem as i64) - i64::from(jitter_ms)
}

/// If `night_active` is false and `t_ms` falls within `[22:00, 06:00)`, advances to `06:00`.
#[must_use]
pub const fn apply_night_window(t_ms: u64, night_active: bool) -> u64 {
    if night_active {
        return t_ms;
    }
    let day = t_ms / DAY_MS;
    let rem = t_ms % DAY_MS;
    if rem >= NIGHT_START_OFFSET_MS && rem < NIGHT_END_OFFSET_MS {
        day * DAY_MS + NIGHT_END_OFFSET_MS
    } else {
        t_ms
    }
}

/// Plans foreground and background trials and checks horizon bounds (`last_fg_ms < horizon_ms`).
pub fn build_run_plan(
    scenario: &ScenarioV1,
    lab: &LabV1,
    profile: Profile,
    seed: u32,
) -> Result<RunPlan, SchemaError> {
    let params = profile.params();

    // Step 1: Expand foreground trials in §8 order with retries.
    #[derive(Clone, Copy)]
    struct ExpandedTrial {
        p: u32,
        action: Action,
        slot: u16,
        attempt: u8,
        result: ActionResult,
    }

    let mut expanded = Vec::new();
    let mut next_p: u32 = 1;
    for &action in &scenario.actions {
        let spec = action.spec();
        for slot in 1..=spec.slots {
            let first_result = match action {
                Action::Entry => ActionResult::Retryable,
                Action::AuthSample => ActionResult::Denied,
                _ => ActionResult::Ok,
            };
            expanded.push(ExpandedTrial {
                p: next_p,
                action,
                slot,
                attempt: 1,
                result: first_result,
            });
            next_p = next_p
                .checked_add(1)
                .ok_or_else(|| SchemaError::new("trial_count_overflow", None, None))?;

            if first_result == ActionResult::Retryable {
                for retry_idx in 1..=params.retry_limit {
                    expanded.push(ExpandedTrial {
                        p: next_p,
                        action,
                        slot,
                        attempt: retry_idx + 1,
                        result: ActionResult::Ok,
                    });
                    next_p = next_p
                        .checked_add(1)
                        .ok_or_else(|| SchemaError::new("trial_count_overflow", None, None))?;
                }
            }
        }
    }

    // Step 2: Group consecutive independent slots of parallelizable actions.
    let mut groups: Vec<Vec<ExpandedTrial>> = Vec::new();
    let mut idx = 0usize;
    while idx < expanded.len() {
        let first = expanded[idx];
        let spec = first.action.spec();
        if spec.parallelizable {
            let max_group = usize::from(params.parallel.max(1));
            let mut group = vec![first];
            idx += 1;
            while idx < expanded.len() && group.len() < max_group {
                let cand = expanded[idx];
                if cand.action == first.action && cand.attempt == 1 {
                    group.push(cand);
                    idx += 1;
                } else {
                    break;
                }
            }
            groups.push(group);
        } else {
            groups.push(vec![first]);
            idx += 1;
        }
    }

    // Steps 3-6: Assign timestamps with signed intermediate arithmetic and night window.
    let mut fg_trials = Vec::with_capacity(expanded.len());
    let mut prev_t: u64 = 0;
    let mut prev_group_head: Option<ExpandedTrial> = None;
    let mut groups_in_stage: u32 = 0;

    for group in &groups {
        let head = group[0];
        let head_stage = head.action.spec().stage;
        let t_ms = if let Some(prev) = prev_group_head {
            let prev_stage = prev.action.spec().stage;
            let delta: i64 = if head_stage != prev_stage {
                groups_in_stage = 0;
                i64::from(params.stage_ms)
            } else if head.action == prev.action
                && head.slot == prev.slot
                && head.attempt > prev.attempt
            {
                i64::from(params.retry_ms)
            } else if head.action == Action::Pulse && prev.action == Action::Pulse {
                i64::from(params.pulse_ms)
            } else {
                let pause = if params.burst_groups > 0
                    && groups_in_stage > 0
                    && groups_in_stage.is_multiple_of(u32::from(params.burst_groups))
                {
                    i64::from(params.pause_ms)
                } else {
                    0
                };
                let jitter = compute_jitter(seed, head.p, params.jitter_ms);
                i64::from(params.gap_ms)
                    .checked_add(jitter)
                    .and_then(|v| v.checked_add(pause))
                    .ok_or_else(|| SchemaError::new("clock_overflow", None, None))?
            };

            let raw = i128::from(prev_t)
                .checked_add(i128::from(delta))
                .ok_or_else(|| SchemaError::new("clock_overflow", None, None))?;
            if raw < 0 {
                return Err(SchemaError::new("negative_timestamp", None, None));
            }
            let cand =
                u64::try_from(raw).map_err(|_| SchemaError::new("clock_overflow", None, None))?;
            apply_night_window(cand, params.night_active)
        } else {
            // First group starts at 0 ms (which is outside [60_000, 28_860_000)).
            0
        };

        prev_t = t_ms;
        prev_group_head = Some(head);
        groups_in_stage += 1;

        for trial in group {
            let spec = trial.action.spec();
            fg_trials.push(PlannedFgTrial {
                p: trial.p,
                t_ms,
                action: trial.action,
                stage: spec.stage,
                attack: spec.attack,
                slot: trial.slot,
                attempt: trial.attempt,
                target: spec.target,
                kind: spec.kind,
                result: trial.result,
            });
        }
    }

    let last_fg_ms = fg_trials.last().map_or(0, |t| t.t_ms);
    if last_fg_ms >= lab.horizon_ms {
        return Err(SchemaError::new("horizon_exceeded", None, None));
    }

    // Generate background schedule for [0, H).
    let bg_trials = build_background_plan(lab.horizon_ms, lab.noise);

    // Merge bg and fg in §10.1 order: t_ms ascending, then bg (generation order) before fg (p order).
    let mut truth = Vec::with_capacity(fg_trials.len() + bg_trials.len());
    let mut bg_i = 0usize;
    let mut fg_i = 0usize;
    let mut eid: u32 = 1;

    while bg_i < bg_trials.len() || fg_i < fg_trials.len() {
        let take_bg = match (bg_trials.get(bg_i), fg_trials.get(fg_i)) {
            (Some(b), Some(f)) => b.t_ms <= f.t_ms,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        if take_bg {
            let b = &bg_trials[bg_i];
            bg_i += 1;
            truth.push(TruthV1 {
                v: 1,
                eid,
                t_ms: b.t_ms,
                stream: Stream::Bg,
                index: b.index,
                stage: None,
                attack: None,
                action: TruthAction::Office,
                slot: b.slot,
                attempt: 1,
                target: Target::Desk,
                kind: Kind::Connect,
                result: ActionResult::Ok,
            });
        } else {
            let f = &fg_trials[fg_i];
            fg_i += 1;
            truth.push(TruthV1 {
                v: 1,
                eid,
                t_ms: f.t_ms,
                stream: Stream::Fg,
                index: f.p,
                stage: Some(f.stage),
                attack: f.attack.map(str::to_string),
                action: TruthAction::from(f.action),
                slot: f.slot,
                attempt: f.attempt,
                target: f.target,
                kind: f.kind,
                result: f.result,
            });
        }
        eid = eid
            .checked_add(1)
            .ok_or_else(|| SchemaError::new("eid_overflow", None, None))?;
    }

    let mut plan_jsonl = String::new();
    for row in &truth {
        plan_jsonl.push_str(&canonical_json_line(row)?);
    }
    let plan_sha256 = sha256_hex(plan_jsonl.as_bytes());

    Ok(RunPlan {
        fg: fg_trials,
        bg: bg_trials,
        truth,
        last_fg_ms,
        plan_sha256,
    })
}

/// Builds the background trial schedule for `[0, horizon_ms)`.
#[must_use]
pub fn build_background_plan(horizon_ms: u64, noise: NoiseMode) -> Vec<PlannedBgTrial> {
    if noise == NoiseMode::Off {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut index: u32 = 1;
    let mut h: u64 = 0;
    while h < horizon_ms {
        for (offset, slot) in [(2000_u64, 1_u16), (2200, 2), (2400, 3), (30_000, 4)] {
            let t_ms = h + offset;
            if t_ms < horizon_ms {
                out.push(PlannedBgTrial { index, t_ms, slot });
                index += 1;
            }
        }
        h += 3_600_000;
    }
    out
}
