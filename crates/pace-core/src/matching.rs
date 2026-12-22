//! Independent verifier for `TruthV1`, `AlertV1`, `AuditV1`, and event/alert interleaving.
//!
//! Deliberately avoids calling `SensorEngine` or `RuleDetector` so bugs in the
//! detector implementation cannot mask mismatches during verification.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::catalog::{ActionResult, Kind, Target};
use crate::clock::{RunPlan, Stream, TruthAction, TruthV1};
use crate::evidence::{AuditV1, CollectionState, OrderEntry, OrderKind, compute_order_sha256};
use crate::rules::{AlertV1, Delivery, Observation, RuleId, enabled_rules};
use crate::schema::{SchemaError, SensorsV1, canonical_json_line};

/// Classification of a verified alert based on its evidence streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertOrigin {
    /// All evidence rows are foreground (`fg`).
    Signal,
    /// All evidence rows are background (`bg`).
    Background,
    /// Evidence rows span both `fg` and `bg`.
    Mixed,
}

/// First mismatch descriptor for plan/truth or pair comparisons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowMismatch {
    /// Stream (`"fg"` or `"bg"`).
    pub stream: &'static str,
    /// 1-based stream index.
    pub index: u32,
    /// Field name where the difference occurred (or `"length"`).
    pub field: &'static str,
}

/// Structured mismatch error produced by the independent verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchError {
    /// Fixed machine-readable reason identifier.
    pub reason: &'static str,
    /// Optional row mismatch details.
    pub mismatch: Option<RowMismatch>,
}

impl MatchError {
    /// Creates a `MatchError` with a fixed reason identifier.
    #[must_use]
    pub const fn new(reason: &'static str) -> Self {
        Self {
            reason,
            mismatch: None,
        }
    }

    /// Creates a `MatchError` with stream/index/field mismatch coordinates.
    #[must_use]
    pub const fn with_row(
        reason: &'static str,
        stream: &'static str,
        index: u32,
        field: &'static str,
    ) -> Self {
        Self {
            reason,
            mismatch: Some(RowMismatch {
                stream,
                index,
                field,
            }),
        }
    }
}

impl std::fmt::Display for MatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(m) = &self.mismatch {
            write!(f, "{} ({}[{}].{})", self.reason, m.stream, m.index, m.field)
        } else {
            write!(f, "{}", self.reason)
        }
    }
}

impl std::error::Error for MatchError {}

/// Verifies `truth` against the deterministic `plan` row-by-row.
pub fn verify_truth_against_plan(truth: &[TruthV1], plan: &RunPlan) -> Result<(), MatchError> {
    let mut prev_t = 0_u64;
    for (pos, row) in truth.iter().enumerate() {
        let expected_eid = u32::try_from(pos + 1).map_err(|_| MatchError::new("eid_overflow"))?;
        if row.v != 1 {
            return Err(MatchError::new("invalid_truth_version"));
        }
        if row.eid != expected_eid {
            return Err(MatchError::new("non_contiguous_eid"));
        }
        if row.t_ms < prev_t {
            return Err(MatchError::new("truth_not_monotonic"));
        }
        prev_t = row.t_ms;
    }

    // Extract fg and bg projections and compare against plan.
    let actual_fg: Vec<&TruthV1> = truth.iter().filter(|r| r.stream == Stream::Fg).collect();
    let plan_fg: Vec<&TruthV1> = plan
        .truth
        .iter()
        .filter(|r| r.stream == Stream::Fg)
        .collect();
    let min_fg = actual_fg.len().min(plan_fg.len());
    for i in 0..min_fg {
        let a = actual_fg[i];
        let e = plan_fg[i];
        if a.index != e.index {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "fg",
                e.index,
                "index",
            ));
        }
        if a.t_ms != e.t_ms {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "fg",
                e.index,
                "t_ms",
            ));
        }
        if a.stage != e.stage {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "fg",
                e.index,
                "stage",
            ));
        }
        if a.attack != e.attack {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "fg",
                e.index,
                "attack",
            ));
        }
        if a.action != e.action {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "fg",
                e.index,
                "action",
            ));
        }
        if a.slot != e.slot {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "fg",
                e.index,
                "slot",
            ));
        }
        if a.attempt != e.attempt {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "fg",
                e.index,
                "attempt",
            ));
        }
        if a.target != e.target {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "fg",
                e.index,
                "target",
            ));
        }
        if a.kind != e.kind {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "fg",
                e.index,
                "kind",
            ));
        }
        if a.result != e.result {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "fg",
                e.index,
                "result",
            ));
        }
    }
    if actual_fg.len() != plan_fg.len() {
        let idx = u32::try_from(min_fg + 1).unwrap_or(u32::MAX);
        return Err(MatchError::with_row(
            "truth_plan_mismatch",
            "fg",
            idx,
            "length",
        ));
    }

    let actual_bg: Vec<&TruthV1> = truth.iter().filter(|r| r.stream == Stream::Bg).collect();
    let plan_bg: Vec<&TruthV1> = plan
        .truth
        .iter()
        .filter(|r| r.stream == Stream::Bg)
        .collect();
    let min_bg = actual_bg.len().min(plan_bg.len());
    for i in 0..min_bg {
        let a = actual_bg[i];
        let e = plan_bg[i];
        if a.index != e.index {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "bg",
                e.index,
                "index",
            ));
        }
        if a.t_ms != e.t_ms {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "bg",
                e.index,
                "t_ms",
            ));
        }
        if a.stage != e.stage {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "bg",
                e.index,
                "stage",
            ));
        }
        if a.attack != e.attack {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "bg",
                e.index,
                "attack",
            ));
        }
        if a.action != e.action {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "bg",
                e.index,
                "action",
            ));
        }
        if a.slot != e.slot {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "bg",
                e.index,
                "slot",
            ));
        }
        if a.attempt != e.attempt {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "bg",
                e.index,
                "attempt",
            ));
        }
        if a.target != e.target {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "bg",
                e.index,
                "target",
            ));
        }
        if a.kind != e.kind {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "bg",
                e.index,
                "kind",
            ));
        }
        if a.result != e.result {
            return Err(MatchError::with_row(
                "truth_plan_mismatch",
                "bg",
                e.index,
                "result",
            ));
        }
    }
    if actual_bg.len() != plan_bg.len() {
        let idx = u32::try_from(min_bg + 1).unwrap_or(u32::MAX);
        return Err(MatchError::with_row(
            "truth_plan_mismatch",
            "bg",
            idx,
            "length",
        ));
    }

    // Also verify merged eid order matches plan.truth exactly.
    for (pos, (a, e)) in truth.iter().zip(plan.truth.iter()).enumerate() {
        if a != e {
            let idx = u32::try_from(pos + 1).unwrap_or(u32::MAX);
            return Err(MatchError::with_row(
                "truth_merge_order_mismatch",
                "fg",
                idx,
                "eid",
            ));
        }
    }
    Ok(())
}

/// Verifies `alerts` structurally and semantically against `truth` and `sensors`,
/// and checks exact equality with an independent recomputation from observations only.
pub fn verify_alerts_and_audit_independently(
    truth: &[TruthV1],
    alerts: &[AlertV1],
    audit: &AuditV1,
    sensors: &SensorsV1,
    live_order_entries: Option<&[OrderEntry]>,
) -> Result<Vec<AlertOrigin>, MatchError> {
    let enabled = enabled_rules(sensors);
    let enabled_set: BTreeSet<RuleId> = enabled.iter().copied().collect();

    let by_eid: BTreeMap<u32, &TruthV1> = truth.iter().map(|t| (t.eid, t)).collect();
    let mut seen_rule_target_eids: BTreeSet<(RuleId, Target, u32)> = BTreeSet::new();
    let mut prev_alert_key: Option<(u64, u32, RuleId, Vec<u32>)> = None;
    let mut origins = Vec::with_capacity(alerts.len());

    for (pos, alert) in alerts.iter().enumerate() {
        let expected_aid = u32::try_from(pos + 1).map_err(|_| MatchError::new("aid_overflow"))?;
        if alert.v != 1 {
            return Err(MatchError::new("invalid_alert_version"));
        }
        if alert.aid != expected_aid {
            return Err(MatchError::new("non_contiguous_aid"));
        }
        if !enabled_set.contains(&alert.rule) {
            return Err(MatchError::new("disabled_rule_alert"));
        }
        if alert.sensor != alert.rule.sensor()
            || alert.class != alert.rule.class()
            || alert.severity != alert.rule.severity()
        {
            return Err(MatchError::new("alert_metadata_mismatch"));
        }
        if alert.evidence.is_empty() || alert.evidence.len() > 16 {
            return Err(MatchError::new("invalid_evidence_len"));
        }

        let mut prev_eid: Option<u32> = None;
        let mut has_fg = false;
        let mut has_bg = false;
        let mut first_t = 0_u64;
        let mut last_t = 0_u64;

        for (e_idx, &eid) in alert.evidence.iter().enumerate() {
            if let Some(p) = prev_eid
                && eid <= p
            {
                return Err(MatchError::new("evidence_not_strictly_ascending"));
            }
            prev_eid = Some(eid);
            let row = by_eid
                .get(&eid)
                .ok_or_else(|| MatchError::new("unknown_evidence_eid"))?;
            if row.target != alert.target {
                return Err(MatchError::new("evidence_target_mismatch"));
            }
            if !rule_matches_row(alert.rule, row) {
                return Err(MatchError::new("evidence_kind_or_result_mismatch"));
            }
            if !seen_rule_target_eids.insert((alert.rule, alert.target, eid)) {
                return Err(MatchError::new("evidence_reused"));
            }
            match row.stream {
                Stream::Fg => has_fg = true,
                Stream::Bg => has_bg = true,
            }
            if e_idx == 0 {
                first_t = row.t_ms;
            }
            last_t = row.t_ms;
        }

        // Check count and window bounds for the rule.
        match alert.rule {
            RuleId::Touch => {
                if alert.evidence.len() != 1 {
                    return Err(MatchError::new("invalid_touch_evidence_count"));
                }
            }
            RuleId::Failures | RuleId::Creation | RuleId::Connections | RuleId::Jobs => {
                let cfg = match alert.rule {
                    RuleId::Failures => sensors.failures,
                    RuleId::Creation => sensors.creation,
                    RuleId::Connections => sensors.connections,
                    RuleId::Jobs => sensors.jobs,
                    RuleId::Touch => unreachable!(),
                };
                if alert.evidence.len() != usize::from(cfg.count) {
                    return Err(MatchError::new("invalid_window_evidence_count"));
                }
                if last_t.saturating_sub(first_t) > u64::from(cfg.window_ms) {
                    return Err(MatchError::new("evidence_exceeds_window"));
                }
            }
        }

        // Check delivery timestamp: alert.t_ms == last_t + delivery_ms.
        let expected_t = last_t
            .checked_add(u64::from(sensors.delivery_ms))
            .ok_or_else(|| MatchError::new("alert_time_overflow"))?;
        if alert.t_ms != expected_t {
            return Err(MatchError::new("alert_delivery_time_mismatch"));
        }

        // Check deterministic tie-break order across alerts.
        let last_eid = alert
            .evidence
            .last()
            .copied()
            .ok_or_else(|| MatchError::new("invalid_evidence_len"))?;
        let key = (alert.t_ms, last_eid, alert.rule, alert.evidence.clone());
        if let Some(prev) = &prev_alert_key
            && key <= *prev
        {
            return Err(MatchError::new("alert_ordering_mismatch"));
        }
        prev_alert_key = Some(key);

        origins.push(match (has_fg, has_bg) {
            (true, false) => AlertOrigin::Signal,
            (false, true) => AlertOrigin::Background,
            (true, true) => AlertOrigin::Mixed,
            (false, false) => return Err(MatchError::new("empty_evidence_origin")),
        });
    }

    // Independent recomputation from sanitized Observation projections ONLY.
    let expected = recompute_independently(truth, sensors)?;
    if alerts.len() != expected.alerts.len() {
        return Err(MatchError::new("independent_alert_count_mismatch"));
    }
    for (a, e) in alerts.iter().zip(expected.alerts.iter()) {
        if a != e {
            return Err(MatchError::new("independent_alert_mismatch"));
        }
    }

    // Verify Delivery receipts.
    if audit.deliveries.len() != enabled.len() {
        return Err(MatchError::new("delivery_count_mismatch"));
    }
    for (d, exp_d) in audit.deliveries.iter().zip(expected.deliveries.iter()) {
        if d != exp_d {
            return Err(MatchError::new("delivery_receipt_mismatch"));
        }
    }

    // Verify CollectionState against truth stub actions.
    if audit.collection != expected.collection {
        return Err(MatchError::new("collection_state_mismatch"));
    }

    // Verify order_sha256 against §10.1 expected interleaving AND live stream if supplied.
    if audit.order_sha256 != expected.order_sha256 {
        return Err(MatchError::new("order_sha256_mismatch"));
    }
    if let Some(live) = live_order_entries {
        verify_live_order_entries(live, truth, alerts)?;
        let live_hash =
            compute_order_sha256(live).map_err(|_| MatchError::new("order_hash_error"))?;
        if live_hash != audit.order_sha256 {
            return Err(MatchError::new("live_order_sha256_mismatch"));
        }
    }

    Ok(origins)
}

/// Checks live received `(event | alert)` stream ordering before splitting into files.
pub fn verify_live_order_entries(
    entries: &[OrderEntry],
    truth: &[TruthV1],
    alerts: &[AlertV1],
) -> Result<(), MatchError> {
    if entries.len() != truth.len() + alerts.len() {
        return Err(MatchError::new("order_length_mismatch"));
    }
    let mut ev_idx = 0usize;
    let mut al_idx = 0usize;
    let mut current_t = 0_u64;

    for entry in entries {
        match entry.kind {
            OrderKind::Event => {
                let row = truth
                    .get(ev_idx)
                    .ok_or_else(|| MatchError::new("order_event_overflow"))?;
                if row.eid != entry.id {
                    return Err(MatchError::new("order_event_id_mismatch"));
                }
                if row.t_ms < current_t {
                    return Err(MatchError::new("order_time_regression"));
                }
                // Check if an alert with strictly earlier t_ms (or equal t_ms!) already came before this event.
                if let Some(prev_al) = al_idx.checked_sub(1).and_then(|i| alerts.get(i))
                    && prev_al.t_ms >= row.t_ms
                {
                    return Err(MatchError::new(
                        "alert_preceded_event_at_same_or_earlier_time",
                    ));
                }
                current_t = row.t_ms;
                ev_idx += 1;
            }
            OrderKind::Alert => {
                let al = alerts
                    .get(al_idx)
                    .ok_or_else(|| MatchError::new("order_alert_overflow"))?;
                if al.aid != entry.id {
                    return Err(MatchError::new("order_alert_id_mismatch"));
                }
                if al.t_ms < current_t {
                    return Err(MatchError::new("order_time_regression"));
                }
                current_t = al.t_ms;
                al_idx += 1;
            }
        }
    }
    if ev_idx != truth.len() || al_idx != alerts.len() {
        return Err(MatchError::new("order_incomplete"));
    }
    Ok(())
}

/// Canonical JSONL encoding + SHA-256 verification helper for `TruthV1` or `AlertV1` slices.
pub fn canonical_jsonl_and_hash<T: Serialize>(rows: &[T]) -> Result<(String, String), SchemaError> {
    use std::fmt::Write as _;
    let mut out = String::new();
    let mut hasher = Sha256::new();
    for row in rows {
        let line = canonical_json_line(row)?;
        hasher.update(line.as_bytes());
        out.push_str(&line);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    Ok((out, hex))
}

fn rule_matches_row(rule: RuleId, row: &TruthV1) -> bool {
    match rule {
        RuleId::Touch => {
            row.target == Target::Bait && row.kind == Kind::Read && row.result == ActionResult::Ok
        }
        RuleId::Failures => row.kind == Kind::Decision && row.result == ActionResult::Denied,
        RuleId::Creation => row.kind == Kind::Created && row.result == ActionResult::Ok,
        RuleId::Connections => row.kind == Kind::Connect && row.result == ActionResult::Ok,
        RuleId::Jobs => row.kind == Kind::JobStart && row.result == ActionResult::Ok,
    }
}

struct IndependentOutput {
    alerts: Vec<AlertV1>,
    deliveries: Vec<Delivery>,
    collection: CollectionState,
    order_sha256: String,
}

/// Checks simulated alerts and receipts without treating a plan as replay evidence.
pub(crate) fn check_planned_detections(
    rows: &[TruthV1],
    sensors: &SensorsV1,
    alerts: &[AlertV1],
    receipts: &[Delivery],
) -> Result<(), MatchError> {
    let expected = recompute_independently(rows, sensors)?;
    if alerts != expected.alerts || receipts != expected.deliveries {
        return Err(MatchError::new("planned_detection_mismatch"));
    }
    Ok(())
}

/// Independent reference evaluator from truth-projected observations ONLY.
fn recompute_independently(
    truth: &[TruthV1],
    sensors: &SensorsV1,
) -> Result<IndependentOutput, MatchError> {
    let enabled = enabled_rules(sensors);
    let mut obs_hasher = Sha256::new();
    let mut pending: Vec<(u64, u32, RuleId, Target, Vec<u32>)> = Vec::new();

    // Independent state: plain Vec per (RuleId, Target) instead of SensorEngine/RuleDetector.
    let mut windows: BTreeMap<(RuleId, Target), Vec<(u32, u64)>> = BTreeMap::new();

    let mut count: Option<u8> = None;
    let mut sample_ids: Vec<u8> = Vec::new();
    let mut receipt: Option<u8> = None;

    for row in truth {
        match row.action {
            TruthAction::CountRows if row.result == ActionResult::Ok => {
                count = Some(4);
            }
            TruthAction::SampleRows if row.result == ActionResult::Ok => {
                if count.is_none() {
                    return Err(MatchError::new("sample_without_count_in_truth"));
                }
                sample_ids = vec![1, 2];
            }
            TruthAction::Deliver if row.result == ActionResult::Ok => {
                if sample_ids.is_empty() {
                    return Err(MatchError::new("deliver_without_sample_in_truth"));
                }
                receipt = Some(2);
            }
            _ => {}
        }

        let obs = Observation {
            eid: row.eid,
            t_ms: row.t_ms,
            kind: row.kind,
            target: row.target,
            slot: row.slot,
            result: row.result,
        };
        let obs_line =
            canonical_json_line(&obs).map_err(|_| MatchError::new("obs_encode_failed"))?;
        obs_hasher.update(obs_line.as_bytes());

        for &rule in &enabled {
            match rule {
                RuleId::Touch => {
                    if obs.target == Target::Bait
                        && obs.kind == Kind::Read
                        && obs.result == ActionResult::Ok
                    {
                        let t = obs
                            .t_ms
                            .checked_add(u64::from(sensors.delivery_ms))
                            .ok_or_else(|| MatchError::new("alert_time_overflow"))?;
                        pending.push((t, obs.eid, RuleId::Touch, obs.target, vec![obs.eid]));
                    }
                }
                RuleId::Failures => {
                    if obs.kind == Kind::Decision && obs.result == ActionResult::Ok {
                        windows.remove(&(RuleId::Failures, obs.target));
                    } else if obs.kind == Kind::Decision && obs.result == ActionResult::Denied {
                        let w = u64::from(sensors.failures.window_ms);
                        let c = usize::from(sensors.failures.count);
                        let list = windows.entry((RuleId::Failures, obs.target)).or_default();
                        list.retain(|&(_, old_t)| obs.t_ms.saturating_sub(old_t) <= w);
                        list.push((obs.eid, obs.t_ms));
                        if list.len() == c {
                            let ev: Vec<u32> = list.drain(..).map(|(id, _)| id).collect();
                            let t = obs
                                .t_ms
                                .checked_add(u64::from(sensors.delivery_ms))
                                .ok_or_else(|| MatchError::new("alert_time_overflow"))?;
                            pending.push((t, obs.eid, RuleId::Failures, obs.target, ev));
                        }
                    }
                }
                RuleId::Creation => {
                    if obs.kind == Kind::Created && obs.result == ActionResult::Ok {
                        let w = u64::from(sensors.creation.window_ms);
                        let c = usize::from(sensors.creation.count);
                        let list = windows.entry((RuleId::Creation, obs.target)).or_default();
                        list.retain(|&(_, old_t)| obs.t_ms.saturating_sub(old_t) <= w);
                        list.push((obs.eid, obs.t_ms));
                        if list.len() == c {
                            let ev: Vec<u32> = list.drain(..).map(|(id, _)| id).collect();
                            let t = obs
                                .t_ms
                                .checked_add(u64::from(sensors.delivery_ms))
                                .ok_or_else(|| MatchError::new("alert_time_overflow"))?;
                            pending.push((t, obs.eid, RuleId::Creation, obs.target, ev));
                        }
                    }
                }
                RuleId::Connections => {
                    if obs.kind == Kind::Connect && obs.result == ActionResult::Ok {
                        let w = u64::from(sensors.connections.window_ms);
                        let c = usize::from(sensors.connections.count);
                        let list = windows
                            .entry((RuleId::Connections, obs.target))
                            .or_default();
                        list.retain(|&(_, old_t)| obs.t_ms.saturating_sub(old_t) <= w);
                        list.push((obs.eid, obs.t_ms));
                        if list.len() == c {
                            let ev: Vec<u32> = list.drain(..).map(|(id, _)| id).collect();
                            let t = obs
                                .t_ms
                                .checked_add(u64::from(sensors.delivery_ms))
                                .ok_or_else(|| MatchError::new("alert_time_overflow"))?;
                            pending.push((t, obs.eid, RuleId::Connections, obs.target, ev));
                        }
                    }
                }
                RuleId::Jobs => {
                    if obs.kind == Kind::JobStart && obs.result == ActionResult::Ok {
                        let w = u64::from(sensors.jobs.window_ms);
                        let c = usize::from(sensors.jobs.count);
                        let list = windows.entry((RuleId::Jobs, obs.target)).or_default();
                        list.retain(|&(_, old_t)| obs.t_ms.saturating_sub(old_t) <= w);
                        list.push((obs.eid, obs.t_ms));
                        if list.len() == c {
                            let ev: Vec<u32> = list.drain(..).map(|(id, _)| id).collect();
                            let t = obs
                                .t_ms
                                .checked_add(u64::from(sensors.delivery_ms))
                                .ok_or_else(|| MatchError::new("alert_time_overflow"))?;
                            pending.push((t, obs.eid, RuleId::Jobs, obs.target, ev));
                        }
                    }
                }
            }
        }
    }

    pending.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.4.cmp(&b.4))
    });

    let mut alerts = Vec::with_capacity(pending.len());
    for (idx, (t_ms, _, rule, target, evidence)) in pending.into_iter().enumerate() {
        let aid = u32::try_from(idx + 1).map_err(|_| MatchError::new("aid_overflow"))?;
        alerts.push(AlertV1 {
            v: 1,
            aid,
            t_ms,
            sensor: rule.sensor(),
            rule,
            class: rule.class(),
            target,
            severity: rule.severity(),
            evidence,
        });
    }

    let digest = obs_hasher.finalize();
    let mut obs_sha = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(obs_sha, "{b:02x}");
    }
    let received = u32::try_from(truth.len()).map_err(|_| MatchError::new("eid_overflow"))?;
    let deliveries = enabled
        .into_iter()
        .map(|rule| Delivery {
            rule,
            received,
            observations_sha256: obs_sha.clone(),
            finished: true,
        })
        .collect();

    // Build expected order_sha256: at equal t_ms, events before alerts.
    let mut order = Vec::with_capacity(truth.len() + alerts.len());
    let mut ti = 0usize;
    let mut ai = 0usize;
    while ti < truth.len() || ai < alerts.len() {
        let take_event = match (truth.get(ti), alerts.get(ai)) {
            (Some(t), Some(a)) => t.t_ms <= a.t_ms,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        if take_event {
            order.push(OrderEntry {
                id: truth[ti].eid,
                kind: OrderKind::Event,
            });
            ti += 1;
        } else {
            order.push(OrderEntry {
                id: alerts[ai].aid,
                kind: OrderKind::Alert,
            });
            ai += 1;
        }
    }
    let order_sha256 =
        compute_order_sha256(&order).map_err(|_| MatchError::new("order_hash_error"))?;

    Ok(IndependentOutput {
        alerts,
        deliveries,
        collection: CollectionState {
            count,
            sample_ids,
            receipt,
        },
        order_sha256,
    })
}
