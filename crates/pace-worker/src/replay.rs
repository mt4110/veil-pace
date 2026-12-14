//! Deterministic virtual-clock replay engine executing inside `pace-worker`.

use sha2::{Digest, Sha256};

use pace_core::clock::{
    PlannedBgTrial, PlannedFgTrial, Stream, TruthAction, TruthV1, build_run_plan,
};
use pace_core::evidence::{AuditV1, OrderEntry, OrderKind, compute_order_sha256};
use pace_core::rules::{AlertV1, Observation, RuleId, SensorEngine, enabled_rules};
use pace_core::schema::{SchemaError, canonical_json_line};
use pace_core::wire::{DoneBody, PrepareBody, PreparedBody, WireFrame, YieldBody};

use crate::adapters::StubMachine;

/// Pure step-by-step replay session driven by supervisor `grant` frames.
#[derive(Debug)]
pub struct ReplaySession {
    fg: Vec<PlannedFgTrial>,
    bg: Vec<PlannedBgTrial>,
    fg_cursor: usize,
    bg_cursor: usize,
    next_eid: u32,
    end_ms: u64,
    stubs: StubMachine,
    sensors: Option<SensorEngine>,
    ready_alerts: Vec<AlertV1>,
    alert_cursor: usize,
    truth_hasher: Sha256,
    alerts_hasher: Sha256,
    order_entries: Vec<OrderEntry>,
    events_sent: u32,
    alerts_sent: u32,
    finished: bool,
}

impl ReplaySession {
    /// Initializes a `ReplaySession` from a validated `PrepareBody` and returns `(session, PreparedBody)`.
    pub fn prepare(
        prep: &PrepareBody,
        fixture_sha256: String,
    ) -> Result<(Self, PreparedBody), SchemaError> {
        let plan = build_run_plan(&prep.scenario, &prep.lab, prep.profile, prep.seed)?;
        let input_sha256 = pace_core::schema::NormalizedInput {
            lab: prep.lab,
            scenario: prep.scenario.clone(),
            sensors: prep.sensors,
        }
        .input_sha256()?;
        let enabled: Vec<RuleId> = enabled_rules(&prep.sensors);
        let engine = SensorEngine::new(&prep.sensors)?;
        let stubs = StubMachine::new()?;
        let end_ms = prep
            .lab
            .horizon_ms
            .checked_add(u64::from(prep.sensors.delivery_ms))
            .ok_or_else(|| SchemaError::new("end_ms_overflow", None, None))?;

        let prepared = PreparedBody {
            fg: u32::try_from(plan.fg.len())
                .map_err(|_| SchemaError::new("fg_overflow", None, None))?,
            bg: u32::try_from(plan.bg.len())
                .map_err(|_| SchemaError::new("bg_overflow", None, None))?,
            plan_sha256: plan.plan_sha256,
            fixture_sha256,
            input_sha256,
            profile: prep.profile,
            seed: prep.seed,
            enabled,
        };

        let session = Self {
            fg: plan.fg,
            bg: plan.bg,
            fg_cursor: 0,
            bg_cursor: 0,
            next_eid: 1,
            end_ms,
            stubs,
            sensors: Some(engine),
            ready_alerts: Vec::new(),
            alert_cursor: 0,
            truth_hasher: Sha256::new(),
            alerts_hasher: Sha256::new(),
            order_entries: Vec::new(),
            events_sent: 0,
            alerts_sent: 0,
            finished: false,
        };

        Ok((session, prepared))
    }

    /// Executes up to `budget` data frames while `now_boottime_ms() < until_boottime_ms`.
    ///
    /// Emits `Event` and `Alert` frames followed by either `Yield` or `Done`.
    pub fn step_grant<F>(
        &mut self,
        grant_id: u32,
        budget: u8,
        until_boottime_ms: u64,
        mut now_boottime_ms: F,
    ) -> Result<Vec<WireFrame>, SchemaError>
    where
        F: FnMut() -> u64,
    {
        if self.finished {
            return Err(SchemaError::new("replay_already_finished", None, None));
        }
        let mut out = Vec::new();
        let mut used: u8 = 0;

        while used < budget && now_boottime_ms() < until_boottime_ms {
            // 1) If we already popped due alerts not yet emitted, send next alert first.
            if self.alert_cursor < self.ready_alerts.len() {
                let al = self.ready_alerts[self.alert_cursor].clone();
                self.alert_cursor += 1;
                let line = canonical_json_line(&al)?;
                self.alerts_hasher.update(line.as_bytes());
                self.order_entries.push(OrderEntry {
                    id: al.aid,
                    kind: OrderKind::Alert,
                });
                self.alerts_sent += 1;
                used += 1;
                out.push(WireFrame::Alert(al));
                continue;
            }
            self.ready_alerts.clear();
            self.alert_cursor = 0;

            let next_bg_t = self.bg.get(self.bg_cursor).map(|b| b.t_ms);
            let next_fg_t = self.fg.get(self.fg_cursor).map(|f| f.t_ms);
            let next_ev_t = match (next_bg_t, next_fg_t) {
                (Some(b), Some(f)) => Some(b.min(f)),
                (Some(b), None) => Some(b),
                (None, Some(f)) => Some(f),
                (None, None) => None,
            };
            let next_al_t = self.sensors.as_ref().and_then(SensorEngine::next_alert_ms);

            // 2) Decide earliest timestamp among remaining events and pending alerts.
            // At equal timestamp `t`: ALL events (`bg` then `fg`) precede alerts at `t`.
            match (next_ev_t, next_al_t) {
                (Some(ev_t), Some(al_t)) if al_t < ev_t => {
                    if let Some(engine) = self.sensors.as_mut() {
                        self.ready_alerts = engine.pop_due_alerts(al_t)?;
                    }
                    continue;
                }
                (Some(_), _) => {
                    let take_bg = match (next_bg_t, next_fg_t) {
                        (Some(b), Some(f)) => b <= f,
                        (Some(_), None) => true,
                        (None, Some(_)) => false,
                        (None, None) => unreachable!(),
                    };
                    let row = if take_bg {
                        let b = &self.bg[self.bg_cursor];
                        self.bg_cursor += 1;
                        let result = self.stubs.execute_trial(TruthAction::Office, b.slot, 1)?;
                        let eid = self.next_eid;
                        self.next_eid += 1;
                        TruthV1 {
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
                            target: pace_core::catalog::Target::Desk,
                            kind: pace_core::catalog::Kind::Connect,
                            result,
                        }
                    } else {
                        let f = &self.fg[self.fg_cursor];
                        self.fg_cursor += 1;
                        let action = TruthAction::from(f.action);
                        let result = self.stubs.execute_trial(action, f.slot, f.attempt)?;
                        if result != f.result {
                            return Err(SchemaError::new("stub_result_mismatch", None, None));
                        }
                        let eid = self.next_eid;
                        self.next_eid += 1;
                        TruthV1 {
                            v: 1,
                            eid,
                            t_ms: f.t_ms,
                            stream: Stream::Fg,
                            index: f.p,
                            stage: Some(f.stage),
                            attack: f.attack.map(str::to_string),
                            action,
                            slot: f.slot,
                            attempt: f.attempt,
                            target: f.target,
                            kind: f.kind,
                            result,
                        }
                    };

                    let obs = Observation {
                        eid: row.eid,
                        t_ms: row.t_ms,
                        kind: row.kind,
                        target: row.target,
                        slot: row.slot,
                        result: row.result,
                    };
                    if let Some(engine) = self.sensors.as_mut() {
                        engine.on_observation(&obs)?;
                    }
                    let line = canonical_json_line(&row)?;
                    self.truth_hasher.update(line.as_bytes());
                    self.order_entries.push(OrderEntry {
                        id: row.eid,
                        kind: OrderKind::Event,
                    });
                    self.events_sent += 1;
                    used += 1;
                    out.push(WireFrame::Event(Box::new(row)));
                }
                (None, Some(al_t)) => {
                    if let Some(engine) = self.sensors.as_mut() {
                        self.ready_alerts = engine.pop_due_alerts(al_t)?;
                    }
                    continue;
                }
                (None, None) => {
                    // All events and alerts drained up to H + D!
                    let engine = self
                        .sensors
                        .take()
                        .ok_or_else(|| SchemaError::new("missing_sensor_engine", None, None))?;
                    let deliveries = engine.finish()?;
                    let order_sha256 = compute_order_sha256(&self.order_entries)?;
                    let truth_sha256 = finalize_sha256(&mut self.truth_hasher);
                    let alerts_sha256 = finalize_sha256(&mut self.alerts_hasher);
                    let collection = self.stubs.collection_state();
                    self.finished = true;
                    out.push(WireFrame::Done(DoneBody {
                        id: grant_id,
                        used,
                        end_ms: self.end_ms,
                        events: self.events_sent,
                        alerts: self.alerts_sent,
                        truth_sha256,
                        alerts_sha256,
                        audit: AuditV1 {
                            order_sha256,
                            deliveries,
                            collection,
                        },
                    }));
                    return Ok(out);
                }
            }
        }

        // Stopped due to budget or time limit: emit Yield and pause cleanly.
        out.push(WireFrame::Yield(YieldBody { id: grant_id, used }));
        Ok(out)
    }
}

fn finalize_sha256(hasher: &mut Sha256) -> String {
    use std::fmt::Write as _;
    let taken = std::mem::replace(hasher, Sha256::new());
    let digest = taken.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use pace_core::fixtures::FIXTURE_SHA256_V1;
    use pace_core::schema::{LabV1, Profile, SensorsV1, parse_scenario_toml};
    use pace_core::wire::{PrepareBody, WireFrame};

    use super::ReplaySession;

    #[test]
    fn replay_session_yields_on_budget_and_expiry_and_resumes_cleanly() -> Result<(), Box<dyn Error>>
    {
        let scenario = parse_scenario_toml(include_bytes!("../../../examples/boundary.toml"))?;
        let prep = PrepareBody {
            scenario,
            lab: LabV1::default(),
            sensors: SensorsV1::default(),
            profile: Profile::Human,
            seed: 7,
        };
        let (mut session, _) = ReplaySession::prepare(&prep, FIXTURE_SHA256_V1.into())?;

        let f1 = session.step_grant(1, 3, 1000, || 10)?;
        assert_eq!(f1.len(), 4);
        assert!(matches!(
            f1.last(),
            Some(WireFrame::Yield(y)) if y.id == 1 && y.used == 3
        ));

        let f2 = session.step_grant(2, 64, 500, || 500)?;
        assert_eq!(f2.len(), 1);
        assert!(matches!(
            f2[0],
            WireFrame::Yield(y) if y.id == 2 && y.used == 0
        ));

        let f3 = session.step_grant(3, 64, 1000, || 10)?;
        assert_eq!(f3.len(), 8);
        assert!(matches!(
            f3.last(),
            Some(WireFrame::Done(d)) if d.id == 3 && d.used == 7 && d.events == 8 && d.alerts == 2
        ));
        Ok(())
    }
}
