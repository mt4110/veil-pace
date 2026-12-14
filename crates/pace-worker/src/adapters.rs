//! In-memory finite state machine stubs and `DecoyAdapter`.

use std::collections::BTreeMap;

use pace_core::catalog::{Action, ActionResult, Kind, Target};
use pace_core::clock::TruthAction;
use pace_core::evidence::CollectionState;
use pace_core::fixtures::{FIXTURE_TAG_V1, FixtureRecordV1, generate_fixture_v1};
use pace_core::rules::Observation;
use pace_core::schema::SchemaError;

/// Adapter converting synthetic decoy contact events into sanitized `Observation` values.
#[derive(Debug, Clone, Copy)]
pub struct DecoyAdapter;

impl DecoyAdapter {
    /// Normalizes a local decoy slot contact into an `Observation` without external paths or URLs.
    #[must_use]
    pub const fn normalize(local_slot: u16, observed_at_ms: u64, eid: u32) -> Observation {
        Observation {
            eid,
            t_ms: observed_at_ms,
            kind: Kind::Read,
            target: Target::Bait,
            slot: local_slot,
            result: ActionResult::Ok,
        }
    }
}

/// Finite state machine executing fixed `fixture-v1` transitions in memory.
#[derive(Debug)]
pub struct StubMachine {
    records: BTreeMap<(Target, Kind, u16), FixtureRecordV1>,
    bait_reads: u32,
    enrolled_slots: [bool; 2],
    markers: Vec<u16>,
    count: Option<u8>,
    sample_ids: Vec<u8>,
    receipt: Option<u8>,
}

impl StubMachine {
    /// Initializes a clean `StubMachine` from the embedded `fixture-v1` generator.
    pub fn new() -> Result<Self, SchemaError> {
        let fixtures = generate_fixture_v1();
        let mut records = BTreeMap::new();
        for rec in fixtures {
            if rec.tag != FIXTURE_TAG_V1 {
                return Err(SchemaError::new("invalid_fixture_tag", None, None));
            }
            if records
                .insert((rec.target, rec.kind, rec.slot), rec)
                .is_some()
            {
                return Err(SchemaError::new("duplicate_fixture_key", None, None));
            }
        }
        Ok(Self {
            records,
            bait_reads: 0,
            enrolled_slots: [false; 2],
            markers: Vec::new(),
            count: None,
            sample_ids: Vec::new(),
            receipt: None,
        })
    }

    /// Executes one scheduled stub transition at virtual time `t_ms` and returns the resulting `ActionResult`.
    pub fn execute_trial(
        &mut self,
        action: TruthAction,
        slot: u16,
        attempt: u8,
    ) -> Result<ActionResult, SchemaError> {
        let (target, kind) = match action {
            TruthAction::Office => (Target::Desk, Kind::Connect),
            TruthAction::Survey => (Target::Catalog, Kind::Connect),
            TruthAction::Entry => (Target::Render, Kind::Request),
            TruthAction::ConfigRead => (Target::Store, Kind::Read),
            TruthAction::DecoyRead => (Target::Bait, Kind::Read),
            TruthAction::AuthSample => (Target::Auth, Kind::Decision),
            TruthAction::Enroll => (Target::Auth, Kind::Created),
            TruthAction::Marker => (Target::Render, Kind::JobStart),
            TruthAction::Pulse => (Target::Sink, Kind::Heartbeat),
            TruthAction::LinkedRead => (Target::Peer, Kind::Lookup),
            TruthAction::CountRows => (Target::Table, Kind::Count),
            TruthAction::SampleRows => (Target::Table, Kind::Sample),
            TruthAction::Deliver => (Target::Sink, Kind::Receipt),
        };

        let rec = self
            .records
            .get(&(target, kind, slot))
            .ok_or_else(|| SchemaError::new("missing_fixture_record", None, None))?;
        if rec.value != slot {
            return Err(SchemaError::new("fixture_value_mismatch", None, None));
        }

        let res = match action {
            TruthAction::Entry => {
                if attempt == 1 {
                    ActionResult::Retryable
                } else if attempt == 2 {
                    ActionResult::Ok
                } else {
                    return Err(SchemaError::new("unexpected_attempt", None, None));
                }
            }
            TruthAction::DecoyRead => {
                self.bait_reads = self
                    .bait_reads
                    .checked_add(1)
                    .ok_or_else(|| SchemaError::new("bait_counter_overflow", None, None))?;
                ActionResult::Ok
            }
            TruthAction::AuthSample => ActionResult::Denied,
            TruthAction::Enroll => {
                let idx = usize::from(
                    slot.checked_sub(1)
                        .ok_or_else(|| SchemaError::new("invalid_slot", None, None))?,
                );
                if idx >= self.enrolled_slots.len() || self.enrolled_slots[idx] {
                    return Err(SchemaError::new("enroll_state_violation", None, None));
                }
                self.enrolled_slots[idx] = true;
                ActionResult::Ok
            }
            TruthAction::Marker => {
                self.markers.push(slot);
                ActionResult::Ok
            }
            TruthAction::CountRows => {
                self.count = Some(4);
                ActionResult::Ok
            }
            TruthAction::SampleRows => {
                if self.count != Some(4) {
                    return Err(SchemaError::new("sample_without_count", None, None));
                }
                self.sample_ids = vec![1, 2];
                ActionResult::Ok
            }
            TruthAction::Deliver => {
                if self.sample_ids != [1, 2] {
                    return Err(SchemaError::new("deliver_without_sample", None, None));
                }
                self.receipt = Some(2);
                ActionResult::Ok
            }
            TruthAction::Survey
            | TruthAction::ConfigRead
            | TruthAction::Pulse
            | TruthAction::LinkedRead
            | TruthAction::Office => ActionResult::Ok,
        };
        Ok(res)
    }

    /// Returns the current stub collection state (`AuditV1.collection`).
    #[must_use]
    pub fn collection_state(&self) -> CollectionState {
        CollectionState {
            count: self.count,
            sample_ids: self.sample_ids.clone(),
            receipt: self.receipt,
        }
    }
}

/// Maps `Action` to `TruthAction`.
#[must_use]
pub fn action_to_truth_action(action: Action) -> TruthAction {
    TruthAction::from(action)
}
