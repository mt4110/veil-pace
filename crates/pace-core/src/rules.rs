//! Detection rules, sanitized `Observation`, `AlertV1`, and rule self-receipts (`Delivery`).

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::catalog::{Action, ActionResult, Kind, Target};
use crate::schema::{ScenarioV1, SchemaError, SensorsV1, canonical_json_line};

/// Rule identifier in canonical §9.2 table order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleId {
    /// `decoy / touch`: single bait read (`ok`).
    Touch,
    /// `auth / failures`: auth decision `denied` rate.
    Failures,
    /// `auth / creation`: auth `created` (`ok`) rate.
    Creation,
    /// `activity / connections`: same-target `connect` (`ok`) rate.
    Connections,
    /// `activity / jobs`: same-target `job_start` (`ok`) rate.
    Jobs,
}

impl RuleId {
    /// All 5 product rules in §9.2 table order.
    pub const ALL: [Self; 5] = [
        Self::Touch,
        Self::Failures,
        Self::Creation,
        Self::Connections,
        Self::Jobs,
    ];

    /// Canonical ASCII rule name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Touch => "touch",
            Self::Failures => "failures",
            Self::Creation => "creation",
            Self::Connections => "connections",
            Self::Jobs => "jobs",
        }
    }

    /// Sensor owning this rule.
    #[must_use]
    pub const fn sensor(self) -> SensorId {
        match self {
            Self::Touch => SensorId::Decoy,
            Self::Failures | Self::Creation => SensorId::Auth,
            Self::Connections | Self::Jobs => SensorId::Activity,
        }
    }

    /// Rule classification (`content` or `pace`).
    #[must_use]
    pub const fn class(self) -> RuleClass {
        match self {
            Self::Touch => RuleClass::Content,
            Self::Failures | Self::Creation | Self::Connections | Self::Jobs => RuleClass::Pace,
        }
    }

    /// Rule severity.
    #[must_use]
    pub const fn severity(self) -> Severity {
        match self {
            Self::Touch => Severity::High,
            Self::Failures | Self::Creation => Severity::Medium,
            Self::Connections | Self::Jobs => Severity::Low,
        }
    }
}

/// Sensor identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorId {
    /// Decoy file sensor.
    Decoy,
    /// Authentication sensor.
    Auth,
    /// Activity sensor.
    Activity,
}

impl SensorId {
    /// Canonical ASCII name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Decoy => "decoy",
            Self::Auth => "auth",
            Self::Activity => "activity",
        }
    }
}

/// Rule class (`content` or `pace`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleClass {
    /// Content-triggered rule (e.g. decoy touch).
    Content,
    /// Pace/time-window rule.
    Pace,
}

impl RuleClass {
    /// Canonical ASCII name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Content => "content",
            Self::Pace => "pace",
        }
    }
}

/// Alert severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Low severity.
    Low,
    /// Medium severity.
    Medium,
    /// High severity.
    High,
}

/// Sanitized observation passed to sensors (no ground-truth stage/stream/seed/profile).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    /// Monotonic global event ID (`1..`).
    pub eid: u32,
    /// Virtual timestamp in ms.
    pub t_ms: u64,
    /// Observation kind.
    pub kind: Kind,
    /// Synthetic target.
    pub target: Target,
    /// 1-based slot.
    pub slot: u16,
    /// Action result.
    pub result: ActionResult,
}

/// Finding returned synchronously by a rule for the current observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Firing rule.
    pub rule: RuleId,
    /// Evidence `eid` list (1..=16, strictly ascending, ending at current observation `eid`).
    pub evidence: Vec<u32>,
}

/// Alert record emitted after `delivery_ms` (`AlertV1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertV1 {
    /// Schema version (`1`).
    pub v: u16,
    /// 1-based alert sequence ID assigned in output order.
    pub aid: u32,
    /// Virtual arrival timestamp in ms (`last_evidence_t_ms + delivery_ms`).
    pub t_ms: u64,
    /// Sensor identifier.
    pub sensor: SensorId,
    /// Rule identifier.
    pub rule: RuleId,
    /// Rule class.
    pub class: RuleClass,
    /// Target observed in the evidence.
    pub target: Target,
    /// Alert severity.
    pub severity: Severity,
    /// Strictly ascending, duplicate-free `eid` list (`1..=16`).
    pub evidence: Vec<u32>,
}

/// Rule self-receipt recorded at rule completion (`Delivery`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delivery {
    /// Rule ID.
    pub rule: RuleId,
    /// Total observations processed by this rule (including non-matching observations).
    pub received: u32,
    /// SHA-256 of the canonical `Observation` JSONL stream seen by this rule.
    pub observations_sha256: String,
    /// Must be `true` once `finish()` is called.
    pub finished: bool,
}

/// Returns the enabled product rules in §9.2 table order.
#[must_use]
pub fn enabled_rules(sensors: &SensorsV1) -> Vec<RuleId> {
    let mut out = Vec::new();
    if sensors.touch.enabled {
        out.push(RuleId::Touch);
    }
    if sensors.failures.enabled {
        out.push(RuleId::Failures);
    }
    if sensors.creation.enabled {
        out.push(RuleId::Creation);
    }
    if sensors.connections.enabled {
        out.push(RuleId::Connections);
    }
    if sensors.jobs.enabled {
        out.push(RuleId::Jobs);
    }
    out
}

/// Checks whether at least one enabled rule can ever match an action in `scenario`
/// (used by `plan` to emit `no_applicable_rules` warning on stderr per §13).
#[must_use]
pub fn has_applicable_fg_rule(scenario: &ScenarioV1, sensors: &SensorsV1) -> bool {
    scenario.actions.iter().any(|a| match a {
        Action::DecoyRead => sensors.touch.enabled,
        Action::AuthSample => sensors.failures.enabled,
        Action::Enroll => sensors.creation.enabled,
        Action::Survey => sensors.connections.enabled,
        Action::Marker => sensors.jobs.enabled,
        _ => false,
    })
}

/// Per-rule isolated detector state tracking its own observation receipt hash.
#[derive(Debug)]
struct RuleDetector {
    rule: RuleId,
    count_threshold: u8,
    window_ms: u32,
    queues: BTreeMap<Target, VecDeque<(u32, u64)>>,
    received: u32,
    hasher: Sha256,
    finished: bool,
}

impl RuleDetector {
    fn new(rule: RuleId, count_threshold: u8, window_ms: u32) -> Self {
        Self {
            rule,
            count_threshold,
            window_ms,
            queues: BTreeMap::new(),
            received: 0,
            hasher: Sha256::new(),
            finished: false,
        }
    }

    fn on_event(&mut self, obs: &Observation) -> Result<Option<Finding>, SchemaError> {
        if self.finished {
            return Err(SchemaError::new("rule_already_finished", None, None));
        }
        // Record receipt on EVERY observation inside the rule itself.
        let line = canonical_json_line(obs)?;
        self.hasher.update(line.as_bytes());
        self.received = self
            .received
            .checked_add(1)
            .ok_or_else(|| SchemaError::new("observation_count_overflow", None, None))?;

        let finding = match self.rule {
            RuleId::Touch => {
                if obs.target == Target::Bait
                    && obs.kind == Kind::Read
                    && obs.result == ActionResult::Ok
                {
                    Some(Finding {
                        rule: RuleId::Touch,
                        evidence: vec![obs.eid],
                    })
                } else {
                    None
                }
            }
            RuleId::Failures => {
                if obs.kind == Kind::Decision && obs.result == ActionResult::Ok {
                    self.queues.remove(&obs.target);
                    None
                } else if obs.kind == Kind::Decision && obs.result == ActionResult::Denied {
                    self.push_window(obs)
                } else {
                    None
                }
            }
            RuleId::Creation => {
                if obs.kind == Kind::Created && obs.result == ActionResult::Ok {
                    self.push_window(obs)
                } else {
                    None
                }
            }
            RuleId::Connections => {
                if obs.kind == Kind::Connect && obs.result == ActionResult::Ok {
                    self.push_window(obs)
                } else {
                    None
                }
            }
            RuleId::Jobs => {
                if obs.kind == Kind::JobStart && obs.result == ActionResult::Ok {
                    self.push_window(obs)
                } else {
                    None
                }
            }
        };

        Ok(finding)
    }

    fn push_window(&mut self, obs: &Observation) -> Option<Finding> {
        let q = self.queues.entry(obs.target).or_default();
        let window = u64::from(self.window_ms);
        while let Some(&(_, old_t)) = q.front() {
            if obs.t_ms.saturating_sub(old_t) > window {
                q.pop_front();
            } else {
                break;
            }
        }
        q.push_back((obs.eid, obs.t_ms));
        if q.len() == usize::from(self.count_threshold) {
            let evidence: Vec<u32> = q.drain(..).map(|(eid, _)| eid).collect();
            Some(Finding {
                rule: self.rule,
                evidence,
            })
        } else {
            None
        }
    }

    fn finish(mut self) -> Result<Delivery, SchemaError> {
        if self.finished {
            return Err(SchemaError::new("rule_already_finished", None, None));
        }
        self.finished = true;
        let digest = self.hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        Ok(Delivery {
            rule: self.rule,
            received: self.received,
            observations_sha256: hex,
            finished: true,
        })
    }
}

/// Pending scheduled alert waiting for its virtual arrival timestamp `t_ms`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingAlert {
    t_ms: u64,
    last_eid: u32,
    rule: RuleId,
    target: Target,
    evidence: Vec<u32>,
}

/// Deterministic sensor engine holding all enabled product rules and pending alert queue.
#[derive(Debug)]
pub struct SensorEngine {
    delivery_ms: u32,
    detectors: Vec<RuleDetector>,
    pending: Vec<PendingAlert>,
    next_aid: u32,
    last_eid: u32,
}

impl SensorEngine {
    /// Builds a `SensorEngine` from validated `SensorsV1`.
    pub fn new(sensors: &SensorsV1) -> Result<Self, SchemaError> {
        let mut detectors = Vec::new();
        if sensors.touch.enabled {
            detectors.push(RuleDetector::new(RuleId::Touch, 1, 0));
        }
        if sensors.failures.enabled {
            detectors.push(RuleDetector::new(
                RuleId::Failures,
                sensors.failures.count,
                sensors.failures.window_ms,
            ));
        }
        if sensors.creation.enabled {
            detectors.push(RuleDetector::new(
                RuleId::Creation,
                sensors.creation.count,
                sensors.creation.window_ms,
            ));
        }
        if sensors.connections.enabled {
            detectors.push(RuleDetector::new(
                RuleId::Connections,
                sensors.connections.count,
                sensors.connections.window_ms,
            ));
        }
        if sensors.jobs.enabled {
            detectors.push(RuleDetector::new(
                RuleId::Jobs,
                sensors.jobs.count,
                sensors.jobs.window_ms,
            ));
        }
        if detectors.is_empty() {
            return Err(SchemaError::new("all_rules_disabled", None, None));
        }
        Ok(Self {
            delivery_ms: sensors.delivery_ms,
            detectors,
            pending: Vec::new(),
            next_aid: 1,
            last_eid: 0,
        })
    }

    /// Processes a single sanitized `Observation` in strict ascending `eid` order.
    pub fn on_observation(&mut self, obs: &Observation) -> Result<(), SchemaError> {
        if obs.eid != self.last_eid + 1 {
            return Err(SchemaError::new("non_contiguous_eid", None, None));
        }
        self.last_eid = obs.eid;
        for det in &mut self.detectors {
            if let Some(finding) = det.on_event(obs)? {
                validate_finding(&finding, obs.eid)?;
                let arrive_ms = obs
                    .t_ms
                    .checked_add(u64::from(self.delivery_ms))
                    .ok_or_else(|| SchemaError::new("alert_time_overflow", None, None))?;
                self.pending.push(PendingAlert {
                    t_ms: arrive_ms,
                    last_eid: obs.eid,
                    rule: finding.rule,
                    target: obs.target,
                    evidence: finding.evidence,
                });
            }
        }
        Ok(())
    }

    /// Returns the earliest pending alert arrival time, if any.
    #[must_use]
    pub fn next_alert_ms(&self) -> Option<u64> {
        self.pending.iter().map(|p| p.t_ms).min()
    }

    /// Pops all alerts scheduled at or before `up_to_ms` in §10.1 deterministic tie-break order.
    pub fn pop_due_alerts(&mut self, up_to_ms: u64) -> Result<Vec<AlertV1>, SchemaError> {
        let mut due = Vec::new();
        let mut keep = Vec::new();
        for p in self.pending.drain(..) {
            if p.t_ms <= up_to_ms {
                due.push(p);
            } else {
                keep.push(p);
            }
        }
        self.pending = keep;
        due.sort_by(|a, b| {
            a.t_ms
                .cmp(&b.t_ms)
                .then_with(|| a.last_eid.cmp(&b.last_eid))
                .then_with(|| a.rule.cmp(&b.rule))
                .then_with(|| a.evidence.cmp(&b.evidence))
        });

        let mut alerts = Vec::with_capacity(due.len());
        for p in due {
            let aid = self.next_aid;
            self.next_aid = self
                .next_aid
                .checked_add(1)
                .ok_or_else(|| SchemaError::new("aid_overflow", None, None))?;
            alerts.push(AlertV1 {
                v: 1,
                aid,
                t_ms: p.t_ms,
                sensor: p.rule.sensor(),
                rule: p.rule,
                class: p.rule.class(),
                target: p.target,
                severity: p.rule.severity(),
                evidence: p.evidence,
            });
        }
        Ok(alerts)
    }

    /// Finishes all enabled detectors exactly once and returns `Delivery` records in `enabled` order.
    pub fn finish(self) -> Result<Vec<Delivery>, SchemaError> {
        if !self.pending.is_empty() {
            return Err(SchemaError::new("unflushed_alerts", None, None));
        }
        let mut deliveries = Vec::with_capacity(self.detectors.len());
        for det in self.detectors {
            deliveries.push(det.finish()?);
        }
        Ok(deliveries)
    }
}

fn validate_finding(finding: &Finding, current_eid: u32) -> Result<(), SchemaError> {
    if finding.evidence.is_empty() || finding.evidence.len() > 16 {
        return Err(SchemaError::new("invalid_evidence_len", None, None));
    }
    let mut prev: Option<u32> = None;
    for &eid in &finding.evidence {
        if let Some(p) = prev
            && eid <= p
        {
            return Err(SchemaError::new("unsorted_or_dup_evidence", None, None));
        }
        prev = Some(eid);
    }
    if finding.evidence.last().copied() != Some(current_eid) {
        return Err(SchemaError::new("evidence_tail_mismatch", None, None));
    }
    Ok(())
}
