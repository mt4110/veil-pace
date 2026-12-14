//! Static catalog `catalog-v1` of synthetic actions, targets, kinds, and ATT&CK references.

use serde::{Deserialize, Serialize};

/// Execution stage identifier (`S1` through `S8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Stage {
    /// S1: Initial catalog survey.
    S1,
    /// S2: Entry request.
    S2,
    /// S3: Configuration and decoy reads.
    S3,
    /// S4: Auth sampling and account creation.
    S4,
    /// S5: Job markers and periodic heartbeat pulses.
    S5,
    /// S6: Peer linked lookup.
    S6,
    /// S7: Table count and sample rows.
    S7,
    /// S8: Delivery to sink.
    S8,
}

impl Stage {
    /// Returns the canonical ASCII name (`"S1"`..`"S8"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::S1 => "S1",
            Self::S2 => "S2",
            Self::S3 => "S3",
            Self::S4 => "S4",
            Self::S5 => "S5",
            Self::S6 => "S6",
            Self::S7 => "S7",
            Self::S8 => "S8",
        }
    }
}

/// Synthetic target identifier in the in-memory lab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    /// Allowed service catalog.
    Catalog,
    /// Public render/request handler.
    Render,
    /// Synthetic configuration store.
    Store,
    /// Synthetic decoy file bait.
    Bait,
    /// Synthetic authentication stub.
    Auth,
    /// Synthetic collection sink.
    Sink,
    /// Synthetic trusted peer.
    Peer,
    /// Synthetic data table.
    Table,
    /// Synthetic benign office desk.
    Desk,
}

impl Target {
    /// Returns the canonical ASCII name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Catalog => "catalog",
            Self::Render => "render",
            Self::Store => "store",
            Self::Bait => "bait",
            Self::Auth => "auth",
            Self::Sink => "sink",
            Self::Peer => "peer",
            Self::Table => "table",
            Self::Desk => "desk",
        }
    }
}

/// Observation kind emitted by synthetic stubs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Connection attempt / observation.
    Connect,
    /// Request to entry endpoint.
    Request,
    /// File or store read.
    Read,
    /// Authentication decision.
    Decision,
    /// Account / enrollment created.
    Created,
    /// Job start marker.
    JobStart,
    /// Periodic heartbeat pulse.
    Heartbeat,
    /// Peer lookup.
    Lookup,
    /// Table row count.
    Count,
    /// Table row sample.
    Sample,
    /// Sink receipt.
    Receipt,
}

impl Kind {
    /// Returns the canonical ASCII name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Request => "request",
            Self::Read => "read",
            Self::Decision => "decision",
            Self::Created => "created",
            Self::JobStart => "job_start",
            Self::Heartbeat => "heartbeat",
            Self::Lookup => "lookup",
            Self::Count => "count",
            Self::Sample => "sample",
            Self::Receipt => "receipt",
        }
    }
}

/// Action result emitted by a stub transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionResult {
    /// Action succeeded.
    Ok,
    /// Action denied.
    Denied,
    /// Action failed with a retryable status.
    Retryable,
}

impl ActionResult {
    /// Returns the canonical ASCII name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::Retryable => "retryable",
        }
    }
}

/// Action identifier in `catalog-v1`, ordered strictly by catalog table order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// S1: survey (3 slots, parallelizable).
    Survey,
    /// S2: entry (1 slot, retryable then ok).
    Entry,
    /// S3: config_read (3 slots, parallelizable).
    ConfigRead,
    /// S3: decoy_read (1 slot).
    DecoyRead,
    /// S4: auth_sample (3 slots, parallelizable, denied).
    AuthSample,
    /// S4: enroll (2 slots, parallelizable).
    Enroll,
    /// S5: marker (2 slots).
    Marker,
    /// S5: pulse (85 slots).
    Pulse,
    /// S6: linked_read (1 slot).
    LinkedRead,
    /// S7: count_rows (1 slot).
    CountRows,
    /// S7: sample_rows (1 slot, requires count_rows).
    SampleRows,
    /// S8: deliver (1 slot, requires sample_rows).
    Deliver,
}

/// Static specification of a catalog action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionSpec {
    /// Canonical action enum.
    pub action: Action,
    /// Action string name.
    pub name: &'static str,
    /// Stage to which this action belongs.
    pub stage: Stage,
    /// Target stub name.
    pub target: Target,
    /// Observation kind emitted.
    pub kind: Kind,
    /// Number of slots for this action.
    pub slots: u16,
    /// Whether consecutive independent slots can share a virtual timestamp.
    pub parallelizable: bool,
    /// Reference ATT&CK technique identifier, if any.
    pub attack: Option<&'static str>,
}

/// Complete `catalog-v1` table in canonical order.
pub const CATALOG_V1: [ActionSpec; 12] = [
    ActionSpec {
        action: Action::Survey,
        name: "survey",
        stage: Stage::S1,
        target: Target::Catalog,
        kind: Kind::Connect,
        slots: 3,
        parallelizable: true,
        attack: Some("T1595"),
    },
    ActionSpec {
        action: Action::Entry,
        name: "entry",
        stage: Stage::S2,
        target: Target::Render,
        kind: Kind::Request,
        slots: 1,
        parallelizable: false,
        attack: Some("T1190"),
    },
    ActionSpec {
        action: Action::ConfigRead,
        name: "config_read",
        stage: Stage::S3,
        target: Target::Store,
        kind: Kind::Read,
        slots: 3,
        parallelizable: true,
        attack: Some("T1552"),
    },
    ActionSpec {
        action: Action::DecoyRead,
        name: "decoy_read",
        stage: Stage::S3,
        target: Target::Bait,
        kind: Kind::Read,
        slots: 1,
        parallelizable: false,
        attack: Some("T1552"),
    },
    ActionSpec {
        action: Action::AuthSample,
        name: "auth_sample",
        stage: Stage::S4,
        target: Target::Auth,
        kind: Kind::Decision,
        slots: 3,
        parallelizable: true,
        attack: Some("T1110.003"),
    },
    ActionSpec {
        action: Action::Enroll,
        name: "enroll",
        stage: Stage::S4,
        target: Target::Auth,
        kind: Kind::Created,
        slots: 2,
        parallelizable: true,
        attack: Some("T1136"),
    },
    ActionSpec {
        action: Action::Marker,
        name: "marker",
        stage: Stage::S5,
        target: Target::Render,
        kind: Kind::JobStart,
        slots: 2,
        parallelizable: false,
        attack: None,
    },
    ActionSpec {
        action: Action::Pulse,
        name: "pulse",
        stage: Stage::S5,
        target: Target::Sink,
        kind: Kind::Heartbeat,
        slots: 85,
        parallelizable: false,
        attack: Some("T1071.001"),
    },
    ActionSpec {
        action: Action::LinkedRead,
        name: "linked_read",
        stage: Stage::S6,
        target: Target::Peer,
        kind: Kind::Lookup,
        slots: 1,
        parallelizable: false,
        attack: Some("T1021"),
    },
    ActionSpec {
        action: Action::CountRows,
        name: "count_rows",
        stage: Stage::S7,
        target: Target::Table,
        kind: Kind::Count,
        slots: 1,
        parallelizable: false,
        attack: Some("T1213.006"),
    },
    ActionSpec {
        action: Action::SampleRows,
        name: "sample_rows",
        stage: Stage::S7,
        target: Target::Table,
        kind: Kind::Sample,
        slots: 1,
        parallelizable: false,
        attack: Some("T1213.006"),
    },
    ActionSpec {
        action: Action::Deliver,
        name: "deliver",
        stage: Stage::S8,
        target: Target::Sink,
        kind: Kind::Receipt,
        slots: 1,
        parallelizable: false,
        attack: Some("T1041"),
    },
];

impl Action {
    /// Returns the static catalog specification for this action.
    #[must_use]
    pub const fn spec(self) -> &'static ActionSpec {
        &CATALOG_V1[self as usize]
    }

    /// Returns the zero-based table index in `CATALOG_V1`.
    #[must_use]
    pub const fn table_index(self) -> usize {
        self as usize
    }

    /// Returns the canonical ASCII name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.spec().name
    }
}
