//! Evidence schemas (`AuditV1`, `ManifestV1`, `PartialV1`, `OrderEntry`) and canonical helpers.

use serde::{Deserialize, Serialize};

use crate::rules::Delivery;
use crate::schema::{
    LabV1, Profile, ScenarioV1, SchemaError, SensorsV1, canonical_json_line, sha256_hex,
};

/// Stub collection state recorded at the end of a run (`CollectionState`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectionState {
    /// Row count returned by `count_rows` (`4` after execution, `null` before).
    pub count: Option<u8>,
    /// Synthetic row IDs retained by `sample_rows` (`[1, 2]` after execution, `[]` before).
    pub sample_ids: Vec<u8>,
    /// Receipt count recorded by `deliver` (`2` after execution, `null` before).
    pub receipt: Option<u8>,
}

/// Complete audit record verified by the supervisor (`AuditV1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditV1 {
    /// SHA-256 of canonical `OrderEntry` JSONL reflecting actual event/alert arrival order.
    pub order_sha256: String,
    /// Per-rule self-receipts in `enabled` order.
    pub deliveries: Vec<Delivery>,
    /// Final stub collection state.
    pub collection: CollectionState,
}

/// Frame kind in the combined event/alert order log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderKind {
    /// Truth event frame (`id` = `eid`).
    Event,
    /// Alert frame (`id` = `aid`).
    Alert,
}

/// One entry in the combined event/alert order JSONL (`order_sha256`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderEntry {
    /// `eid` for `event`, `aid` for `alert`.
    pub id: u32,
    /// Frame kind.
    pub kind: OrderKind,
}

/// Computes `order_sha256` from a slice of `OrderEntry` items.
pub fn compute_order_sha256(entries: &[OrderEntry]) -> Result<String, SchemaError> {
    let mut jsonl = String::new();
    for entry in entries {
        jsonl.push_str(&canonical_json_line(entry)?);
    }
    Ok(sha256_hex(jsonl.as_bytes()))
}

/// Component versions recorded in `ManifestV1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionsV1 {
    /// Catalog version (`1`).
    pub catalog: u16,
    /// Pace table version (`1`).
    pub pace: u16,
    /// Fixture version (`1`).
    pub fixture: u16,
    /// Clock semantics version (`1`).
    pub clock: u16,
    /// Wire protocol version (`1` for product, `255` for T).
    pub wire: u16,
    /// Rules version (`1` for product, `255` for T).
    pub rules: u16,
}

impl VersionsV1 {
    /// Canonical product versions for v1.
    #[must_use]
    pub const fn product_v1() -> Self {
        Self {
            catalog: 1,
            pace: 1,
            fixture: 1,
            clock: 1,
            wire: 1,
            rules: 1,
        }
    }
}

/// Verified binary provenance recorded in `ManifestV1.build`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildInfoV1 {
    /// Product release version.
    pub version: String,
    /// Target architecture (`x86_64` or `aarch64`).
    pub arch: String,
    /// Verified CLI SHA-256.
    pub cli_sha256: String,
    /// Verified worker SHA-256.
    pub worker_sha256: String,
    /// Verified launcher SHA-256.
    pub launcher_sha256: String,
    /// Cargo.lock SHA-256 from deployment record.
    pub lock_sha256: String,
}

/// Output artifact SHA-256 digests recorded in `ManifestV1.logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogHashesV1 {
    /// SHA-256 of `truth.jsonl`.
    pub truth_sha256: String,
    /// SHA-256 of `alerts.jsonl`.
    pub alerts_sha256: String,
    /// SHA-256 of `report.json`.
    pub report_json_sha256: String,
    /// SHA-256 of `report.md`.
    pub report_md_sha256: String,
}

/// Output row counts recorded in `ManifestV1.counts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestCountsV1 {
    /// Foreground trial count.
    pub fg: u32,
    /// Background trial count.
    pub bg: u32,
    /// Total alert count.
    pub alerts: u32,
}

/// Wall-clock and BOOTTIME elapsed timing recorded in `ManifestV1.timing`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimingInfoV1 {
    /// UTC start timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    pub started_utc: String,
    /// UTC end timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    pub ended_utc: String,
    /// Monotonic BOOTTIME duration in milliseconds.
    pub elapsed_ms: u64,
}

/// Complete run provenance manifest (`ManifestV1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestV1 {
    /// Manifest format version (`1`).
    pub v: u16,
    /// Must be `"complete"`.
    pub state: String,
    /// Normalized scenario.
    pub scenario: ScenarioV1,
    /// Normalized lab config.
    pub lab: LabV1,
    /// Normalized sensor config.
    pub sensors: SensorsV1,
    /// Pace profile.
    pub profile: Profile,
    /// Jitter seed.
    pub seed: u32,
    /// Component versions.
    pub versions: VersionsV1,
    /// Verified binary hashes and target architecture.
    pub build: BuildInfoV1,
    /// Canonical input hash.
    pub input_sha256: String,
    /// Canonical fixture hash.
    pub fixture_sha256: String,
    /// Canonical plan hash.
    pub plan_sha256: String,
    /// Canonical output artifact hashes.
    pub logs: LogHashesV1,
    /// Output row counts.
    pub counts: ManifestCountsV1,
    /// Verified audit data.
    pub audit: AuditV1,
    /// Passed preflight checks (`["P1","P2","P3","P4","P5","P6"]`).
    pub checks: Vec<String>,
    /// Execution timestamps and elapsed ms.
    pub timing: TimingInfoV1,
}

/// Incomplete run marker written on abort before completion (`partial.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartialV1 {
    /// Marker format version (`1`).
    pub v: u16,
    /// Must be `"partial"`.
    pub state: String,
    /// Fixed machine-readable abort reason.
    pub reason: String,
    /// Contiguous verified/saved `truth` events count.
    pub events: u32,
    /// Contiguous verified/saved `alerts` count.
    pub alerts: u32,
}
