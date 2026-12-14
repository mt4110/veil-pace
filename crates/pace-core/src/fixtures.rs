//! Deterministic synthetic fixture generator (`fixture-v1`, 108 records).

use serde::{Deserialize, Serialize};

use crate::catalog::{CATALOG_V1, Kind, Target};
use crate::schema::{SchemaError, canonical_json_line, sha256_hex};

/// Synthetic fixture tag fixed for `fixture-v1`.
pub const FIXTURE_TAG_V1: &str = "vp-synthetic-v1";
/// Expected total record count in `fixture-v1`.
pub const FIXTURE_COUNT_V1: usize = 108;
/// Fixed SHA-256 of canonical `fixture-v1` JSONL (DESIGN.md §14.2).
pub const FIXTURE_SHA256_V1: &str =
    "b70e85c30f5d4163369b0b07a8cdf5ff28ac4e41cbd41ef9042ba987c129e6b8";

/// Single synthetic fixture record (`fixture-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureRecordV1 {
    /// Fixed synthetic tag (`"vp-synthetic-v1"`).
    pub tag: String,
    /// Target identifier.
    pub target: Target,
    /// Observation kind.
    pub kind: Kind,
    /// 1-based slot number.
    pub slot: u16,
    /// Small integer value equal to `slot`.
    pub value: u16,
}

/// Generates all 108 `fixture-v1` records in canonical §14.2 order:
/// 1) §8 catalog actions in table order, `slot = 1..=slots`
/// 2) background `desk` / `connect`, `slot = 1..=4`
#[must_use]
pub fn generate_fixture_v1() -> Vec<FixtureRecordV1> {
    let mut records = Vec::with_capacity(FIXTURE_COUNT_V1);
    for spec in &CATALOG_V1 {
        for slot in 1..=spec.slots {
            records.push(FixtureRecordV1 {
                tag: FIXTURE_TAG_V1.to_string(),
                target: spec.target,
                kind: spec.kind,
                slot,
                value: slot,
            });
        }
    }
    for slot in 1..=4_u16 {
        records.push(FixtureRecordV1 {
            tag: FIXTURE_TAG_V1.to_string(),
            target: Target::Desk,
            kind: Kind::Connect,
            slot,
            value: slot,
        });
    }
    records
}

/// Serializes `fixture-v1` to canonical JSONL and returns `(jsonl, sha256_hex)`.
pub fn fixture_v1_jsonl_and_hash() -> Result<(String, String), SchemaError> {
    let records = generate_fixture_v1();
    let mut out = String::new();
    for rec in &records {
        out.push_str(&canonical_json_line(rec)?);
    }
    let hash = sha256_hex(out.as_bytes());
    Ok((out, hash))
}
