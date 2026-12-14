//! Control protocol `wire-v1` frame types, strict JSON validation, and framing helpers.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::clock::TruthV1;
use crate::evidence::AuditV1;
use crate::rules::{AlertV1, RuleId};
use crate::schema::{LabV1, Profile, ScenarioV1, SchemaError, SensorsV1, canonical_json_line};

/// Protocol version for product runs.
pub const WIRE_VERSION_V1: u16 = 1;
/// Protocol version reserved exclusively for isolated `T` fixtures.
pub const WIRE_VERSION_TEST: u16 = 255;
/// Maximum line length for a single `wire-v1` frame including LF (`8 KiB`).
pub const MAX_WIRE_FRAME_BYTES: usize = 8192;
/// Maximum allowed JSON nesting depth in a `wire-v1` frame.
pub const MAX_WIRE_JSON_DEPTH: usize = 8;
/// Maximum data frames (`event` + `alert`) per `grant`.
pub const MAX_GRANT_BUDGET: u8 = 64;
/// Maximum real-time duration per `grant` in milliseconds.
pub const MAX_GRANT_MS: u64 = 100;

/// Wire frame envelope (`{v, seq, kind, body}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireEnvelope<T> {
    /// Protocol version (`1` for product, `255` for T).
    pub v: u16,
    /// Monotonic per-direction sequence number starting at 1.
    pub seq: u32,
    /// Frame kind tag.
    pub kind: String,
    /// Typed frame payload.
    pub body: T,
}

/// Typed `wire-v1` frames exchanged between supervisor and worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireFrame {
    /// Worker -> Supervisor: startup readiness and initial probe results.
    Ready(ReadyBody),
    /// Supervisor -> Worker: normalized run inputs.
    Prepare(PrepareBody),
    /// Worker -> Supervisor: planned counts, hashes, and enabled rules.
    Prepared(PreparedBody),
    /// Supervisor -> Worker: execution budget and BOOTTIME deadline.
    Grant(GrantBody),
    /// Worker -> Supervisor: one executed `TruthV1` row.
    Event(Box<TruthV1>),
    /// Worker -> Supervisor: one emitted `AlertV1` row.
    Alert(AlertV1),
    /// Worker -> Supervisor: end of grant (`budget` or `until` reached).
    Yield(YieldBody),
    /// Supervisor -> Worker: liveness/probe re-check request.
    Check(CheckBody),
    /// Worker -> Supervisor: re-check probe results.
    Checked(CheckedBody),
    /// Worker -> Supervisor: replay and drain complete.
    Done(DoneBody),
    /// Supervisor -> Worker: orderly shutdown request.
    Close(CloseBody),
}

/// Payload for `ready` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadyBody {
    /// Canonical SHA-256 of `fixture-v1`.
    pub fixture_sha256: String,
    /// Must be `true` after initial rtnetlink inspection.
    pub routes_local_only: bool,
    /// Negative `socket()` probe results (`["EPERM"; 4]`).
    pub probes: [String; 4],
}

/// Payload for `prepare` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrepareBody {
    /// Normalized scenario.
    pub scenario: ScenarioV1,
    /// Normalized lab config.
    pub lab: LabV1,
    /// Normalized sensor config.
    pub sensors: SensorsV1,
    /// Pace profile.
    pub profile: Profile,
    /// Deterministic jitter seed.
    pub seed: u32,
}

/// Payload for `prepared` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedBody {
    /// Foreground trial count.
    pub fg: u32,
    /// Background trial count.
    pub bg: u32,
    /// Planned `truth` JSONL SHA-256.
    pub plan_sha256: String,
    /// Fixture SHA-256.
    pub fixture_sha256: String,
    /// Normalized input SHA-256.
    pub input_sha256: String,
    /// Pace profile.
    pub profile: Profile,
    /// Seed.
    pub seed: u32,
    /// Enabled product rules in §9.2 table order.
    pub enabled: Vec<RuleId>,
}

/// Payload for `grant` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantBody {
    /// Matches the `seq` of the enclosing `grant` envelope.
    pub id: u32,
    /// Absolute `CLOCK_BOOTTIME` deadline in ms.
    pub until_boottime_ms: u64,
    /// Maximum data frames (`event` + `alert`) allowed in `1..=64`.
    pub budget: u8,
}

/// Payload for `yield` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct YieldBody {
    /// Corresponding `grant.id`.
    pub id: u32,
    /// Actual number of data frames sent under this grant.
    pub used: u8,
}

/// Payload for `check` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckBody {
    /// Matches the `seq` of the enclosing `check` envelope.
    pub id: u32,
}

/// Payload for `checked` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckedBody {
    /// Corresponding `check.id`.
    pub id: u32,
    /// Negative `socket()` probe results (`["EPERM"; 4]`).
    pub probes: [String; 4],
}

/// Payload for `done` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoneBody {
    /// Corresponding `grant.id`.
    pub id: u32,
    /// Data frames emitted in this final grant.
    pub used: u8,
    /// Virtual end time `H + D`.
    pub end_ms: u64,
    /// Total `truth` events emitted across the whole run.
    pub events: u32,
    /// Total `alerts` emitted across the whole run.
    pub alerts: u32,
    /// SHA-256 of canonical `truth` JSONL.
    pub truth_sha256: String,
    /// SHA-256 of canonical `alerts` JSONL.
    pub alerts_sha256: String,
    /// Worker self-audit record (`AuditV1`).
    pub audit: AuditV1,
}

/// Payload for `close` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloseBody {}

/// Encodes a typed `WireEnvelope<T>` into a canonical single-line JSON frame (<= 8 KiB).
pub fn encode_wire_line<T: Serialize>(
    v: u16,
    seq: u32,
    kind: &str,
    body: &T,
) -> Result<String, SchemaError> {
    #[derive(Serialize)]
    struct OutEnv<'a, B: Serialize> {
        v: u16,
        seq: u32,
        kind: &'a str,
        body: &'a B,
    }
    let env = OutEnv { v, seq, kind, body };
    let line = canonical_json_line(&env)?;
    if line.len() > MAX_WIRE_FRAME_BYTES {
        return Err(SchemaError::new("wire_frame_too_large", None, None));
    }
    Ok(line)
}

/// Encodes a `WireFrame` using `WIRE_VERSION_V1` (1).
pub fn encode_product_frame(seq: u32, frame: &WireFrame) -> Result<String, SchemaError> {
    match frame {
        WireFrame::Ready(b) => encode_wire_line(WIRE_VERSION_V1, seq, "ready", b),
        WireFrame::Prepare(b) => encode_wire_line(WIRE_VERSION_V1, seq, "prepare", b),
        WireFrame::Prepared(b) => encode_wire_line(WIRE_VERSION_V1, seq, "prepared", b),
        WireFrame::Grant(b) => encode_wire_line(WIRE_VERSION_V1, seq, "grant", b),
        WireFrame::Event(b) => encode_wire_line(WIRE_VERSION_V1, seq, "event", b),
        WireFrame::Alert(b) => encode_wire_line(WIRE_VERSION_V1, seq, "alert", b),
        WireFrame::Yield(b) => encode_wire_line(WIRE_VERSION_V1, seq, "yield", b),
        WireFrame::Check(b) => encode_wire_line(WIRE_VERSION_V1, seq, "check", b),
        WireFrame::Checked(b) => encode_wire_line(WIRE_VERSION_V1, seq, "checked", b),
        WireFrame::Done(b) => encode_wire_line(WIRE_VERSION_V1, seq, "done", b),
        WireFrame::Close(b) => encode_wire_line(WIRE_VERSION_V1, seq, "close", b),
    }
}

/// Validates framing constraints (<= 8 KiB, trailing LF, UTF-8, depth <= 8, no duplicate keys)
/// and parses a product `WireFrame` (`v == 1`, contiguous `seq == expected_seq`).
pub fn decode_product_frame(
    line_bytes: &[u8],
    expected_seq: u32,
) -> Result<WireFrame, SchemaError> {
    let raw = validate_wire_line_syntax(line_bytes)?;
    let header: WireEnvelope<serde_json::Value> =
        serde_json::from_str(raw).map_err(|_| SchemaError::new("invalid_wire_json", None, None))?;
    if header.v != WIRE_VERSION_V1 {
        return Err(SchemaError::new("invalid_wire_version", None, None));
    }
    if header.seq != expected_seq {
        return Err(SchemaError::new("unexpected_wire_seq", None, None));
    }
    match header.kind.as_str() {
        "ready" => Ok(WireFrame::Ready(parse_body(header.body)?)),
        "prepare" => Ok(WireFrame::Prepare(parse_body(header.body)?)),
        "prepared" => Ok(WireFrame::Prepared(parse_body(header.body)?)),
        "grant" => {
            let g: GrantBody = parse_body(header.body)?;
            if g.id != header.seq || g.budget == 0 || g.budget > MAX_GRANT_BUDGET {
                return Err(SchemaError::new("invalid_grant_body", None, None));
            }
            Ok(WireFrame::Grant(g))
        }
        "event" => Ok(WireFrame::Event(Box::new(parse_body(header.body)?))),
        "alert" => Ok(WireFrame::Alert(parse_body(header.body)?)),
        "yield" => Ok(WireFrame::Yield(parse_body(header.body)?)),
        "check" => {
            let c: CheckBody = parse_body(header.body)?;
            if c.id != header.seq {
                return Err(SchemaError::new("invalid_check_body", None, None));
            }
            Ok(WireFrame::Check(c))
        }
        "checked" => Ok(WireFrame::Checked(parse_body(header.body)?)),
        "done" => Ok(WireFrame::Done(parse_body(header.body)?)),
        "close" => Ok(WireFrame::Close(parse_body(header.body)?)),
        _ => Err(SchemaError::new("unknown_wire_kind", None, None)),
    }
}

fn parse_body<T: for<'de> Deserialize<'de>>(val: serde_json::Value) -> Result<T, SchemaError> {
    serde_json::from_value(val).map_err(|_| SchemaError::new("invalid_wire_body", None, None))
}

/// Validates raw wire frame bytes: LF-terminated, `<= 8192` bytes, UTF-8, valid JSON,
/// nesting depth `<= 8`, and NO duplicate keys at any object level.
pub fn validate_wire_line_syntax(line_bytes: &[u8]) -> Result<&str, SchemaError> {
    if line_bytes.is_empty() || line_bytes.len() > MAX_WIRE_FRAME_BYTES {
        return Err(SchemaError::new("wire_frame_size_invalid", None, None));
    }
    if line_bytes.last().copied() != Some(b'\n') {
        return Err(SchemaError::new("wire_frame_missing_lf", None, None));
    }
    let body = &line_bytes[..line_bytes.len() - 1];
    if body.iter().any(|&b| b == b'\n' || b == b'\r' || b == 0) {
        return Err(SchemaError::new("wire_frame_control_char", None, None));
    }
    let text =
        std::str::from_utf8(body).map_err(|_| SchemaError::new("invalid_utf8", None, None))?;
    check_json_depth_and_unique_keys(text.as_bytes())?;
    Ok(text)
}

/// Lightweight strict JSON scanner enforcing depth `<= MAX_WIRE_JSON_DEPTH` and no duplicate object keys.
pub fn check_json_depth_and_unique_keys(bytes: &[u8]) -> Result<(), SchemaError> {
    let mut pos = 0usize;
    skip_ws(bytes, &mut pos);
    scan_value(bytes, &mut pos, 0)?;
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err(SchemaError::new("trailing_json_bytes", None, None));
    }
    Ok(())
}

fn skip_ws(b: &[u8], pos: &mut usize) {
    while *pos < b.len() && matches!(b[*pos], b' ' | b'\t' | b'\n' | b'\r') {
        *pos += 1;
    }
}

fn scan_value(b: &[u8], pos: &mut usize, depth: usize) -> Result<(), SchemaError> {
    skip_ws(b, pos);
    if *pos >= b.len() {
        return Err(SchemaError::new("unexpected_json_eof", None, None));
    }
    match b[*pos] {
        b'{' => {
            let next_depth = depth + 1;
            if next_depth > MAX_WIRE_JSON_DEPTH {
                return Err(SchemaError::new("json_depth_exceeded", None, None));
            }
            *pos += 1;
            skip_ws(b, pos);
            let mut keys: BTreeSet<String> = BTreeSet::new();
            if *pos < b.len() && b[*pos] == b'}' {
                *pos += 1;
                return Ok(());
            }
            loop {
                skip_ws(b, pos);
                if *pos >= b.len() || b[*pos] != b'"' {
                    return Err(SchemaError::new("expected_json_key", None, None));
                }
                let key = scan_string(b, pos)?;
                if !keys.insert(key) {
                    return Err(SchemaError::new("duplicate_json_key", None, None));
                }
                skip_ws(b, pos);
                if *pos >= b.len() || b[*pos] != b':' {
                    return Err(SchemaError::new("expected_json_colon", None, None));
                }
                *pos += 1;
                scan_value(b, pos, next_depth)?;
                skip_ws(b, pos);
                if *pos >= b.len() {
                    return Err(SchemaError::new("unexpected_json_eof", None, None));
                }
                if b[*pos] == b',' {
                    *pos += 1;
                } else if b[*pos] == b'}' {
                    *pos += 1;
                    break;
                } else {
                    return Err(SchemaError::new("invalid_json_object", None, None));
                }
            }
            Ok(())
        }
        b'[' => {
            let next_depth = depth + 1;
            if next_depth > MAX_WIRE_JSON_DEPTH {
                return Err(SchemaError::new("json_depth_exceeded", None, None));
            }
            *pos += 1;
            skip_ws(b, pos);
            if *pos < b.len() && b[*pos] == b']' {
                *pos += 1;
                return Ok(());
            }
            loop {
                scan_value(b, pos, next_depth)?;
                skip_ws(b, pos);
                if *pos >= b.len() {
                    return Err(SchemaError::new("unexpected_json_eof", None, None));
                }
                if b[*pos] == b',' {
                    *pos += 1;
                } else if b[*pos] == b']' {
                    *pos += 1;
                    break;
                } else {
                    return Err(SchemaError::new("invalid_json_array", None, None));
                }
            }
            Ok(())
        }
        b'"' => {
            let _ = scan_string(b, pos)?;
            Ok(())
        }
        b't' => {
            if b[*pos..].starts_with(b"true") {
                *pos += 4;
                Ok(())
            } else {
                Err(SchemaError::new("invalid_json_literal", None, None))
            }
        }
        b'f' => {
            if b[*pos..].starts_with(b"false") {
                *pos += 5;
                Ok(())
            } else {
                Err(SchemaError::new("invalid_json_literal", None, None))
            }
        }
        b'n' => {
            if b[*pos..].starts_with(b"null") {
                *pos += 4;
                Ok(())
            } else {
                Err(SchemaError::new("invalid_json_literal", None, None))
            }
        }
        b'-' | b'0'..=b'9' => {
            if b[*pos] == b'-' {
                *pos += 1;
            }
            if *pos >= b.len() || !b[*pos].is_ascii_digit() {
                return Err(SchemaError::new("invalid_json_number", None, None));
            }
            while *pos < b.len() && b[*pos].is_ascii_digit() {
                *pos += 1;
            }
            if *pos < b.len() && matches!(b[*pos], b'.' | b'e' | b'E') {
                return Err(SchemaError::new("json_float_forbidden", None, None));
            }
            Ok(())
        }
        _ => Err(SchemaError::new("invalid_json_token", None, None)),
    }
}

fn scan_string(b: &[u8], pos: &mut usize) -> Result<String, SchemaError> {
    if *pos >= b.len() || b[*pos] != b'"' {
        return Err(SchemaError::new("expected_json_string", None, None));
    }
    let start = *pos;
    *pos += 1;
    while *pos < b.len() {
        let ch = b[*pos];
        if ch == b'\\' {
            *pos += 1;
            if *pos >= b.len() {
                return Err(SchemaError::new("unterminated_json_escape", None, None));
            }
            if b[*pos] == b'u' {
                *pos += 5;
            } else {
                *pos += 1;
            }
            continue;
        }
        if ch == b'"' {
            *pos += 1;
            let raw = std::str::from_utf8(&b[start..*pos])
                .map_err(|_| SchemaError::new("invalid_utf8", None, None))?;
            let decoded: String = serde_json::from_str(raw)
                .map_err(|_| SchemaError::new("invalid_json_string", None, None))?;
            return Ok(decoded);
        }
        if ch < 0x20 {
            return Err(SchemaError::new("control_char_in_json_string", None, None));
        }
        *pos += 1;
    }
    Err(SchemaError::new("unterminated_json_string", None, None))
}
