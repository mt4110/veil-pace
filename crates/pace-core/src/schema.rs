//! Strict input schemas and lexical validation for `veil-pace`.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::catalog::{Action, Stage};

/// Maximum allowed input TOML size in bytes (16 KiB).
pub const MAX_TOML_BYTES: usize = 16 * 1024;
/// Maximum allowed line length in bytes excluding LF/CRLF.
pub const MAX_LINE_BYTES: usize = 512;
/// Supported schema version for scenario, lab, and sensor inputs.
pub const SCHEMA_VERSION_V1: u16 = 1;
/// Maximum allowed horizon in milliseconds (24 hours).
pub const MAX_HORIZON_MS: u64 = 86_400_000;
/// Maximum allowed delivery delay in milliseconds.
pub const MAX_DELIVERY_MS: u32 = 60_000;
/// Maximum allowed rule window in milliseconds.
pub const MAX_WINDOW_MS: u32 = 3_600_000;

/// Structured input validation error that never leaks raw input values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaError {
    /// Fixed machine-readable reason identifier.
    pub reason: &'static str,
    /// 1-based line number if applicable.
    pub line: Option<usize>,
    /// 1-based byte column if applicable.
    pub column: Option<usize>,
}

impl SchemaError {
    /// Creates a new `SchemaError` with a fixed reason identifier and optional 1-based location.
    #[must_use]
    pub const fn new(reason: &'static str, line: Option<usize>, column: Option<usize>) -> Self {
        Self {
            reason,
            line,
            column,
        }
    }
}

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.line, self.column) {
            (Some(l), Some(c)) => write!(f, "{} at {}:{}", self.reason, l, c),
            (Some(l), None) => write!(f, "{} at line {}", self.reason, l),
            _ => write!(f, "{}", self.reason),
        }
    }
}

impl std::error::Error for SchemaError {}

/// Scenario declaration (`ScenarioV1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioV1 {
    /// Must be `1`.
    pub schema_version: u16,
    /// Ordered, non-empty, duplicate-free action list (`1..=12`).
    pub actions: Vec<Action>,
}

/// Background noise mode (`office` or `off`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoiseMode {
    /// Hourly benign office burst + isolated check.
    Office,
    /// No background traffic.
    Off,
}

impl NoiseMode {
    /// Canonical ASCII identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Office => "office",
            Self::Off => "off",
        }
    }
}

/// Lab configuration (`LabV1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabV1 {
    /// Must be `1`.
    pub schema_version: u16,
    /// Virtual observation horizon in ms (`1..=86_400_000`).
    pub horizon_ms: u64,
    /// Background noise generator mode.
    pub noise: NoiseMode,
}

impl Default for LabV1 {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION_V1,
            horizon_ms: 60_000,
            noise: NoiseMode::Office,
        }
    }
}

/// Configuration for the content-based `touch` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TouchRuleConfig {
    /// Whether the rule is active.
    pub enabled: bool,
}

/// Configuration for a time-window pace rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowRuleConfig {
    /// Whether the rule is active.
    pub enabled: bool,
    /// Threshold count (`2..=16`).
    pub count: u8,
    /// Sliding window width in ms (`1..=3_600_000`).
    pub window_ms: u32,
}

/// Sensor configuration (`SensorsV1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensorsV1 {
    /// Must be `1`.
    pub schema_version: u16,
    /// Fixed alert delivery latency in ms (`0..=60_000`).
    pub delivery_ms: u32,
    /// `decoy/touch` rule configuration.
    pub touch: TouchRuleConfig,
    /// `auth/failures` rule configuration.
    pub failures: WindowRuleConfig,
    /// `auth/creation` rule configuration.
    pub creation: WindowRuleConfig,
    /// `activity/connections` rule configuration.
    pub connections: WindowRuleConfig,
    /// `activity/jobs` rule configuration.
    pub jobs: WindowRuleConfig,
}

impl Default for SensorsV1 {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION_V1,
            delivery_ms: 500,
            touch: TouchRuleConfig { enabled: true },
            failures: WindowRuleConfig {
                enabled: true,
                count: 3,
                window_ms: 1000,
            },
            creation: WindowRuleConfig {
                enabled: true,
                count: 2,
                window_ms: 1000,
            },
            connections: WindowRuleConfig {
                enabled: true,
                count: 3,
                window_ms: 1000,
            },
            jobs: WindowRuleConfig {
                enabled: true,
                count: 2,
                window_ms: 1000,
            },
        }
    }
}

/// Pace profile selector (`pace-v1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// Slower interactive pace with night pause.
    Human,
    /// Rapid burst pace without night pause.
    AiBurst,
    /// Sustained autonomous pace without night pause.
    AiSustained,
}

impl Profile {
    /// Canonical ASCII identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::AiBurst => "ai_burst",
            Self::AiSustained => "ai_sustained",
        }
    }
}

/// Normalized input triple used to compute `input_sha256` and `prepare`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedInput {
    /// Validated lab configuration.
    pub lab: LabV1,
    /// Validated scenario declaration.
    pub scenario: ScenarioV1,
    /// Validated sensor configuration.
    pub sensors: SensorsV1,
}

impl NormalizedInput {
    /// Computes canonical lowercase hex SHA-256 of `{lab, scenario, sensors}` JSON + LF.
    ///
    /// Keys at every object level are sorted in ASCII order (`lab`, `scenario`, `sensors`).
    pub fn input_sha256(&self) -> Result<String, SchemaError> {
        let canonical = canonical_json_line(self)?;
        Ok(sha256_hex(canonical.as_bytes()))
    }
}

/// Canonical JSON serialization with recursively sorted ASCII keys and trailing LF.
pub fn canonical_json_line<T: Serialize>(value: &T) -> Result<String, SchemaError> {
    let val = serde_json::to_value(value)
        .map_err(|_| SchemaError::new("json_encode_failed", None, None))?;
    let sorted = sort_json_keys(val);
    let mut s = serde_json::to_string(&sorted)
        .map_err(|_| SchemaError::new("json_encode_failed", None, None))?;
    s.push('\n');
    Ok(s)
}

fn sort_json_keys(val: serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(String, serde_json::Value)> = map
                .into_iter()
                .map(|(k, v)| (k, sort_json_keys(v)))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let mut ordered = serde_json::Map::new();
            for (k, v) in entries {
                ordered.insert(k, v);
            }
            serde_json::Value::Object(ordered)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.into_iter().map(sort_json_keys).collect())
        }
        other => other,
    }
}

/// Computes lowercase hex SHA-256 of a byte slice.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Parses and validates a `ScenarioV1` TOML document from raw bytes.
pub fn parse_scenario_toml(bytes: &[u8]) -> Result<ScenarioV1, SchemaError> {
    let text = check_strict_toml_subset(bytes, 4)?;
    let scenario: ScenarioV1 =
        toml::from_str(text).map_err(|_| SchemaError::new("invalid_toml_schema", None, None))?;
    validate_scenario(&scenario)?;
    Ok(scenario)
}

/// Parses and validates a `LabV1` TOML document from raw bytes.
pub fn parse_lab_toml(bytes: &[u8]) -> Result<LabV1, SchemaError> {
    let text = check_strict_toml_subset(bytes, 4)?;
    let lab: LabV1 =
        toml::from_str(text).map_err(|_| SchemaError::new("invalid_toml_schema", None, None))?;
    validate_lab(&lab)?;
    Ok(lab)
}

/// Parses and validates a `SensorsV1` TOML document from raw bytes.
pub fn parse_sensors_toml(bytes: &[u8]) -> Result<SensorsV1, SchemaError> {
    let text = check_strict_toml_subset(bytes, 4)?;
    let sensors: SensorsV1 =
        toml::from_str(text).map_err(|_| SchemaError::new("invalid_toml_schema", None, None))?;
    validate_sensors(&sensors)?;
    Ok(sensors)
}

/// Validates semantic rules for `ScenarioV1`.
pub fn validate_scenario(s: &ScenarioV1) -> Result<(), SchemaError> {
    if s.schema_version != SCHEMA_VERSION_V1 {
        return Err(SchemaError::new("unsupported_schema_version", None, None));
    }
    if s.actions.is_empty() || s.actions.len() > 12 {
        return Err(SchemaError::new("invalid_actions_count", None, None));
    }
    let mut prev_idx: Option<usize> = None;
    let mut has_count_rows = false;
    let mut has_sample_rows = false;
    for action in &s.actions {
        let idx = action.table_index();
        if let Some(prev) = prev_idx {
            if idx == prev {
                return Err(SchemaError::new("duplicate_action", None, None));
            }
            if idx < prev {
                return Err(SchemaError::new("invalid_action_order", None, None));
            }
        }
        prev_idx = Some(idx);
        match action {
            Action::CountRows => has_count_rows = true,
            Action::SampleRows => {
                if !has_count_rows {
                    return Err(SchemaError::new(
                        "missing_dependency_count_rows",
                        None,
                        None,
                    ));
                }
                has_sample_rows = true;
            }
            Action::Deliver if !has_sample_rows => {
                return Err(SchemaError::new(
                    "missing_dependency_sample_rows",
                    None,
                    None,
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Returns the deduplicated, ascending list of stages present in a validated scenario.
#[must_use]
pub fn scenario_stages(s: &ScenarioV1) -> Vec<Stage> {
    let mut stages = Vec::new();
    for action in &s.actions {
        let st = action.spec().stage;
        if stages.last().copied() != Some(st) {
            stages.push(st);
        }
    }
    stages
}

/// Returns the total expanded foreground trial count for a scenario (including retries).
#[must_use]
pub fn scenario_fg_count(s: &ScenarioV1) -> u32 {
    let mut total: u32 = 0;
    for action in &s.actions {
        let spec = action.spec();
        let per_slot = if *action == Action::Entry { 2 } else { 1 };
        total += u32::from(spec.slots) * per_slot;
    }
    total
}

/// Validates semantic rules for `LabV1`.
pub fn validate_lab(lab: &LabV1) -> Result<(), SchemaError> {
    if lab.schema_version != SCHEMA_VERSION_V1 {
        return Err(SchemaError::new("unsupported_schema_version", None, None));
    }
    if lab.horizon_ms == 0 || lab.horizon_ms > MAX_HORIZON_MS {
        return Err(SchemaError::new("horizon_out_of_range", None, None));
    }
    Ok(())
}

/// Validates semantic rules for `SensorsV1`.
pub fn validate_sensors(sensors: &SensorsV1) -> Result<(), SchemaError> {
    if sensors.schema_version != SCHEMA_VERSION_V1 {
        return Err(SchemaError::new("unsupported_schema_version", None, None));
    }
    if sensors.delivery_ms > MAX_DELIVERY_MS {
        return Err(SchemaError::new("delivery_out_of_range", None, None));
    }
    for cfg in [
        &sensors.failures,
        &sensors.creation,
        &sensors.connections,
        &sensors.jobs,
    ] {
        if cfg.count < 2 || cfg.count > 16 {
            return Err(SchemaError::new("rule_count_out_of_range", None, None));
        }
        if cfg.window_ms == 0 || cfg.window_ms > MAX_WINDOW_MS {
            return Err(SchemaError::new("rule_window_out_of_range", None, None));
        }
    }
    if !sensors.touch.enabled
        && !sensors.failures.enabled
        && !sensors.creation.enabled
        && !sensors.connections.enabled
        && !sensors.jobs.enabled
    {
        return Err(SchemaError::new("all_rules_disabled", None, None));
    }
    Ok(())
}

/// Strict §6.1 / §13 TOML subset lexical checker.
///
/// Enforces:
/// - size <= 16 KiB, valid UTF-8, no BOM
/// - line length <= 512 bytes (excluding LF/CRLF)
/// - no comments (`#`), no escape sequences (`\`), no literal strings (`'`), no multiline strings
/// - no inline tables (`{...}`), no dotted keys, no datetimes, no floats, no signed/prefixed/underscored ints
/// - bare single ASCII identifier keys (`[a-zA-Z_][a-zA-Z0-9_]*`)
/// - no duplicate keys or sections
/// - nesting depth <= `max_depth`
pub fn check_strict_toml_subset(bytes: &[u8], max_depth: usize) -> Result<&str, SchemaError> {
    if bytes.len() > MAX_TOML_BYTES {
        return Err(SchemaError::new("input_too_large", None, None));
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(SchemaError::new("bom_forbidden", Some(1), Some(1)));
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| SchemaError::new("invalid_utf8", None, None))?;

    // Check line lengths and control characters line-by-line first.
    for (idx, raw_line) in text.split('\n').enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.len() > MAX_LINE_BYTES {
            return Err(SchemaError::new(
                "line_too_long",
                Some(line_no),
                Some(MAX_LINE_BYTES + 1),
            ));
        }
        for (col_idx, ch) in line.char_indices() {
            if ch.is_control() && ch != '\t' {
                return Err(SchemaError::new(
                    "control_char_forbidden",
                    Some(line_no),
                    Some(col_idx + 1),
                ));
            }
        }
    }

    // Tokenize and validate lexical subset.
    let mut line = 1usize;
    let mut col = 1usize;
    let mut i = 0usize;
    let b = text.as_bytes();

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Expect {
        TopLevel,
        Equals,
        Value,
        AfterValue,
        ArrayElemOrEnd,
        ArrayCommaOrEnd,
    }

    let mut expect = Expect::TopLevel;
    let mut array_depth = 0usize;
    let mut current_section = String::new();
    let mut seen_sections: BTreeSet<String> = BTreeSet::new();
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();

    while i < b.len() {
        let ch = b[i];
        if ch == b'\n' {
            line += 1;
            col = 1;
            i += 1;
            if expect == Expect::AfterValue && array_depth == 0 {
                expect = Expect::TopLevel;
            }
            continue;
        }
        if ch == b'\r' {
            if i + 1 < b.len() && b[i + 1] == b'\n' {
                line += 1;
                col = 1;
                i += 2;
                if expect == Expect::AfterValue && array_depth == 0 {
                    expect = Expect::TopLevel;
                }
                continue;
            }
            return Err(SchemaError::new("bare_cr_forbidden", Some(line), Some(col)));
        }
        if ch == b' ' || ch == b'\t' {
            col += 1;
            i += 1;
            continue;
        }
        if ch == b'#' {
            return Err(SchemaError::new("comment_forbidden", Some(line), Some(col)));
        }

        match expect {
            Expect::TopLevel => {
                if ch == b'[' {
                    // Section header: `[ident]`
                    let start_col = col;
                    i += 1;
                    col += 1;
                    if i < b.len() && b[i] == b'[' {
                        return Err(SchemaError::new(
                            "array_table_forbidden",
                            Some(line),
                            Some(start_col),
                        ));
                    }
                    let key_start = i;
                    while i < b.len() && is_ident_cont(b[i]) {
                        i += 1;
                        col += 1;
                    }
                    if i == key_start || !is_ident_start(b[key_start]) {
                        return Err(SchemaError::new(
                            "invalid_section_name",
                            Some(line),
                            Some(start_col),
                        ));
                    }
                    let sec_name = &text[key_start..i];
                    if i >= b.len() || b[i] != b']' {
                        return Err(SchemaError::new(
                            "invalid_section_header",
                            Some(line),
                            Some(col),
                        ));
                    }
                    i += 1;
                    col += 1;
                    if !seen_sections.insert(sec_name.to_string()) {
                        return Err(SchemaError::new(
                            "duplicate_section",
                            Some(line),
                            Some(start_col),
                        ));
                    }
                    current_section = sec_name.to_string();
                    expect = Expect::AfterValue;
                } else if is_ident_start(ch) {
                    let start_col = col;
                    let key_start = i;
                    while i < b.len() && is_ident_cont(b[i]) {
                        i += 1;
                        col += 1;
                    }
                    let key_name = &text[key_start..i];
                    let full_key = if current_section.is_empty() {
                        key_name.to_string()
                    } else {
                        format!("{current_section}.{key_name}")
                    };
                    if !seen_keys.insert(full_key) {
                        return Err(SchemaError::new(
                            "duplicate_key",
                            Some(line),
                            Some(start_col),
                        ));
                    }
                    expect = Expect::Equals;
                } else {
                    return Err(SchemaError::new("unexpected_token", Some(line), Some(col)));
                }
            }
            Expect::Equals => {
                if ch == b'=' {
                    i += 1;
                    col += 1;
                    expect = Expect::Value;
                } else if ch == b'.' {
                    return Err(SchemaError::new(
                        "dotted_key_forbidden",
                        Some(line),
                        Some(col),
                    ));
                } else {
                    return Err(SchemaError::new("expected_equals", Some(line), Some(col)));
                }
            }
            Expect::Value | Expect::ArrayElemOrEnd => {
                if expect == Expect::ArrayElemOrEnd && ch == b']' {
                    array_depth -= 1;
                    i += 1;
                    col += 1;
                    expect = if array_depth == 0 {
                        Expect::AfterValue
                    } else {
                        Expect::ArrayCommaOrEnd
                    };
                    continue;
                }
                if ch == b'[' {
                    array_depth += 1;
                    let section_depth = usize::from(!current_section.is_empty());
                    if 1 + section_depth + array_depth > max_depth {
                        return Err(SchemaError::new(
                            "max_depth_exceeded",
                            Some(line),
                            Some(col),
                        ));
                    }
                    i += 1;
                    col += 1;
                    expect = Expect::ArrayElemOrEnd;
                } else if ch == b'{' {
                    return Err(SchemaError::new(
                        "inline_table_forbidden",
                        Some(line),
                        Some(col),
                    ));
                } else if ch == b'\'' {
                    return Err(SchemaError::new(
                        "literal_string_forbidden",
                        Some(line),
                        Some(col),
                    ));
                } else if ch == b'"' {
                    let start_col = col;
                    if text[i..].starts_with("\"\"\"") {
                        return Err(SchemaError::new(
                            "multiline_string_forbidden",
                            Some(line),
                            Some(start_col),
                        ));
                    }
                    i += 1;
                    col += 1;
                    let mut closed = false;
                    while i < b.len() {
                        let sc = b[i];
                        if sc == b'\n' || sc == b'\r' {
                            return Err(SchemaError::new(
                                "unterminated_string",
                                Some(line),
                                Some(start_col),
                            ));
                        }
                        if sc == b'\\' {
                            return Err(SchemaError::new(
                                "escape_forbidden",
                                Some(line),
                                Some(col),
                            ));
                        }
                        if sc == b'"' {
                            i += 1;
                            col += 1;
                            closed = true;
                            break;
                        }
                        if sc < 0x20 && sc != b'\t' {
                            return Err(SchemaError::new(
                                "control_char_forbidden",
                                Some(line),
                                Some(col),
                            ));
                        }
                        // Advance by UTF-8 char length.
                        let rest = &text[i..];
                        let next_ch = rest.chars().next().ok_or_else(|| {
                            SchemaError::new("invalid_utf8", Some(line), Some(col))
                        })?;
                        i += next_ch.len_utf8();
                        col += next_ch.len_utf8();
                    }
                    if !closed {
                        return Err(SchemaError::new(
                            "unterminated_string",
                            Some(line),
                            Some(start_col),
                        ));
                    }
                    expect = if array_depth == 0 {
                        Expect::AfterValue
                    } else {
                        Expect::ArrayCommaOrEnd
                    };
                } else if ch.is_ascii_digit() {
                    let start = i;
                    let start_col = col;
                    while i < b.len() && b[i].is_ascii_digit() {
                        i += 1;
                        col += 1;
                    }
                    if i < b.len()
                        && matches!(
                            b[i],
                            b'.' | b'e'
                                | b'E'
                                | b'_'
                                | b'-'
                                | b':'
                                | b'x'
                                | b'o'
                                | b'b'
                                | b'T'
                                | b'Z'
                        )
                    {
                        return Err(SchemaError::new(
                            "invalid_integer_literal",
                            Some(line),
                            Some(start_col),
                        ));
                    }
                    let digits = &b[start..i];
                    if digits.len() > 1 && digits[0] == b'0' {
                        return Err(SchemaError::new(
                            "leading_zero_forbidden",
                            Some(line),
                            Some(start_col),
                        ));
                    }
                    expect = if array_depth == 0 {
                        Expect::AfterValue
                    } else {
                        Expect::ArrayCommaOrEnd
                    };
                } else if text[i..].starts_with("true")
                    && (i + 4 == b.len() || !is_ident_cont(b[i + 4]))
                {
                    i += 4;
                    col += 4;
                    expect = if array_depth == 0 {
                        Expect::AfterValue
                    } else {
                        Expect::ArrayCommaOrEnd
                    };
                } else if text[i..].starts_with("false")
                    && (i + 5 == b.len() || !is_ident_cont(b[i + 5]))
                {
                    i += 5;
                    col += 5;
                    expect = if array_depth == 0 {
                        Expect::AfterValue
                    } else {
                        Expect::ArrayCommaOrEnd
                    };
                } else if ch == b'+' || ch == b'-' {
                    return Err(SchemaError::new(
                        "signed_integer_forbidden",
                        Some(line),
                        Some(col),
                    ));
                } else {
                    return Err(SchemaError::new("invalid_value", Some(line), Some(col)));
                }
            }
            Expect::AfterValue => {
                return Err(SchemaError::new(
                    "unexpected_trailing_token",
                    Some(line),
                    Some(col),
                ));
            }
            Expect::ArrayCommaOrEnd => {
                if ch == b',' {
                    i += 1;
                    col += 1;
                    expect = Expect::ArrayElemOrEnd;
                } else if ch == b']' {
                    array_depth -= 1;
                    i += 1;
                    col += 1;
                    expect = if array_depth == 0 {
                        Expect::AfterValue
                    } else {
                        Expect::ArrayCommaOrEnd
                    };
                } else {
                    return Err(SchemaError::new(
                        "expected_comma_or_bracket",
                        Some(line),
                        Some(col),
                    ));
                }
            }
        }
    }

    if array_depth != 0 || matches!(expect, Expect::Equals | Expect::Value) {
        return Err(SchemaError::new("unexpected_eof", Some(line), Some(col)));
    }

    Ok(text)
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
