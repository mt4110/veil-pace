//! Input loading and validation helpers for `veil-pace`.

use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Validates a relative input path against §13 rules:
/// relative only, depth `<= 4`, each component `[a-z0-9_-]{1,64}`, file name ends in `.toml`.
pub fn resolve_relative_input_path(root: &Path, rel: &Path) -> Result<PathBuf, InputError> {
    if rel.is_absolute() {
        return Err(InputError::new("absolute_input_forbidden", 2));
    }
    let mut depth = 0usize;
    let mut cur = root.to_path_buf();
    let comps: Vec<Component<'_>> = rel.components().collect();
    if comps.is_empty() || comps.len() > 4 {
        return Err(InputError::new("invalid_input_depth", 2));
    }
    for (idx, comp) in comps.iter().enumerate() {
        let Component::Normal(os_s) = comp else {
            return Err(InputError::new("invalid_input_component", 2));
        };
        let Some(s) = os_s.to_str() else {
            return Err(InputError::new("invalid_input_component", 2));
        };
        let is_last = idx + 1 == comps.len();
        let stem = if is_last {
            let Some(st) = s.strip_suffix(".toml") else {
                return Err(InputError::new("missing_toml_suffix", 2));
            };
            st
        } else {
            s
        };
        if stem.is_empty()
            || stem.len() > 64
            || !stem
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(InputError::new("invalid_input_component", 2));
        }
        depth += 1;
        cur.push(s);
        let meta =
            std::fs::symlink_metadata(&cur).map_err(|_| InputError::new("input_unreadable", 2))?;
        if meta.file_type().is_symlink() {
            return Err(InputError::new("symlink_input_forbidden", 2));
        }
    }
    let _ = depth;
    Ok(cur)
}

use pace_core::schema::{
    LabV1, MAX_TOML_BYTES, NormalizedInput, ScenarioV1, SchemaError, SensorsV1, parse_lab_toml,
    parse_scenario_toml, parse_sensors_toml,
};

/// Reads at most `MAX_TOML_BYTES + 1` bytes from a regular non-symlink file.
pub fn read_bounded_input(path: &Path) -> Result<Vec<u8>, InputError> {
    let meta =
        std::fs::symlink_metadata(path).map_err(|_| InputError::new("input_unreadable", 2))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(InputError::new("invalid_input_file_type", 2));
    }
    if meta.len() > MAX_TOML_BYTES as u64 {
        return Err(InputError::new("input_too_large", 2));
    }
    let file = File::open(path).map_err(|_| InputError::new("input_unreadable", 2))?;
    let mut buf = Vec::with_capacity(MAX_TOML_BYTES + 1);
    file.take((MAX_TOML_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| InputError::new("input_unreadable", 2))?;
    if buf.len() > MAX_TOML_BYTES {
        return Err(InputError::new("input_too_large", 2));
    }
    Ok(buf)
}

/// Validates an input bundle (`scenario`, optional `lab`, optional `sensors`) from bytes.
pub fn validate_input_bytes(
    scenario_bytes: &[u8],
    lab_bytes: Option<&[u8]>,
    sensors_bytes: Option<&[u8]>,
) -> Result<NormalizedInput, InputError> {
    let scenario: ScenarioV1 =
        parse_scenario_toml(scenario_bytes).map_err(InputError::from_schema)?;
    let lab: LabV1 = match lab_bytes {
        Some(b) => parse_lab_toml(b).map_err(InputError::from_schema)?,
        None => LabV1::default(),
    };
    let sensors: SensorsV1 = match sensors_bytes {
        Some(b) => parse_sensors_toml(b).map_err(InputError::from_schema)?,
        None => SensorsV1::default(),
    };
    Ok(NormalizedInput {
        lab,
        scenario,
        sensors,
    })
}

/// Safe input validation error with fixed reason code and exit code (never leaks raw input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputError {
    /// Fixed machine reason identifier.
    pub reason: &'static str,
    /// CLI exit code (`2` for input/schema errors).
    pub exit_code: i32,
    /// 1-based line number if available.
    pub line: Option<usize>,
    /// 1-based byte column if available.
    pub column: Option<usize>,
}

impl InputError {
    /// Creates an `InputError` without line/column info.
    #[must_use]
    pub const fn new(reason: &'static str, exit_code: i32) -> Self {
        Self {
            reason,
            exit_code,
            line: None,
            column: None,
        }
    }

    /// Converts a `SchemaError` into an exit-code-2 `InputError`.
    #[must_use]
    pub const fn from_schema(err: SchemaError) -> Self {
        Self {
            reason: err.reason,
            exit_code: 2,
            line: err.line,
            column: err.column,
        }
    }
}
