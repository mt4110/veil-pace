//! Input loading and validation helpers for `veil-pace`.

use std::path::Path;

use pace_core::schema::{
    LabV1, MAX_TOML_BYTES, NormalizedInput, ScenarioV1, SchemaError, SensorsV1, parse_lab_toml,
    parse_scenario_toml, parse_sensors_toml,
};

/// Reads a bounded TOML file relative to the caller's working directory.
pub fn read_bounded_input(path: &Path) -> Result<Vec<u8>, InputError> {
    read_rooted_input(Path::new("."), path.strip_prefix("./").unwrap_or(path))
}

/// Validates and opens a relative TOML path without following links.
pub fn read_rooted_input(root: &Path, path: &Path) -> Result<Vec<u8>, InputError> {
    validate_input_path(path)?;
    read_input_file(root, path)
}

pub(crate) fn validate_input_path(path: &Path) -> Result<(), InputError> {
    if path.is_absolute() {
        return Err(InputError::new("absolute_input_forbidden", 2));
    }
    let parts: Vec<_> = path
        .as_os_str()
        .as_encoded_bytes()
        .split(|&b| b == b'/')
        .collect();
    if parts.len() > 4 {
        return Err(InputError::new("invalid_input_depth", 2));
    }
    for (idx, part) in parts.iter().enumerate() {
        let stem = if idx + 1 == parts.len() {
            part.strip_suffix(b".toml")
                .ok_or_else(|| InputError::new("missing_toml_suffix", 2))?
        } else {
            part
        };
        if stem.is_empty()
            || stem.len() > 64
            || !stem
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(InputError::new("invalid_input_component", 2));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn read_input_file(root: &Path, path: &Path) -> Result<Vec<u8>, InputError> {
    use rustix::fs::{CWD, Mode, OFlags};
    use std::fs::File;
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;

    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let file_flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let unreadable = |_| InputError::new("input_unreadable", 2);

    #[cfg(target_os = "linux")]
    let fd = {
        use rustix::fs::{ResolveFlags, openat2};

        let root_fd = openat2(
            CWD,
            root,
            dir_flags,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .map_err(unreadable)?;
        openat2(
            &root_fd,
            path,
            file_flags,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )
        .map_err(unreadable)?
    };
    #[cfg(not(target_os = "linux"))]
    let fd = {
        use rustix::fs::openat;

        let mut dir = openat(CWD, root, dir_flags, Mode::empty()).map_err(unreadable)?;
        let parents = path
            .parent()
            .ok_or_else(|| InputError::new("invalid_input_component", 2))?;
        let file = path
            .file_name()
            .ok_or_else(|| InputError::new("invalid_input_component", 2))?;
        for component in parents {
            dir = openat(&dir, component, dir_flags, Mode::empty()).map_err(unreadable)?;
        }
        openat(&dir, file, file_flags, Mode::empty()).map_err(unreadable)?
    };

    let file = File::from(fd);
    let meta = file
        .metadata()
        .map_err(|_| InputError::new("input_unreadable", 2))?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(InputError::new("invalid_input_file_type", 2));
    }
    if meta.len() > MAX_TOML_BYTES as u64 {
        return Err(InputError::new("input_too_large", 2));
    }
    let mut buf = Vec::with_capacity(MAX_TOML_BYTES + 1);
    file.take((MAX_TOML_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| InputError::new("input_unreadable", 2))?;
    if buf.len() > MAX_TOML_BYTES {
        return Err(InputError::new("input_too_large", 2));
    }
    Ok(buf)
}

#[cfg(not(unix))]
fn read_input_file(_: &Path, _: &Path) -> Result<Vec<u8>, InputError> {
    Err(InputError::new("unsupported_input_os", 2))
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
