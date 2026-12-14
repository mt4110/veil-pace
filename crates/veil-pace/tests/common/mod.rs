//! Shared helpers for deployed Linux `L` and `T` integration test targets.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use veil_pace::guard::{InstallV1, parse_install_v1};

/// Resolves the deployed `<bin_dir>/veil-pace` and its verified `InstallV1` record.
///
/// Fails explicitly if not running on a deployed Linux lab (`VEIL_PACE_BIN` or sibling of test exe).
pub fn deployed_cli_and_install() -> Result<(PathBuf, InstallV1), Box<dyn Error>> {
    if !cfg!(target_os = "linux") {
        return Err("Linux isolated lab required for L/T integration tests".into());
    }
    let bin = if let Ok(p) = std::env::var("VEIL_PACE_BIN") {
        PathBuf::from(p)
    } else {
        PathBuf::from("/opt/veil-pace/bin/veil-pace")
    };
    let install_path = bin
        .parent()
        .ok_or("missing bin dir")?
        .join("install-v1.json");
    let bytes = std::fs::read(&install_path)?;
    let install = parse_install_v1(&bytes)?;
    Ok((bin, install))
}

/// Resolves the deployed `<bin_dir>/test-supervisor` for `T` tests.
#[allow(dead_code)]
pub fn deployed_test_supervisor() -> Result<PathBuf, Box<dyn Error>> {
    if !cfg!(target_os = "linux") {
        return Err("Linux isolated lab required for T integration tests".into());
    }
    let bin = if let Ok(p) = std::env::var("VEIL_PACE_TEST_SUPERVISOR") {
        PathBuf::from(p)
    } else {
        PathBuf::from("/opt/veil-pace/test-bin/test-supervisor")
    };
    if !bin.exists() {
        return Err("test-supervisor binary not deployed".into());
    }
    Ok(bin)
}

/// Runs a deployed binary with fixed args and returns `Output`.
pub fn run_deployed(bin: &Path, args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(bin).args(args).output()?)
}

/// Generates a unique valid run name (`^[a-z][a-z0-9-]{0,31}$`) for L/T runs.
#[must_use]
pub fn unique_run_name(prefix: &str, suffix: u32) -> String {
    let raw = format!("{prefix}-{suffix}");
    raw.chars().take(32).collect()
}
