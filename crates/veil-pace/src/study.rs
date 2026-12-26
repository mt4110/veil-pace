//! Entry point for the verified-trace study command.

use std::path::Path;

use crate::input::validate_input_path;
use crate::storage::{StorageError, is_valid_run_name};

#[cfg(target_os = "linux")]
mod linux;

/// Validates identifiers before accessing deployment or run files.
pub fn validate_arguments(out: &str, case: &Path) -> Result<(), StorageError> {
    if !is_valid_run_name(out) {
        return Err(StorageError::new("invalid_out_name", 2));
    }
    validate_input_path(case).map_err(|e| StorageError::new(e.reason, e.exit_code))
}

/// Reads, validates, and analyzes a snapshot of an existing run.
#[cfg(target_os = "linux")]
pub fn render(out: &str, case: &Path, json: bool) -> Result<String, StorageError> {
    render_with_budget(out, case, json, false)
}

/// Renders an original study or the opt-in operation deadline report.
#[cfg(target_os = "linux")]
pub fn render_with_budget(
    out: &str,
    case: &Path,
    json: bool,
    budget: bool,
) -> Result<String, StorageError> {
    use pace_core::schema::{canonical_json_line, sha256_hex};
    use pace_core::study::{Study, StudyCase};

    validate_arguments(out, case)?;
    let deployment = linux::Deployment::load()?;
    let case = StudyCase::parse(&deployment.case_bytes(case)?)
        .map_err(|e| StorageError::new(e.reason, 2))?;
    let files = deployment.snapshot(out)?;
    let run = crate::storage::verify_run_snapshot(&files)?;
    let manifest_hash = sha256_hex(
        files
            .get("manifest.json")
            .ok_or_else(|| StorageError::new("missing_manifest", 6))?,
    );
    #[derive(serde::Serialize)]
    struct Envelope<T> {
        v: u16,
        command: &'static str,
        ok: bool,
        data: T,
    }
    fn encode<T: serde::Serialize>(data: T) -> Result<String, StorageError> {
        canonical_json_line(&Envelope {
            v: 1,
            command: "study",
            ok: true,
            data,
        })
        .map_err(|_| StorageError::new("study_output_encoding_failed", 5))
    }
    let rendered = if budget {
        let report = pace_core::study::budget::verified_report(
            &run,
            &case,
            &manifest_hash,
            env!("CARGO_PKG_VERSION"),
        )
        .map_err(|reason| StorageError::new(reason, 6))?;
        if json {
            encode(report)?
        } else {
            report.render_text()
        }
    } else {
        let study = Study::analyze(&run, &case, &manifest_hash, env!("CARGO_PKG_VERSION"))
            .map_err(|reason| StorageError::new(reason, 6))?;
        if json {
            encode(study)?
        } else {
            study.render_text()
        }
    };
    if rendered.len() > 2 * 1024 * 1024 {
        return Err(StorageError::new("study_output_too_large", 5));
    }
    Ok(rendered)
}
