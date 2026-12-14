//! Deployed Linux byte-for-byte reproducibility test (L target: `veil-pace --test reproduce`).

mod common;

use std::error::Error;
use std::path::Path;

use pace_core::schema::sha256_hex;

use common::{deployed_cli_and_install, run_deployed, unique_run_name};

#[test]
fn reproduce_byte_identical_logs_and_fixed_hashes() -> Result<(), Box<dyn Error>> {
    let (bin, install) = deployed_cli_and_install()?;
    let pid = std::process::id();

    for (prof, exp_truth, exp_alerts) in [
        (
            "human",
            "f3d61cff6a9247040d09a6434cadf0fbb20d1d1046d604ad1ba39429848008f1",
            "fac6e90e798a3e8b361778417b0a8656a81316fd47293f5aa3686db003e4ece9",
        ),
        (
            "ai_burst",
            "4c25f5a2847604a375eb55570f086a2e3fdeb4e1eed6e7a18dd9cccec74c1ab4",
            "e6fdba873b26a0ba0eea7e8c79f8fdb53b043157681e8cffe8e48dbd053f429c",
        ),
    ] {
        let tag = if prof == "human" { "rh" } else { "rb" };
        let a = unique_run_name(&format!("{tag}a"), pid);
        let b = unique_run_name(&format!("{tag}b"), pid);
        assert_eq!(
            run_deployed(
                &bin,
                &[
                    "run",
                    "boundary.toml",
                    "--profile",
                    prof,
                    "--seed",
                    "7",
                    "--out",
                    &a
                ]
            )?
            .status
            .code(),
            Some(0)
        );
        assert_eq!(
            run_deployed(
                &bin,
                &[
                    "run",
                    "boundary.toml",
                    "--profile",
                    prof,
                    "--seed",
                    "7",
                    "--out",
                    &b
                ]
            )?
            .status
            .code(),
            Some(0)
        );
        let da = Path::new(&install.output_root).join(&a);
        let db = Path::new(&install.output_root).join(&b);
        for fname in ["truth.jsonl", "alerts.jsonl", "report.json"] {
            assert_eq!(
                std::fs::read(da.join(fname))?,
                std::fs::read(db.join(fname))?
            );
        }
        assert_eq!(
            sha256_hex(&std::fs::read(da.join("truth.jsonl"))?),
            exp_truth
        );
        assert_eq!(
            sha256_hex(&std::fs::read(da.join("alerts.jsonl"))?),
            exp_alerts
        );
    }
    Ok(())
}
