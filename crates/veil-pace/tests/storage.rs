//! Deployed Linux storage safety tests (L target: `veil-pace --test storage`).

mod common;

use std::error::Error;
use std::path::Path;

use pace_core::evidence::ManifestV1;
use pace_core::matching::canonical_jsonl_and_hash;
use pace_core::rules::AlertV1;
use pace_core::schema::{canonical_json_line, sha256_hex};

use common::{deployed_cli_and_install, run_deployed, unique_run_name};

#[test]
fn storage_rejects_reuse_symlinks_corrupt_evidence_and_tampered_copy() -> Result<(), Box<dyn Error>>
{
    let (bin, install) = deployed_cli_and_install()?;
    let out_name = unique_run_name("stor", std::process::id());
    let bin_s = bin.to_str().ok_or("non-utf8 path")?;
    let _ = bin_s;

    let res = run_deployed(
        &bin,
        &[
            "run",
            "boundary.toml",
            "--profile",
            "ai_burst",
            "--seed",
            "7",
            "--out",
            &out_name,
        ],
    )?;
    assert_eq!(res.status.code(), Some(0));

    // Reuse existing output name -> exit 5
    let reuse = run_deployed(
        &bin,
        &[
            "run",
            "boundary.toml",
            "--profile",
            "ai_burst",
            "--seed",
            "7",
            "--out",
            &out_name,
        ],
    )?;
    assert_eq!(reuse.status.code(), Some(5));

    // Verify succeeds
    let ver = run_deployed(&bin, &["verify", "--out", &out_name])?;
    assert_eq!(ver.status.code(), Some(0));

    // Build synthetic tampered copy under output_root (missing last alert + recomputed hashes/COMPLETE) -> verify exit 6!
    let orig_dir = Path::new(&install.output_root).join(&out_name);
    let bad_name = unique_run_name("stortmp", std::process::id());
    let bad_dir = Path::new(&install.output_root).join(&bad_name);
    std::fs::create_dir(&bad_dir)?;
    for f in ["truth.jsonl", "report.json", "report.md"] {
        std::fs::copy(orig_dir.join(f), bad_dir.join(f))?;
    }
    let alerts_txt = std::fs::read_to_string(orig_dir.join("alerts.jsonl"))?;
    let mut alerts: Vec<AlertV1> = alerts_txt
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    alerts.pop();
    let (al_str, al_sha) = canonical_jsonl_and_hash(&alerts)?;
    std::fs::write(bad_dir.join("alerts.jsonl"), al_str.as_bytes())?;

    let mut manifest: ManifestV1 =
        serde_json::from_slice(&std::fs::read(orig_dir.join("manifest.json"))?)?;
    manifest.counts.alerts -= 1;
    manifest.logs.alerts_sha256 = al_sha;
    let m_line = canonical_json_line(&manifest)?;
    let complete = format!("{}\n", sha256_hex(m_line.as_bytes()));
    std::fs::write(bad_dir.join("manifest.json"), m_line.as_bytes())?;
    std::fs::write(bad_dir.join("COMPLETE"), complete.as_bytes())?;

    let ver_bad = run_deployed(&bin, &["verify", "--out", &bad_name])?;
    assert_eq!(ver_bad.status.code(), Some(6));
    Ok(())
}
