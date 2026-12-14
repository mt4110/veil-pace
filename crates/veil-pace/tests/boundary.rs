//! Deployed Linux boundary scenario two-pace comparison test (L target: `veil-pace --test boundary`).

mod common;

use std::error::Error;

use common::{deployed_cli_and_install, run_deployed, unique_run_name};

#[test]
fn boundary_two_pace_run_verify_compare_matches_spec() -> Result<(), Box<dyn Error>> {
    let (bin, _install) = deployed_cli_and_install()?;
    let pid = std::process::id();
    let slow = unique_run_name("bslow", pid);
    let fast = unique_run_name("bfast", pid);

    let r1 = run_deployed(
        &bin,
        &[
            "run",
            "boundary.toml",
            "--profile",
            "human",
            "--seed",
            "7",
            "--out",
            &slow,
        ],
    )?;
    assert_eq!(r1.status.code(), Some(0));

    let r2 = run_deployed(
        &bin,
        &[
            "run",
            "boundary.toml",
            "--profile",
            "ai_burst",
            "--seed",
            "7",
            "--out",
            &fast,
        ],
    )?;
    assert_eq!(r2.status.code(), Some(0));

    let v1 = run_deployed(&bin, &["verify", "--out", &slow, "--format", "json"])?;
    assert_eq!(v1.status.code(), Some(0));
    let v1_json: serde_json::Value = serde_json::from_slice(&v1.stdout)?;
    assert_eq!(v1_json["data"]["fg"], 4);
    assert_eq!(v1_json["data"]["bg"], 4);
    assert_eq!(v1_json["data"]["alerts"], 2);

    let v2 = run_deployed(&bin, &["verify", "--out", &fast, "--format", "json"])?;
    assert_eq!(v2.status.code(), Some(0));
    let v2_json: serde_json::Value = serde_json::from_slice(&v2.stdout)?;
    assert_eq!(v2_json["data"]["fg"], 4);
    assert_eq!(v2_json["data"]["bg"], 4);
    assert_eq!(v2_json["data"]["alerts"], 3);

    let cmp = run_deployed(
        &bin,
        &[
            "compare",
            "--base",
            &slow,
            "--candidate",
            &fast,
            "--format",
            "json",
        ],
    )?;
    assert_eq!(cmp.status.code(), Some(0));
    let cmp_json: serde_json::Value = serde_json::from_slice(&cmp.stdout)?;
    assert_eq!(
        cmp_json["pairs"][0]["coverage"],
        serde_json::json!([[1, 2], [2, 2]])
    );
    assert_eq!(
        cmp_json["pairs"][0]["early"],
        serde_json::json!([[1, 1], [0, 1]])
    );
    Ok(())
}
