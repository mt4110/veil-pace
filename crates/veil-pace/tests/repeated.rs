//! Deployed Linux repeated multi-seed comparison test (L target: `veil-pace --test repeated`).

mod common;

use std::error::Error;

use common::{deployed_cli_and_install, run_deployed, unique_run_name};

#[test]
fn repeated_seeds_7_8_9_and_window_6074() -> Result<(), Box<dyn Error>> {
    let (bin, _install) = deployed_cli_and_install()?;
    let pid = std::process::id();
    let mut bases = Vec::new();
    let mut cands = Vec::new();

    for seed in [7_u32, 8, 9] {
        let b = unique_run_name(&format!("repb{seed}"), pid);
        let c = unique_run_name(&format!("repc{seed}"), pid);
        assert_eq!(
            run_deployed(
                &bin,
                &[
                    "run",
                    "boundary.toml",
                    "--profile",
                    "human",
                    "--seed",
                    &seed.to_string(),
                    "--out",
                    &b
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
                    "ai_burst",
                    "--seed",
                    &seed.to_string(),
                    "--out",
                    &c
                ]
            )?
            .status
            .code(),
            Some(0)
        );
        bases.push(b);
        cands.push(c);
    }

    // Deliberately pass out of order [9, 7, 8]
    let cmp = run_deployed(
        &bin,
        &[
            "compare",
            "--base",
            &bases[2],
            "--base",
            &bases[0],
            "--base",
            &bases[1],
            "--candidate",
            &cands[1],
            "--candidate",
            &cands[2],
            "--candidate",
            &cands[0],
            "--format",
            "json",
        ],
    )?;
    assert_eq!(cmp.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&cmp.stdout)?;
    let seeds: Vec<u64> = v["pairs"]
        .as_array()
        .ok_or("missing pairs")?
        .iter()
        .filter_map(|p| p["seed"].as_u64())
        .collect();
    assert_eq!(seeds, vec![7, 8, 9]);
    Ok(())
}
