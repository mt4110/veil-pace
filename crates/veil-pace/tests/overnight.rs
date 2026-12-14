//! Deployed Linux full S1..S8 overnight 3-pace test (L target: `veil-pace --test overnight`).

mod common;

use std::error::Error;
use std::path::Path;

use common::{deployed_cli_and_install, run_deployed, unique_run_name};

#[test]
fn overnight_three_profiles_and_short_horizon_rejection() -> Result<(), Box<dyn Error>> {
    let (bin, install) = deployed_cli_and_install()?;
    let pid = std::process::id();

    // Default lab.toml (H=60000) with overnight.toml MUST reject with exit 2 before start.
    let bad_out = unique_run_name("ovbad", pid);
    let bad = run_deployed(
        &bin,
        &[
            "run",
            "overnight.toml",
            "--profile",
            "human",
            "--seed",
            "7",
            "--out",
            &bad_out,
        ],
    )?;
    assert_eq!(bad.status.code(), Some(2));

    for (tag, prof, exp_cov_num) in [
        ("ovh", "human", 1),
        ("ovb", "ai_burst", 4),
        ("ovs", "ai_sustained", 4),
    ] {
        let out = unique_run_name(tag, pid);
        let res = run_deployed(
            &bin,
            &[
                "run",
                "overnight.toml",
                "--lab",
                "day.toml",
                "--profile",
                prof,
                "--seed",
                "7",
                "--out",
                &out,
            ],
        )?;
        assert_eq!(res.status.code(), Some(0));
        let rj: serde_json::Value = serde_json::from_slice(&std::fs::read(
            Path::new(&install.output_root)
                .join(&out)
                .join("report.json"),
        )?)?;
        assert_eq!(rj["fg"], 105);
        assert_eq!(rj["bg"], 96);
        assert_eq!(rj["all"]["coverage"], serde_json::json!([exp_cov_num, 8]));
        assert_eq!(rj["all"]["false_alerts"], 24);
    }
    Ok(())
}
