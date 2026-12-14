//! Deployed Linux `T` positive/negative control sensor test (T target: `veil-pace --test controls`).

mod common;

use std::error::Error;
use std::path::Path;

use common::{deployed_cli_and_install, deployed_test_supervisor, run_deployed, unique_run_name};

#[test]
fn controls_always_and_never_plus_delivery_fault_injections() -> Result<(), Box<dyn Error>> {
    let sup = deployed_test_supervisor()?;
    let (_cli, install) = deployed_cli_and_install()?;
    let pid = std::process::id();

    for (rule, prof, exp_cov, exp_bg_fa) in [
        ("always", "human", 2, 4),
        ("always", "ai_burst", 2, 4),
        ("never", "human", 0, 0),
        ("never", "ai_burst", 0, 0),
    ] {
        let prof_slug = prof.replace('_', "-");
        let out = unique_run_name(&format!("ctl{rule}{prof_slug}"), pid);
        let res = run_deployed(
            &sup,
            &[
                "--rule",
                rule,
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
        assert_eq!(rj["all"]["coverage"], serde_json::json!([exp_cov, 2]));
        assert_eq!(rj["all"]["false_alerts"], exp_bg_fa);
    }

    // Negative injections: drop last delivery & skip finish -> must fail!
    for fault in ["drop-last-delivery", "skip-finish"] {
        let out = unique_run_name(&format!("ctlbad{fault}"), pid);
        let res = run_deployed(
            &sup,
            &[
                "--rule",
                "never",
                "--profile",
                "human",
                "--seed",
                "7",
                "--out",
                &out,
                "--fault",
                fault,
            ],
        )?;
        assert_ne!(res.status.code(), Some(0));
    }
    Ok(())
}
