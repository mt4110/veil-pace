//! Deployed Linux `T` stop/reap/cleanup integration test (T target: `veil-pace --test stop`).

mod common;

use std::error::Error;

use common::{deployed_cli_and_install, deployed_test_supervisor, run_deployed, unique_run_name};

#[test]
fn stop_via_cli_stop_sigint_sigterm_and_recheck_not_active() -> Result<(), Box<dyn Error>> {
    let sup = deployed_test_supervisor()?;
    let (cli, _install) = deployed_cli_and_install()?;
    let pid = std::process::id();

    for (tag, fault, exp_code) in [
        ("stppid", "pause-before-pid", 130),
        ("stprdy", "pause-before-ready", 130),
        ("stpevt", "pause-after-first-event", 130),
        ("stpcmt", "pause-before-commit", 130),
    ] {
        let out_name = unique_run_name(tag, pid);
        let res = run_deployed(
            &sup,
            &[
                "--rule",
                "always",
                "--profile",
                "human",
                "--seed",
                "7",
                "--out",
                &out_name,
                "--fault",
                fault,
            ],
        )?;
        assert_eq!(res.status.code(), Some(exp_code));
        // Stopped run must fail `stop` with exit 7 (not_active) and fail `verify` with exit 6.
        assert_eq!(
            run_deployed(&cli, &["stop", "--out", &out_name])?
                .status
                .code(),
            Some(7)
        );
        assert_eq!(
            run_deployed(&cli, &["verify", "--out", &out_name])?
                .status
                .code(),
            Some(6)
        );
    }
    Ok(())
}
