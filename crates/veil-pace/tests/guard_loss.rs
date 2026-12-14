//! Deployed Linux `T` guard loss / watchdog / pipe stall test (T target: `veil-pace --test guard_loss`).

mod common;

use std::error::Error;

use common::{deployed_cli_and_install, deployed_test_supervisor, run_deployed, unique_run_name};

#[test]
fn guard_loss_aborts_with_exit_4_and_no_complete_marker() -> Result<(), Box<dyn Error>> {
    let sup = deployed_test_supervisor()?;
    let (cli, _install) = deployed_cli_and_install()?;
    let pid = std::process::id();

    for (tag, fault) in [
        ("glwd", "stall-watchdog"),
        ("glchk", "corrupt-checked"),
        ("glpipe", "stall-pipe"),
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
        assert_eq!(res.status.code(), Some(4));
        assert_eq!(
            run_deployed(&cli, &["verify", "--out", &out_name])?
                .status
                .code(),
            Some(6)
        );
    }
    Ok(())
}
