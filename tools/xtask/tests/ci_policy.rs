//! Policy & CI YAML verification tests (xtask target: `ci_policy`).

use std::error::Error;
use std::path::Path;

use xtask::checks::{
    verify_ci_and_repo_policy, verify_ci_workflow_text, verify_common_workflow_hardening,
};

#[test]
fn real_repo_workflows_and_policies_pass_hardening_checks() -> Result<(), Box<dyn Error>> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("missing repo root")?;
    verify_ci_and_repo_policy(root)?;
    Ok(())
}

#[test]
fn rejects_insecure_or_incomplete_ci_workflow_mutations() -> Result<(), Box<dyn Error>> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("missing repo root")?;
    let real_ci = std::fs::read_to_string(root.join(".github/workflows/ci.yml"))?;

    // Unpinned action tag `@v4` rejected
    let unpinned = real_ci.replacen("@", "@v4 #", 1);
    assert!(verify_ci_workflow_text(&unpinned).is_err());

    // `pull_request_target` rejected
    let pr_target = real_ci.replace("pull_request:", "pull_request_target:");
    assert!(verify_ci_workflow_text(&pr_target).is_err());

    // `continue-on-error: true` rejected
    let coe = format!("{real_ci}\n    continue-on-error: true\n");
    assert!(verify_ci_workflow_text(&coe).is_err());

    // Missing `if: always()` on aggregator rejected
    let no_always = real_ci.replace("if: always()", "");
    assert!(verify_ci_workflow_text(&no_always).is_err());

    // Missing required job rejected
    let no_sc = real_ci.replace("  supply-chain:", "  other-job:");
    assert!(verify_ci_workflow_text(&no_sc).is_err());

    // `contents: write` inside normal ci.yml rejected
    assert!(
        verify_common_workflow_hardening("ci.yml", "permissions:\n  contents: write\n").is_err()
    );
    Ok(())
}
