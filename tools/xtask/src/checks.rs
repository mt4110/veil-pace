//! Repository policy, GitHub Actions workflow, Dependabot, and supply-chain verification.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::osv::count_lockfile_packages_and_check_sources;

/// Required jobs in `.github/workflows/ci.yml` that must feed into `veil-pace-required`.
pub const REQUIRED_CI_JOBS: [&str; 6] = [
    "policy",
    "quality",
    "unit-contracts",
    "supply-chain",
    "release-build",
    "docs-examples",
];

/// Verifies `.github/workflows/ci.yml`, auxiliary workflows, `dependabot.yml`, and repo policy.
pub fn verify_ci_and_repo_policy(repo_root: &Path) -> Result<(), String> {
    let ci_path = repo_root.join(".github/workflows/ci.yml");
    let ci_text = std::fs::read_to_string(&ci_path)
        .map_err(|_| "missing .github/workflows/ci.yml".to_string())?;
    verify_ci_workflow_text(&ci_text)?;

    for wf in [
        "osv-audit.yml",
        "update-osv-scanner.yml",
        "lab-acceptance.yml",
    ] {
        let p = repo_root.join(".github/workflows").join(wf);
        let txt = std::fs::read_to_string(&p).map_err(|_| format!("missing workflow {wf}"))?;
        verify_common_workflow_hardening(wf, &txt)?;
    }

    let dep_path = repo_root.join(".github/dependabot.yml");
    let dep_txt = std::fs::read_to_string(&dep_path)
        .map_err(|_| "missing .github/dependabot.yml".to_string())?;
    if !dep_txt.contains("package-ecosystem: \"cargo\"")
        || !dep_txt.contains("package-ecosystem: \"github-actions\"")
    {
        return Err("dependabot.yml must configure both cargo and github-actions".to_string());
    }

    // Check single Cargo.lock and valid sources
    let lock_txt = std::fs::read_to_string(repo_root.join("Cargo.lock"))
        .map_err(|_| "missing root Cargo.lock".to_string())?;
    let _ = count_lockfile_packages_and_check_sources(&lock_txt)?;

    // Check .githooks/pre-commit exists and doesn't auto-build/run arbitrary working-tree code
    let hook_txt = std::fs::read_to_string(repo_root.join(".githooks/pre-commit"))
        .map_err(|_| "missing .githooks/pre-commit".to_string())?;
    if hook_txt.contains("cargo run") || hook_txt.contains("python") {
        return Err(".githooks/pre-commit must invoke pinned xtask binary only".to_string());
    }
    Ok(())
}

/// Validates `.github/workflows/ci.yml` security invariants and required aggregator job.
pub fn verify_ci_workflow_text(text: &str) -> Result<(), String> {
    verify_common_workflow_hardening("ci.yml", text)?;
    if !text.contains("pull_request:") || !text.contains("push:") {
        return Err("ci.yml must trigger on pull_request and push".to_string());
    }
    if text.contains("pull_request_target") || text.contains("workflow_run") {
        return Err("ci.yml must not use pull_request_target or workflow_run".to_string());
    }
    if text.lines().any(|l| {
        let t = l.trim();
        t == "continue-on-error: true" || t.starts_with("continue-on-error: true ")
    }) {
        return Err("ci.yml must not mask failures with continue-on-error".to_string());
    }

    let jobs = parse_workflow_jobs_summary(text)?;
    for req in REQUIRED_CI_JOBS {
        let Some(job) = jobs.get(req) else {
            return Err(format!("ci.yml missing required job: {req}"));
        };
        if !job.has_timeout {
            return Err(format!("job {req} missing timeout-minutes"));
        }
        if req != "policy" && !job.needs.contains("policy") {
            return Err(format!("job {req} must depend on policy via needs"));
        }
    }

    let Some(agg) = jobs.get("veil-pace-required") else {
        return Err("ci.yml missing veil-pace-required aggregator job".to_string());
    };
    if !agg.has_if_always {
        return Err("veil-pace-required must specify `if: always()`".to_string());
    }
    for req in REQUIRED_CI_JOBS {
        if !agg.needs.contains(req) {
            return Err(format!("veil-pace-required missing needs entry {req}"));
        }
    }
    if !text.contains("!= 'success'") {
        return Err("veil-pace-required must explicitly reject non-success outcomes".to_string());
    }
    Ok(())
}

/// Validates common workflow security rules across all `.github/workflows/*.yml`.
pub fn verify_common_workflow_hardening(name: &str, text: &str) -> Result<(), String> {
    if text.contains("write-all") {
        return Err(format!("{name} uses forbidden write-all permissions"));
    }
    if text.contains("pull_request_target") {
        return Err(format!("{name} uses forbidden pull_request_target"));
    }
    if text.contains("python") || text.contains("setup-python") {
        return Err(format!("{name} contains prohibited Python reference"));
    }
    if text.contains("actions/checkout@") && !text.contains("persist-credentials: false") {
        return Err(format!(
            "{name} must set persist-credentials: false on checkout"
        ));
    }
    if name != "update-osv-scanner.yml" && text.contains("contents: write") {
        return Err(format!("{name} must not grant contents: write"));
    }

    // Every `uses:` must pin to a full 40-char commit SHA!
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim().strip_prefix("- ").unwrap_or(line.trim());
        if let Some(rest) = trimmed.strip_prefix("uses:") {
            let spec = rest.split('#').next().unwrap_or("").trim();
            let Some((_action, ref_part)) = spec.split_once('@') else {
                return Err(format!("{name}:{} missing @ref on uses", idx + 1));
            };
            if ref_part.len() != 40 || !ref_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "{name}:{} action reference must be pinned to a 40-char commit SHA",
                    idx + 1
                ));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Default)]
struct JobSummary {
    needs: BTreeSet<String>,
    has_timeout: bool,
    has_if_always: bool,
}

fn parse_workflow_jobs_summary(text: &str) -> Result<BTreeMap<String, JobSummary>, String> {
    let mut jobs: BTreeMap<String, JobSummary> = BTreeMap::new();
    let mut in_jobs = false;
    let mut current_job: Option<String> = None;
    let mut in_needs_list = false;

    for line in text.lines() {
        let trimmed_end = line.trim_end();
        if trimmed_end.is_empty() || trimmed_end.trim_start().starts_with('#') {
            continue;
        }
        let indent = trimmed_end.len() - trimmed_end.trim_start().len();
        let trimmed = trimmed_end.trim_start();

        if indent == 0 {
            in_jobs = trimmed == "jobs:";
            current_job = None;
            in_needs_list = false;
            continue;
        }
        if !in_jobs {
            continue;
        }
        if indent == 2
            && let Some(jname) = trimmed.strip_suffix(':')
        {
            current_job = Some(jname.to_string());
            jobs.entry(jname.to_string()).or_default();
            in_needs_list = false;
            continue;
        }
        let Some(ref jname) = current_job else {
            continue;
        };
        let summary = jobs.entry(jname.clone()).or_default();
        if indent == 4 {
            in_needs_list = false;
            if trimmed.starts_with("timeout-minutes:") {
                summary.has_timeout = true;
            } else if trimmed == "if: always()" {
                summary.has_if_always = true;
            } else if let Some(rest) = trimmed.strip_prefix("needs:") {
                let r = rest.trim();
                if r.is_empty() {
                    in_needs_list = true;
                } else if let Some(inner) = r.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    for item in inner.split(',') {
                        let k = item.trim();
                        if !k.is_empty() {
                            summary.needs.insert(k.to_string());
                        }
                    }
                } else {
                    summary.needs.insert(r.to_string());
                }
            }
        } else if indent >= 6
            && in_needs_list
            && let Some(item) = trimmed.strip_prefix("- ")
        {
            summary.needs.insert(item.trim().to_string());
        }
    }
    Ok(jobs)
}
