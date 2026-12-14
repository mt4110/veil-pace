//! Synthetic tests for OSV 2-pass audit, exception ledger, expiry, and DB/tool failures (xtask target: `osv`).

use std::collections::BTreeSet;
use std::error::Error;

use xtask::osv::{
    OsvFinding, check_local_osv_db_freshness, count_lockfile_packages_and_check_sources,
    parse_osv_json_output, validate_osv_policy_and_diff,
};

fn sample_finding() -> OsvFinding {
    OsvFinding {
        id: "RUSTSEC-2026-0001".to_string(),
        aliases: vec!["CVE-2026-9999".to_string()],
        package: "demo-crate".to_string(),
        version: "1.0.0".to_string(),
    }
}

fn sample_ledger(effective_until: &str, approved_utc: &str, lock_sha: &str) -> String {
    format!(
        r#"[[exceptions]]
id = "RUSTSEC-2026-0001"
aliases = ["CVE-2026-9999"]
crate = "demo-crate"
version = "1.0.0"
lock_sha256 = "{lock_sha}"
effective_until = "{effective_until}"
reason = "Upstream fix pending; non-reachable path"
tracker = "https://example.invalid/issue/1"
owner = "mt4110"
approved_utc = "{approved_utc}"
approval_ref = "APPROVAL-1"
exit_criteria = "Upgrade demo-crate to 1.0.1"
"#
    )
}

#[test]
fn osv_policy_accepts_approved_exception_and_rejects_expiry_alias_and_missing_approval()
-> Result<(), Box<dyn Error>> {
    let lock_sha = "a".repeat(64);
    let all = vec![sample_finding()];
    let empty_rem: Vec<OsvFinding> = vec![];
    let cfg = "[[IgnoredVulns]]\nid = \"RUSTSEC-2026-0001\"\neffectiveUntil = 2026-12-20\nreason = \"Upstream fix pending\"\n";
    let ledger = sample_ledger("2026-12-20", "2026-12-10", &lock_sha);
    let mut approvals = BTreeSet::new();
    approvals.insert("APPROVAL-1".to_string());

    // Day before expiry (2026-12-19) -> accepted!
    let sup = validate_osv_policy_and_diff(
        cfg,
        &ledger,
        &lock_sha,
        "2026-12-19",
        &all,
        &empty_rem,
        Some(&approvals),
    )?;
    assert_eq!(sup.len(), 1);

    // Day OF expiry (2026-12-20) -> rejected (expires at start of effectiveUntil UTC day)!
    assert!(
        validate_osv_policy_and_diff(
            cfg,
            &ledger,
            &lock_sha,
            "2026-12-20",
            &all,
            &empty_rem,
            Some(&approvals),
        )
        .is_err()
    );

    // Day AFTER expiry -> rejected!
    assert!(
        validate_osv_policy_and_diff(
            cfg,
            &ledger,
            &lock_sha,
            "2026-12-21",
            &all,
            &empty_rem,
            Some(&approvals),
        )
        .is_err()
    );

    // Unapproved approval_ref -> rejected!
    let no_approvals = BTreeSet::new();
    assert!(
        validate_osv_policy_and_diff(
            cfg,
            &ledger,
            &lock_sha,
            "2026-12-19",
            &all,
            &empty_rem,
            Some(&no_approvals),
        )
        .is_err()
    );

    // Alias-only suppression affecting another crate/version -> rejected!
    let alias_other_pkg = vec![OsvFinding {
        id: "CVE-2026-9999".to_string(),
        aliases: vec!["RUSTSEC-2026-0001".to_string()],
        package: "other-crate".to_string(),
        version: "2.0.0".to_string(),
    }];
    assert!(
        validate_osv_policy_and_diff(
            cfg,
            &ledger,
            &lock_sha,
            "2026-12-19",
            &alias_other_pkg,
            &empty_rem,
            Some(&approvals),
        )
        .is_err()
    );

    // Over 30 days duration -> rejected!
    let too_long_cfg = "[[IgnoredVulns]]\nid = \"RUSTSEC-2026-0001\"\neffectiveUntil = 2027-01-20\nreason = \"Too long\"\n";
    let too_long_ledger = sample_ledger("2027-01-20", "2026-12-10", &lock_sha);
    assert!(
        validate_osv_policy_and_diff(
            too_long_cfg,
            &too_long_ledger,
            &lock_sha,
            "2026-12-19",
            &all,
            &empty_rem,
            Some(&approvals),
        )
        .is_err()
    );

    // Empty reason / PackageOverrides / unused exception -> rejected!
    let empty_reason = "[[IgnoredVulns]]\nid = \"RUSTSEC-2026-0001\"\neffectiveUntil = 2026-12-20\nreason = \"   \"\n";
    assert!(
        validate_osv_policy_and_diff(
            empty_reason,
            &ledger,
            &lock_sha,
            "2026-12-19",
            &all,
            &empty_rem,
            Some(&approvals),
        )
        .is_err()
    );
    let pkg_override = "[[PackageOverrides]]\nname = \"demo-crate\"\nignore = true\n";
    assert!(
        validate_osv_policy_and_diff(pkg_override, "", &lock_sha, "2026-12-19", &[], &[], None,)
            .is_err()
    );
    assert!(
        validate_osv_policy_and_diff(
            cfg,
            &ledger,
            &lock_sha,
            "2026-12-19",
            &[],
            &[],
            Some(&approvals),
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn osv_json_parser_and_db_freshness_reject_incomplete_or_missing_db() -> Result<(), Box<dyn Error>>
{
    // Missing DB dir fails closed
    let tmp = tempfile::tempdir()?;
    assert!(check_local_osv_db_freshness(tmp.path()).is_err());

    // Valid fresh DB passes
    let db_dir = tmp.path().join("osv-scalibr/crates.io");
    std::fs::create_dir_all(&db_dir)?;
    std::fs::write(db_dir.join("all.zip"), b"synthetic-zip")?;
    assert!(check_local_osv_db_freshness(tmp.path()).is_ok());

    // Truncated JSON / exit=2 / DB missing stderr -> rejected
    assert!(parse_osv_json_output(b"{bad", "", Some(0), 1).is_err());
    assert!(parse_osv_json_output(b"{\"results\":[]}", "", Some(2), 1).is_err());
    assert!(
        parse_osv_json_output(
            b"{\"results\":[{\"packages\":[{\"package\":{\"name\":\"a\",\"version\":\"1.0.0\"}}]}]}",
            "no offline version of the OSV database",
            Some(0),
            1,
        )
        .is_err()
    );

    // Valid vulnerable vs fixed comparison
    let vuln_json = br#"{"results":[{"packages":[{"package":{"name":"a","version":"1.0.0"},"vulnerabilities":[{"id":"RUSTSEC-1","aliases":["CVE-1"]}]}]}]}"#;
    let (cnt, f1) = parse_osv_json_output(vuln_json, "", Some(1), 1)?;
    assert_eq!(cnt, 1);
    assert_eq!(f1.len(), 1);

    let fixed_json = br#"{"results":[{"packages":[{"package":{"name":"a","version":"1.0.1"}}]}]}"#;
    let (cnt2, f2) = parse_osv_json_output(fixed_json, "", Some(0), 1)?;
    assert_eq!(cnt2, 1);
    assert!(f2.is_empty());

    // Disallowed git source in Cargo.lock rejected
    let bad_lock = "version = 4\n[[package]]\nname = \"evil\"\nversion = \"0.1.0\"\nsource = \"git+https://example.invalid/evil.git\"\n";
    assert!(count_lockfile_packages_and_check_sources(bad_lock).is_err());
    Ok(())
}
