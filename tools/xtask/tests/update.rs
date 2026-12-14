//! Synthetic tests for `osv-scanner` release comparison and pin update logic (xtask target: `update`).

use std::error::Error;

use xtask::update::{
    ReleaseAsset, ReleaseInfo, UpdateDecision, build_candidate_pin_lock, evaluate_release_candidate,
};

fn sample_pin() -> String {
    r#"schema_version = 1
tool = "osv-scanner"
version = "2.7.1"
release_tag = "v2.7.1"
slsa_verifier_version = "v2.7.0"
provenance_note = "test"

[targets.linux_x86_64]
asset = "osv-scanner_linux_amd64"
sha256 = "1111111111111111111111111111111111111111111111111111111111111111"
provenance_asset = "multiple.intoto.jsonl"
tested = false

[targets.linux_aarch64]
asset = "osv-scanner_linux_arm64"
sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
provenance_asset = "multiple.intoto.jsonl"
tested = false

[targets.darwin_aarch64]
asset = "osv-scanner_darwin_arm64"
sha256 = "3333333333333333333333333333333333333333333333333333333333333333"
provenance_asset = "multiple.intoto.jsonl"
tested = true
"#
    .to_string()
}

fn make_release(tag: &str, draft: bool, prerelease: bool, include_all: bool) -> ReleaseInfo {
    let base = format!("https://github.com/google/osv-scanner/releases/download/{tag}");
    let mut assets = vec![
        ReleaseAsset {
            name: "osv-scanner_linux_amd64".into(),
            browser_download_url: format!("{base}/osv-scanner_linux_amd64"),
        },
        ReleaseAsset {
            name: "osv-scanner_linux_arm64".into(),
            browser_download_url: format!("{base}/osv-scanner_linux_arm64"),
        },
        ReleaseAsset {
            name: "multiple.intoto.jsonl".into(),
            browser_download_url: format!("{base}/multiple.intoto.jsonl"),
        },
    ];
    if include_all {
        assets.push(ReleaseAsset {
            name: "osv-scanner_darwin_arm64".into(),
            browser_download_url: format!("{base}/osv-scanner_darwin_arm64"),
        });
    }
    ReleaseInfo {
        tag_name: tag.into(),
        draft,
        prerelease,
        html_url: format!("https://github.com/google/osv-scanner/releases/tag/{tag}"),
        assets,
    }
}

#[test]
fn update_evaluator_handles_new_same_prerelease_downgrade_missing_asset_and_swap()
-> Result<(), Box<dyn Error>> {
    let pin = sample_pin();

    // Newer stable release (2.8.0) -> UpdateAvailable
    let rel_new = make_release("v2.8.0", false, false, true);
    let dec = evaluate_release_candidate(&pin, &rel_new, None, true)?;
    assert!(matches!(
        dec,
        UpdateDecision::UpdateAvailable { ref to_version, .. } if to_version == "2.8.0"
    ));

    // Same version (2.7.1) with matching hashes -> UpToDate
    let rel_same = make_release("v2.7.1", false, false, true);
    let same_hashes = vec![
        ("osv-scanner_linux_amd64".into(), "1".repeat(64)),
        ("osv-scanner_linux_arm64".into(), "2".repeat(64)),
        ("osv-scanner_darwin_arm64".into(), "3".repeat(64)),
    ];
    assert_eq!(
        evaluate_release_candidate(&pin, &rel_same, Some(&same_hashes), true)?,
        UpdateDecision::UpToDate
    );

    // Same version with swapped hash -> REJECTED!
    let swapped = vec![("osv-scanner_linux_amd64".into(), "f".repeat(64))];
    assert!(evaluate_release_candidate(&pin, &rel_same, Some(&swapped), true).is_err());

    // Prerelease, draft, downgrade, missing asset, untrusted provenance, untrusted URL -> REJECTED!
    assert!(
        evaluate_release_candidate(
            &pin,
            &make_release("v2.8.0-rc1", false, true, true),
            None,
            true
        )
        .is_err()
    );
    assert!(
        evaluate_release_candidate(&pin, &make_release("v2.8.0", true, false, true), None, true)
            .is_err()
    );
    assert!(
        evaluate_release_candidate(
            &pin,
            &make_release("v2.6.0", false, false, true),
            None,
            true
        )
        .is_err()
    );
    assert!(
        evaluate_release_candidate(
            &pin,
            &make_release("v2.8.0", false, false, false),
            None,
            true
        )
        .is_err()
    );
    assert!(evaluate_release_candidate(&pin, &rel_new, None, false).is_err());

    let mut bad_url = make_release("v2.8.0", false, false, true);
    bad_url.assets[0].browser_download_url = "https://evil.example.invalid/bin".into();
    assert!(evaluate_release_candidate(&pin, &bad_url, None, true).is_err());

    // Candidate lock writer formats cleanly without mutating unrelated fields
    let updated = build_candidate_pin_lock(
        &pin,
        "2.8.0",
        "v2.8.0",
        &[
            ("osv-scanner_linux_amd64".into(), "a".repeat(64)),
            ("osv-scanner_linux_arm64".into(), "b".repeat(64)),
            ("osv-scanner_darwin_arm64".into(), "c".repeat(64)),
        ],
    )?;
    assert!(updated.contains("version = \"2.8.0\""));
    assert!(updated.contains("release_tag = \"v2.8.0\""));
    Ok(())
}
