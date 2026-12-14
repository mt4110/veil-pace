//! Safe `osv-scanner` release comparison, provenance verification contract, and pin candidate generation.

use serde::{Deserialize, Serialize};

use crate::osv::{OsvPinLock, parse_osv_pin_lock};

/// Parsed SemVer triple `(major, minor, patch)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemVer(pub u64, pub u64, pub u64);

/// Parses a `vX.Y.Z` or `X.Y.Z` release tag into `SemVer`, rejecting pre-releases (`-rc`, `-alpha`, etc.).
pub fn parse_stable_semver(tag: &str) -> Result<SemVer, String> {
    let clean = tag.strip_prefix('v').unwrap_or(tag);
    if clean.contains('-') || clean.contains('+') {
        return Err(format!("prerelease or build metadata forbidden: {tag}"));
    }
    let parts: Vec<&str> = clean.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("invalid semver: {tag}"));
    }
    let maj = parts[0]
        .parse::<u64>()
        .map_err(|_| "invalid major".to_string())?;
    let min = parts[1]
        .parse::<u64>()
        .map_err(|_| "invalid minor".to_string())?;
    let pat = parts[2]
        .parse::<u64>()
        .map_err(|_| "invalid patch".to_string())?;
    Ok(SemVer(maj, min, pat))
}

/// Subset of GitHub Releases API JSON response.
#[derive(Debug, Clone, Deserialize)]
pub struct ReleaseInfo {
    /// Release tag (`v2.7.1`, etc.).
    pub tag_name: String,
    /// Must be `false`.
    pub draft: bool,
    /// Must be `false`.
    pub prerelease: bool,
    /// Release HTML URL (must match `https://github.com/google/osv-scanner/releases/tag/...`).
    pub html_url: String,
    /// Uploaded release assets.
    pub assets: Vec<ReleaseAsset>,
}

/// Single release asset metadata.
#[derive(Debug, Clone, Deserialize)]
pub struct ReleaseAsset {
    /// Filename.
    pub name: String,
    /// Download URL (must start with `https://github.com/google/osv-scanner/releases/download/`).
    pub browser_download_url: String,
}

/// Outcome of evaluating a candidate release against `tools/osv-scanner.lock.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum UpdateDecision {
    /// Already at the latest stable release with matching hashes.
    UpToDate,
    /// Valid newer stable release candidate ready for provenance verification.
    UpdateAvailable {
        /// Current pinned version.
        from_version: String,
        /// Candidate version.
        to_version: String,
        /// Candidate tag.
        to_tag: String,
        /// Permitted asset filenames.
        required_assets: Vec<String>,
    },
}

/// Evaluates candidate release metadata against current pin lock without modifying any files.
pub fn evaluate_release_candidate(
    current_lock_toml: &str,
    release: &ReleaseInfo,
    observed_hashes: Option<&[(String, String)]>,
    provenance_verified: bool,
) -> Result<UpdateDecision, String> {
    let lock = parse_osv_pin_lock(current_lock_toml)?;
    if release.draft || release.prerelease {
        return Err("draft or prerelease rejected".to_string());
    }
    let expected_url_prefix = format!(
        "https://github.com/google/osv-scanner/releases/tag/{}",
        release.tag_name
    );
    if release.html_url != expected_url_prefix {
        return Err("untrusted release html_url".to_string());
    }

    let cur_ver = parse_stable_semver(&lock.version)?;
    let cand_ver = parse_stable_semver(&release.tag_name)?;
    if cand_ver < cur_ver {
        return Err("downgrade release rejected".to_string());
    }

    let required_assets: Vec<String> = lock.targets.values().map(|t| t.asset.clone()).collect();
    let dl_prefix = format!(
        "https://github.com/google/osv-scanner/releases/download/{}/",
        release.tag_name
    );

    for asset_name in &required_assets {
        let Some(found) = release.assets.iter().find(|a| &a.name == asset_name) else {
            return Err(format!("missing required asset {asset_name}"));
        };
        if !found.browser_download_url.starts_with(&dl_prefix) {
            return Err(format!("untrusted asset download url for {asset_name}"));
        }
    }
    if !release.assets.iter().any(|a| {
        a.name == "multiple.intoto.jsonl" && a.browser_download_url.starts_with(&dl_prefix)
    }) {
        return Err("missing multiple.intoto.jsonl provenance asset".to_string());
    }

    if !provenance_verified {
        return Err("slsa-verifier provenance not verified".to_string());
    }

    if cand_ver == cur_ver {
        if let Some(hashes) = observed_hashes {
            for target in lock.targets.values() {
                if let Some((_, obs_sha)) = hashes.iter().find(|(n, _)| n == &target.asset)
                    && target.sha256 != "UNVERIFIED_OFFLINE"
                    && obs_sha != &target.sha256
                {
                    return Err(format!(
                        "same-version hash swap detected for {}",
                        target.asset
                    ));
                }
            }
        }
        return Ok(UpdateDecision::UpToDate);
    }

    let clean_ver = release
        .tag_name
        .strip_prefix('v')
        .unwrap_or(&release.tag_name)
        .to_string();
    Ok(UpdateDecision::UpdateAvailable {
        from_version: lock.version,
        to_version: clean_ver,
        to_tag: release.tag_name.clone(),
        required_assets,
    })
}

/// Produces an updated candidate `OsvPinLock` TOML string in memory (writing ONLY permitted fields).
pub fn build_candidate_pin_lock(
    current_lock_toml: &str,
    new_version: &str,
    new_tag: &str,
    verified_hashes: &[(String, String)],
) -> Result<String, String> {
    let mut lock: OsvPinLock = parse_osv_pin_lock(current_lock_toml)?;
    lock.version = new_version.to_string();
    lock.release_tag = new_tag.to_string();
    for target in lock.targets.values_mut() {
        let Some((_, sha)) = verified_hashes.iter().find(|(a, _)| a == &target.asset) else {
            return Err(format!("missing verified sha256 for {}", target.asset));
        };
        if sha.len() != 64 || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(format!("invalid sha256 hex for {}", target.asset));
        }
        target.sha256 = sha.clone();
    }
    toml::to_string_pretty(&lock).map_err(|e| format!("failed to serialize candidate lock: {e}"))
}
