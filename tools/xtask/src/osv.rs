//! OSV-Scanner pin management, offline 2-pass audit, DB freshness, and exception ledger verification.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

/// Maximum permitted age of the offline crates.io OSV DB in seconds (24 hours).
pub const MAX_OSV_DB_AGE_SECS: u64 = 24 * 60 * 60;
/// Maximum allowed exception duration from `approved_utc` to `effectiveUntil` in days.
pub const MAX_EXCEPTION_DAYS: i64 = 30;

/// Parsed `tools/osv-scanner.lock.toml` pin specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsvPinLock {
    /// Schema version (`1`).
    pub schema_version: u16,
    /// Tool name (`"osv-scanner"`).
    pub tool: String,
    /// Exact pinned SemVer version (e.g. `"2.7.1"`).
    pub version: String,
    /// Upstream release tag (e.g. `"v2.7.1"`).
    pub release_tag: String,
    /// Minimum/expected `slsa-verifier` version.
    pub slsa_verifier_version: String,
    /// Provenance note.
    pub provenance_note: String,
    /// Target asset definitions.
    pub targets: BTreeMap<String, OsvPinTarget>,
}

/// Target asset entry in `osv-scanner.lock.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsvPinTarget {
    /// Official release asset filename.
    pub asset: String,
    /// Lowercase hex SHA-256 or `"UNVERIFIED_OFFLINE"`.
    pub sha256: String,
    /// Provenance attestation filename (`multiple.intoto.jsonl`).
    pub provenance_asset: String,
    /// Optional local Homebrew version note.
    pub local_homebrew_version: Option<String>,
    /// Whether this target has been tested on real hardware.
    pub tested: bool,
}

/// Parsed `osv-scanner.toml` root config.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsvConfigFile {
    /// Allowed vulnerability exceptions (`[[IgnoredVulns]]`).
    #[serde(rename = "IgnoredVulns", default)]
    pub ignored_vulns: Vec<OsvIgnoredEntry>,
    /// Explicitly rejected in this project (`PackageOverrides`).
    #[serde(rename = "PackageOverrides", default)]
    pub package_overrides: Vec<serde_json::Value>,
}

/// Single `[[IgnoredVulns]]` entry in `osv-scanner.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsvIgnoredEntry {
    /// Advisory ID.
    pub id: String,
    /// UTC date `YYYY-MM-DD` (expires at `00:00:00Z` on this date).
    #[serde(rename = "effectiveUntil")]
    pub effective_until: Option<toml::value::Datetime>,
    /// Non-empty rationale string.
    pub reason: Option<String>,
}

/// Machine-readable exception ledger entry inside `docs/osv.md`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsvLedgerEntry {
    /// Advisory ID.
    pub id: String,
    /// Known aliases covered by this entry.
    pub aliases: Vec<String>,
    /// Affected crate name.
    #[serde(rename = "crate")]
    pub crate_name: String,
    /// Affected crate version.
    pub version: String,
    /// SHA-256 of the `Cargo.lock` for which the exception was approved.
    pub lock_sha256: String,
    /// UTC expiration date (`YYYY-MM-DD`).
    pub effective_until: String,
    /// Human rationale.
    pub reason: String,
    /// Issue/advisory tracker URL or ID.
    pub tracker: String,
    /// Maintainer owner handle.
    pub owner: String,
    /// UTC approval date (`YYYY-MM-DD`).
    pub approved_utc: String,
    /// Maintainer approval reference (outside PR self-claims).
    pub approval_ref: String,
    /// Condition to remove the exception.
    pub exit_criteria: String,
}

/// Top-level ledger TOML inside `docs/osv.md`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsvLedgerFile {
    /// Approved exceptions (`[[exceptions]]`).
    #[serde(default)]
    pub exceptions: Vec<OsvLedgerEntry>,
}

/// Summary of one parsed OSV JSON scan finding (with local paths stripped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsvFinding {
    /// Primary vulnerability ID.
    pub id: String,
    /// Alias IDs.
    pub aliases: Vec<String>,
    /// Crate name.
    pub package: String,
    /// Crate version.
    pub version: String,
}

/// Result of running the 2-pass OSV audit (`empty.toml` vs `osv-scanner.toml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsvAuditReport {
    /// Total crates.io packages extracted by osv-scanner.
    pub scanned_packages: usize,
    /// All vulnerabilities found without exclusions (`empty.toml`).
    pub all_findings: Vec<OsvFinding>,
    /// Remaining vulnerabilities after applying `osv-scanner.toml`.
    pub remaining_findings: Vec<OsvFinding>,
    /// Findings suppressed by `osv-scanner.toml` (`all - remaining`).
    pub suppressed_findings: Vec<OsvFinding>,
}

/// Parses and validates `tools/osv-scanner.lock.toml`.
pub fn parse_osv_pin_lock(text: &str) -> Result<OsvPinLock, String> {
    let lock: OsvPinLock =
        toml::from_str(text).map_err(|e| format!("invalid osv pin lock: {e}"))?;
    if lock.schema_version != 1 || lock.tool != "osv-scanner" || lock.version.is_empty() {
        return Err("invalid osv-scanner.lock.toml header".to_string());
    }
    for req in ["linux_x86_64", "linux_aarch64", "darwin_aarch64"] {
        if !lock.targets.contains_key(req) {
            return Err(format!("missing target {req} in osv-scanner.lock.toml"));
        }
    }
    Ok(lock)
}

/// Parses `YYYY-MM-DD` into days since Unix epoch using Howard Hinnant's algorithm.
pub fn parse_utc_date_days(s: &str) -> Result<i64, String> {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 {
        return Err("invalid YYYY-MM-DD date".to_string());
    }
    let y: i64 = parts[0].parse().map_err(|_| "invalid year".to_string())?;
    let m: i64 = parts[1].parse().map_err(|_| "invalid month".to_string())?;
    let d: i64 = parts[2].parse().map_err(|_| "invalid day".to_string())?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err("date out of range".to_string());
    }
    let y_adj = y - i64::from(m <= 2);
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let m_adj = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * m_adj + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Ok(era * 146_097 + doe - 719_468)
}

/// Validates `osv-scanner.toml`, exception ledger, `today_utc` expiration, and `all - remaining` diff.
pub fn validate_osv_policy_and_diff(
    config_toml: &str,
    ledger_toml: &str,
    lock_sha256: &str,
    today_utc: &str,
    all_findings: &[OsvFinding],
    remaining_findings: &[OsvFinding],
    external_approval_refs: Option<&BTreeSet<String>>,
) -> Result<Vec<OsvFinding>, String> {
    let cfg: OsvConfigFile =
        toml::from_str(config_toml).map_err(|e| format!("invalid osv-scanner.toml: {e}"))?;
    if !cfg.package_overrides.is_empty() {
        return Err("PackageOverrides are forbidden in osv-scanner.toml".to_string());
    }
    let ledger: OsvLedgerFile =
        toml::from_str(ledger_toml).map_err(|e| format!("invalid exception ledger: {e}"))?;

    if cfg.ignored_vulns.is_empty() && !ledger.exceptions.is_empty() {
        return Err("ledger must be empty when IgnoredVulns is empty".to_string());
    }

    let today_days = parse_utc_date_days(today_utc)?;
    let mut seen_cfg_ids = BTreeSet::new();
    let mut cfg_by_id: BTreeMap<&str, &OsvIgnoredEntry> = BTreeMap::new();

    for entry in &cfg.ignored_vulns {
        if entry.id.trim().is_empty() {
            return Err("empty IgnoredVulns id".to_string());
        }
        if !seen_cfg_ids.insert(entry.id.as_str()) {
            return Err(format!("duplicate IgnoredVulns id: {}", entry.id));
        }
        let reason = entry.reason.as_deref().unwrap_or("").trim();
        if reason.is_empty() {
            return Err(format!("missing reason for IgnoredVulns {}", entry.id));
        }
        let Some(dt) = &entry.effective_until else {
            return Err(format!("missing effectiveUntil for {}", entry.id));
        };
        let dt_str = dt.to_string();
        if dt_str.len() != 10 {
            return Err(format!(
                "effectiveUntil must be YYYY-MM-DD for {}",
                entry.id
            ));
        }
        let exp_days = parse_utc_date_days(&dt_str)?;
        // Expires at the START of `effectiveUntil` day in UTC (`today_days >= exp_days` => expired!).
        if today_days >= exp_days {
            return Err(format!("exception {} expired on {}", entry.id, dt_str));
        }
        cfg_by_id.insert(entry.id.as_str(), entry);
    }

    // Match ledger 1:1 with cfg_by_id
    if ledger.exceptions.len() != cfg.ignored_vulns.len() {
        return Err("osv-scanner.toml and ledger exception count mismatch".to_string());
    }
    let mut ledger_by_id: BTreeMap<&str, &OsvLedgerEntry> = BTreeMap::new();
    for le in &ledger.exceptions {
        let Some(cfg_entry) = cfg_by_id.get(le.id.as_str()) else {
            return Err(format!(
                "ledger entry {} missing from osv-scanner.toml",
                le.id
            ));
        };
        if cfg_entry
            .effective_until
            .as_ref()
            .map(ToString::to_string)
            .as_deref()
            != Some(le.effective_until.as_str())
        {
            return Err(format!("effectiveUntil mismatch for {}", le.id));
        }
        if le.lock_sha256 != lock_sha256 {
            return Err(format!("lock_sha256 mismatch for exception {}", le.id));
        }
        let app_days = parse_utc_date_days(&le.approved_utc)?;
        let exp_days = parse_utc_date_days(&le.effective_until)?;
        if exp_days - app_days > MAX_EXCEPTION_DAYS || exp_days <= app_days {
            return Err(format!("exception {} duration exceeds 30 days", le.id));
        }
        if le.reason.trim().is_empty()
            || le.tracker.trim().is_empty()
            || le.owner.trim().is_empty()
            || le.approval_ref.trim().is_empty()
            || le.exit_criteria.trim().is_empty()
        {
            return Err(format!("incomplete metadata in ledger for {}", le.id));
        }
        if let Some(approved_set) = external_approval_refs
            && !approved_set.contains(&le.approval_ref)
        {
            return Err(format!("unapproved exception ref {}", le.approval_ref));
        }
        ledger_by_id.insert(le.id.as_str(), le);
    }

    // Compute `suppressed = all - remaining`
    let remaining_keys: BTreeSet<(&str, &str, &str)> = remaining_findings
        .iter()
        .map(|f| (f.id.as_str(), f.package.as_str(), f.version.as_str()))
        .collect();
    let suppressed: Vec<OsvFinding> = all_findings
        .iter()
        .filter(|f| {
            !remaining_keys.contains(&(f.id.as_str(), f.package.as_str(), f.version.as_str()))
        })
        .cloned()
        .collect();

    // Every suppressed finding MUST match an approved ledger entry by ID/alias + crate + version!
    let mut used_ids: BTreeSet<&str> = BTreeSet::new();
    for sup in &suppressed {
        let mut matched_id: Option<&str> = None;
        for (id, le) in &ledger_by_id {
            let id_matches = sup.id == *id
                || sup.aliases.iter().any(|a| a == id)
                || le
                    .aliases
                    .iter()
                    .any(|a| a == &sup.id || sup.aliases.contains(a));
            if id_matches {
                if le.crate_name != sup.package || le.version != sup.version {
                    return Err(format!(
                        "exception {} suppressed unapproved crate/version {}@{}",
                        id, sup.package, sup.version
                    ));
                }
                matched_id = Some(id);
                break;
            }
        }
        let Some(id) = matched_id else {
            return Err(format!(
                "suppressed finding {} ({}@{}) has no approved ledger entry",
                sup.id, sup.package, sup.version
            ));
        };
        used_ids.insert(id);
    }

    // Reject unused / stale exceptions
    for id in cfg_by_id.keys() {
        if !used_ids.contains(id) {
            return Err(format!("unused IgnoredVulns exception: {id}"));
        }
    }

    if !remaining_findings.is_empty() {
        return Err(format!(
            "unresolved vulnerabilities remain: {}",
            remaining_findings.len()
        ));
    }

    Ok(suppressed)
}

/// Parses raw `osv-scanner --format=json` output strictly, validating DB load & package count.
pub fn parse_osv_json_output(
    stdout_bytes: &[u8],
    stderr_text: &str,
    exit_code: Option<i32>,
    expected_lock_packages: usize,
) -> Result<(usize, Vec<OsvFinding>), String> {
    if !matches!(exit_code, Some(0 | 1)) {
        return Err(format!("osv-scanner failed with exit {exit_code:?}"));
    }
    if stderr_text.contains("no offline version of the OSV database")
        || stderr_text.contains("unable to fetch OSV database")
    {
        return Err("offline OSV database missing or unreadable".to_string());
    }
    let val: serde_json::Value =
        serde_json::from_slice(stdout_bytes).map_err(|_| "corrupt osv-scanner JSON".to_string())?;
    let results = val
        .get("results")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "missing results array in osv-scanner JSON".to_string())?;
    if results.is_empty() {
        return Err("osv-scanner scanned 0 lockfile results".to_string());
    }

    let mut pkg_count = 0usize;
    let mut findings = Vec::new();
    for res in results {
        let packages = res
            .get("packages")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| "missing packages array".to_string())?;
        for pkg in packages {
            pkg_count += 1;
            let p_info = pkg.get("package");
            let name = p_info
                .and_then(|p| p.get("name"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            let ver = p_info
                .and_then(|p| p.get("version"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            if let Some(vulns) = pkg
                .get("vulnerabilities")
                .and_then(serde_json::Value::as_array)
            {
                for v in vulns {
                    let id = v
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| "missing vuln id".to_string())?
                        .to_string();
                    let aliases = v
                        .get("aliases")
                        .and_then(serde_json::Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    findings.push(OsvFinding {
                        id,
                        aliases,
                        package: name.clone(),
                        version: ver.clone(),
                    });
                }
            }
        }
    }

    if pkg_count == 0 || pkg_count < expected_lock_packages {
        return Err(format!(
            "incomplete osv scan: scanned {pkg_count} < expected {expected_lock_packages}"
        ));
    }
    if exit_code == Some(1) && findings.is_empty() {
        return Err("osv-scanner exited 1 without findings".to_string());
    }
    Ok((pkg_count, findings))
}

/// Checks `Cargo.lock` dependency sources (only crates.io registry + workspace crates allowed).
pub fn count_lockfile_packages_and_check_sources(lock_text: &str) -> Result<usize, String> {
    let val: toml::Value =
        toml::from_str(lock_text).map_err(|e| format!("invalid Cargo.lock: {e}"))?;
    let pkgs = val
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| "Cargo.lock missing [[package]]".to_string())?;
    for pkg in pkgs {
        if let Some(src) = pkg.get("source").and_then(toml::Value::as_str)
            && src != "registry+https://github.com/rust-lang/crates.io-index"
        {
            return Err(format!("disallowed package source in Cargo.lock: {src}"));
        }
    }
    Ok(pkgs.len())
}

/// Checks offline DB freshness (`osv-scalibr/crates.io/all.zip` mtime <= `MAX_OSV_DB_AGE_SECS`).
pub fn check_local_osv_db_freshness(db_cache_dir: &Path) -> Result<(), String> {
    let zip_path = db_cache_dir.join("osv-scalibr/crates.io/all.zip");
    let meta = std::fs::metadata(&zip_path)
        .map_err(|_| "offline OSV DB missing (osv-scalibr/crates.io/all.zip)".to_string())?;
    if !meta.is_file() || meta.len() == 0 {
        return Err("offline OSV DB file is empty or invalid".to_string());
    }
    let modified = meta
        .modified()
        .map_err(|_| "cannot read OSV DB mtime".to_string())?;
    let age = std::time::SystemTime::now()
        .duration_since(modified)
        .map_err(|_| "OSV DB mtime is in the future".to_string())?;
    if age.as_secs() > MAX_OSV_DB_AGE_SECS {
        return Err(format!(
            "offline OSV DB expired ({}s > {}s)",
            age.as_secs(),
            MAX_OSV_DB_AGE_SECS
        ));
    }
    Ok(())
}

/// Parameters for executing a 2-pass offline OSV scan.
#[derive(Debug, Clone, Copy)]
pub struct OsvScanParams<'a> {
    /// Path to verified `osv-scanner` binary.
    pub scanner_bin: &'a Path,
    /// Expected pinned version string.
    pub expected_version: &'a str,
    /// Path to `Cargo.lock`.
    pub lock_path: &'a Path,
    /// Path to `osv-scanner.toml`.
    pub config_path: &'a Path,
    /// Machine-readable exception ledger TOML from `docs/osv.md`.
    pub ledger_toml: &'a str,
    /// Local OSV DB cache directory.
    pub db_cache_dir: &'a Path,
    /// Current UTC date (`YYYY-MM-DD`).
    pub today_utc: &'a str,
    /// Optional trusted maintainer approval refs outside the repo.
    pub external_approval_refs: Option<&'a BTreeSet<String>>,
}

/// Runs the 2-pass `osv-scanner` audit against `lock_path` and `config_path` in `db_cache_dir`.
pub fn run_two_pass_osv_scan(params: &OsvScanParams<'_>) -> Result<OsvAuditReport, String> {
    let ver_out = Command::new(params.scanner_bin)
        .arg("--version")
        .output()
        .map_err(|e| format!("failed to run osv-scanner: {e}"))?;
    let ver_txt = String::from_utf8_lossy(&ver_out.stdout);
    if !ver_txt.contains(params.expected_version) {
        return Err(format!(
            "osv-scanner version mismatch (expected {})",
            params.expected_version
        ));
    }
    check_local_osv_db_freshness(params.db_cache_dir)?;

    let lock_bytes =
        std::fs::read(params.lock_path).map_err(|_| "cannot read Cargo.lock".to_string())?;
    let lock_text =
        std::str::from_utf8(&lock_bytes).map_err(|_| "Cargo.lock not UTF-8".to_string())?;
    let expected_pkgs = count_lockfile_packages_and_check_sources(lock_text)?;

    let cfg_bytes = std::fs::read(params.config_path)
        .map_err(|_| "cannot read osv-scanner.toml".to_string())?;
    let cfg_text =
        std::str::from_utf8(&cfg_bytes).map_err(|_| "osv-scanner.toml not UTF-8".to_string())?;

    let tmp = tempfile::tempdir().map_err(|_| "tempdir failed".to_string())?;
    let empty_cfg = tmp.path().join("empty.toml");
    std::fs::write(&empty_cfg, b"").map_err(|_| "write empty.toml failed".to_string())?;

    let run_scan = |cfg: &Path| -> Result<(usize, Vec<OsvFinding>), String> {
        let out = Command::new(params.scanner_bin)
            .env("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", params.db_cache_dir)
            .arg("scan")
            .arg("source")
            .arg("--offline")
            .arg("--all-vulns")
            .arg("--all-packages")
            .arg("--format=json")
            .arg(format!("--config={}", cfg.display()))
            .arg(format!("--lockfile={}", params.lock_path.display()))
            .output()
            .map_err(|e| format!("osv-scanner execution failed: {e}"))?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        parse_osv_json_output(&out.stdout, &stderr, out.status.code(), expected_pkgs)
    };

    let (scanned_packages, all_findings) = run_scan(&empty_cfg)?;
    let (_, remaining_findings) = run_scan(params.config_path)?;

    // Verify lockfile & config did not change during scan.
    if std::fs::read(params.lock_path).map_err(|_| "re-read lock failed".to_string())? != lock_bytes
        || std::fs::read(params.config_path).map_err(|_| "re-read cfg failed".to_string())?
            != cfg_bytes
    {
        return Err("Cargo.lock or osv-scanner.toml modified during scan".to_string());
    }

    let lock_sha = {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;
        let mut s = String::with_capacity(64);
        for b in Sha256::digest(&lock_bytes) {
            let _ = write!(s, "{b:02x}");
        }
        s
    };

    let suppressed_findings = validate_osv_policy_and_diff(
        cfg_text,
        params.ledger_toml,
        &lock_sha,
        params.today_utc,
        &all_findings,
        &remaining_findings,
        params.external_approval_refs,
    )?;

    Ok(OsvAuditReport {
        scanned_packages,
        all_findings,
        remaining_findings,
        suppressed_findings,
    })
}

/// Extracts the machine-readable TOML ledger block from `docs/osv.md`.
#[must_use]
pub fn extract_ledger_toml_from_docs(doc_text: &str) -> String {
    let start_tag = "<!-- OSV_EXCEPTION_LEDGER_START -->";
    let end_tag = "<!-- OSV_EXCEPTION_LEDGER_END -->";
    if let (Some(s), Some(e)) = (doc_text.find(start_tag), doc_text.find(end_tag))
        && s < e
    {
        let slice = &doc_text[s + start_tag.len()..e];
        if let Some(code_start) = slice.find("```toml") {
            let after = &slice[code_start + 7..];
            if let Some(code_end) = after.find("```") {
                return after[..code_end].trim().to_string();
            }
        }
    }
    String::new()
}
