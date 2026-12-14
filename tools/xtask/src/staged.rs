//! Git index-only `pre-commit` (`staged`) verification without modifying the working tree or index.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

/// Parsed staged entry from `git ls-files --stage -z`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedEntry {
    /// File mode (e.g. `"100644"`, `"100755"`, `"120000"`, `"160000"`).
    pub mode: String,
    /// Git object SHA hex.
    pub oid: String,
    /// Stage number (`0` normal, `1..=3` unresolved merge conflict).
    pub stage: u8,
    /// Repo-relative path.
    pub path: String,
}

/// Parses `git ls-files --stage -z` raw byte output safely with NUL delimiters.
pub fn parse_ls_files_stage_z(bytes: &[u8]) -> Result<Vec<StagedEntry>, String> {
    let mut entries = Vec::new();
    for rec in bytes.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let tab_pos = rec
            .iter()
            .position(|&b| b == b'\t')
            .ok_or_else(|| "malformed ls-files record".to_string())?;
        let meta = std::str::from_utf8(&rec[..tab_pos])
            .map_err(|_| "non-utf8 ls-files metadata".to_string())?;
        let path = std::str::from_utf8(&rec[tab_pos + 1..])
            .map_err(|_| "non-utf8 staged path".to_string())?
            .to_string();
        let cols: Vec<&str> = meta.split(' ').collect();
        if cols.len() != 3 {
            return Err("unexpected ls-files column count".to_string());
        }
        let stage: u8 = cols[2]
            .parse()
            .map_err(|_| "invalid stage num".to_string())?;
        entries.push(StagedEntry {
            mode: cols[0].to_string(),
            oid: cols[1].to_string(),
            stage,
            path,
        });
    }
    Ok(entries)
}

/// Inspects staged blobs in `repo_root` ONLY from the Git index (never reading working tree).
pub fn verify_staged_repo(repo_root: &Path, rustfmt_bin: &Path) -> Result<usize, String> {
    let ls_out = Command::new("git")
        .current_dir(repo_root)
        .args(["ls-files", "--stage", "-z"])
        .output()
        .map_err(|e| format!("git ls-files failed: {e}"))?;
    if !ls_out.status.success() {
        return Err("git ls-files returned non-zero".to_string());
    }
    let entries = parse_ls_files_stage_z(&ls_out.stdout)?;
    if entries.is_empty() {
        return Err("staged index is empty".to_string());
    }

    let mut seen_cargo_locks = BTreeSet::new();
    let mut has_osv_cfg = false;
    let mut has_osv_pin = false;
    let mut rust_blobs: Vec<(String, Vec<u8>)> = Vec::new();

    for entry in &entries {
        if entry.stage != 0 {
            return Err(format!("unresolved merge conflict at {}", entry.path));
        }
        if entry.mode == "120000" {
            return Err(format!("symlink forbidden in staged index: {}", entry.path));
        }
        if entry.mode == "160000" {
            return Err(format!(
                "submodule forbidden in staged index: {}",
                entry.path
            ));
        }
        if entry.path.ends_with(".py") || entry.path.ends_with(".pyc") {
            return Err(format!("prohibited Python file staged: {}", entry.path));
        }
        if entry.path.ends_with("Cargo.lock") {
            seen_cargo_locks.insert(entry.path.clone());
        }
        if entry.path == "osv-scanner.toml" {
            has_osv_cfg = true;
        }
        if entry.path == "tools/osv-scanner.lock.toml" {
            has_osv_pin = true;
        }

        // Read blob directly by object ID.
        let blob_out = Command::new("git")
            .current_dir(repo_root)
            .args(["cat-file", "blob", &entry.oid])
            .output()
            .map_err(|e| format!("git cat-file failed for {}: {e}", entry.path))?;
        if !blob_out.status.success() {
            return Err(format!("unreadable staged blob: {}", entry.path));
        }
        let bytes = blob_out.stdout;

        // Size limit check (max 2 MiB per staged text/code file; prevent huge generated blobs)
        if bytes.len() > 2 * 1024 * 1024 {
            return Err(format!("oversized staged blob (> 2 MiB): {}", entry.path));
        }

        // Check hook exec permission if `.githooks/pre-commit`
        if entry.path == ".githooks/pre-commit" && entry.mode != "100755" {
            return Err(".githooks/pre-commit must have executable mode 100755".to_string());
        }

        if let Ok(text) = std::str::from_utf8(&bytes) {
            check_staged_text_content(&entry.path, text)?;
        } else if entry.path.ends_with(".rs")
            || entry.path.ends_with(".toml")
            || entry.path.ends_with(".yml")
            || entry.path.ends_with(".md")
        {
            return Err(format!("non-utf8 staged text file: {}", entry.path));
        }

        if entry.path.ends_with(".rs") {
            rust_blobs.push((entry.path.clone(), bytes));
        }
    }

    if seen_cargo_locks.len() != 1 || !seen_cargo_locks.contains("Cargo.lock") {
        return Err("expected exactly one root Cargo.lock in staged index".to_string());
    }
    if !has_osv_cfg || !has_osv_pin {
        return Err(
            "missing osv-scanner.toml or tools/osv-scanner.lock.toml in staged index".to_string(),
        );
    }

    // Write all staged Rust blobs first so `rustfmt` resolves sibling `mod` declarations cleanly.
    if !rust_blobs.is_empty() {
        let tmp = tempfile::tempdir().map_err(|_| "tempdir failed".to_string())?;
        let mut dests = Vec::with_capacity(rust_blobs.len());
        for (rel, bytes) in &rust_blobs {
            let dest = tmp.path().join(rel);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent).map_err(|_| "mkdir failed".to_string())?;
            }
            std::fs::write(&dest, bytes).map_err(|_| "write staged blob failed".to_string())?;
            dests.push((rel, dest));
        }
        for (rel, dest) in &dests {
            let fmt_out = Command::new(rustfmt_bin)
                .args(["--edition", "2024", "--check"])
                .arg(dest)
                .output()
                .map_err(|e| format!("rustfmt failed: {e}"))?;
            if !fmt_out.status.success() {
                return Err(format!("rustfmt check failed on staged {rel}"));
            }
        }
    }

    Ok(entries.len())
}

/// Checks staged text for conflict markers, secret patterns (never echoing value), and prohibited Python invocations.
pub fn check_staged_text_content(rel_path: &str, text: &str) -> Result<(), String> {
    // Conflict markers
    for (idx, line) in text.lines().enumerate() {
        if line.starts_with("<<<<<<< ") || line == "=======" || line.starts_with(">>>>>>> ") {
            return Err(format!(
                "merge conflict marker in {} line {}",
                rel_path,
                idx + 1
            ));
        }
    }

    // Secret patterns (check without printing raw match!)
    let secret_prefixes = [
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "ghp_",
        "github_pat_",
        "AKIA",
    ];
    for pat in secret_prefixes {
        if text.contains(pat) && !rel_path.ends_with(".md") && !rel_path.ends_with("staged.rs") {
            return Err(format!("potential secret pattern detected in {rel_path}"));
        }
    }

    // Prohibited Python invocation paths in code/workflows/hooks (exempting Japanese policy/docs prose)
    let is_code_or_ci = rel_path.ends_with(".rs")
        || rel_path.ends_with(".yml")
        || rel_path.ends_with(".yaml")
        || rel_path.starts_with(".githooks/")
        || rel_path.ends_with(".sh");
    if is_code_or_ci {
        let python_markers = [
            "python3",
            "pip install",
            "actions/setup-python",
            "pre-commit/action",
        ];
        for pm in python_markers {
            if text.contains(pm) && !rel_path.contains("tools/xtask/") {
                return Err(format!("prohibited Python reference in {rel_path}"));
            }
        }
    }
    Ok(())
}
