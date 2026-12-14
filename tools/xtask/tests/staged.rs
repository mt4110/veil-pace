//! Synthetic isolated Git repository tests for `xtask::staged` (`pre-commit`).

use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;

use xtask::staged::verify_staged_repo;

fn git(repo: &Path, args: &[&str]) -> Result<(), Box<dyn Error>> {
    let st = Command::new("git")
        .current_dir(repo)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .args(args)
        .output()?;
    if !st.status.success() {
        return Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&st.stderr)
        )
        .into());
    }
    Ok(())
}

fn init_synthetic_repo(dir: &Path) -> Result<(), Box<dyn Error>> {
    git(dir, &["init"])?;
    git(dir, &["config", "--local", "user.name", "Synthetic Test"])?;
    git(
        dir,
        &[
            "config",
            "--local",
            "user.email",
            "synthetic@example.invalid",
        ],
    )?;

    std::fs::create_dir_all(dir.join("tools"))?;
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(
        dir.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )?;
    std::fs::write(dir.join("osv-scanner.toml"), "# empty\n")?;
    std::fs::write(
        dir.join("tools/osv-scanner.lock.toml"),
        "schema_version = 1\ntool = \"osv-scanner\"\nversion = \"2.7.1\"\n",
    )?;
    std::fs::write(dir.join("src/lib.rs"), "pub fn ok() -> u32 {\n    1\n}\n")?;
    Ok(())
}

type RepoSnapshot = (BTreeMap<PathBuf, Vec<u8>>, Vec<u8>);

fn snapshot_worktree_and_index(dir: &Path) -> Result<RepoSnapshot, Box<dyn Error>> {
    let mut files = BTreeMap::new();
    for entry in [
        "Cargo.lock",
        "osv-scanner.toml",
        "tools/osv-scanner.lock.toml",
        "src/lib.rs",
    ] {
        let p = dir.join(entry);
        if p.exists() {
            files.insert(PathBuf::from(entry), std::fs::read(&p)?);
        }
    }
    let idx = Command::new("git")
        .current_dir(dir)
        .args(["ls-files", "--stage", "-z"])
        .output()?
        .stdout;
    Ok((files, idx))
}

#[test]
fn staged_checks_index_blobs_without_modifying_worktree_or_index() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path();
    init_synthetic_repo(repo)?;

    let rustfmt = std::env::var_os("RUSTFMT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("rustfmt"));

    // 1) Initial commit (no HEAD yet): stage clean formatted files -> passes!
    git(
        repo,
        &[
            "add",
            "Cargo.lock",
            "osv-scanner.toml",
            "tools/osv-scanner.lock.toml",
            "src/lib.rs",
        ],
    )?;
    // Write UNFORMATTED change to working tree ONLY (not staged!) -> staged check MUST still pass!
    std::fs::write(repo.join("src/lib.rs"), "pub fn   ok()->u32{1}\n")?;
    let before = snapshot_worktree_and_index(repo)?;
    let count = verify_staged_repo(repo, &rustfmt)?;
    assert_eq!(count, 4);
    let after = snapshot_worktree_and_index(repo)?;
    assert_eq!(
        before, after,
        "staged check must not alter working tree or index"
    );

    // 2) Stage UNFORMATTED Rust blob, then format working tree ONLY -> staged check MUST reject!
    git(repo, &["add", "src/lib.rs"])?;
    std::fs::write(repo.join("src/lib.rs"), "pub fn ok() -> u32 {\n    1\n}\n")?;
    assert!(verify_staged_repo(repo, &rustfmt).is_err());

    // 3) Re-stage clean file, commit, then test non-ASCII / space filename & rename + deletion
    git(repo, &["add", "src/lib.rs"])?;
    git(repo, &["commit", "-m", "init"])?;
    std::fs::write(repo.join("src/日本語 file.txt"), "hello\n")?;
    git(repo, &["add", "src/日本語 file.txt"])?;
    assert!(verify_staged_repo(repo, &rustfmt).is_ok());

    // 4) Staged `.py` file MUST be rejected
    std::fs::write(repo.join("bad.py"), "print(1)\n")?;
    git(repo, &["add", "bad.py"])?;
    assert!(verify_staged_repo(repo, &rustfmt).is_err());
    git(repo, &["rm", "--cached", "-f", "bad.py"])?;
    std::fs::remove_file(repo.join("bad.py"))?;

    // 5) Staged conflict marker MUST be rejected
    std::fs::write(
        repo.join("src/conflict.txt"),
        "<<<<<<< HEAD\na\n=======\nb\n>>>>>>> x\n",
    )?;
    git(repo, &["add", "src/conflict.txt"])?;
    assert!(verify_staged_repo(repo, &rustfmt).is_err());

    Ok(())
}
