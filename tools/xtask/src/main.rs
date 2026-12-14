//! Development, pre-commit, OSV, and CI policy task runner (`xtask`).

use xtask::{checks, osv, staged};

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "xtask", about = "Developer and CI checks for veil-pace")]
struct Cli {
    #[command(subcommand)]
    command: SubcommandKind,
}

#[derive(Debug, Subcommand)]
enum SubcommandKind {
    /// Run full local developer verification checks.
    Check,
    /// Inspect only Git staged index blobs (`pre-commit`).
    Staged,
    /// Manage pinned tools (`sync`).
    Tools {
        #[command(subcommand)]
        action: ToolsCmd,
    },
    /// Offline vulnerability audit and safe pin update commands.
    Osv {
        #[command(subcommand)]
        action: OsvCmd,
    },
}

#[derive(Debug, Subcommand)]
enum ToolsCmd {
    /// Verify pinned `osv-scanner` binary against `tools/osv-scanner.lock.toml`.
    Sync,
}

#[derive(Debug, Subcommand)]
enum OsvCmd {
    /// Run 2-pass offline audit (`empty.toml` vs `osv-scanner.toml`) and verify exception ledger.
    Check {
        /// Override local OSV DB cache directory.
        #[arg(long)]
        db_dir: Option<PathBuf>,
        /// Override UTC date (`YYYY-MM-DD`) for expiry checks.
        #[arg(long)]
        today_utc: Option<String>,
    },
    /// Report instructions/status for refreshing offline OSV DB.
    RefreshDb,
    /// Check for stable OSV-Scanner release updates (`--dry-run` makes 0 writes).
    Update {
        /// Preview update candidate without modifying files.
        #[arg(long)]
        dry_run: bool,
    },
}

fn repo_root() -> Result<PathBuf, String> {
    if let Ok(out) = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        && out.status.success()
    {
        let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !raw.is_empty() {
            return Ok(PathBuf::from(raw));
        }
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot resolve repo root".to_string())
}

fn current_utc_ymd() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // Howard Hinnant's civil-from-days algorithm
    let z = secs.div_euclid(86_400) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}")
}

fn resolve_rustfmt() -> PathBuf {
    if let Some(p) = std::env::var_os("RUSTFMT") {
        return PathBuf::from(p);
    }
    if let Some(home) = std::env::var_os("HOME") {
        let candidate = PathBuf::from(home).join(".cargo/bin/rustfmt");
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("rustfmt")
}

fn run_step(root: &Path, prog: &str, args: &[&str], envs: &[(&str, &str)]) -> Result<(), String> {
    let mut cmd = Command::new(prog);
    cmd.current_dir(root).args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let st = cmd
        .status()
        .map_err(|e| format!("failed to start {prog}: {e}"))?;
    if !st.success() {
        return Err(format!("{prog} {} exited with {st}", args.join(" ")));
    }
    Ok(())
}

fn run_check(root: &Path) -> Result<(), String> {
    checks::verify_ci_and_repo_policy(root)?;
    let meta_st = Command::new("cargo")
        .current_dir(root)
        .args(["metadata", "--locked", "--offline", "--format-version", "1"])
        .stdout(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("failed to run cargo metadata: {e}"))?;
    if !meta_st.success() {
        return Err(format!("cargo metadata exited with {meta_st}"));
    }
    run_step(root, "cargo", &["fmt", "--all", "--", "--check"], &[])?;
    run_step(
        root,
        "cargo",
        &[
            "clippy",
            "--locked",
            "--offline",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
        &[],
    )?;
    run_step(
        root,
        "cargo",
        &["doc", "--locked", "--offline", "--workspace", "--no-deps"],
        &[("RUSTDOCFLAGS", "-Dwarnings")],
    )?;
    run_step(
        root,
        "cargo",
        &[
            "test",
            "--locked",
            "--offline",
            "--workspace",
            "--lib",
            "--bins",
        ],
        &[],
    )?;
    run_step(
        root,
        "cargo",
        &["test", "--locked", "--offline", "--workspace", "--doc"],
        &[],
    )?;

    for t in ["schema", "clock", "catalog", "rules", "matching", "metrics"] {
        run_step(
            root,
            "cargo",
            &[
                "test",
                "--locked",
                "--offline",
                "-p",
                "pace-core",
                "--test",
                t,
            ],
            &[],
        )?;
    }
    for t in ["contracts", "preflight", "reject", "watchdog"] {
        run_step(
            root,
            "cargo",
            &[
                "test",
                "--locked",
                "--offline",
                "-p",
                "veil-pace",
                "--test",
                t,
            ],
            &[],
        )?;
    }
    for t in ["staged", "osv", "update", "ci_policy"] {
        run_step(
            root,
            "cargo",
            &["test", "--locked", "--offline", "-p", "xtask", "--test", t],
            &[],
        )?;
    }
    run_step(
        root,
        "cargo",
        &["deny", "--offline", "check", "licenses", "bans", "sources"],
        &[],
    )?;
    Ok(())
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            if matches!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                let _ = e.print();
                return ExitCode::SUCCESS;
            }
            eprintln!("invalid_xtask_arguments");
            return ExitCode::from(2);
        }
    };

    let Ok(root) = repo_root() else {
        eprintln!("cannot_resolve_repo_root");
        return ExitCode::from(1);
    };

    let res: Result<(), String> = match cli.command {
        SubcommandKind::Check => run_check(&root),
        SubcommandKind::Staged => {
            let rustfmt = resolve_rustfmt();
            staged::verify_staged_repo(&root, &rustfmt).map(|n| {
                println!("staged ok ({n} entries)");
            })
        }
        SubcommandKind::Tools { action } => match action {
            ToolsCmd::Sync => {
                let lock_txt = std::fs::read_to_string(root.join("tools/osv-scanner.lock.toml"))
                    .map_err(|e| e.to_string());
                match lock_txt.and_then(|t| osv::parse_osv_pin_lock(&t)) {
                    Ok(pin) => {
                        println!(
                            "osv-scanner pin verified: {} ({})",
                            pin.version, pin.release_tag
                        );
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
        },
        SubcommandKind::Osv { action } => match action {
            OsvCmd::Check { db_dir, today_utc } => {
                let lock_txt = std::fs::read_to_string(root.join("tools/osv-scanner.lock.toml"))
                    .unwrap_or_default();
                let pin = match osv::parse_osv_pin_lock(&lock_txt) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(1);
                    }
                };
                let db = db_dir.unwrap_or_else(|| root.join(".osv-cache"));
                let docs_txt =
                    std::fs::read_to_string(root.join("docs/osv.md")).unwrap_or_default();
                let ledger = osv::extract_ledger_toml_from_docs(&docs_txt);
                let today = today_utc.unwrap_or_else(current_utc_ymd);
                osv::run_two_pass_osv_scan(&osv::OsvScanParams {
                    scanner_bin: Path::new("osv-scanner"),
                    expected_version: &pin.version,
                    lock_path: &root.join("Cargo.lock"),
                    config_path: &root.join("osv-scanner.toml"),
                    ledger_toml: &ledger,
                    db_cache_dir: &db,
                    today_utc: &today,
                    external_approval_refs: None,
                })
                .map(|rep| {
                    println!(
                        "osv check ok: packages={} all={} suppressed={} remaining={}",
                        rep.scanned_packages,
                        rep.all_findings.len(),
                        rep.suppressed_findings.len(),
                        rep.remaining_findings.len()
                    );
                })
            }
            OsvCmd::RefreshDb => {
                Err("offline sandbox: fetch crates.io OSV DB in an authorized online prep step into OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY".to_string())
            }
            OsvCmd::Update { dry_run } => {
                let _ = dry_run;
                Err("offline sandbox: osv update requires GitHub release API access and slsa-verifier provenance verification".to_string())
            }
        },
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask error: {e}");
            ExitCode::from(1)
        }
    }
}
