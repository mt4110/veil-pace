//! `veil-pace` CLI entrypoint.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use pace_core::clock::build_run_plan;
use pace_core::rules::has_applicable_fg_rule;
use pace_core::schema::{Profile, scenario_fg_count, scenario_stages};
use serde::Serialize;

use veil_pace::input::{InputError, read_bounded_input, validate_input_bytes};
use veil_pace::storage::is_valid_run_name;

mod dry_run;
mod wall_clock;

#[derive(Debug, Parser)]
#[command(
    name = "veil-pace",
    version,
    about = "Isolated synthetic pace comparison lab",
    disable_help_subcommand = false
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
enum ProfileArg {
    Human,
    AiBurst,
    AiSustained,
}

impl From<ProfileArg> for Profile {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::Human => Self::Human,
            ProfileArg::AiBurst => Self::AiBurst,
            ProfileArg::AiSustained => Self::AiSustained,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Validate scenario, lab, and sensor inputs without execution.
    Lint {
        /// Scenario TOML path.
        scenario: PathBuf,
        /// Optional lab TOML path.
        #[arg(long)]
        lab: Option<PathBuf>,
        /// Optional sensors TOML path.
        #[arg(long)]
        sensors: Option<PathBuf>,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Compute deterministic virtual schedule and plan hash without launching a container.
    Plan {
        /// Scenario TOML path.
        scenario: PathBuf,
        /// Pace profile (`human`, `ai_burst`, `ai_sustained`).
        #[arg(long, value_enum)]
        profile: ProfileArg,
        /// Deterministic jitter seed.
        #[arg(long, default_value_t = 7)]
        seed: u32,
        /// Optional lab TOML path.
        #[arg(long)]
        lab: Option<PathBuf>,
        /// Optional sensors TOML path.
        #[arg(long)]
        sensors: Option<PathBuf>,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Verify isolation preflight checks P1..P6 with built-in boundary scenario.
    Doctor {
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Execute one isolated synthetic replay run and write verified evidence.
    Run {
        /// Scenario TOML path (relative to `input_root`).
        scenario: PathBuf,
        /// Pace profile (`human`, `ai_burst`, `ai_sustained`).
        #[arg(long, value_enum)]
        profile: ProfileArg,
        /// Deterministic jitter seed.
        #[arg(long, default_value_t = 7)]
        seed: u32,
        /// New output run directory name (`^[a-z][a-z0-9-]{0,31}$`).
        #[arg(long)]
        out: String,
        /// Optional lab TOML path (relative to `input_root`).
        #[arg(long)]
        lab: Option<PathBuf>,
        /// Optional sensors TOML path (relative to `input_root`).
        #[arg(long)]
        sensors: Option<PathBuf>,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Request graceful/forced stop of an active run.
    Stop {
        /// Output run directory name (`^[a-z][a-z0-9-]{0,31}$`).
        #[arg(long)]
        out: String,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Verify integrity, independent rule matching, and report reproducibility of a completed run.
    Verify {
        /// Output run directory name (`^[a-z][a-z0-9-]{0,31}$`).
        #[arg(long)]
        out: String,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Analyze timing and hypothetical policy decisions for a verified run.
    Study {
        /// Existing output run directory name.
        #[arg(long)]
        out: String,
        /// Admin-owned study case TOML, relative to the input root.
        #[arg(long)]
        case: PathBuf,
        /// Show response deadlines after validating the recorded run and case.
        #[arg(long)]
        budget: bool,
        /// Output format.
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Compare synthetic notification and response timing offline.
    DryRun(dry_run::Args),
    /// Compare 1..=64 base vs candidate verified runs matched by seed.
    Compare {
        /// Base run directory name(s).
        #[arg(long = "base", required = true)]
        base: Vec<String>,
        /// Candidate run directory name(s).
        #[arg(long = "candidate", required = true)]
        candidate: Vec<String>,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Execute a real wall-clock low-and-slow stealth beacon study against a live loopback proxy.
    WallClock(wall_clock::Args),
}

#[derive(Debug, Serialize)]
struct JsonOk<T: Serialize> {
    v: u16,
    command: &'static str,
    ok: bool,
    data: T,
}

#[derive(Debug, Serialize)]
struct LintData {
    stages: Vec<&'static str>,
    fg: u32,
    input_sha256: String,
}

#[derive(Debug, Serialize)]
struct PlanData {
    fg: u32,
    bg: u32,
    last_fg_ms: u64,
    plan_sha256: String,
}

#[derive(Debug, Serialize)]
struct DoctorData {
    checks: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
struct StopData {
    state: &'static str,
}

#[derive(Debug, Serialize)]
struct VerifyData {
    version: u16,
    fg: u32,
    bg: u32,
    alerts: u32,
}

#[derive(Debug, Serialize)]
struct JsonDiag {
    v: u16,
    code: i32,
    reason: &'static str,
    check: Option<&'static str>,
    line: Option<usize>,
    column: Option<usize>,
    stream: Option<&'static str>,
    index: Option<u32>,
    field: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<&'static str>,
}

#[derive(Default)]
struct DiagDetails {
    check: Option<&'static str>,
    line: Option<usize>,
    column: Option<usize>,
    stream: Option<&'static str>,
    index: Option<u32>,
    field: Option<&'static str>,
    hint: Option<&'static str>,
}

const SCENARIO_HINT: &str = "Pass SCENARIO as a .toml path relative to your current directory.";
const LAB_HINT: &str = "Pass --lab as a .toml path relative to your current directory.";
const SENSORS_HINT: &str = "Pass --sensors as a .toml path relative to your current directory.";
const STUDY_CASE_HINT: &str =
    "Pass --case as a .toml path relative to the lab input root. See veil-pace study --help.";

fn emit_input_error(format: OutputFormat, error: InputError, hint: &'static str) -> ExitCode {
    emit_error(
        format,
        error.exit_code,
        error.reason,
        DiagDetails {
            line: error.line,
            column: error.column,
            hint: Some(hint),
            ..Default::default()
        },
    )
}

fn argument_hint() -> &'static str {
    let command = std::env::args_os().nth(1);
    match command.as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("study") => {
            "Use veil-pace study --out RUN --case CASE.toml. CASE.toml is relative to the lab input root. See veil-pace study --help."
        }
        Some("dry-run") => {
            "Run veil-pace dry-run without arguments for the built-in example. See veil-pace dry-run --help."
        }
        Some("lint") => "Pass a scenario path. See veil-pace lint --help.",
        Some("plan") => "Pass a scenario path and --profile. See veil-pace plan --help.",
        Some("run") => "Pass a scenario, --profile and a new --out name. See veil-pace run --help.",
        Some("verify") => "Pass the recorded run name with --out. See veil-pace verify --help.",
        Some("stop") => "Pass the active run name with --out. See veil-pace stop --help.",
        Some("compare") => {
            "Pass matching run names with --base and --candidate. See veil-pace compare --help."
        }
        _ => "See veil-pace --help for commands and arguments.",
    }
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
            eprintln!("invalid_arguments");
            eprintln!("{}", argument_hint());
            return ExitCode::from(2);
        }
    };

    match cli.command {
        Command::Lint {
            scenario,
            lab,
            sensors,
            format,
        } => handle_lint(&scenario, lab.as_deref(), sensors.as_deref(), format),
        Command::Plan {
            scenario,
            profile,
            seed,
            lab,
            sensors,
            format,
        } => handle_plan(
            &scenario,
            Profile::from(profile),
            seed,
            lab.as_deref(),
            sensors.as_deref(),
            format,
        ),
        Command::Doctor { format } => handle_doctor(format),
        Command::Run {
            scenario,
            profile,
            seed,
            out,
            lab,
            sensors,
            format,
        } => handle_run(
            &scenario,
            Profile::from(profile),
            seed,
            &out,
            lab.as_deref(),
            sensors.as_deref(),
            format,
        ),
        Command::Stop { out, format } => handle_stop(&out, format),
        Command::Verify { out, format } => handle_verify(&out, format),
        Command::Study {
            out,
            case,
            budget,
            format,
        } => handle_study(&out, &case, budget, format),
        Command::DryRun(args) => dry_run::handle(args),
        Command::Compare {
            base,
            candidate,
            format,
        } => handle_compare(&base, &candidate, format),
        Command::WallClock(args) => wall_clock::execute(args),
    }
}

fn handle_lint(
    scenario: &std::path::Path,
    lab: Option<&std::path::Path>,
    sensors: Option<&std::path::Path>,
    format: OutputFormat,
) -> ExitCode {
    let s_bytes = match read_bounded_input(scenario) {
        Ok(b) => b,
        Err(err) => return emit_input_error(format, err, SCENARIO_HINT),
    };
    let l_bytes = match lab.map(read_bounded_input).transpose() {
        Ok(b) => b,
        Err(err) => return emit_input_error(format, err, LAB_HINT),
    };
    let se_bytes = match sensors.map(read_bounded_input).transpose() {
        Ok(b) => b,
        Err(err) => return emit_input_error(format, err, SENSORS_HINT),
    };
    let normalized = match validate_input_bytes(&s_bytes, l_bytes.as_deref(), se_bytes.as_deref()) {
        Ok(n) => n,
        Err(err) => {
            return emit_error(
                format,
                err.exit_code,
                err.reason,
                DiagDetails {
                    line: err.line,
                    column: err.column,
                    ..Default::default()
                },
            );
        }
    };
    let stages: Vec<&'static str> = scenario_stages(&normalized.scenario)
        .into_iter()
        .map(|s| s.as_str())
        .collect();
    let fg = scenario_fg_count(&normalized.scenario);
    let input_sha256 = match normalized.input_sha256() {
        Ok(h) => h,
        Err(err) => return emit_error(format, 5, err.reason, DiagDetails::default()),
    };
    match format {
        OutputFormat::Text => {
            println!(
                "stages={} fg={} input_sha256={}",
                stages.join(","),
                fg,
                input_sha256
            );
        }
        OutputFormat::Json => {
            let payload = JsonOk {
                v: 1,
                command: "lint",
                ok: true,
                data: LintData {
                    stages,
                    fg,
                    input_sha256,
                },
            };
            if let Ok(s) = serde_json::to_string(&payload) {
                println!("{s}");
            } else {
                return emit_error(format, 5, "json_encode_failed", DiagDetails::default());
            }
        }
    }
    ExitCode::SUCCESS
}

fn handle_plan(
    scenario: &std::path::Path,
    profile: Profile,
    seed: u32,
    lab: Option<&std::path::Path>,
    sensors: Option<&std::path::Path>,
    format: OutputFormat,
) -> ExitCode {
    let s_bytes = match read_bounded_input(scenario) {
        Ok(b) => b,
        Err(err) => return emit_input_error(format, err, SCENARIO_HINT),
    };
    let l_bytes = match lab.map(read_bounded_input).transpose() {
        Ok(b) => b,
        Err(err) => return emit_input_error(format, err, LAB_HINT),
    };
    let se_bytes = match sensors.map(read_bounded_input).transpose() {
        Ok(b) => b,
        Err(err) => return emit_input_error(format, err, SENSORS_HINT),
    };
    let normalized = match validate_input_bytes(&s_bytes, l_bytes.as_deref(), se_bytes.as_deref()) {
        Ok(n) => n,
        Err(err) => {
            return emit_error(
                format,
                err.exit_code,
                err.reason,
                DiagDetails {
                    line: err.line,
                    column: err.column,
                    ..Default::default()
                },
            );
        }
    };
    let plan = match build_run_plan(&normalized.scenario, &normalized.lab, profile, seed) {
        Ok(p) => p,
        Err(err) => return emit_error(format, 2, err.reason, DiagDetails::default()),
    };
    if !has_applicable_fg_rule(&normalized.scenario, &normalized.sensors) {
        eprintln!("no_applicable_rules");
    }
    let fg = plan.fg.len() as u32;
    let bg = plan.bg.len() as u32;
    match format {
        OutputFormat::Text => {
            println!(
                "fg={} bg={} last_fg_ms={} plan_sha256={}",
                fg, bg, plan.last_fg_ms, plan.plan_sha256
            );
        }
        OutputFormat::Json => {
            let payload = JsonOk {
                v: 1,
                command: "plan",
                ok: true,
                data: PlanData {
                    fg,
                    bg,
                    last_fg_ms: plan.last_fg_ms,
                    plan_sha256: plan.plan_sha256,
                },
            };
            if let Ok(s) = serde_json::to_string(&payload) {
                println!("{s}");
            } else {
                return emit_error(format, 5, "json_encode_failed", DiagDetails::default());
            }
        }
    }
    ExitCode::SUCCESS
}

#[cfg(not(target_os = "linux"))]
fn handle_doctor(format: OutputFormat) -> ExitCode {
    let _ = DoctorData { checks: vec![] };
    emit_error(
        format,
        3,
        "unsupported_os",
        DiagDetails {
            check: Some("P1"),
            ..Default::default()
        },
    )
}

#[cfg(target_os = "linux")]
fn handle_doctor(format: OutputFormat) -> ExitCode {
    use pace_core::schema::{LabV1, NormalizedInput, SensorsV1, parse_scenario_toml};
    use veil_pace::guard::linux_os::load_install_record;
    use veil_pace::storage::linux_storage::LinuxStorage;
    use veil_pace::supervisor::linux_runner::execute_isolated;

    let (install, _) = match load_install_record() {
        Ok(v) => v,
        Err(e) => {
            return emit_error(
                format,
                e.exit_code,
                e.reason,
                DiagDetails {
                    check: e.check,
                    ..Default::default()
                },
            );
        }
    };
    let Ok(scenario) = parse_scenario_toml(include_bytes!("../../../examples/boundary.toml"))
    else {
        return emit_error(
            format,
            5,
            "builtin_scenario_invalid",
            DiagDetails::default(),
        );
    };
    let input = NormalizedInput {
        lab: LabV1::default(),
        scenario,
        sensors: SensorsV1::default(),
    };
    let mut storage = match LinuxStorage::open_root(std::path::Path::new(&install.output_root)) {
        Ok(s) => s,
        Err(e) => return emit_error(format, e.exit_code, e.reason, DiagDetails::default()),
    };
    match execute_isolated(&install, &input, Profile::Human, 7, &mut storage, None) {
        Ok(_) => {
            let checks = vec!["P1", "P2", "P3", "P4", "P5", "P6"];
            match format {
                OutputFormat::Text => println!("checks={}", checks.join(",")),
                OutputFormat::Json => {
                    let payload = JsonOk {
                        v: 1,
                        command: "doctor",
                        ok: true,
                        data: DoctorData { checks },
                    };
                    if let Ok(s) = serde_json::to_string(&payload) {
                        println!("{s}");
                    } else {
                        return emit_error(format, 5, "json_encode_failed", DiagDetails::default());
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => emit_error(
            format,
            e.exit_code,
            e.reason,
            DiagDetails {
                check: e.check,
                ..Default::default()
            },
        ),
    }
}

fn handle_run(
    scenario: &std::path::Path,
    profile: Profile,
    seed: u32,
    out: &str,
    lab: Option<&std::path::Path>,
    sensors: Option<&std::path::Path>,
    format: OutputFormat,
) -> ExitCode {
    if !is_valid_run_name(out) {
        return emit_error(format, 2, "invalid_out_name", DiagDetails::default());
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (scenario, profile, seed, lab, sensors);
        emit_error(
            format,
            3,
            "unsupported_os",
            DiagDetails {
                check: Some("P1"),
                ..Default::default()
            },
        )
    }
    #[cfg(target_os = "linux")]
    {
        use pace_core::evidence::{BuildInfoV1, TimingInfoV1};
        use std::path::Path;
        use veil_pace::guard::linux_os::load_install_record;
        use veil_pace::input::read_rooted_input;
        use veil_pace::storage::{
            linux_storage::LinuxStorage, prepare_artifacts_for_commit, write_partial_marker,
        };
        use veil_pace::supervisor::{install_run_signal_handlers, linux_runner::execute_isolated};

        if install_run_signal_handlers().is_err() {
            return emit_error(format, 3, "signal_setup_failed", DiagDetails::default());
        }
        let (install, _) = match load_install_record() {
            Ok(v) => v,
            Err(e) => {
                return emit_error(
                    format,
                    e.exit_code,
                    e.reason,
                    DiagDetails {
                        check: e.check,
                        ..Default::default()
                    },
                );
            }
        };
        let in_root = Path::new(&install.input_root);
        let s_bytes = match read_rooted_input(in_root, scenario) {
            Ok(b) => b,
            Err(e) => {
                return emit_input_error(
                    format,
                    e,
                    "Pass SCENARIO as a .toml path relative to the lab input root.",
                );
            }
        };
        let l_bytes = match lab.map(|p| read_rooted_input(in_root, p)).transpose() {
            Ok(b) => b,
            Err(e) => {
                return emit_input_error(
                    format,
                    e,
                    "Pass --lab as a .toml path relative to the lab input root.",
                );
            }
        };
        let se_bytes = match sensors.map(|p| read_rooted_input(in_root, p)).transpose() {
            Ok(b) => b,
            Err(e) => {
                return emit_input_error(
                    format,
                    e,
                    "Pass --sensors as a .toml path relative to the lab input root.",
                );
            }
        };
        let normalized =
            match validate_input_bytes(&s_bytes, l_bytes.as_deref(), se_bytes.as_deref()) {
                Ok(n) => n,
                Err(e) => return emit_error(format, e.exit_code, e.reason, DiagDetails::default()),
            };

        let mut storage = match LinuxStorage::open_root(Path::new(&install.output_root)) {
            Ok(s) => s,
            Err(e) => return emit_error(format, e.exit_code, e.reason, DiagDetails::default()),
        };

        let started_utc = utc_now_iso8601();
        let run_out = match execute_isolated(
            &install,
            &normalized,
            profile,
            seed,
            &mut storage,
            Some(out),
        ) {
            Ok(Some(res)) => res,
            Ok(None) => return emit_error(format, 5, "missing_run_output", DiagDetails::default()),
            Err(e) => {
                if storage.has_open_run_dir(out) {
                    let _ = write_partial_marker(&mut storage, out, e.reason, 0, 0);
                }
                return emit_error(
                    format,
                    e.exit_code,
                    e.reason,
                    DiagDetails {
                        check: e.check,
                        ..Default::default()
                    },
                );
            }
        };
        let ended_utc = utc_now_iso8601();
        let arch = if cfg!(target_arch = "aarch64") {
            "aarch64"
        } else {
            "x86_64"
        };
        let artifacts = match prepare_artifacts_for_commit(
            &normalized,
            profile,
            seed,
            &run_out.truth,
            &run_out.alerts,
            &run_out.order_entries,
            run_out.audit,
            BuildInfoV1 {
                version: env!("CARGO_PKG_VERSION").to_string(),
                arch: arch.to_string(),
                cli_sha256: install.cli_sha256.clone(),
                worker_sha256: install.worker_sha256.clone(),
                launcher_sha256: install.launcher_sha256.clone(),
                lock_sha256: install.lock_sha256.clone(),
            },
            run_out.checks,
            TimingInfoV1 {
                started_utc,
                ended_utc,
                elapsed_ms: run_out.elapsed_ms,
            },
        ) {
            Ok(a) => a,
            Err(e) => {
                let _ = write_partial_marker(&mut storage, out, e.reason, 0, 0);
                return emit_error(format, e.exit_code, e.reason, DiagDetails::default());
            }
        };

        let _commit_lock = match storage.lock_commit() {
            Ok(l) => l,
            Err(e) => {
                let _ = write_partial_marker(&mut storage, out, e.reason, 0, 0);
                return emit_error(format, e.exit_code, e.reason, DiagDetails::default());
            }
        };
        if let Err(e) = commit_already_created_dir(&mut storage, out, &artifacts) {
            return emit_error(format, e.exit_code, e.reason, DiagDetails::default());
        }

        match format {
            OutputFormat::Text => {
                print!("{}", String::from_utf8_lossy(&artifacts.report_md));
            }
            OutputFormat::Json => {
                print!("{}", String::from_utf8_lossy(&artifacts.report_json));
            }
        }
        ExitCode::SUCCESS
    }
}

#[cfg(target_os = "linux")]
fn commit_already_created_dir<S: veil_pace::storage::StorageBackend>(
    storage: &mut S,
    dir: &str,
    artifacts: &veil_pace::storage::PreparedArtifacts,
) -> Result<(), veil_pace::storage::StorageError> {
    use veil_pace::storage::{StorageError, write_partial_marker};
    use veil_pace::supervisor::{StopTrigger, pending_signal_trigger};

    fn check_stop<S: veil_pace::storage::StorageBackend>(
        storage: &S,
        dir: &str,
    ) -> Result<(), StorageError> {
        match (pending_signal_trigger(), storage.has_stop_file(dir)?) {
            (Some(StopTrigger::SigTerm), _) => Err(StorageError::new("terminated", 143)),
            (Some(_), _) | (None, true) => Err(StorageError::new("cancelled", 130)),
            (None, false) => Ok(()),
        }
    }

    if let Err(e) = check_stop(storage, dir) {
        let _ = write_partial_marker(storage, dir, e.reason, 0, 0);
        return Err(e);
    }
    storage.write_and_sync_file(dir, "truth.jsonl", &artifacts.truth_jsonl)?;
    storage.write_and_sync_file(dir, "alerts.jsonl", &artifacts.alerts_jsonl)?;
    storage.write_and_sync_file(dir, "report.json", &artifacts.report_json)?;
    storage.write_and_sync_file(dir, "report.md", &artifacts.report_md)?;
    storage.write_and_sync_file(dir, "manifest.json", &artifacts.manifest_json)?;
    storage.write_and_sync_file(dir, "COMPLETE.pending", &artifacts.complete_marker)?;
    storage.fsync_run_dir(dir)?;
    if let Err(e) = check_stop(storage, dir) {
        let _ = write_partial_marker(
            storage,
            dir,
            e.reason,
            artifacts
                .truth_jsonl
                .iter()
                .filter(|&&b| b == b'\n')
                .count() as u32,
            artifacts
                .alerts_jsonl
                .iter()
                .filter(|&&b| b == b'\n')
                .count() as u32,
        );
        return Err(e);
    }
    storage.rename_noreplace_complete(dir)?;
    storage.fsync_run_dir_post_commit(dir)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn utc_now_iso8601() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (Gregorian UTC).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn handle_stop(out: &str, format: OutputFormat) -> ExitCode {
    if !is_valid_run_name(out) {
        return emit_error(format, 2, "invalid_out_name", DiagDetails::default());
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = StopData { state: "requested" };
        emit_error(
            format,
            3,
            "unsupported_os",
            DiagDetails {
                check: Some("P1"),
                ..Default::default()
            },
        )
    }
    #[cfg(target_os = "linux")]
    {
        use std::path::Path;
        use veil_pace::guard::linux_os::load_install_record;
        use veil_pace::storage::linux_storage::LinuxStorage;

        let (install, _) = match load_install_record() {
            Ok(v) => v,
            Err(e) => return emit_error(format, e.exit_code, e.reason, DiagDetails::default()),
        };
        let storage = match LinuxStorage::open_root(Path::new(&install.output_root)) {
            Ok(s) => s,
            Err(e) => return emit_error(format, e.exit_code, e.reason, DiagDetails::default()),
        };
        match storage.request_stop(out) {
            Ok(state) => {
                match format {
                    OutputFormat::Text => println!("state={state}"),
                    OutputFormat::Json => {
                        let payload = JsonOk {
                            v: 1,
                            command: "stop",
                            ok: true,
                            data: StopData { state },
                        };
                        if let Ok(s) = serde_json::to_string(&payload) {
                            println!("{s}");
                        } else {
                            return emit_error(
                                format,
                                5,
                                "json_encode_failed",
                                DiagDetails::default(),
                            );
                        }
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_error(format, e.exit_code, e.reason, DiagDetails::default()),
        }
    }
}

fn handle_verify(out: &str, format: OutputFormat) -> ExitCode {
    if !is_valid_run_name(out) {
        return emit_error(format, 2, "invalid_out_name", DiagDetails::default());
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = VerifyData {
            version: 1,
            fg: 0,
            bg: 0,
            alerts: 0,
        };
        emit_error(
            format,
            3,
            "unsupported_os",
            DiagDetails {
                check: Some("P1"),
                ..Default::default()
            },
        )
    }
    #[cfg(target_os = "linux")]
    {
        use std::path::Path;
        use veil_pace::guard::linux_os::load_install_record;
        use veil_pace::storage::{linux_storage::LinuxStorage, verify_run_from_backend};

        let (install, _) = match load_install_record() {
            Ok(v) => v,
            Err(e) => return emit_error(format, e.exit_code, e.reason, DiagDetails::default()),
        };
        let storage = match LinuxStorage::open_root(Path::new(&install.output_root)) {
            Ok(s) => s,
            Err(e) => return emit_error(format, e.exit_code, e.reason, DiagDetails::default()),
        };
        match verify_run_from_backend(&storage, out) {
            Ok(verified) => {
                let c = verified.manifest.counts;
                match format {
                    OutputFormat::Text => {
                        println!(
                            "version={} fg={} bg={} alerts={}",
                            verified.manifest.v, c.fg, c.bg, c.alerts
                        );
                    }
                    OutputFormat::Json => {
                        let payload = JsonOk {
                            v: 1,
                            command: "verify",
                            ok: true,
                            data: VerifyData {
                                version: verified.manifest.v,
                                fg: c.fg,
                                bg: c.bg,
                                alerts: c.alerts,
                            },
                        };
                        if let Ok(s) = serde_json::to_string(&payload) {
                            println!("{s}");
                        } else {
                            return emit_error(
                                format,
                                5,
                                "json_encode_failed",
                                DiagDetails::default(),
                            );
                        }
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_error(
                format,
                e.exit_code,
                e.reason,
                DiagDetails {
                    stream: e.stream,
                    index: e.index,
                    field: e.field,
                    ..Default::default()
                },
            ),
        }
    }
}

fn handle_study(out: &str, case: &std::path::Path, budget: bool, format: OutputFormat) -> ExitCode {
    if let Err(error) = veil_pace::study::validate_arguments(out, case) {
        return emit_error(
            format,
            error.exit_code,
            error.reason,
            DiagDetails {
                hint: Some(if error.reason == "invalid_out_name" {
                    "Pass an existing run name with --out, using 1–32 lowercase letters, digits or hyphens, starting with a letter."
                } else {
                    STUDY_CASE_HINT
                }),
                ..Default::default()
            },
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = budget;
        emit_error(
            format,
            3,
            "unsupported_os",
            DiagDetails {
                hint: Some(
                    "Run study in the provisioned Linux lab. Use veil-pace dry-run to preview the comparison here.",
                ),
                ..Default::default()
            },
        )
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::Write as _;
        let rendered = match veil_pace::study::render_with_budget(
            out,
            case,
            matches!(format, OutputFormat::Json),
            budget,
        ) {
            Ok(rendered) => rendered,
            Err(error) => {
                return emit_error(
                    format,
                    error.exit_code,
                    error.reason,
                    DiagDetails {
                        stream: error.stream,
                        index: error.index,
                        field: error.field,
                        hint: (error.exit_code == 2).then_some(STUDY_CASE_HINT),
                        ..DiagDetails::default()
                    },
                );
            }
        };
        let mut output = std::io::stdout().lock();
        if output
            .write_all(rendered.as_bytes())
            .and_then(|()| output.flush())
            .is_err()
        {
            return emit_error(
                format,
                5,
                "study_output_write_failed",
                DiagDetails::default(),
            );
        }
        ExitCode::SUCCESS
    }
}

fn handle_compare(base: &[String], candidate: &[String], format: OutputFormat) -> ExitCode {
    if base.is_empty() || base.len() > 64 || base.len() != candidate.len() {
        return emit_error(
            format,
            2,
            "invalid_compare_pair_count",
            DiagDetails::default(),
        );
    }
    for name in base.iter().chain(candidate.iter()) {
        if !is_valid_run_name(name) {
            return emit_error(format, 2, "invalid_out_name", DiagDetails::default());
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        emit_error(
            format,
            3,
            "unsupported_os",
            DiagDetails {
                check: Some("P1"),
                ..Default::default()
            },
        )
    }
    #[cfg(target_os = "linux")]
    {
        use pace_core::schema::canonical_json_line;
        use std::path::Path;
        use veil_pace::guard::linux_os::load_install_record;
        use veil_pace::report::verify_and_compare_from_backend;
        use veil_pace::storage::linux_storage::LinuxStorage;

        let (install, _) = match load_install_record() {
            Ok(v) => v,
            Err(e) => return emit_error(format, e.exit_code, e.reason, DiagDetails::default()),
        };
        let storage = match LinuxStorage::open_root(Path::new(&install.output_root)) {
            Ok(s) => s,
            Err(e) => return emit_error(format, e.exit_code, e.reason, DiagDetails::default()),
        };
        match verify_and_compare_from_backend(&storage, base, candidate) {
            Ok((comparison, md)) => {
                match format {
                    OutputFormat::Text => print!("{md}"),
                    OutputFormat::Json => match canonical_json_line(&comparison) {
                        Ok(s) => print!("{s}"),
                        Err(_) => {
                            return emit_error(
                                format,
                                5,
                                "json_encode_failed",
                                DiagDetails::default(),
                            );
                        }
                    },
                }
                ExitCode::SUCCESS
            }
            Err(e) => emit_error(
                format,
                e.exit_code,
                e.reason,
                DiagDetails {
                    stream: e.stream,
                    index: e.index,
                    field: e.field,
                    ..Default::default()
                },
            ),
        }
    }
}

fn emit_error(
    format: OutputFormat,
    code: i32,
    reason: &'static str,
    details: DiagDetails,
) -> ExitCode {
    match format {
        OutputFormat::Text => {
            if let (Some(l), Some(c)) = (details.line, details.column) {
                eprintln!("{reason} ({l}:{c})");
            } else {
                eprintln!("{reason}");
            }
            if let Some(hint) = details.hint {
                eprintln!("{hint}");
            }
        }
        OutputFormat::Json => {
            let diag = JsonDiag {
                v: 1,
                code,
                reason,
                check: details.check,
                line: details.line,
                column: details.column,
                stream: details.stream,
                index: details.index,
                field: details.field,
                hint: details.hint,
            };
            if let Ok(s) = serde_json::to_string(&diag) {
                eprintln!("{s}");
            } else {
                eprintln!("{{\"v\":1,\"code\":{code},\"reason\":\"{reason}\"}}");
            }
        }
    }
    let exit_u8 = u8::try_from(code).unwrap_or(5);
    ExitCode::from(exit_u8)
}
