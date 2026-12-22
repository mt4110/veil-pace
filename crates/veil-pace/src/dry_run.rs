use std::{io::Write as _, path::PathBuf, process::ExitCode};

use clap::ValueEnum;
use pace_core::{
    schema::{
        LabV1, Profile, SchemaError, canonical_json_line, parse_lab_toml, parse_scenario_toml,
    },
    study::budget::{self, ControlsReport, Delays, LatencySamples, Operation, Options, SourceRule},
};
use serde::Serialize;
use veil_pace::input::{InputError, read_bounded_input};

use super::{
    DiagDetails, JsonOk, LAB_HINT, OutputFormat, ProfileArg, SCENARIO_HINT, emit_error,
    emit_input_error,
};

const OVERNIGHT: &[u8] = include_bytes!("../../../examples/overnight.toml");
const DAY: &[u8] = include_bytes!("../../../examples/day.toml");
const MAX_OUTPUT: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RequiredSource {
    Touch,
    Count3,
    Gap2,
    Fixed,
    Quiet,
}

impl From<RequiredSource> for SourceRule {
    fn from(value: RequiredSource) -> Self {
        match value {
            RequiredSource::Touch => Self::Touch,
            RequiredSource::Count3 => Self::Count3,
            RequiredSource::Gap2 => Self::Gap2,
            RequiredSource::Fixed => Self::Fixed,
            RequiredSource::Quiet => Self::Quiet,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
enum DeadlineArg {
    Created,
    JobStart,
}

impl From<DeadlineArg> for Operation {
    fn from(value: DeadlineArg) -> Self {
        match value {
            DeadlineArg::Created => Self::Created,
            DeadlineArg::JobStart => Self::JobStart,
        }
    }
}

fn decimal(value: &str) -> Result<u32, &'static str> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid_decimal");
    }
    value.parse().map_err(|_| "invalid_decimal")
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "Examples:\n  veil-pace dry-run\n  veil-pace dry-run --response-ms 113\n  veil-pace dry-run --controls\n  veil-pace dry-run --seed 0 --runs 300 --response-ms 70 --goal-pct 95 --require gap2"
)]
pub(super) struct Args {
    /// Relative scenario TOML path. Defaults to the built-in overnight example.
    scenario: Option<PathBuf>,
    /// Relative lab TOML path.
    #[arg(long)]
    lab: Option<PathBuf>,
    /// Pace profile (default ai_burst).
    #[arg(long, value_enum)]
    profile: Option<ProfileArg>,
    /// First seed (default 7).
    #[arg(long, value_parser = decimal)]
    seed: Option<u32>,
    /// Number of consecutive seeds, 1..=300 (default 1).
    #[arg(long, value_parser = decimal)]
    runs: Option<u32>,
    /// Authentication window, milliseconds (default 1000).
    #[arg(long, value_parser = decimal)]
    window_ms: Option<u32>,
    /// Fixed delivery delay, milliseconds (default 500).
    #[arg(long, value_parser = decimal)]
    delivery_ms: Option<u32>,
    /// Fixed response delay, milliseconds (default 100).
    #[arg(long, value_parser = decimal)]
    response_ms: Option<u32>,
    /// Minimum strictly early percentage, 1..=100 (default 95).
    #[arg(long, value_parser = decimal)]
    goal_pct: Option<u32>,
    /// Fail if the selected notification source misses the goal.
    #[arg(long, value_enum)]
    require: Option<RequiredSource>,
    /// Operation checked by --require (default job_start).
    #[arg(long, value_enum)]
    deadline: Option<DeadlineArg>,
    /// Relative TOML file with paired latency samples and missing outcomes.
    #[arg(long, conflicts_with_all = ["delivery_ms", "response_ms"])]
    latencies: Option<PathBuf>,
    /// Run only the built-in normal-auth and shared queue controls.
    #[arg(long, conflicts_with_all = ["scenario", "lab", "profile", "seed", "runs", "window_ms",
        "delivery_ms", "response_ms", "goal_pct", "require", "deadline", "latencies"])]
    controls: bool,
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
}

struct RenderError {
    error: InputError,
    hint: Option<&'static str>,
}

impl From<InputError> for RenderError {
    fn from(error: InputError) -> Self {
        Self { error, hint: None }
    }
}

fn read_input(path: &std::path::Path, hint: &'static str) -> Result<Vec<u8>, RenderError> {
    read_bounded_input(path).map_err(|error| RenderError {
        error,
        hint: Some(hint),
    })
}

impl Args {
    fn render(&self) -> Result<String, RenderError> {
        if self.controls {
            let report = ControlsReport::evaluate().map_err(|reason| InputError::new(reason, 6))?;
            return Ok(render(self.format, report, ControlsReport::render_text)?);
        }
        let scenario = if let Some(path) = &self.scenario {
            parse_scenario_toml(&read_input(path, SCENARIO_HINT)?)
        } else {
            parse_scenario_toml(OVERNIGHT)
        }
        .map_err(InputError::from_schema)?;
        let lab = if let Some(path) = &self.lab {
            parse_lab_toml(&read_input(path, LAB_HINT)?)
        } else if self.scenario.is_none() {
            parse_lab_toml(DAY)
        } else {
            Ok(LabV1::default())
        }
        .map_err(InputError::from_schema)?;
        let delays = if let Some(path) = &self.latencies {
            Delays::Samples(
                LatencySamples::parse(&read_input(
                    path,
                    "Pass --latencies as a .toml path relative to your current directory.",
                )?)
                .map_err(InputError::from_schema)?,
            )
        } else {
            Delays::Fixed {
                delivery_ms: self.delivery_ms.unwrap_or(500),
                response_ms: self.response_ms.unwrap_or(100),
            }
        };
        let opts = Options {
            profile: self.profile.map_or(Profile::AiBurst, Profile::from),
            seed: self.seed.unwrap_or(7),
            runs: self.runs.unwrap_or(1),
            window_ms: self.window_ms.unwrap_or(1000),
            delays,
            goal_pct: self.goal_pct.unwrap_or(95),
            deadline: self.deadline.map_or(Operation::JobStart, Into::into),
            require: self.require.map(Into::into),
        };
        let report = budget::simulate(scenario, lab, &opts)
            .map_err(|e| InputError::new(e.reason, e.code))?;
        Ok(render(self.format, report, budget::Report::render_text)?)
    }
}

fn render<T: Serialize>(
    format: OutputFormat,
    data: T,
    text: impl FnOnce(&T) -> String,
) -> Result<String, InputError> {
    match format {
        OutputFormat::Text => Ok(text(&data)),
        OutputFormat::Json => canonical_json_line(&JsonOk {
            v: 1,
            command: "dry-run",
            ok: true,
            data,
        })
        .map_err(|e: SchemaError| InputError::new(e.reason, 5)),
    }
}

pub(super) fn handle(args: Args) -> ExitCode {
    let format = args.format;
    let output = match args.render() {
        Ok(output) => output,
        Err(RenderError {
            error,
            hint: Some(hint),
        }) => return emit_input_error(format, error, hint),
        Err(RenderError {
            error: e,
            hint: None,
        }) => {
            return emit_error(
                format,
                e.exit_code,
                e.reason,
                DiagDetails {
                    line: e.line,
                    column: e.column,
                    ..Default::default()
                },
            );
        }
    };
    if output.len() > MAX_OUTPUT {
        return emit_error(format, 5, "budget_output_too_large", DiagDetails::default());
    }
    let mut stdout = std::io::stdout().lock();
    if stdout
        .write_all(output.as_bytes())
        .and_then(|()| stdout.flush())
        .is_err()
    {
        return emit_error(
            format,
            5,
            "budget_output_write_failed",
            DiagDetails::default(),
        );
    }
    ExitCode::SUCCESS
}
