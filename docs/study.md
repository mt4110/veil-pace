# Analyze a verified run with study

`study` reads a completed v1 run in an administrator-provisioned Linux lab. It compares four authentication timing rules on the same recorded observations, checks its results with an independent interval scan, and reports hypothetical authorization decisions using the original run's `touch` notification. The input events and timing are synthetic. The policy decisions are calculated on the saved trace.

## Reproduce the overnight example

Set up the dedicated account and the input/output roots using the [lab guide](lab.md). Have the administrator place `overnight.toml`, `day.toml`, and the case declaration under the input root. For the seed 7 example, use `examples/overnight.toml` and `examples/day.toml` from this checkout. The commands below use the same sensor defaults for all steps.

```sh
veil-pace lint examples/overnight.toml --lab examples/day.toml --format json
veil-pace plan examples/overnight.toml --lab examples/day.toml --profile ai_burst --seed 7 --format json
```

In the case below, take `input_sha256` from lint, `plan_sha256` from plan, and the build details from the deployment that records the run. Replace the placeholders with the actual values. If you are studying an older run, use its recording deployment's version and hashes. The case and its parent directories must be root-owned and protected against group and other writes. `--case` is relative to the input root.

```toml
schema_version = 1
profile = "ai_burst"
seed = 7
input_sha256 = "<lint data.input_sha256>"
plan_sha256 = "<plan data.plan_sha256>"
windows_ms = [1000, 2000]
response_ms = [0, 100, 250, 500]

[build]
version = "0.3.1"
arch = "x86_64"
cli_sha256 = "<recording deployment CLI hash>"
worker_sha256 = "<recording deployment worker hash>"
launcher_sha256 = "<recording deployment launcher hash>"
lock_sha256 = "<recording deployment Cargo.lock hash>"

[expect]
rule = "quiet"
window_ms = 1000
outcome = "late"
ttd_ms = 1717
background_alerts = 24
```

`[expect]` is optional. Use it to assert an independently chosen result. For a preserved run, the optional top-level `expected_manifest_sha256` pins the exact manifest bytes. Each window and response list contains 1–8 unique, strictly increasing values. Windows range from 1 to 3,600,000 ms and response delays from 0 to 60,000 ms.

With the case saved as `overnight-b7.toml`, run these commands as the dedicated lab user.

```sh
veil-pace doctor
veil-pace run overnight.toml --lab day.toml --profile ai_burst --seed 7 --out overnight-ai-burst
veil-pace study --out overnight-ai-burst --case overnight-b7.toml
veil-pace study --out overnight-ai-burst --case overnight-b7.toml --format json
```

`--out` takes the recorded run name. `--case` takes a path relative to the configured Linux lab input root. Argument diagnostics keep the reason and exit code. Text diagnostics can add one line of guidance and structured diagnostics can include a `hint` field.

Study verifies and reads the completed run as one snapshot. It checks that its six files are unique regular files owned by the dedicated UID with mode `0600`. The run and output directories have mode `0700`. The command writes reports to stdout. Exit 2 indicates invalid arguments or case syntax, 3 an unsupported environment or deployment/identity rejection, 5 an I/O error, and 6 a rejected run, comparison, or assertion.

Add `--budget` to compare response timing at the first account creation and job start in the verified trace. The original case checks and assertion still apply. The opt-in JSON uses `semantics: "verified_trace_budget"` and reports one row per source, operation, window and response delay. The `touch` source has no window. An unmodified `study` invocation keeps its existing output. See [dry-run and budget reports](dry-run.md).

To compare the two modes, use the same scenario, lab settings, profile, seed, window, delivery delay, and response delay. `dry-run` uses the default sensors apart from its modeled delivery delay. Use the default sensor configuration in the lab for this comparison. Compare the operation rows and the plan hash. The verified report also records the manifest and case identities.

## Read the timing report

| Rule | Decision |
|---|---|
| `count3` | Three failures within the given window |
| `gap2` | Two failures within the given window, including distinct events at the same timestamp |
| `fixed` | Wait from the first failure, then send a notification |
| `quiet` | Wait for a full window without another failure |

`ttd_ms` starts at S4. `lead_ms` is the next stage's start minus the notification arrival. Positive values are early, zero is a tie, and negative values are late. The JSON gives the evidence IDs, the decision and arrival times, and the outcome. It also records the background-only control and hypothetical authorization for each requested response delay.

## What the measurements show

On Linux x86_64, the `overnight` seed 7 `ai_burst` replay at a 1,000 ms window and 500 ms virtual delivery produced these values.

| Rule | TTD (ms) | Lead (ms) |
|---|---:|---:|
| `count3` | 717 | −104 |
| `gap2` | 500 | +113 |
| `fixed` | 1,500 | −887 |
| `quiet` | 1,717 | −1,104 |

In the first 300 seeds per profile, the 1-second fixed and quiet timers arrived before S5 in 0/300 burst traces and 300/300 sustained traces. With a 2-second window, the sustained profile was early in 300/300 traces for fixed and 0/300 for quiet. The 2-event comparison changes the evidence requirement as well as the decision timing.

The verification sweep covers 1,800 library runs across two 300-seed ranges and three profiles. Isolated Linux acceptance used 18 newly executed runs and 36 studies of those outputs. Existing v1 evidence was checked separately.

```sh
cargo test --release --locked --offline -p pace-core --lib reproduce_and_confirm_seed_sweeps -- --ignored --nocapture
```
