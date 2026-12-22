# veil-pace

[日本語 (README.md)](README.md) | [Design Spec (DESIGN.md)](DESIGN.md) | [Verification Status (docs/verification.md)](docs/verification.md)

**Same sequence of events, different pace. Does the alert arrive before the next stage begins?**

- **See the results first.** Open the [comparison table](docs/sample-output.md) or the [JSON output](docs/dry-run-sample.json) in a browser.
- **Measure it on Linux.** Build the CLI and worker [from source](https://github.com/mt4110/veil-pace/releases) and follow the [isolated lab setup](docs/lab.md). An administrator provisions the lab once. Its dedicated user can then repeat the comparisons.

> This is not an offensive tool. It is an isolated synthetic lab instrument for measuring how detection latency and time-window rules respond when the exact same event sequence runs at different intervals.
>
> Only fixed synthetic data and in-memory finite-state stubs are used. Run it only in an isolated Linux environment you own and control. Do not bring real destinations, credentials, or production logs, and abort immediately if any isolation check fails.
>
> Comparisons measure how this lab and its built-in rules react to identical ordered outcomes across different virtual time intervals. All timestamps are virtual-clock milliseconds; results do not model real human or AI distributions, real-world detection rates, product rankings, or containment success.

---

## Try a response timing comparison offline

From the repository root, with Rust 1.95.0 and the dependencies already cached:

```sh
cargo run --release --locked --offline -p veil-pace -- dry-run
```

The built-in synthetic plan runs on macOS as well as Linux. In the default example, the `gap2` notification arrives 113 virtual milliseconds before the job starts. A modeled 100 ms response leaves 13 ms to spare for the job and arrives 187 ms after the account creation request.

```sh
./target/release/veil-pace dry-run --response-ms 113
./target/release/veil-pace dry-run --controls
./target/release/veil-pace dry-run --latencies examples/latencies.toml --format json
```

The controls show routine retries, queue saturation, and hypothetical denials of legitimate requests. See the [dry-run guide](docs/dry-run.md).

## Compare timing rules in v0.2.0

The Linux `study` command applies four timing rules to a verified run. This excerpt is from an isolated Linux lab run of `overnight` with `ai_burst`, seed 7, and 500 ms of virtual delivery latency. A two-event window arrived 113 ms before the next stage. Both timer rules arrived after it. The two events at the same timestamp count separately.

![study terminal output showing 113 ms of lead time for gap2 and negative lead time for the other three rules](docs/images/study-terminal.png)

See [study setup and results](docs/study.md) for the case format and reproduction steps.

## What the Lab Measures

Inputs are strict synthetic TOML declarations (`examples/*.toml`), lab settings, and sensor rules. Outputs are per-stage detection time (`TTD`), lead time before the next stage (`lead`), pure background false alerts, and independently verifiable evidence (`ManifestV1`, `TruthV1`, `AlertV1`, `ReportV1`, `Comparison`).

Below are the **design-calculated expected values** for `examples/boundary.toml` (defaults, seed 7). See [docs/verification.md](docs/verification.md) for current execution status.

| Metric (Design Expectation) | `human` | `ai_burst` | Explanation |
|---|---:|---:|---|
| Foreground virtual timestamps (ms) | 0, 6000, 8848, 11817 | 0, 200, 200, 416 | `ai_burst` groups `parallel=2` at 200ms spacing |
| Stage coverage | 1/2 | 2/2 | `ai_burst` also triggers S4 (+50 pt) |
| S3 TTD / lead to next stage | 500 ms / **+5,500 ms** | 500 ms / **−300 ms** | Identical 500 ms TTD, yet arrives 300 ms after S4 starts |
| S4 TTD | undetected (`null`) | 716 ms | `failures` evidence span 5,817 ms → 216 ms (1,000 ms window) + 500 ms delivery |
| Alerts arriving before next stage | 1/1 | 0/1 | S4 starts before S3 alert delivery in `ai_burst` |
| Pure background false alerts / affected / mixed | 1 / 3/4 / 0 | 1 / 3/4 / 0 | Identical benign `office` bursts in both runs |

## Scope and Limits

- **Valid claims**: Detection presence, TTD, and lead-time differences under the configured synthetic scenario, sensor thresholds, noise mode (`office` / `off`), virtual pace, and observation horizon, with verified identical foreground trial order and outcomes per seed.
- **Invalid claims**: Real-world detection efficacy, empirical human vs AI behavior distributions, OS/network latencies, vendor product comparisons, or containment outcomes.

## Lab Setup and Verified Environments

- **Runtime requirement**: `run`, `doctor`, `stop`, `verify`, `compare`, and `study` execution is **Linux-only** (Linux 6.6+, non-setuid `bubblewrap` 0.11.0, user namespaces, pidfd, seccomp filter, procfs, IPv6 route checks). On macOS, use `lint`, `plan`, `dry-run`, pure unit tests (`U`), or view exported JSON and Markdown.
- **Verification status**: Pure unit/contract tests (`U`, 10 targets) and `xtask` policy/audit tests (4 targets) pass on macOS arm64, and the full **Linux `x86_64` isolated lab suite (`L` 6 items + `T` 3 items) passes** on Ubuntu 26.04.1 LTS (Linux 7.0.0, `bubblewrap 0.11.1`). Static `aarch64-unknown-linux-musl` binaries cross-compile cleanly, while `aarch64` Linux hardware execution remains unexecuted; see [docs/lab.md](docs/lab.md) and [docs/verification.md](docs/verification.md).

## Preview the Timeline (Runs Offline Anywhere)

```sh
veil-pace lint examples/boundary.toml
veil-pace plan examples/boundary.toml --profile human --seed 7
veil-pace plan examples/boundary.toml --profile ai_burst --seed 7
```

## Check Isolation and Compare Two Runs (Isolated Linux Lab)

Requires administrator-provisioned `install-v1.json`, `input_root`, and `output_root` (`0700` owned by dedicated unprivileged UID). Always use a fresh output name (`^[a-z][a-z0-9-]{0,31}$`).

```sh
veil-pace doctor --format json
veil-pace run boundary.toml --profile human --seed 7 --out slow-7
veil-pace run boundary.toml --profile ai_burst --seed 7 --out fast-7
veil-pace verify --out slow-7
veil-pace verify --out fast-7
veil-pace compare --base slow-7 --candidate fast-7
veil-pace compare --base slow-7 --candidate fast-7 --format json
```

## Read Latency, Lead Time, and False Alerts

- `TTD` is the virtual time from the first foreground trial in a stage to the first matching `signal` alert. Undetected stages record `null` (right-censored), never `0 ms`.
- `lead` is `next_stage_start_ms - alert_arrival_ms`. A `0 ms` tie is NOT counted as `before_next`.
- Pure background alerts (`false_alerts`) and `mixed` alerts are tracked separately. See [docs/evidence-v1.md](docs/evidence-v1.md).

## Stop, Incomplete Runs, Exit Codes, and Recovery

| Exit Code | Meaning | Typical Reason Codes |
|---:|---|---|
| 0 | Complete | `complete` |
| 2 | Invalid arguments, schema, or horizon exceeded | `invalid_action`, `horizon_exceeded` |
| 3 | Preflight failure, unsupported OS, or busy | `isolation_unverified`, `unsupported_os`, `busy` |
| 4 | Runtime guard loss, deadline, or unconfirmed reap | `guard_loss`, `cleanup_unconfirmed`, `check_timeout` |
| 5 | Storage I/O failure or output exists | `output_exists`, `write_failed`, `durability_unknown` |
| 6 | Evidence mismatch, incomplete run, or pair mismatch | `invalid_evidence`, `pair_fg_mismatch` |
| 7 | Run not active or already committed | `not_active` |
| 130 / 143 | Manual stop (`stop` / `STOP` / SIGINT) / SIGTERM | `cancelled`, `terminated` |

- Interrupt active runs via `veil-pace stop --out <dir>`, `SIGINT`/`SIGTERM`, or creating `<output_root>/<out>/STOP`.
- Aborted runs never receive a `COMPLETE` marker and leave `partial.json`. Fix the cause, re-run `veil-pace doctor`, and retry using a **new `--out` name** ([docs/lab.md](docs/lab.md)).

## Design, Contribution, Security, and License

- Design specification: [DESIGN.md](DESIGN.md)
- Evidence contract: [docs/evidence-v1.md](docs/evidence-v1.md) / Lab setup: [docs/lab.md](docs/lab.md)
- CI policy: [docs/ci.md](docs/ci.md) / OSV operations: [docs/osv.md](docs/osv.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md) / Security: [SECURITY.md](SECURITY.md)
- License: [LICENSE](LICENSE) (MIT License, Copyright (c) 2026 Masaki Takemura) / [Licence.md](Licence.md)
