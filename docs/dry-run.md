# Compare response deadlines with dry-run

`veil-pace dry-run` evaluates a fixed synthetic plan in memory. The built-in example requires only the CLI. The command writes to stdout and has no worker, network or enforcement path.

```sh
veil-pace dry-run
veil-pace dry-run --response-ms 113
veil-pace dry-run --controls
veil-pace dry-run examples/boundary.toml --profile human
veil-pace dry-run --latencies examples/latencies.toml --format json
```

The defaults select `overnight` and a 24-hour lab, `ai_burst`, seed 7, a 1,000 ms window, 500 ms delivery and 100 ms response. A custom scenario without a lab uses the usual 60-second horizon. File inputs are relative to the working directory and subject to the same bounded read checks as `plan`.

## Read the result

- `created` and `job_start` use their respective first request as the deadline. Each comparison is independent. All timing values are virtual milliseconds.
- Effect slack is the request time minus the modeled response effect time. A positive value is early. A tie does not win. At seed 7, the default `gap2` notification leaves 113 ms until the job begins. Responses of 112, 113 and 114 ms yield slack of +1, 0 and −1 ms.
- `max R` is the largest whole number of response milliseconds that meets the goal at the fixed delivery delay. `0` means an immediate response is required. An unreachable goal has no such delay. Values above 60,000 ms exceed the CLI input range. JSON also gives the maximum configurable value.
- The independent `--controls` mode uses synthetic subject keys. Its tables distinguish notifications, full queues and legitimate requests that would be denied. In the regular `office` background there are no ordinary authentication failures to score against.

## Use a goal in CI

```sh
veil-pace dry-run --seed 0 --runs 300 --response-ms 70 --goal-pct 95 --require gap2 --format json
```

A goal counts strictly early responses over all trials with the selected deadline, including those with missing notifications or outcomes. `--deadline created` selects account creation. The default is `job_start`. Without `--require`, reaching or missing the goal does not change a successful exit.

| Exit | Meaning |
|---:|---|
| 0 | Calculation succeeded and the explicit goal, if present, was met |
| 2 | Invalid argument, unreadable input, invalid settings or a plan beyond the horizon |
| 5 | Output error |
| 6 | Independent verification failed, or the explicit goal was missed or inapplicable |

The JSON report includes the seed range, input and plan hashes, an analysis-parameter hash, deadlines, counts and the first trial that missed each goal. Sample indices are zero-based in the order below. A successful write and a complete JSON document are both required for automation.

## Test paired delays

The [example file](../examples/latencies.toml) contains artificial numbers. `pairs_ms` holds delivery and response from the same observation, in that order. Each pair has exactly two integer values. Put a delivery value in `unconfirmed_delivery_ms` when the notice arrived but the intended effect could not be confirmed. Record lost deliveries in `undelivered`. Together the lists and count must describe 1–256 observations. Individual delay values range from 0–60,000 ms. All four fields are required, including `schema_version = 1`.

The comparison applies each sample to each plan with equal weight. Sample indices run through the confirmed pairs, then the unconfirmed deliveries, then the undelivered trials. When response is measured to confirmation, an early confirmation is evidence of a timely effect. A late confirmation alone leaves the actual effect time uncertain. A file containing only confirmed pairs conditions the result on those samples.

## Compare a verified replay

On a provisioned Linux lab, add `--budget` to [study](study.md):

```sh
veil-pace study --out overnight-ai-burst --case overnight-b7.toml --budget --format json
```

The case and replay must pass the existing verification. The response report uses the recorded delivery delay and the case's response delays and windows. The evidence and predictions describe the synthetic lab. Production timing and recovery require measurements from the environment where the controls will run.
