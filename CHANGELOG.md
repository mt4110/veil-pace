# Changelog

All notable changes to `veil-pace` will be documented in this file.

## [Unreleased]

## [0.3.1]

### Added

- `dry-run` compares first notification and response deadlines for two operations on a built-in or user-selected synthetic plan. It supports paired delays, explicit missing outcomes, and a CI goal check.
- `dry-run --controls` exercises ordinary authentication failures and a shared response queue with fixed synthetic data.
- `study --budget` applies the response comparison after verifying an existing Linux replay and its case.

### Changed

- The README links to a browser-readable comparison and sample JSON, and explains how to build and provision the Linux lab from source.
- Argument diagnostics offer a correction for common invocation and relative-path errors. Reason identifiers and exit codes are unchanged. JSON diagnostics can include an optional `hint`.

### Compatibility

- The v1 replay, evidence, and default `study` output formats are unchanged. `study --budget` is opt-in. A deployment must pin the actual CLI, worker, launcher, and lockfile hashes.

## [0.2.0] - 2026-12-19

### Added

- `study` reanalyzes a verified run with two count windows and two timer rules. It reports virtual time to detection, lead time, background controls, and hypothetical authorization decisions after a verified `touch` alert.
- Administrator-owned case declarations pin replay conditions and can assert expected outcomes or an exact manifest hash. The Linux reader checks caller identity and permissions before reading a snapshot.

### Fixed

- Validate foreground and background counts individually in the v1 evidence verifier.
- Restrict input reads to bounded, unique regular files. Check free space and serialize output creation before replay.
- Use a Linux subreaper to recover the worker when the supervisor terminates.

### Compatibility

- Existing v1 run artifacts stay readable. `study` has its own versioned result.
- The replay and study CLI require the administrator-provisioned Linux lab. See [study setup and results](docs/study.md).

## [0.1.0] - 2026-12-15

### Added
- `pace-core` (`#![forbid(unsafe_code)]`): strict §6.1/§13 TOML subset validator, `catalog-v1`, deterministic virtual clock & `pace-v1` profiles (`human`, `ai_burst`, `ai_sustained`), `fixture-v1` (108 records), 5 built-in rules (`touch`, `failures`, `creation`, `connections`, `jobs`), independent verifier, single-run `ReportV1`, multi-seed `Comparison` / `PairV1`, and `wire-v1` strict JSON parser.
- `pace-worker`: isolated static Linux musl worker with finite-state `StubMachine`, `DecoyAdapter`, `ReplaySession`, pre-seccomp `rtnetlink` local-only verification, cBPF seccomp allowlist (`aarch64` / `x86_64`), and negative `socket()` probes.
- `veil-pace`: CLI (`lint`, `plan`, `doctor`, `run`, `stop`, `verify`, `compare`), `install-v1.json` / `P1`..`P6` preflight evaluator, `CLOCK_BOOTTIME` watchdog, `openat2` / `RENAME_NOREPLACE` exclusive commit storage, and Japanese Markdown / canonical JSON reporting.
- `tools/xtask`: Rust developer & CI runner (`check`, `staged`, `tools sync`, `osv check`, `osv update`, `ci_policy`).
- `tools/test-worker`: isolated `T` fixtures (`test-worker`, `test-supervisor`) using `WIRE_VERSION_TEST = 255` and `always` / `never` control rules.
- Git hooks, Dependabot config, GitHub Actions workflows, and operational/verification documentation.

### Fixed & Updated
- Fixed `.github/workflows/ci.yml` policy check self-matching `continue-on-error: true`.
- Updated `toml` (`1.2.3+spec-1.1.0`), `sha2` (`0.11.3`), `serde` (`1.0.230`), and `actions/checkout` (`v7.0.1`).

### Compatibility
- Output schema formats (`ManifestV1`, `TruthV1`, `AlertV1`, `ReportV1`, `Comparison`, `PairV1`, `AuditV1`) are pinned at `v = 1`.
