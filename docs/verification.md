# 検証状況と再現手順 (`docs/verification.md`)

> 合格・失敗・未実施・判定保留を厳密に区別して記録します。未実施または前提不足の検査を合格扱いしません。

## v0.3.0候補の隔離ラボ照合（2026-12-21）

Linux x86_64（7.0.0-48-generic、bubblewrap 0.11.1）の既存隔離環境に候補を別配備しました。候補の `doctor` は P1〜P6 を通過しました。3ペース × seed 7〜9 × 2回の18走を新規実行し、全走で `verify` が成功しました。

`study --budget` の認証窓は1,000・2,000 ms、配送は500 ms、反映は0・100・112・113・114・250・500 msです。通知源と対象操作の行を揃え、各走126行、計2,268行を macOS の `dry-run` と照合しました。根拠ID、判定・到着・反映・操作時刻、余裕、集計がすべて一致しました。同じ保存記録を `study --budget` で再解析したJSONも各走でバイト一致しました。

例として `ai_burst` の seed 7、1,000 ms 窓の `gap2` では、通知到着1,992 ms、ジョブ開始2,105 msでした。反映112・113・114 msの余裕は順に +1、0、−1 msです。これは隔離ラボ内の合成観測に対する仮想時刻の照合です。初回のホスト構築手順、Linux arm64 での実走、本番での失効はこの受入の範囲外です。

[サンプル出力](sample-output.md) · [同じ条件を指定する方法](study.md)

## 1. 実施環境（2026-12-14）

- **開発・クロスビルドホスト**: macOS (`Darwin 27.2.0` / `arm64`, `aarch64-apple-darwin`)
  - **Rust ツールチェーン**: `rust-toolchain.toml` 固定 `1.95.0`（`~/.cargo/bin` 経由の `rustup` で適用。`x86_64-unknown-linux-musl` および `aarch64-unknown-linux-musl` 静的クロスコンパイルには `rust-lld` を使用）
  - **補助ツール**: `osv-scanner 2.7.1`、`cargo-deny 0.19.4`
- **隔離 Linux ラボホスト (`x86_64`)**: `Ubuntu 26.04.1 LTS`（`Linux 7.0.0-44-generic x86_64`、`bubblewrap 0.11.1`、専用非特権アカウント `veil-pace`、`kernel.unprivileged_userns_clone=1`、`kernel.apparmor_restrict_unprivileged_userns=0`、`/opt/veil-pace` 配備済み）
- **未検証環境**: Linux `aarch64` 実機（静的 `aarch64-unknown-linux-musl` クロスコンパイルのみ確認済み、実機 L/T は未実施）

## 2. 受入試験 19 項目 + `xtask` 4 項目の結果

| 区分 | ターゲット / 入口 | 判定 | 備考 |
|---|---|---|---|
| U | `pace-core --test schema` | 合格 | 正常・境界・字句/意味不正を全件確認 |
| U | `pace-core --test clock` | 合格 | `boundary` / `overnight` seed 7 全時刻、夜間、H-1/H 一致 |
| U | `pace-core --test catalog` | 合格 | 2047/4096 受理、108件 `fixture-v1` 固定 SHA-256 一致 |
| U | `pace-core --test rules` | 合格 | 1000/1001 ms 境界、`failures` リセット、対象分離、0件配送 |
| U | `pace-core --test matching` | 合格 | §14 固定 4 SHA-256 一致、末尾欠落・受領漏れ・同着順反転を拒否 |
| U | `pace-core --test metrics` | 合格 | §11 数値・分位点・6074 ms 6走期待値・§17.4 3ペース結果一致 |
| U | `veil-pace --test contracts` | 合格 | `MockStorage` 同期失敗注入、改変コピー拒否、stderr 漏洩なし |
| U | `veil-pace --test preflight` | 合格 | `P1`..`P6` 各欠測・異常注入で終了 3、procfs/bwrap 引数検証 |
| U | `veil-pace --test reject` | 合格 | 不正入力、偽造 fixture、`v=255`・`always` 拒否 |
| U | `veil-pace --test watchdog` | 合格 | `FakeClock` で 100/250/500/1000/5000/60000 ms 境界、優先順位 |
| xtask | `xtask --test staged` | 合格 | 隔離合成 Git リポジトリで index のみ検査・作業ツリー不変確認 |
| xtask | `xtask --test osv` | 合格 | 合成 JSON/台帳/期限（前日/当日/翌日）/DB 不在・破損拒否 |
| xtask | `xtask --test update` | 合格 | 合成リリースで新版/同版/プレリリース/ダウングレード/改変拒否 |
| xtask | `xtask --test ci_policy` | 合格 | 実 YAML 検査 + 脆弱性変異ケース拒否 |
| L | `veil-pace doctor --format json` | **合格** | Linux `x86_64` ラボで `checks: ["P1","P2","P3","P4","P5","P6"]` を確認 |
| L | `storage` (`veil-pace --test storage`) | **合格** | Linux `x86_64` ラボ（0.45 s） |
| L | `boundary` (`veil-pace --test boundary`) | **合格** | Linux `x86_64` ラボ（0.57 s） |
| L | `reproduce` (`veil-pace --test reproduce`) | **合格** | Linux `x86_64` ラボ（0.96 s） |
| L | `overnight` (`veil-pace --test overnight`) | **合格** | Linux `x86_64` ラボ（0.87 s） |
| L | `repeated` (`veil-pace --test repeated`) | **合格** | Linux `x86_64` ラボ（1.50 s） |
| T | `stop` (`veil-pace --test stop`) | **合格** | Linux `x86_64` ラボ（0.27 s） |
| T | `guard_loss` (`veil-pace --test guard_loss`) | **合格** | Linux `x86_64` ラボ（1.66 s） |
| T | `controls` (`veil-pace --test controls`) | **合格** | Linux `x86_64` ラボ（0.42 s） |

## 3. OSV / `cargo-deny` / SLSA 来歴検証状況

- `cargo deny --offline check licenses bans sources`: **合格**（`MIT`, `Apache-2.0`, `Unicode-3.0`, crates.io のみ）。
- `osv-scanner 2.7.1` 実スキャン（crates.io 公式 OSV DB キャッシュ取得済み、2 回スキャン差分照合）: **合格**（`packages=62, all=0, suppressed=0, remaining=0`）。`linux_x86_64`（`osv-scanner_linux_amd64`）および `darwin_aarch64`（`osv-scanner_darwin_arm64`）双方での 62 パッケージ実スキャンを確認。
- SLSA 来歴検証: `slsa-verifier v2.7.0` により `google/osv-scanner` `v2.7.1` の `linux_amd64`・`linux_arm64`・`darwin_arm64` 各バイナリと `multiple.intoto.jsonl` の SLSA v3 来歴を検証・合格し、[tools/osv-scanner.lock.toml](../tools/osv-scanner.lock.toml) の SHA-256 を確定済み。
- GitHub Actions 参照 SHA: `actions/checkout`（`v7.0.1` = `3d3c42e5aac5ba805825da76410c181273ba90b1`）および `dtolnay/rust-toolchain`（`d915a31d3cb64096b97269d1c7dd6373c82e7d31`）を GitHub API で照合済み。

## 4. `aarch64` Linux 実機追試（任意）

- `x86_64` Linux 環境での v1 受入（U 10 + xtask 4 + L 6 + T 3）は完了しています。`aarch64` Linux 実機を公式対応表へ追加する場合は、[docs/lab.md](lab.md) に従い `aarch64-unknown-linux-musl` 版で L（6 項目）および T（3 項目）を直列実行してください。
