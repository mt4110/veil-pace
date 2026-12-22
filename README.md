# veil-pace

[English (README_EN.md)](README_EN.md) | [設計書 (DESIGN.md)](DESIGN.md) | [検証記録 (docs/verification.md)](docs/verification.md)

**同じ出来事を、違う間隔で。検知の知らせは、次の段階に間に合うか。**

- **[まず結果を見る](docs/sample-output.md)**　インストールせずに比較表と [JSON出力](docs/dry-run-sample.json) を開けます。
- **[Linuxで自分で測る](#linuxで自分で測る)**　ソースからビルドします。初回は管理者による隔離ラボの配備が必要です。配備後は同じ手順で比較を繰り返せます。

> これは攻撃ツールではない。自分で用意した閉じたラボの中で、検知の仕組みがどのペースの侵入に気づけるかを測る道具である。
>
> 使うのは合成データと固定スタブだけです。ご自身が管理し、実験を許可された隔離環境で使ってください。実際の宛先、認証情報、実ログを持ち込まず、隔離の検査に失敗したら実行を中止してください。
>
> 比較するのは、同じ順序・同じ結果の出来事を異なる間隔で流したときの、このラボとルールの反応です。表示する時間は仮想時計上の値です。実際の人間や AI、報告された事件を再現するものではありません。実環境の検知率、製品の優劣、封じ込めの成功を示す結果としては使えません。

---

## ラボ準備なしで対処の余裕を試す

リポジトリ直下で実行します。組込みの合成計画を使うので、macOS でも管理者設定なしで試せます。初回は Rust 1.95.0 と Cargo の依存キャッシュを用意してください。

```sh
cargo run --release --locked --offline -p veil-pace -- dry-run
```

既定の例では、2件窓 `gap2` の通知はジョブ開始の113 ms前に届きます。反映を100 msと仮定すると余裕は13 msです。同じ条件のアカウント作成には187 ms遅れます。すべて仮想時刻です。

```sh
./target/release/veil-pace dry-run --response-ms 113
./target/release/veil-pace dry-run --controls
./target/release/veil-pace dry-run --latencies examples/latencies.toml --format json
```

`--controls` は正常な再試行、通知の集中、仮の誤拒否を確認できます。[使い方と終了値](docs/dry-run.md)

## v0.2.0 で検知のタイミングを比較する

Linux の隔離ラボで確定した1走を、`study` で4種類の検知方式にかけられます。下は `overnight` の `ai_burst`、seed 7 を使った実機出力の抜粋です。配送遅延を仮想時計上の 500 ms に固定すると、1秒の2件窓は次の段階に113 ms先着し、1秒待つ2方式は遅着しました。同時刻の2件を別々に数えています。

![study の端末出力。3件窓は104 ms遅着、2件窓は113 ms先着、固定待ちは887 ms遅着、静穏待ちは1104 ms遅着](docs/images/study-terminal.png)

ケースの作り方、4方式の違い、反復試験の結果は [study の使い方と検証結果](docs/study.md) を参照してください。

## 何を測るか・最初の比較表

入力は合成シナリオ（`examples/*.toml`）・固定ラボ設定・固定センサー設定で、出力は各段階の検知時間（TTD）、次段階までの余裕時間（lead）、純背景誤報件数、検証可能な証跡（`ManifestV1`, `TruthV1`, `AlertV1`, `ReportV1`, `Comparison`）です。

以下は `examples/boundary.toml`（既定設定・seed 7）の **設計上の期待値** です（実測状況は [docs/verification.md](docs/verification.md) を参照）。

| 項目（設計上の期待値） | `human` | `ai_burst` | 差の説明 |
|---|---:|---:|---|
| 前景の仮想時刻 (ms) | 0, 6000, 8848, 11817 | 0, 200, 200, 416 | `ai_burst` は並列2・間隔200ms |
| 検知カバレッジ | 1/2 | 2/2 | `ai_burst` は S4 も検知（+50 pt） |
| S3 の TTD / 次段階までの余裕 | 500 ms / **+5,500 ms** | 500 ms / **−300 ms** | 検知時間は同じでも次段階に300ms遅れる |
| S4 の TTD | 未検知 | 716 ms | `failures` 証拠幅 5,817 ms → 216 ms（窓 1,000 ms）+ 配送 500 ms |
| 次段階より先に届いた割合 | 1/1 | 0/1 | `ai_burst` では S3 通知前に S4 が開始 |
| 純背景誤報 / 影響 / 混在 | 1件 / 3/4 / 0件 | 1件 / 3/4 / 0件 | `office` 背景の定時3連への反応は両走同じ |

## 対象範囲と限界

- **主張できる範囲**: 指定した合成シナリオ・センサー設定・背景（`office`/`off`）・仮想ペース・観測期限における検知の有無、TTD、余裕時間の差。同一 seed 間で再試行を含む前景の順番・結果が完全一致することを検証します。
- **主張できない範囲**: 実環境での検知率、現実の人間や AI の行動分布、実 OS やネットワークの遅延、防御製品の優劣、封じ込めの成功。

## ラボの準備・対応環境

- **実行環境**: `run` / `doctor` / `stop` / `verify` / `compare` / `study` の実再生・実検査は **Linux 専用**（Linux 6.6 系以降推奨、非 setuid `bubblewrap` 0.11.0、user namespace、pidfd、seccomp filter、procfs、IPv6 経路検査が必要）。macOS では `lint`、`plan`、`dry-run`、U 単体試験、出力済み JSON/Markdown の閲覧が可能です。
- **配備・確認状況**: 純粋検査（U 10 ターゲット）および `xtask`（4 ターゲット）に加え、隔離 Linux `x86_64` ラボ（Ubuntu 26.04.1 LTS / Linux 7.0.0 / `bubblewrap 0.11.1`）で **L（6項目）・T（3項目）すべて合格** しています（[docs/verification.md](docs/verification.md)）。`aarch64-unknown-linux-musl` 版は静的クロスコンパイルのみ確認済みであり、`aarch64` Linux 実機での追試は未実施です（[docs/lab.md](docs/lab.md)）。

## まず時刻表を見る（非 Linux でも実行可能）

```sh
cargo run --locked -p veil-pace -- lint examples/boundary.toml
cargo run --locked -p veil-pace -- plan examples/boundary.toml --profile human --seed 7
cargo run --locked -p veil-pace -- plan examples/boundary.toml --profile ai_burst --seed 7
```

- `lint` は構文・字句・依存関係を検証し、`plan` はコンテナを起動せず仮想時刻表と `plan_sha256` を計算します。

## Linuxで自分で測る

[リリースのソース](https://github.com/mt4110/veil-pace/releases) またはチェックアウトから、Rust 1.95.0 でラボと同じアーキテクチャの CLI と静的ワーカーをビルドします。以下は x86_64 の例です。arm64 ではターゲットを `aarch64-unknown-linux-musl` に変更します。クロスビルドでは対応するリンカー指定も変更します。

```sh
rustup toolchain install 1.95.0 --profile minimal --target x86_64-unknown-linux-musl
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  rustup run 1.95.0 cargo build --release --locked --target x86_64-unknown-linux-musl -p veil-pace -p pace-worker
```

管理者が [隔離ラボの構築手順](docs/lab.md) に従ってバイナリ、入力、専用 UID と出力ルート、`install-v1.json` を配備します。以下は配備後、専用 UID で実行する例です。CLI を PATH に含めるか、配備先の絶対パスで呼び出します。出力名は毎回新しくしてください。

```sh
veil-pace doctor --format json
veil-pace run boundary.toml --profile human --seed 7 --out slow-7
veil-pace run boundary.toml --profile ai_burst --seed 7 --out fast-7
veil-pace verify --out slow-7
veil-pace verify --out fast-7
veil-pace compare --base slow-7 --candidate fast-7
veil-pace compare --base slow-7 --candidate fast-7 --format json
```

## TTD・余裕時間・誤報の読み方

- `TTD` は段階の最初の前景試行から最初の `signal` 通知到着までの仮想時間です。未検知は `null`（右打切り）であり、0 ms には換算しません。
- `lead`（余裕）は「次の実行段階の開始時刻 − 通知時刻」です。`0` は同時刻であり「先行（`before_next`）」に含みません。
- 純背景への誤報（`false_alerts`）と前景・背景の混在（`mixed`）は別計数します。形式詳細は [docs/evidence-v1.md](docs/evidence-v1.md) を参照してください。

## 停止・不完全な結果・終了コード・復旧

| 終了コード | 意味 | 主な理由コード例 |
|---:|---|---|
| 0 | 要求完了 | `complete` |
| 2 | 引数・入力・期間超過 | `invalid_action`, `horizon_exceeded` |
| 3 | 事前検査失敗・非対応・使用中 | `isolation_unverified`, `unsupported_os`, `busy` |
| 4 | 実行中の安全違反・期限・回収不能 | `guard_loss`, `cleanup_unconfirmed`, `check_timeout` |
| 5 | 入出力・保存エラー・既存出力 | `output_exists`, `write_failed`, `durability_unknown` |
| 6 | 証拠不整合・未完走・比較不能 | `invalid_evidence`, `pair_fg_mismatch` |
| 7 | 停止対象なし・確定済み | `not_active` |
| 130 / 143 | 手動停止（`stop` / `STOP` / SIGINT）・SIGTERM | `cancelled`, `terminated` |

- 実行中の中断には `veil-pace stop --out <dir>`、監督プロセスへの `SIGINT`/`SIGTERM`、出力ディレクトリ直下への `STOP` 作成の 3 経路があります。
- 確定前の中断では `COMPLETE` 印が付かず `partial.json` が残ります。異常時は `doctor` から境界を再確認し、**新しい出力名** で再実行してください（[docs/lab.md](docs/lab.md)）。

## 証拠を検証して追試する

- `verify` は `COMPLETE` 印と `manifest.json` ハッシュ、計画・実績の全行一致、観測射影からの独立発報再計算、集計・Markdown の完全再生成を検証します。

## 設計・貢献・脆弱性報告・ライセンス

- 設計仕様: [DESIGN.md](DESIGN.md)
- 証拠契約: [docs/evidence-v1.md](docs/evidence-v1.md) / ラボ構築: [docs/lab.md](docs/lab.md)
- CI 運用: [docs/ci.md](docs/ci.md) / OSV 運用: [docs/osv.md](docs/osv.md)
- 貢献手順: [CONTRIBUTING.md](CONTRIBUTING.md) / セキュリティ: [SECURITY.md](SECURITY.md)
- ライセンス: [LICENSE](LICENSE)（MIT License、Copyright (c) 2026 Masaki Takemura）・[Licence.md](Licence.md)
