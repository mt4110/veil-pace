# 証拠形式仕様 (`docs/evidence-v1.md`)

## 1. 正規化と保存契約

- 機械向け出力（`manifest.json`, `truth.jsonl`, `alerts.jsonl`, `report.json`, `COMPLETE`）は UTF-8（BOM なし）、オブジェクトキーは再帰的に ASCII 昇順、余分な空白なし、末尾 LF 付きです（0件 JSONL は 0 バイト）。
- ハッシュ値は末尾 LF 込みのバイト列に対する小文字16進64桁 SHA-256 です。
- 出力ディレクトリは `0700`、各ファイルは `0600`。`COMPLETE.pending` から `renameat2(RENAME_NOREPLACE)` により `COMPLETE` が作られた時点で確定します。確定前は `partial.json` のみが書かれ、採点対象になりません。

## 2. 出力ファイル一覧

| ファイル | 内容 |
|---|---|
| `manifest.json` | `ManifestV1`（正規化入力、版、ビルド来歴、`input_sha256`、`fixture_sha256`、`plan_sha256`、各ログハッシュ、件数、`AuditV1`、`checks`、UTC/BOOTTIME） |
| `truth.jsonl` | 実行済み `TruthV1` 行列（`eid` 1 始まり、`fg`/`bg` 統合順）。実時計・PID・ホスト名を含まない |
| `alerts.jsonl` | 発報 `AlertV1` 行列（`aid` 1 始まり、証拠 `eid` 配列付き） |
| `report.json` | `ReportV1`（`all`, `content`, `pace` ごとの `coverage`, `early`, `stages`, `signal`, `false_alerts`, `affected_bg`, `mixed`） |
| `report.md` | `report.json` と完全同一の数値から生成した日本語表 |
| `COMPLETE` | `manifest.json` の SHA-256 + LF |

## 3. 時計・ID・`null`・比率の契約

- **仮想時計 vs 壁時計**: 試行・窓・TTD・余裕時間はすべて整数仮想ミリ秒で計算します。壁時計は `manifest.json` の `timing.{started_utc, ended_utc}` のみに記録し、監視期限は `CLOCK_BOOTTIME` を用います。
- **`eid` と `index`**: `eid` は `fg` と `bg` をマージした全試行の通し番号、`index` は各ストリーム内（`fg` は `p`、`bg` は背景連番）の通し番号です。ペース間の投影一致検査では `eid` ではなく `index` と内容列を比較します。
- **`null` と右打切り**: 未検知段階の `ttd_ms` と `aid` は `null` です（`0 ms` に換算しません）。最終段階は `next_ms = null`, `lead_ms = null`, `before_next = null` です。
- **`Ratio`**: `[numerator, denominator]` の 2 要素整数配列で表し、分母 0 の場合は `[0, 0]`（表示は「対象なし」）とします。

## 4. `verify` と `AuditV1`

- `AuditV1` は `order_sha256`（分割前の `event`/`alert` 実到着順 JSONL ハッシュ）、`deliveries`（各有効ルール自身が計算した全件受領数・`Observation` JSONL ハッシュ・`finished: true`）、`collection`（`count`, `sample_ids`, `receipt`）を保持します。
- `verify` は `truth` から `Observation` だけを射影し、検知ルール本体と共有しない**独立照合器**で全発報・`AuditV1`・`ReportV1`・`report.md` を再計算します。末尾発報 1 件だけを消してハッシュと `COMPLETE` を再計算した改変コピーも不一致（終了 `6`）として拒否します。
- **限界**: `verify` は保存済み証拠間の整合性検査であり、作成者署名や全ファイル一式の意図的な再生成に対する暗号学的認証を提供するものではありません。
