# OSV-Scanner 運用と期限付き例外管理 (`docs/osv.md`)

## 1. 方針

- ピンの正本は [tools/osv-scanner.lock.toml](../tools/osv-scanner.lock.toml)（初期基準 `v2.7.1`）です。
- ルートの [osv-scanner.toml](../osv-scanner.toml) は初期状態で **例外 0 件** とします。
- 監査は同一の `Cargo.lock` と読み取り専用 DB キャッシュに対し、`empty.toml`（全件）と `osv-scanner.toml`（設定適用後）の **2 回スキャン** を行い、差分と下記台帳の完全一致を `xtask` で検証します。
- ローカル DB キャッシュの許容経過時間は **24 時間**（`osv-scalibr/crates.io/all.zip` の更新時刻基準）です。`PackageOverrides`、無期限例外、理由なし例外、30 日超の例外、未承認例外はすべて不合格とします。

## 2. 本体の更新（オンライン準備環境）

```sh
cargo run --locked --offline -p xtask -- tools sync
OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/tmp/osv-cache osv-scanner scan source --offline-vulnerabilities --download-offline-databases --lockfile=Cargo.lock --format=json >/dev/null
cargo run --locked --offline -p xtask -- osv check --db-dir /tmp/osv-cache
```

本体版を更新する場合は、公式リリースから `multiple.intoto.jsonl` と検証済み `slsa-verifier` で来歴と SHA-256 を照合した上で [tools/osv-scanner.lock.toml](../tools/osv-scanner.lock.toml) を更新します（`xtask osv update` はオフライン安全のため自動書き換えを行いません）。

## 3. 脆弱性検出時の手順

1. `cargo tree --locked --offline -i <crate>@<version>` で直接依存・推移依存・feature・target 経路を特定します。
2. 互換更新・親クレート更新・不要 feature 削減・依存置換を先に試みます。
3. 回避不能な場合のみ、影響・到達性・暫定対策・担当・追跡先・承認日（UTC）・解除条件・`effectiveUntil`（承認日から最大 30 日、当日は失効済み扱い）をまとめて保守者へ提示します。
4. 保守者の承認を得た範囲だけを `osv-scanner.toml` と下の機械可読台帳に追加します。

以下は **説明専用の架空かつ期限切れの例** であり、実際の設定ファイルには入れません:

```toml
[[IgnoredVulns]]
id = "TEST-PACE-1"
effectiveUntil = 2000-01-01
reason = "例示専用。対象 demo-pace-validation 1.1.0、上流修正待ち。対応記録 EXAMPLE-001 を参照"
```

## 4. 承認済み例外台帳（機械可読 TOML）

承認済み例外が 0 件のため、現在は空です。

<!-- OSV_EXCEPTION_LEDGER_START -->
```toml
exceptions = []
```
<!-- OSV_EXCEPTION_LEDGER_END -->
