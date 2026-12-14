# CI・ワークフロー運用と保護設定 (`docs/ci.md`)

## 1. ワークフロー一覧

| ファイル | トリガー | 権限 | 役割 |
|---|---|---|---|
| `.github/workflows/ci.yml` | `pull_request`, `push(main)`, `merge_group`, `workflow_dispatch` | `contents: read` | `policy` → 5検証ジョブ → `veil-pace-required` 集約 |
| `.github/workflows/osv-audit.yml` | 日次 cron / `workflow_dispatch` | `contents: read` | 既定ブランチに対する最新 OSV DB での 2 回スキャン |
| `.github/workflows/update-osv-scanner.yml` | 週次 cron / `workflow_dispatch` | 検証 `read` / PR 作成時のみ `write`（既定無効） | OSV-Scanner 新安定版の検知・検証・draft PR 提案 |
| `.github/workflows/lab-acceptance.yml` | `workflow_dispatch`（40 桁 SHA 明示入力） | `contents: read` | 隔離自己ホストランナー向け L / T 実行（既定無効） |

## 2. 信頼境界と実行順

1. すべてのジョブは `policy` の成功を `needs: [policy]` で前提とします。
2. `actions/checkout` は常に `persist-credentials: false` とし、外部 Action は 40 桁コミット SHA に固定します。
3. PR コードは未信頼データとして扱い、`pull_request_target` / `workflow_run` / `continue-on-error: true` を使用しません。
4. `veil-pace-required` は `if: always()` で 6 必須ジョブの結果を評価し、1 つでも `success` 以外（`failure`, `cancelled`, `skipped`）があれば失敗します。

## 3. ローカル再現

```sh
cargo run --locked --offline -p xtask -- check
```

## 4. GitHub 上で有効化する前の必須設定（管理者作業）

1. **Action コミット SHA（照合済み）**: `.github/workflows/*.yml` 内の `actions/checkout`（`v7.0.1` = `3d3c42e5aac5ba805825da76410c181273ba90b1`）および `dtolnay/rust-toolchain`（`d915a31d3cb64096b97269d1c7dd6373c82e7d31`）は GitHub API で照合済みです。
2. **ブランチ保護設定**: [`.github/CODEOWNERS`](../.github/CODEOWNERS) を配置済みです。`main` ブランチ保護で `veil-pace-required` を必須ステータスチェックに設定し、CODEOWNERS による重要パス承認・新プッシュ時の旧承認失効を有効化してください。
3. **オプトイン変数の管理**: `update-osv-scanner.yml` の PR 作成は `vars.ENABLE_OSV_UPDATE_PR == 'true'`、`lab-acceptance.yml` は `vars.ENABLE_ISOLATED_LAB_RUNNER == 'true'` が明示設定された場合のみ起動します。
4. **Private Vulnerability Reporting**: リポジトリ設定（Security → Code security and analysis）で Private Vulnerability Reporting（Security Advisories）を有効化してください。
