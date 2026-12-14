# Security Policy (`veil-pace`)

## 対象版

| 版 | 状態 |
|---|---|
| `v0.1.0`（Unreleased / v1 開発版） | 対象（Linux 専用隔離ランナー） |

## 信頼境界と設計上の前提

- `veil-pace` は合成データとメモリ上の有限状態スタブのみを扱う隔離ラボ測定ツールです。実ネットワークへの接続、実資格情報の入力、任意コマンド実行、動的プラグインの読込みを行いません。
- 信頼境界の内側は管理者が固定した配布バイナリ（`veil-pace`、`pace-worker`、`bwrap`、`install-v1.json`）、およびホスト OS カーネルです。
- 一般利用者が持ち込む入力 TOML、環境変数、過去の出力ディレクトリは信頼しない前提で厳格検証します。
- 悪意ある管理者や改変済みカーネル、同一プロセス内へのネイティブコード注入への耐性は対象外です。

## 脆弱性の報告経路

- 未修正のセキュリティ脆弱性や隔離境界の回避手法を **公開 Issue に投稿しないでください**（[.github/ISSUE_TEMPLATE/bug_report.yml](.github/ISSUE_TEMPLATE/bug_report.yml) 参照）。
- 脆弱性の報告は、GitHub リポジトリの **Private Vulnerability Reporting（Security Advisories）**（`https://github.com/mt4110/veil-pace/security/advisories/new`）を経由して非公開で行ってください。公開の場や Issue での事前連絡先公開は行いません。

## 報告に含める最小情報

1. `veil-pace --version`、Linux カーネル版、アーキテクチャ（`x86_64` / `aarch64`）
2. 観測された終了コードと固定の理由コード（例: `exit 3 / p4_egress_or_route_detected`）
3. 合成シナリオ（`examples/*.toml` 形式）による最小再現手順

実環境のログ、資格情報、ホストの秘密情報、個人情報は含めないでください。

## 受付後の対応方針

1. 再現確認と影響する信頼境界（`P1`〜`P6`、`wire-v1`、保存境界、供給網）の特定
2. 隔離環境または回帰試験（`U` / `L` / `T` / `xtask`）への最小反例の追加
3. 修正版および `CHANGELOG.md` / `docs/verification.md` の更新と告知
