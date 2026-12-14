# Contributing to `veil-pace`

## 基本方針と受け付けない変更

- 実装言語は **Rust 2024**（`rust-toolchain.toml` で `1.95.0` 固定、単一 `Cargo.lock`）です。
- 製品・試験・ビルド・CI・運用の全経路で **Python の使用（直接・間接を問わない）を禁止** しています。
- 実宛先への通信、任意コマンド実行、実資格情報の取込み、動的プラグイン、LLM 呼出し、ルールの自動探索は受け付けません。
- 新しいアクションを追加する場合は、既存の合成観測で表現できない理由と、対応する期待値・回帰試験を添えてください。

## 初回セットアップ（開発環境）

`rustup` が `/opt/homebrew/bin` 等より優先されるよう `PATH="$HOME/.cargo/bin:$PATH"` を確認してください。

```sh
cargo fetch --locked
cargo run --locked --offline -p xtask -- tools sync
OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/tmp/osv-cache osv-scanner scan source --offline-vulnerabilities --download-offline-databases --lockfile=Cargo.lock --format=json >/dev/null
cargo run --locked --offline -p xtask -- osv check --db-dir /tmp/osv-cache
cargo run --locked --offline -p xtask -- check
```

## Git フック（`pre-commit`）の導入と復旧

`.githooks/pre-commit` は作業ツリーの `xtask` を自動ビルドせず、作業ツリー外に配置したレビュー済みバイナリを起動します。

1. **既存設定の確認（上書き前に必ず実施）**
   ```sh
   git config --show-origin --get-all core.hooksPath
   ```
   既にグローバル設定（例: `~/.git-hooks`）や別フックがある場合は、むやみに上書きせず運用を確認してください。
2. **レビュー済み `xtask` バイナリのビルドと隔離配置**
   ```sh
   cargo build --release --locked --offline -p xtask
   install -d -m 0755 "${HOME}/.local/share/veil-pace/bin" "${HOME}/.local/share/veil-pace/hooks"
   install -m 0755 target/release/xtask "${HOME}/.local/share/veil-pace/bin/xtask-0.1.0"
   install -m 0755 .githooks/pre-commit "${HOME}/.local/share/veil-pace/hooks/pre-commit"
   ```
3. **ローカルリポジトリのみへの適用（要確認）**
   ```sh
   git config --local core.hooksPath "${HOME}/.local/share/veil-pace/hooks"
   ```
4. **復旧（元の設定へ戻す）**
   ```sh
   git config --local --unset core.hooksPath
   ```
   グローバル設定があった場合は上記解除により元の設定へ戻ります。

## 検査の種類（`U` / `L` / `T` / `xtask`）

- **`U`（単体・契約試験、10 ターゲット）**: OS 特権不要。`pace-core` 6 件（`schema`, `clock`, `catalog`, `rules`, `matching`, `metrics`）と `veil-pace` 4 件（`contracts`, `preflight`, `reject`, `watchdog`）。
- **`L`（隔離 Linux 試験、6 項目）**: `doctor` と `storage`, `boundary`, `reproduce`, `overnight`, `repeated`。実 Linux 名前空間と `bwrap` が必要です（[docs/lab.md](docs/lab.md)）。
- **`T`（隔離試験監督・ワーカー、3 項目）**: `stop`, `guard_loss`, `controls`。製品バイナリと分離された `tools/test-worker` を別配備して実行します。
- **`xtask`（保守・供給網、4 ターゲット）**: `staged`, `osv`, `update`, `ci_policy`。

## 変更単位とレビュー観点

- 変更は `DESIGN.md` §18 の単位に沿い、小さなレビュー可能な単位にします。
- すべての PR で正常系・境界値・拒否（負例）の試験、および形式・期待値への影響確認が必要です。
- OSV 脆弱性の例外手順は [docs/osv.md](docs/osv.md) を参照してください。
