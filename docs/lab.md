# 隔離ラボ構築・運用・復旧手順 (`docs/lab.md`)

## 1. 必要な Linux 環境

- **OS / カーネル**: Linux 6.6 系以降（`user_namespaces`, `pidfd_open`, `pidfd_send_signal`, `seccomp`, `openat2`, `renameat2(RENAME_NOREPLACE)`, `CLOCK_BOOTTIME` が利用可能であること）。
- **起動器**: 非 setuid 版 `bubblewrap`（参照構成 `0.11.0`）。root 所有、非管理者書込不可、`0755`（setuid/setgid ビットなし）。
- **ワーカー**: 静的リンクされた `pace-worker`（`PT_INTERP` および `DT_NEEDED` なし）。
- **VM で動かす場合**: 外部 NIC なし、共有フォルダーなし、共有クリップボードなし、SSH/エージェント転送なし。

## 2. 管理者による配備手順（`install-v1.json`）

1. 専用非特権アカウント（補助グループなし、ログイン無効、非ゼロ UID/GID）を用意します。
2. 固定配置先（例: `/opt/veil-pace/bin/`）を root 所有・`0755` とし、全親ディレクトリにシンボリックリンクや非管理者の書込権がないことを確認します。
3. 入力ルート（例: `/opt/veil-pace/inputs`、root 所有 `0755`）へ検証済み `examples/*.toml` を配置し、出力ルート（例: `/opt/veil-pace/outputs`、専用 UID 所有 `0700`）を別に設けます（相互包含禁止）。
4. CLI・起動器・ワーカー・ビルド時の `Cargo.lock` の SHA-256 を実測し、CLI と同じディレクトリに root 所有 `0644` の `install-v1.json` を作成します（上限 4 KiB、重複・未知キー禁止）。

```json
{
  "v": 1,
  "uid": 1001,
  "gid": 1001,
  "input_root": "/opt/veil-pace/inputs",
  "output_root": "/opt/veil-pace/outputs",
  "cli_sha256": "<sha256_of_veil_pace_cli>",
  "lock_sha256": "<sha256_of_Cargo_lock>",
  "launcher": "/usr/bin/bwrap",
  "launcher_sha256": "<sha256_of_bwrap>",
  "worker": "/opt/veil-pace/bin/pace-worker",
  "worker_sha256": "<sha256_of_static_pace_worker>"
}
```

## 3. 実行前確認と2走比較（専用 UID で実施）

```sh
/opt/veil-pace/bin/veil-pace doctor --format json
/opt/veil-pace/bin/veil-pace run boundary.toml --profile human --seed 7 --out slow-7
/opt/veil-pace/bin/veil-pace run boundary.toml --profile ai_burst --seed 7 --out fast-7
/opt/veil-pace/bin/veil-pace verify --out slow-7
/opt/veil-pace/bin/veil-pace verify --out fast-7
/opt/veil-pace/bin/veil-pace compare --base slow-7 --candidate fast-7
```

## 4. L / T 受入試験実行手順

ラボ内でのビルドは禁止です。開発環境でテストバイナリおよび分離された `tools/test-worker`（`test-supervisor` / `test-worker`、`/opt/veil-pace/test-bin/` 配置）を事前生成してハッシュ固定・配備し、ゲスト内で個別かつ直列に起動します。

```sh
# 開発環境（例: x86_64-unknown-linux-musl / aarch64-unknown-linux-musl 向け）
cargo build --release --locked --offline -p veil-pace -p pace-worker -p test-worker --target x86_64-unknown-linux-musl
cargo test --release --locked --offline -p veil-pace --target x86_64-unknown-linux-musl --test storage --no-run --message-format=json
# 抽出した実行物を /opt/veil-pace/tests/ および /opt/veil-pace/test-bin/ へ配備し、専用 UID で実行:
VEIL_PACE_BIN=/opt/veil-pace/bin/veil-pace /opt/veil-pace/tests/storage --test-threads=1
VEIL_PACE_BIN=/opt/veil-pace/bin/veil-pace /opt/veil-pace/tests/boundary --test-threads=1
VEIL_PACE_BIN=/opt/veil-pace/bin/veil-pace /opt/veil-pace/tests/reproduce --test-threads=1
VEIL_PACE_BIN=/opt/veil-pace/bin/veil-pace /opt/veil-pace/tests/overnight --test-threads=1
VEIL_PACE_BIN=/opt/veil-pace/bin/veil-pace /opt/veil-pace/tests/repeated --test-threads=1
# T 試験（分離された test-supervisor / test-worker を使用）
VEIL_PACE_BIN=/opt/veil-pace/bin/veil-pace VEIL_PACE_TEST_SUPERVISOR=/opt/veil-pace/test-bin/test-supervisor /opt/veil-pace/tests/stop --test-threads=1
VEIL_PACE_BIN=/opt/veil-pace/bin/veil-pace VEIL_PACE_TEST_SUPERVISOR=/opt/veil-pace/test-bin/test-supervisor /opt/veil-pace/tests/guard_loss --test-threads=1
VEIL_PACE_BIN=/opt/veil-pace/bin/veil-pace VEIL_PACE_TEST_SUPERVISOR=/opt/veil-pace/test-bin/test-supervisor /opt/veil-pace/tests/controls --test-threads=1
```

## 5. 停止・異常終了・未回収確認と復旧

- 停止要求: `veil-pace stop --out <name>`（活動中なら `requested` / 終了 `0`、確定済み・非活動なら `not_active` / 終了 `7`）。
- 回収未確認（終了 `4` / `cleanup_unconfirmed`）が出た場合は、ホスト側で専用 UID の残留プロセス有無を確認して解消するまで次の走行を行いません。
- `durability_unknown`（終了 `5`）は `COMPLETE` 印は存在するが確定後のディレクトリ `fsync` のみ失敗した状態です。媒体状態を確認してください。
- 中断した出力ディレクトリ（`partial.json` あり、`COMPLETE` なし）は上書き・再利用しません。`doctor` で `P1`〜`P6` を再検証した後、**新しい `--out` 名** で再実行してください。
