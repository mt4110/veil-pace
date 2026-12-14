# ADR-0001: 初期実装アーキテクチャと境界設計

## 状態

承認済み（v1 実装ベースライン）

## 背景

`veil-pace` は隔離された Linux コンテナ内で合成シナリオの仮想時間再生を行い、検知時刻・余裕時間・誤報を比較する。再現性・隔離境界・監査容易性を保ちつつ、非 Linux 開発機上でも純粋計算・スキーマ・集計・CI 検査を検証できる構成が必要である。

## 決定

1. **クレート境界 (`pace-core` / `pace-worker` / `veil-pace`)**
   - `pace-core` を `#![forbid(unsafe_code)]` の純粋ライブラリとし、I/O・環境変数・実時計・プロセス制御を完全に排除する。
   - `pace-worker` と `veil-pace` はそれぞれ `pace-core` にのみ依存し、相互依存を禁止する。
   - 試験専用対照（`always` / `never`）と同期点・故障注入は `tools/test-worker`（`WIRE_VERSION_TEST = 255`）へ完全分離し、製品クレートは `v = 255` と試験ルール ID を型レベルで拒否する。

2. **ゼロ追加依存の厳格 TOML 字句検査と cBPF seccomp**
   - §6.1 / §13 の厳格 TOML サブセット検査（コメント・エスケープ・ドットキー・浮動小数・重複キー拒否）を `pace-core::schema` 内に純粋 Rust で実装した。
   - ワーカー・監督の seccomp-BPF 許可リストは `aarch64` / `x86_64` 用の最小 cBPF 命令列として明示的に構築・単体検査し、推移依存の増加とビルドスクリプト実行を避けた。

3. **Python 全面禁止の `xtask` 集約**
   - Pre-commit（Git index のみの検査）、OSV 2 回スキャン差分照合、更新評価、CI YAML ポリシー検査をすべて Rust 製 `tools/xtask` に集約した。

## 影響

- macOS 開発環境でも U 10 ターゲットおよび `xtask` 4 ターゲットの完全な検証と `aarch64-unknown-linux-musl` 静的バイナリのクロスビルドが可能となった。
- 実 Linux 名前空間・`bwrap`・`openat2`・`CLOCK_BOOTTIME` の実動検証（L 6 項目・T 3 項目）は隔離 Linux ラボでの実測を必要とする。
