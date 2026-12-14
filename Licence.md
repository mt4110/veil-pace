# ライセンス概要（Licence.md）

本リポジトリのライセンス正本はリポジトリ直下の [LICENSE](LICENSE)（MIT License、Copyright (c) 2026 Masaki Takemura）であり、`Cargo.toml` の `license = "MIT"` と一致しています。

## MIT License の要点（参考訳）

- 著作権表示および許諾表示を複製・重要な部分に含めることを条件として、複製、改変、結合、公開、頒布、サブライセンス、販売が無償で許可されます。
- 本ソフトウェアは無保証（"AS IS"）で提供され、作者および著作権者は損害について一切の責任を負いません。

## 第三者の権利と依存クレート

- 製品および開発ツールの外部依存クレート一覧は [Cargo.lock](Cargo.lock) に固定されており、各クレートのライセンスは `cargo deny --offline check licenses bans sources`（設定: [deny.toml](deny.toml)）で検査します。
- 実行時に隔離環境で用いる外部起動器（非 setuid 版 `bubblewrap`）および開発・監査用の外部バイナリ（`osv-scanner`）はそれぞれの配布元ライセンスに従います。上流の報告本文や図表、実ログを本配布物へ複製することはありません。
