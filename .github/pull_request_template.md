## 目的・変更内容
<!-- 何を解決・変更するかを簡潔に記載してください -->

## 対応する設計節・制約
<!-- 例: DESIGN.md §7.2, IMPLEMENTATION_PROMPT.md §6.3 -->

## 影響範囲（権限・依存・形式・期待値）
- [ ] 権限・隔離境界に変更なし（ある場合は理由と復旧手順を記載）
- [ ] 依存関係・`Cargo.lock`・`deny.toml` に変更なし（ある場合は理由とライセンス・OSV 結果を記載）
- [ ] 証跡形式（v1）・固定期待値に変更なし（ある場合は互換性影響を記載）

## 検証結果
- `cargo fmt --all -- --check`:
- `cargo clippy --locked --offline --workspace --all-targets -- -D warnings`:
- U（`pace-core` 6件 / `veil-pace` 4件 / `xtask` 4件）:
- L / T（隔離 Linux ラボ・該当時のみ）:
- 未検証・保留事項:
