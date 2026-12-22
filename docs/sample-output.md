# サンプル出力 / Sample output

組込みの合成計画を使った `dry-run` の出力です。条件は `overnight`、`ai_burst`、seed 7、認証窓1,000 ms、配送500 ms、反映100 msです。時刻はすべて仮想 ms です。

Built-in `dry-run` example using `overnight`, `ai_burst`, seed 7, a 1,000 ms authentication window, 500 ms delivery and 100 ms response. All values are virtual milliseconds.

| 通知源 / Source | 通知着 / Arrival | 反映 / Effect | 作成までの反映余裕 / Create slack | ジョブ開始までの反映余裕 / Job slack |
|---|---:|---:|---:|---:|
| `touch` | 1,792 | 1,892 | +13 | +213 |
| `count3` | 2,209 | 2,309 | −404 | −204 |
| `gap2` | 1,992 | 2,092 | −187 | +13 |
| `fixed` | 2,992 | 3,092 | −1,187 | −987 |
| `quiet` | 3,209 | 3,309 | −1,404 | −1,204 |

正の余裕は先着です。同着の場合は要求が先になります。各操作の締切を独立に比較しています。

Positive slack means the modeled response is early. The request wins ties. Each deadline is evaluated independently.

[完全なJSON出力 / Full JSON output](dry-run-sample.json) · [使い方 / Dry-run guide](dry-run.md) · [隔離ラボ / Linux lab](lab.md)

リポジトリのルートで再現できます。Run from the repository root.

```sh
cargo run --release --locked -p veil-pace -- dry-run --format json
```
