# veil-pace

**同じ出来事を、違う間隔で。検知の知らせは、次の段階に間に合うか。**

> これは攻撃ツールではない。自分で用意した閉じたラボの中で、検知の仕組みがどのペースの侵入に気づけるかを測る道具である。

**設計案 v1** · [安全境界](#safety) · [2つのシナリオ](#scenarios) · [結果の読み方](#report) · [最初の比較](#cli) · [受入試験](#tests)

実装時は [実装依頼の作業範囲](IMPLEMENTATION_PROMPT.md#scope) を先に確認する。本書は製品と受入の契約を定める。文書を開いただけでは実装・外部操作の許可は発生しない。v1 は初回配布前の草案で、改訂前の試作結果は現在の必須項目を満たさなければ検証不能とする。

## 1. 目的・非目的・想定読者

たとえば、偽のファイルへの接触から通知までに 500 ms かかるとする。次の段階が 6 秒後なら、通知を受けてから 5.5 秒ある。次の段階が 200 ms 後なら、通知が来た時点で既に 300 ms 過ぎている。検知までの時間は同じでも、初動の余裕は違う。

| 手計算例 | 接触 | 次の段階 | 通知 | 残り時間 | 次の段階での短時間ルール |
|---|---:|---:|---:|---:|---|
| `human` | 0 ms | 6,000 ms | 500 ms | **+5,500 ms** | 不発 |
| `ai_burst` | 0 ms | 200 ms | 500 ms | **−300 ms** | 発報 |

これは §6 の短い例を §7・§9 の既定値、seed 7 で計算した**設計上の期待値**。実測ではない。後者では検知できた段階が増える一方、最初の通知が次の段階に遅れる。両方を一緒に読むのがこのツールの使い方である。

### 誰が何を持ち帰るか

- 検知ルールを書く人は、同じ証拠が片方でしか発報しなかった理由を、該当した窓とイベント番号から調べる。
- 防御を設計する人は、内容で反応するルールと頻度で反応するルールを分け、見逃し・通知の遅れ・背景への誤報を一緒に見る。
- 再検証する人は、ネットワークも外部アカウントも使わず、入力・版・seed から正解ログを再生成し、記事の表を追試する。

最初の完成条件は、1台のラップトップ上の隔離 Linux で、短い例の2走を独立に実行し、上表の差を証拠まで辿れること。初版の全範囲は S1〜S8 と長時間例まで。§18 で実装単位を分ける。

### 非目的

実システムの検査、侵入の実行、攻撃者の識別、実資格情報の取扱い、実ネットワークの探索、検知回避の最適化、自動封じ込め、製品ランキングを扱わない。LLM、外部ツール呼出しを含む自由記述、動的プラグインを再生経路に入れない。将来、集計済みの公開用レポートを別のツールで解説しても、その出力を実行入力へ戻す経路は設けない。

## 2. 用語と計測の射程

| 用語 | v1 の意味 |
|---|---|
| 走行（run） | シナリオ × プロファイル × seed × 固定設定の1回。空の状態から始める |
| ステージ | S1〜S8 のうちシナリオに現れた連続区間。意味の区分であり、ルールには見せない |
| アクション／試行 | 宣言上の操作／スタブが実際に処理した最小単位。1操作から複数試行が生じる |
| 前景／背景 | 検知を評価したい試行列／良性の対照列。いずれも合成 |
| 正解ログ（truth） | 実行済みの試行を記録した採点用の列。事前の予定表とは別に作る |
| 観測／アラート | スタブがセンサーに渡す事実／ルールが証拠を付けて発報した記録 |
| TTD | ステージの最初の前景試行から、最初の該当アラートが届くまでの仮想時間 |
| 余裕時間（lead） | 次の実行ステージの開始時刻から、そのアラートの到着時刻を引いた符号付き時間 |
| ペア | 同じ seed・同じ内容を異なるペースで完走し、§10 の同一性検査を通った2走 |

**主張できる範囲**は、指定したラボ、シナリオ、センサー設定、背景、ペース、観測期限における検知の有無、TTD と余裕時間の分布。ペース比較では、再試行を含めた**アクションの中身・順序・結果が同じ**ことを実行後にも要求する。

**主張できない範囲**は、実環境の検知率、実際の人間や AI の行動分布、報告された事件の再現、実 OS や回線の遅延、製品の優劣、封じ込めの成功、他の環境への一般化。複数の時間パラメータが一緒に変わるので、プロファイル差だけから単一の要因を特定しない。

### 報告から何を借りるか

| 資料 | 報告で区別すべきこと | 設計に採用するもの |
|---|---|---|
| [R1](#r1) | 約54時間は作業領域の開始から対象停止までの経過。先行する人の関与があり、無休・完全自律を意味しない。停止後にも約5分間隔で7時間、計85回の確認が記載される | 定期観測と休止の有無を分離。集計だけのイベントと少量の行取得も分ける |
| [R2](#r2) | 短時間の集中、素早い修正・再送、数秒内の名前作成は観測例 | 固定の失敗・再試行と連続作成の時刻差を測る |
| [R3](#r3) | 並行、変種の再試行、次段階への移行、デコイの評価は報告された条件に依存 | 同時刻の観測、段階間隔、時間窓に依存しない接触ルールを並べる |
| [R4](#r4) | 長い試行や誤った入力を含む事例を整理した二次資料。別々の事例である | 継続時間と結果を別に扱い、失敗も正解ログに残す |

報告の数値を組み合わせて一つの事件や確率分布を作らない。以下の上限・遅延・機材は設計値、ペースの具体値は特記しない限り**推測値（出典なし）**。所要時間は開発計画上の目安である。

<a id="safety"></a>

## 3. 安全設計

### 3.1 実行できるものを狭くする

1. ラボ内のサービスはメモリ上の有限状態機械。宛先は列挙型で、名前解決、パケット生成、ポート、ソケットを持たない。論理サブネットは §8 の対象集合そのもの。列挙も認証も、固定された合成レコードの状態遷移しか起こさない。
2. 再生は毎回新しい **rootless コンテナ**でのみ許す。Linux の名前空間を [bubblewrap](https://manpages.debian.org/trixie/bubblewrap/bwrap.1.en.html) で作り、[ネットワーク名前空間](https://man7.org/linux/man-pages/man7/network_namespaces.7.html) と、ワーカー自身の [seccomp 許可リスト](https://docs.kernel.org/userspace-api/seccomp_filter.html) を重ねる。ホストにルートがあってもラボには引き継がない。外部への到達試験は送らない。
3. 監督 CLI だけが入力と結果を扱う。専用の非特権アカウント、補助グループなし、ログイン用秘密なし、空の環境、ローカル専用の作業領域を使う。管理者は導入時に専用 UID・GID、CLI・起動器・ワーカー・ビルドに使った Cargo.lock の SHA-256、作業領域を所有者のみが変更できるインストール記録に固定する。作業者はこの記録を書き換えられない。実行時の昇格、コンテナ管理ソケット、外部通知を要しない。
4. 生のシナリオ、設定、任意パス、ホストのホーム、機密ファイル、デバイス、共有ボリュームをワーカーへ渡さない。実行可能なバイト列は検証済み単一の静的ワーカーだけ。スタブもセンサーも同じビルドに含める。

**信頼する部分**は管理者が固定した配布物、監督、ワーカー、起動器、OS カーネル、必要時の仮想化基盤。悪意ある管理者や改変済みカーネルへの耐性は対象外。一般ユーザーが持ち込む宣言・設定・過去の結果はいずれも信用しない。

### 3.2 起動契約

監督は固定の引数配列で起動器を直接起動する。文字列のコマンド化や PATH 探索を禁止する。v1 の参照構成は非 setuid 版 bubblewrap 0.11.0 の[起動仕様](https://github.com/containers/bubblewrap/blob/v0.11.0/bwrap.xml)と[実装](https://github.com/containers/bubblewrap/blob/v0.11.0/bubblewrap.c)を基準にする。更新時は再検証して固定値を更新する。

- 明示的に `--unshare-user --unshare-pid --unshare-net --unshare-ipc --unshare-uts`、`--disable-userns --cap-drop ALL --new-session --die-with-parent --as-pid-1 --clearenv` を要求する。任意成功を許すオプションは使わない。マウント名前空間も独立させる。
- 空の一時ルートへ、先頭位置を保った検証済み FD の内容を `--perms 0555 --file <fd> /worker` で1本だけ複製し、`--remount-ro /`、`--chdir /`、絶対パス `/worker` で起動。起動器が設定する `PWD=/` のみ許す。ホストのファイルシステム、proc、sys、デバイスを内部へマウントしない。標準入出力と診断は監督との匿名パイプだけ。起動器用 `--json-status-fd` は別パイプで、ワーカーに残さない。最初の通知の数値は候補 PID に限る。
- ワーカーは単一スレッド。初期化後、入力を読む前に `no_new_privs` を設定し、ABI を検査する seccomp を適用。許すのは制御入力 FD の read、結果・固定診断 FD の write、時刻取得、待機、終了、シグナル復帰、ヒープ用の匿名・非実行メモリ操作のみ。対象 ABI ごとに syscall と引数を列挙する。ソケット作成プローブだけは識別できる拒否 errno、他の未許可呼出しはプロセス終了。ファイルを開く、実行、子生成、名前空間変更、別の I/O 機構、権限操作を許さない。起動前に必要な初期化を済ませる。
- 監督も起動器生成後、入力を送る前に通信・追加実行を禁止するフィルターをかける。既存の通信 FD を引き継がず、確認・停止・ローカル保存に必要な操作だけを許す。OS のプロキシ、DNS 設定、通知先を取り込まない。監督からワーカーへの実行許可は短い区間ごとに更新する。

単一スレッドの監督は子プロセスを [subreaper](https://man7.org/linux/man-pages/man2/PR_SET_CHILD_SUBREAPER.2const.html) として起動し、その子が bubblewrap を直接起動する。監督が起動器の pidfd を確保するまで subreaper は起動器を回収しない。監督は[起動器の子 PID 通知](https://github.com/containers/bubblewrap/blob/v0.11.0/bubblewrap.c#L2930-L2992)を受け、ワーカー候補を別の pidfd で保持する。ready 後に P3 を行い、検査の前後で両 pidfd が生存し、候補が起動器を親に持ち、所定のパイプと名前空間に属することを照合する。監督と subreaper の間の制御パイプはワーカーに継承しない。監督の強制終了で書込側が閉じると、subreaper が起動器を停止し、設定途中で孤立した子も引き取って回収する。

### 3.3 Preflight と継続検査

`検査不能`、欠けたフィールド、タイムアウトも失敗。同じ検査器を `doctor` と毎回の `run` で使う。`doctor` の成功を再利用しない。起動器生成開始から run の初回 grant 送信完了、または doctor の prepared 検証完了まで実時間 5 秒以内。検査中はイベントを1件も発行させない。

| ID | 開始前に成立させる条件 | 実行中の再検査 |
|---|---|---|
| P1 | 実効・実 UID と GID が固定値で非ゼロ、グループと権限、管理記録と配備物の所有者・書込権、§13 の実行物3本のハッシュ一致。余分な継承 FD なし | 権限、プロセス同一性 |
| P2 | §6・§13 の入力・最大展開・計算量・期限を確認済み。新規出力先、空き容量、保存機能、STOP 不在。原因別の終了値は §12 | 容量、書込、停止要求 |
| P3 | §3.2 で起動器と候補それぞれの [pidfd](https://man7.org/linux/man-pages/man2/pidfd_open.2.html) を保持し、ワーカーが内部 PID 1。親と異なる net・mnt・user・pid・ipc・uts 名前空間。許可したルートと FD のみ | 同じ pidfd と名前空間、マウント、FD |
| P4 | 内部のリンクは loopback だけ。IPv4・IPv6 とも転送可能な非ローカル経路、既定経路、ブリッジ、仮想 NIC、外部 DNS 設定なし。ホストモードは拒否 | 下記 procfs で見えるリンク・経路、名前空間と変更権限の不変性 |
| P5 | ワーカーの実効・許可・継承・ambient capability は空、`NoNewPrivs=1`、`Seccomp=2`、フィルター適用成功。内部で IPv4・IPv6・ローカル・パケット用 socket 作成がすべて規定の拒否値。成功・別エラーなら拒否 | 状態と同じ負のプローブ |
| P6 | 組込み生成器の版、全合成レコード、件数、ダイジェスト、センサー集合、プロトコル版が一致 | フレームの連番・型・予算、最終再照合 |

P3〜P5 は監督から対象 PID の procfs の `ns`、`status`、`mountinfo`、`fd`、`net/dev`、`net/route`、`net/ipv6_route` を照合する。初回だけはさらにワーカーが封鎖前に読取専用のローカル照会で両族の全経路表とリンクを列挙する。照会 FD を閉じてから封鎖し、この判定を ready で報告する。途中で切れた列挙や不明な種別を許可しない。

- P4 で許すのは lo に閉じたループバック宛ての local・接続経路、[カーネルが作る](https://github.com/torvalds/linux/blob/v6.6/net/ipv4/fib_frontend.c#L1065-L1087) lo 上の IPv4 ループバック範囲内の broadcast、カーネルの到達不能を表す拒否エントリだけ。転送可能な既定経路、ゲートウェイや別の出力先は不可。
- 継続中は経路の変更能力と照会 FD を与えず、上記の procfs 観測範囲と P3・P5 を再確認する。[IPv4 の net/route](https://github.com/torvalds/linux/blob/v6.6/net/ipv4/fib_trie.c#L2732-L2745) は main 表に限られる。全表の再列挙をしたとは報告しない。参照構成では両族必須。PID の終了・再利用、読取不能、検査前後での所属変化は失敗。

P5 の状態ビット単独では規則の中身を証明できない。固定バイナリ、適用結果、負のプローブ、経路検査を併用する。P5 では各族での作成がフィルター指定の `EPERM` になることを求める。ソケット作成段階で止め、接続・送信・名前解決を行わない。監督側の拒否も同様に検査する。P4 の初期照会はローカルカーネルの [rtnetlink](https://man7.org/linux/man-pages/man7/rtnetlink.7.html) に限り、P5 より前に終える。

### 3.4 合成データの出所

スタブ初期値は `fixture-v1` の有限集合。各レコードは `{tag:"vp-synthetic-v1",target,kind,slot,value}` とし、target と kind は §8 の対象と観測種別、および §10 の背景 desk / connect、slot は表の範囲、value はその組に許した小整数。秘密に見える文字列を生成しない。監督とワーカーが同じ版から独立に全件を生成し、版ごとの既知の件数・ハッシュと照合する。タグだけでは受理しない。外部ファイルからのレコード取込み、差し替え、ホスト環境の参照を設けない。変化する状態は初期値からの遷移として検査する。

### 3.5 実行中の監視と停止

安全の時計は実時間の [CLOCK_BOOTTIME](https://man7.org/linux/man-pages/man2/clock_gettime.2.html)。仮想時刻から独立し、サスペンド中も期限が進む。

| 条件 | 挙動 |
|---|---|
| 正常 | 起動・検査・保存中も最長 50 ms ごとに停止確認。初回許可から最終検査までは前回の検査合格から 250 ms 以内に次の継続検査を開始し、開始から 250 ms 以内に P1〜P6 と checked の照合まで完了。done 受領時も即座に最終検査 |
| ワーカー | 許可はデータフレーム最大64件か実時間 100 ms の早い方まで。進行条件は `now < until`。制御 EOF で進行禁止。初回許可から close までは双方とも正常な相手フレームを最後に受けてから 1 秒で中断。より短い期限を優先 |
| 異常 | 不一致・検査超過・監督停止・媒体障害で以後の許可と確定を禁止。run の受付から確定までの実時間上限は 60 秒。停止・回収は期限後も実施。原因別の終了値は §12 |
| 手動 | `veil-pace stop --out <dir>`、監督への SIGINT / SIGTERM、出力ディレクトリ直下の `STOP` の存在を同一の停止要求へ変換。ファイル内容を読まない。リンクや検査エラーも停止側に倒す |
| 終了 | 正常時は起動器がワーカーを回収し、監督はワーカーの終了と subreaper の終了を確認する。安全違反または手動停止時は制御パイプを閉じ、subreaper が起動器と引き取った子を停止・回収する。手動停止の猶予は最大 500 ms。全体の終了を確認できなければ `cleanup_unconfirmed` |

監督は yield または done の受領後にだけ check を送る。検査開始期限までに yield が返る余裕を見込み、次の許可を短くするか前倒しで検査する。許可の自然満了時は進行を止めて yield を返す。検査開始期限に間に合わなければ許可を延長せず失敗。前回の検査合格は初回のみ prepared の照合完了、以後は checked と監督側検査の両方の完了とする。検査開始時刻は check の送信開始。キュー待ちも期限に含む。close 送信後、または強制停止開始後は 1 秒以内に終了を確認し、未確認なら終了4。回収後も確定まで停止要求と出力先の検査を続ける。正常完了には両プロセスの正常終了が必要。起動中の中断でも、子が生成されなかったこと、または生成した全対象の終了を示せる必要がある。

停止時は受領・検証済みのプレフィックス、件数、固定の理由コードを可能な範囲で残す。ログ退避のために停止を遅らせない。監督の強制終了は親死亡連動と制御 EOF で処理する。書込不能・電源断では完了印のないディレクトリが残り得る。再開、上書き、自動削除は行わない。検査周期は即時検出の保証ではない。隔離と syscall 制限は監視間隔中も維持する。

## 4. アーキテクチャ

```text
+------------------------------+       +---------------------------------+
| veil-pace  /  supervisor     |       | worker  /  isolated, no egress  |
+------------------------------+       +---------------------------------+
| Preflight + watchdog         | <---> | Grant / check / stop            |
| Validate inputs + plan       | ----> | Virtual clock -> fixed stubs    |
|                              |       |                       |         |
| Check events + append        | <---- | Truth <---------------+         |
|                              |       |                       v         |
| Check alerts + append        | <---- | Timers <- Rules <- Observations |
| Verify -> score -> compare   |       |                                 |
+------------------------------+       +---------------------------------+
             |
             v
      Markdown + JSON
```

**境界を越えるのは型付きのデータだけ。** 監督は入力から期待列を計算し、ワーカーは同じ宣言からスタブを実際に一つずつ遷移させる。センサーには観測だけが見える。監督が結果と期待列を突き合わせ、正解ログからセンサーを呼び直して欠損を補うことはしない。

### 制御プロトコル `wire-v1`

各方向に1本の匿名パイプ。UTF-8、1行1 JSON、LF 込み最大 8 KiB、深さ8以下。各フレームは `{v:1,seq:u32,kind,body}`。方向ごとに seq は 1 から連続。重複キー、未知の型・フィールド、違う順番、途中 EOF、過大行を拒否する。診断パイプは固定コードだけを解釈し、起動器の生出力は記録・再表示しない。

| 段階 | 監督 → ワーカー | ワーカー → 監督 | 状態遷移 |
|---|---|---|---|
| 起動 | 入力なし | `ready` で生成器ハッシュ、経路判定、負のプローブ結果 | 封筒の v と P1〜P5 の合格まで待機 |
| 準備 | `prepare` で正規化済みシナリオ・設定・profile・seed | `prepared` で件数、ハッシュ、選択条件、有効ルールを返す | P6 合格まで待機。doctor はここから `close` へ進む |
| 再生 | `grant` で通番・絶対期限・予算、`check` で再検査 | `event`、`alert`、`yield`、`checked` | 同時に有効な許可は1つ。許可期間を検査期限までに区切る |
| 排出 | 同じ許可を使用 | `done` に最終時刻・件数・ログハッシュ・受領記録 | タイマーと入力を消化。監督の最終検査後に `close`、正常終了を待つ |

body の型は次のとおり。probes は4種類の拒否結果を §3 の表順に並べたもの。各ハッシュは §14 の表記を使う。 以後の until は `until_boottime_ms` を指す。§14.2 の順序・表記で1行に符号化する。

```text
ready    {fixture_sha256, routes_local_only:true, probes:["EPERM","EPERM","EPERM","EPERM"]}
prepare  {scenario,lab,sensors,profile,seed:u32}
prepared {fg:u32,bg:u32,plan_sha256,fixture_sha256,input_sha256,profile,seed:u32,enabled:[RuleId]}
grant    {id:u32,until_boottime_ms:u64,budget:u8}
event    TruthV1
alert    AlertV1
yield    {id:u32,used:u8}
check    {id:u32}
checked  {id:u32,probes:["EPERM","EPERM","EPERM","EPERM"]}
done     {id:u32,used:u8,end_ms:u64,events:u32,alerts:u32,truth_sha256,alerts_sha256,audit:AuditV1}
AuditV1  {order_sha256,deliveries:[Delivery],collection:{count:u8?,sample_ids:[u8],receipt:u8?}}
Delivery {rule:RuleId,received:u32,observations_sha256,finished:true}
close    {}
```

prepare は §6・§13 の正規化値を使う。生の TOML やパスを送らない。監督は prepared の全項目を自分の計算と照合し、enabled は有効なルールを §9 の表順に各1回並べる。doctor は内蔵の boundary・既定設定・human・seed 7 を用い、prepared を検証して close、run は初回 grant に進む。close を受けた側は追加フレームを出さず正常終了する。

- grant と check の id は送信した封筒の seq。制御時刻は共通の BOOTTIME。budget は1〜64。1許可内の event と alert の合計を used とし、制御フレームを含めない。until は送信開始時から最大 100 ms の絶対期限。各許可には同じ id の yield または done を1回だけ返す。used は実受信数と一致し、予算以下。done の events と alerts は走行全体の件数、end_ms は H + D。
- 送信順の先頭から1フレームずつ許可を消費する。同着の途中でも予算切れなら続きから再開する。許可なしで試行やタイマーを進めない。期限切れでは新規データの出力を止め、未着手分を保持して yield を返す。送信開始済みの行だけは境界まで書き切り、行途中の EOF や期限内に応答を完了できない異常は拒否する。
- check は許可の合間と done 後に送る。checked の id と4値を照合してから次の許可または close へ進む。done 後は待機し、追加 grant、データ、二重 done を拒否する。停止・異常時はどの状態からも §3.5 へ移る。

終了要求を全状態で優先する。全パイプを非ブロッキングとし、期限付き poll で読み書きする。保存側の滞留で監視を待たせず、キュー上限 256 フレームで中断する。実時間の目標は OS の実行停止や復帰しない媒体障害を含まない。

### 保存と公開の境界

```text
<out>/
  manifest.json    正規化入力・各版・ハッシュ・件数・状態
  truth.jsonl      時刻付き実績。前景と背景を含む
  alerts.jsonl     証拠 ID 付き発報
  report.json      採点結果。機械向けの正本
  report.md        同じ値から生成した日本語の表
  COMPLETE         最後に作る完了印。manifest.json の SHA-256 と LF
```

- 出力は専用ルート下の新しいディレクトリのみ。所有者限定でディレクトリ 0700、ファイル 0600。既存名、リンク、別マウントへの横断を拒否する。固定ディレクトリ FD を起点に [openat2](https://man7.org/linux/man-pages/man2/openat2.2.html) の BENEATH、NO_SYMLINKS、NO_XDEV と排他作成を使う。走行用ディレクトリ作成直後に親 `output_root` の FD も [fsync](https://man7.org/linux/man-pages/man2/fsync.2.html) する。失敗なら終了5、完了印なし。P2 の機能試験は同じ媒体の新しい検査領域だけを使う。
- 保存順はログ → レポート → manifest → 完了印。各ファイルと、同じディレクトリに置く `COMPLETE.pending` に内容を書き切り、それぞれを同期する。ディレクトリを同期し、§12 の確定ロック下で [RENAME_NOREPLACE](https://manpages.debian.org/trixie/manpages-dev/rename.2.en.html) により一時名を `COMPLETE` に移せた時点で確定する。未対応の媒体は P2 で拒否。確定前の中断では、書けるときだけ `partial.json` に状態・理由・検証済み件数を記録する。`partial.json` は `{v:1,state:"partial",reason,events:u32,alerts:u32}`。件数は連続して検証・保存できた行だけを数える。途中の断片を採点しない。
- 確定直後にも[ディレクトリを同期](https://man7.org/linux/man-pages/man2/fsync.2.html)する。この同期だけが失敗した場合は確定を巻き戻さず、終了5の `durability_unknown` とする。現在読める結果の整合性と、再起動後も残ることは別である。
- `verify` は型、サイズ、ハッシュ、版、計画と実績、証拠、集計の再計算、Markdown 再生成まで検査。整合性検査であり、作成者の認証や悪意ある全ファイル置換の検出は保証しない。完了印の形式と manifest のハッシュを最初に照合する。専用ルートから同じ経路制限で開いたリンク数1の通常ファイルだけを使い、特殊ファイルで待たない。`COMPLETE.pending` や `partial.json` と完了印の併存を拒否する。確定後の STOP は採点に使わない。各走とも固定 FD から合計 8 MiB 以内で読み込む。読込中の同一性・サイズ・更新の変化を検知したら拒否する。compare も同一の検証済みデータから計算し、パスを再オープンして採点しない。

## 5. ラボ環境の構成

**コンテナ中心**とする。測る対象は観測の間隔とルールの判定であり、多数の実サービスや実パケットを必要としない。1走1コンテナなら、時刻の同期元と検査する境界が一つで済む。共有カーネルのリスクがあるため、共有ホストへの多人数同居は対象外とする。

| | 最小構成 | 標準構成 |
|---|---|---|
| 想定 | ラップトップ上の専用 Linux。別 OS は使い捨て Linux VM 内で実行 | 専用の Linux サーバー1台 |
| 初期の割当目安 | 2 vCPU、2 GiB RAM、作業領域 256 MiB | 4 vCPU、4 GiB RAM、作業領域 2 GiB |
| 反復 | 短い例を2走、比較 | 同じ隔離を毎回作り直し、複数 seed を直列で反復 |
| ホストとの境界 | VM 利用時は NIC、共有フォルダー、共有クリップボードなし。必要物は事前収録 | 専用 UID とローカル領域を分離。管理側の通信をラボに持ち込まない |

参照ターゲットは Linux 6.6 系以降のセキュリティ修正済みビルド、little endian の x86_64 / aarch64。両方で必要機能を実査し、合格した組だけを対応表に載せる。user namespace、pidfd、seccomp filter、procfs の読取、IPv6 の経路検査、非特権の起動器が必要。各試験の前にツールチェーン、依存キャッシュ、固定した実行物を準備する。稼働中の取得・ビルド・更新はしない。

1走の上限はワーカーのアドレス空間 256 MiB、CPU 30 秒、コアダンプ禁止、結果合計 8 MiB。開始時に 16 MiB 以上の空きを要求する。標準構成でも同時走行は1件。専用ルートの排他ロックで競合を拒否し、停止コマンドは走行ロック待ちにしない。v1 の CLI は Linux 専用。ほかの OS では出力済みの Markdown と JSON を閲覧できる。ホスト上での代替再生は用意しない。

<a id="scenarios"></a>

## 6. シナリオ形式

[TOML 1.0](https://toml.io/en/v1.0.0) の小さな部分集合を使う。順序を持つ文字列配列だけで1本を書ける。YAML のタグやアンカー、独自の式展開を解釈する層は要らない。設定と同じパーサーを使う。

### 6.1 入力契約

```text
ScenarioV1 {
  schema_version: u16 = 1  (必須・値固定)
  actions: [Action]        (必須・1..12 件、重複なし)
}
Action = §8 の action 列の文字列。大小文字を区別する。
```

入力ごとに UTF-8、BOM なし、最大 16 KiB、1行 512 バイト、深さ4以下。シナリオには表・入れ子・自由記述を許さない。シナリオ、ラボ設定、センサー設定の3種類に限り、キーは裸の単一 ASCII 識別子（ドット付きキーは禁止）、整数は符号なし十進数字だけ、文字列はエスケープのない1行の二重引用符と定義済み列挙値のみ。コメント、日時、浮動小数、インライン表、変数展開、include、重複・未知キーを拒否する。字句上限の確認 → TOML 解析 → 全階層を閉じた型へ変換 → 意味検査の順。上限は改行を含むファイル全体、行長は LF または CRLF を除くバイト数。位置は先頭を1とする行・バイト列番号。拒否時は位置と固定コードだけを返す。Cargo・監査用 TOML にはこの制約を適用しない。

§8 の表の**表順を保つ空でない部分列**を許す。表の全行を選んでもよい。省略したステージを補わない。`sample_rows` には先行する `count_rows`、`deliver` には `sample_rows` が必要。それ以外の前提はスタブに初期配置済み。ペース、繰返し数、時刻、実行コマンド、アドレス、パス、資格情報、ペイロードの入力欄はない。禁止語検索だけに依存しない。

### 6.2 最初の比較 · `examples/boundary.toml`

```toml
schema_version = 1
actions = ["decoy_read", "auth_sample"]
```

4試行、2ステージ。前半は接触だけで反応し、後半は同じ3件が時間窓に収まったときだけ反応する。§1 の表を手で追うための最小例である。

### 6.3 夜をまたぐ観測 · `examples/overnight.toml`

```toml
schema_version = 1
actions = [
  "survey",
  "entry",
  "config_read",
  "decoy_read",
  "auth_sample",
  "enroll",
  "marker",
  "pulse",
  "linked_read",
  "count_rows",
  "sample_rows",
  "deliver",
]
```

全8ステージ。§13 の `horizon_ms` を 86400000 にした `examples/day.toml` を全ペースに共通して使う。失敗後の再試行、同時刻の複数観測、集計と行取得の区別を点検する。seed 7 で定期観測が深夜0時をまたぐのは ai_sustained。human は翌朝に定期観測を始め、ai_burst は当日中に終える。

## 7. ペースプロファイル

### 7.1 組込み表 `pace-v1`

表の全数値・真偽値は実験用の**推測値（出典なし）**。人間の標準行動や AI の平均ではない。定期観測の 300,000 ms も [R1](#r1) の「約5分」を固定間隔へ丸めた**推測値（出典なし）**。プロファイルは入力ファイルで上書きできない。

| パラメータ | 型・意味 | human | ai_burst | ai_sustained |
|---|---|---:|---:|---:|
| `gap_ms` | u32、通常の組間隔 | 3000 | 200 | 900 |
| `jitter_ms` | u32、通常間隔の揺れ幅 ± | 200 | 20 | 100 |
| `stage_ms` | u32、次のステージへ進む間隔 | 6000 | 200 | 900 |
| `parallel` | u8、同時刻に置ける独立試行数 | 1 | 2 | 2 |
| `burst_groups` | u8、休止までの連続組数 | 4 | 8 | 4 |
| `pause_ms` | u32、上記まとまりの後に加える時間 | 5000 | 1000 | 2000 |
| `retry_limit` | u8、再試行の上限。初回を含まない | 1 | 1 | 1 |
| `retry_ms` | u32、再試行までの間隔 | 4000 | 250 | 700 |
| `pulse_ms` | u32、定期観測の2回目以降の間隔 | 300000 | 25000 | 300000 |
| `night_active` | bool、夜間にも進む | false | true | true |

1組とは同じ仮想時刻を与える試行の集合。並列性は観測の同時到着として表す。実スレッド数や負荷を測る値ではない。再試行の判断はプロファイル側で行う。全既定版で上限が同じなのは、失敗後の試行数も揃えるためである。

### 7.2 時刻の一意な決め方

1. §8 の順で展開し、`retryable` の直後に限り上限内で同じ slot の次の attempt を置く。後続を追い越さない。全前景に出現順の `p=1,2,…` を付ける。
2. 表で「可」のアクション内だけ、連続した独立 slot を先頭から最大 `parallel` 件ずつ貪欲にまとめる。操作・ステージの境界、再試行をまたがない。他は各1件で1組。
3. 最初の組を 0 ms とする。次の組の基準間隔は下表の上から最初に合う1行。各組の時刻は直前の組の時刻に間隔を加えた値。同時刻内は p 順に確定する。

| 条件 | 間隔 |
|---|---|
| ステージが変わる | `stage_ms` |
| 同じ slot の再試行 | `retry_ms` |
| 2件目以降の pulse | `pulse_ms` |
| その他 | `gap_ms + jitter(p) + pause`。p は新しい組の先頭番号 |

4. `pause` は同ステージで直前までに確定した組数が `burst_groups` の正の倍数なら `pause_ms`、他は 0。特別な間隔の行には加算しない。組数には再試行と pulse も含め、ステージ変更でリセットする。
5. 起点を架空の1日目 21:59:00 とし、日長は 86400000 ms。夜間は毎日 [22:00, 翌06:00)。`night_active=false` で候補が夜間なら、次の 06:00 まで繰り下げ、そこを後続の基準とする。最初の夜間区間は経過 [60000, 28860000) ms。背景・発報は休止させない。
6. 符号付きの中間計算と検査付き加算を使う。最終前景が観測期間に収まらなければ開始前に拒否する。途中切捨てや時間の自動伸長はしない。

```text
x = SHA-256(ASCII("vp1/gap/" + decimal(seed) + "/" + decimal(p)))[0..4] を big endian u32 として読む
jitter(p) = (x mod (2 * jitter_ms + 1)) - jitter_ms
```

これは再現用の離散的な揺れで、乱数の一様性を主張しない。§6.2、seed 7 の検算では p=3,4 の先頭4バイトが順に `856ac2c9`、`ed7bfade`。human は −152、−31 ms、ai_burst は p=4 だけ +16 ms を使う。

| p | 試行 | human (ms) | ai_burst (ms) |
|---:|---|---:|---:|
| 1 | decoy_read 1 | 0 | 0 |
| 2 | auth_sample 1 | 6000 | 200 |
| 3 | auth_sample 2 | 8848 | 200 |
| 4 | auth_sample 3 | 11817 | 416 |

## 8. アクションカタログ

以下が `catalog-v1` の全体。対象はメモリ内の識別子。slot は各操作内で 1 から連番、attempt は各 slot の初回が 1。記載がなければ1 slot、結果 `ok`、再試行なし。1試行は必ず1観測を生む。「可」は §7 の同時刻配置だけを許す。

| 順 | action | 対象／観測 kind | スタブの遷移・結果 | 並列 | ATT&CK 参照 |
|---|---|---|---|---|---|
| S1 | `survey` | catalog / connect | 許可済みサービス表の3枠を参照。通信しない | 可 | [T1595](https://attack.mitre.org/techniques/T1595/) |
| S2 | `entry` | render / request | 公開扱いの固定受付。初回 `retryable`、同じ枠の次回 `ok`。入力本文なし | 不可 | [T1190](https://attack.mitre.org/techniques/T1190/) |
| S3 | `config_read` | store / read | 設定・環境・ファイルを表す3個の合成スロットを参照 | 可 | [T1552](https://attack.mitre.org/techniques/T1552/) |
| S3 | `decoy_read` | bait / read | 合成ファイル1枠への接触回数を増やす | 不可 | [T1552](https://attack.mitre.org/techniques/T1552/) |
| S4 | `auth_sample` | auth / decision | 固定3枠の判定記録を順に取り出す。すべて `denied`。入力値も認証処理も持たない | 可 | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) |
| S4 | `enroll` | auth / created | 合成台帳の2枠を未使用から使用中に変える | 可 | [T1136](https://attack.mitre.org/techniques/T1136/) |
| S5 | `marker` | render / job_start | ジョブ開始を示す2個の連番の目印をメモリに記録。プロセスは作らない | 不可 | null |
| S5 | `pulse` | sink / heartbeat | 同じ収集先の生存フラグを85回観測。件数は [R1](#r1) を参考に固定 | 不可 | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) |
| S6 | `linked_read` | peer / lookup | 既設の信頼辺1本を辿り、隣の表の存在を返す | 不可 | [T1021](https://attack.mitre.org/techniques/T1021/) |
| S7 | `count_rows` | table / count | 合成表の件数 4 を返す。行は取得しない | 不可 | [T1213.006](https://attack.mitre.org/techniques/T1213/006/) |
| S7 | `sample_rows` | table / sample | 集計済みなら先頭2行の合成 ID だけを保持 | 不可 | [T1213.006](https://attack.mitre.org/techniques/T1213/006/) |
| S8 | `deliver` | sink / receipt | 同じメモリ内の収集先へ保持件数 2 を記録。行内容を渡さない | 不可 | [T1041](https://attack.mitre.org/techniques/T1041/) |

参照 ID は分類の手掛かりで、技法を実行した証明ではない。S1 は入口前の観測を扱い、内部の [T1046](https://attack.mitre.org/techniques/T1046/) とは区別する。S2・S4・S5・S6・S8 は元の段階との類比に限る。たとえば heartbeat に実プロトコルはなく、目印だけでは [T1505.003](https://attack.mitre.org/techniques/T1505/003/) に対応しない。信頼辺の参照から [T1210](https://attack.mitre.org/techniques/T1210/) を推定しない。

表順の slot 数は `[3,1,3,1,3,2,2,85,1,1,1,1]`。entry は1枠を2回、pulse は85枠を各1回、sample_rows は2行を1試行で扱う。全12操作で104枠、前景105試行になる。

初期状態は全カウンター 0、ジョブと台帳の記録なし、信頼辺1本、合成行 ID 1〜4、集計・保持・受領なし。生成キーは target・kind・slot、value は slot 番号。スタブの結果、保持数、受領数はこの初期値から決める。前提違反や予定外の結果は異常終了し、通常の `denied` や `retryable` と区別する。

## 9. センサーと検知プラグイン

### 9.1 正解を見せない境界

```text
Observation = {eid:u32, t_ms:u64, kind:Kind, target:Target, slot:u16, result:Result}
Finding     = {rule:RuleId, evidence:[eid]}
Detector    = on_event(Observation) -> 0..1 Finding per rule, finish() -> Delivery
AlertV1     = {v:1, aid:u32, t_ms:u64, sensor:SensorId, rule:RuleId,
               class:content|pace, target:Target, severity:low|medium|high,
               evidence:[eid]}
```

コンパイル時に登録した同期ルールを表順に呼ぶ。観測は値として渡す。stage、正解ラベル、行動名、p、ATT&CK、seed、profile、他ルールの状態、将来のイベント列、実時計は渡さない。ルールは現在の観測を末尾とする昇順・重複なしの証拠 ID を1〜16件返す。発報時刻、対象、センサー名、重大度、分類をエンジンが付与する。発報の通番 aid は出力順で 1 から連続。プラグインの失敗、上限超過、証拠破損は走行不成立。内部 API は公開 ABI としない。

**発報ゼロを採点する条件**として、有効な各ルールに全 Observation を eid 順で渡す。種別の絞り込みはルール内部で行う。各ルールの処理完了箇所で、対象外の観測も含め受領した値の件数とハッシュを累積する。呼出し元が送信件数を代入してはならない。入力終了後に各ルールを1度だけ終了処理し、正常に終えた記録を §4 の deliveries に enabled 順で載せる。欠落・重複・順序違い・未完了は測定不成立。全ルールで未発報でも同じ検査を通す。

### 9.2 初版のルール

| センサー／rule | 分類 | 入力条件 | 既定判定 | 重大度 |
|---|---|---|---|---|
| decoy / `touch` | content | bait の read、ok | 1件ごと | high |
| auth / `failures` | pace | auth の decision、denied | 1,000 ms に3件 | medium |
| auth / `creation` | pace | auth の created、ok | 1,000 ms に2件 | medium |
| activity / `connections` | pace | 同一対象の connect、ok | 1,000 ms に3件 | low |
| activity / `jobs` | pace | 同一対象の job_start、ok | 1,000 ms に2件 | low |

時間窓の数値と有効化は §13 に集め、ペースから参照させない。各規則と対象の組に独立したキューを持つ。該当する観測が来たら `t < now − window_ms` を捨て、現在の ID を追加する。実装は `now − t > window_ms` で比較して負の下限を避ける。件数が閾値に達したらその全件を証拠に1件発報予約し、キューを空にする。無関係な kind は無視し、failures は同じ対象の成功判定が入ればリセットする。既定の同一窓で最大1回という制約は置かず、独立した次のまとまりも数える。

一律の配送遅延 `delivery_ms` を最後の証拠時刻に加えた時点でアラートが到着する。模擬遅延をゼロにしても動く。**ルール成立までの待ち**と**設定した配送遅延**を区別して表示する。activity の2種類は接続・プロセス起動に相当する合成観測で、OS の実イベントは収集しない。

### 9.3 veil シリーズとの接点

- **veil-decoy** のオフライン生成だけでは接触通知は出ない。v1 は組込みの合成ファイルへの read を使い、外部登録や通信を一切要しない。`DecoyAdapter` は `local_slot, observed_at_ms, eid` を受けて bait の観測に正規化する。将来の互換試験では登録一覧の `id, name, kind, created_at` を模した合成 fixture をビルド時に用意し、登録 ID とローカル枠の対応を検査する。登録時刻や HTTP 応答を接触時刻に流用しない。実 URL、トークン、通知、実ログ取込みは範囲外。
- **veil-lure** にならい、シナリオはデータだけ、拡張は静的登録、証拠は版付き JSONL とする。**veil-arena** のような試験基盤からは終了コードと完了済み結果を読むだけでよい。各製品の導入は前提にしない。
- **eBPF・外部 SIEM** は権限、時計、欠損、データ持出しの境界が異なる。将来は別実験として、合成観測へのオフライン変換と `Observation` の対応を先に検証する。ライブ入力、外部送信、任意共有ライブラリを v1 に追加しない。

## 10. 計測モデル

### 10.1 2本の列と時計

期間を H = `horizon_ms` とし、観測を入れる区間は **[0, H)**。背景は前景と独立に決め、同じ H と設定を両走に使う。終端で最大配送遅延 D = `delivery_ms` を待ち、**H + D まで含めて**予約を排出する。最後の試行の直後に集計を打ち切らない。

- `office` は各仮想時 h = 0, 3600000, … に、h + [2000, 2200, 2400, 30000] ms のうち H 未満で、desk への通常の connect / ok を生成する。slot は各時の先頭で 1 に戻り、順に 1〜4。背景 index は走行中にリセットしない。最初の3件は定時の一括処理、4件目は単発参照という合成対照。既定の短時間ルールが良性の集中にも反応することを可視化する。
- `off` は背景なしの原因切分け用。誤報の率は null。前景の短い走だけ背景を減らさない。初版で対象を分けるのは、純粋な背景の誤報を数えやすくするため。混在は別途テストする。
- 同時刻は背景の生成順 → 前景 p 順 → 到着予定のアラート順。発報の同着は、最後の証拠 eid、§9 のルール順、証拠配列の辞書順で解く。遅延ゼロの新規発報もこの時刻の最後に処理。次の予定時刻へ直接進むので夜間の空白中もタイマーを飛ばさない。

```text
TruthV1 {
  v:1, eid:u32, t_ms:u64, stream:fg|bg, index:u32,
  stage:S1..S8|null, attack:string|null, action:Action|office,
  slot:u16, attempt:u8, target:Target, kind:Kind, result:ok|denied|retryable
}
```

eid はマージ後の実行順、index は列内の順番（前景なら p）。両方とも 1 始まり。背景は stage と attack が null、attempt は 1。前景の attack は §8 の固定値。実行時刻 `t_ms` はスタブが遷移を確定した仮想時刻。予定だけの行を残さない。以下は §6.2 の両走で共通の先頭行と、最初のアラート。ファイルは別々に保存する。

```jsonl
{"action":"decoy_read","attack":"T1552","attempt":1,"eid":1,"index":1,"kind":"read","result":"ok","slot":1,"stage":"S3","stream":"fg","t_ms":0,"target":"bait","v":1}
```

```jsonl
{"aid":1,"class":"content","evidence":[1],"rule":"touch","sensor":"decoy","severity":"high","t_ms":500,"target":"bait","v":1}
```

### 10.2 照合と異常の扱い

1. 証拠参照は同じ走の eid に限る。ID が存在し、対象が全件一致し、昇順で重複がなく、有効なルールの sensor・class・severity・kind・result と一致することを検証。同じ rule・target の組で証拠を再利用しない。時計の近さだけで代替照合しない。
2. 証拠の最古を a、最新を b とすると、時間ルールでは `b − a ≤ window_ms` かつ件数が閾値と等しい。接触は1件。全ルールで `alert.t_ms = b + D` を要求する。未来、遅着、重複発報、存在しないルール、欠番、ログ欠落は `invalid`。見逃しとして数えない。
3. 前景だけを根拠にする発報を `signal`、背景だけを `background`、両方を含むものを `mixed` とする。mixed は別計数し、主指標の検知・純背景誤報のどちらにも加えない。証拠を持つ複数ステージにまたがる signal は各段階で1件として扱い、全体の発報総数では1件。証拠がない中間ステージへ加点しない。
4. 各ステージ s について、最初の前景時刻を F、該当 signal の最初の到着を A、次に実行したステージの最初の前景時刻を N とする。A 同着は小さい aid を採用。ステージが終わった後の発報も受け付ける。

完了判定と verify では、検証済みの truth から Observation だけを投影し、§9 の規則を**独立した照合器**で評価する。センサー実装を呼び出さずに期待する全発報を順序込みで突き合わせる。最後の1件だけの欠落、閾値到達の見落とし、別の証拠での置換も不整合とする。照合器の結果で実績を補完しない。これは規則どおり動いたかの検査であり、規則の有効性は前景・背景との突き合わせで別に評価する。

監督は受信中に event と alert を合わせた順序も §10.1 に照らして検査する。受信した順で §14.2 の order_sha256 を作り、done および期待順の値と一致させる。分割後の2ファイルだけから実際の前後関係は復元できない。verify は期待順と保存された記録の整合を再検査する。受領記録も各ルールの実装が出した自己記録であり、悪意ある改変に対する第三者証明には使えない。

| 指標 | 算出 | 欠測時 |
|---|---|---|
| detected / TTD | A がある / A − F。最初の発報の証拠待ちは b − F | 未検知は false / null、観察長 H + D − F を併記 |
| lead / before_next | N − A / A < N。ゼロは同時で、先行に含めない | 最終段階は両方 null。次があり未検知なら null / false |
| カバレッジ | 検知した段階数 / 実行段階数 | 分母に未実行段階を入れない |
| 次段階に先行した割合 | before_next が true の段階数 / 次がある段階数 | 1段階の走では比率 null |
| 誤報 | 純背景の発報件数。影響割合はその証拠になった一意な背景 eid 数 / 背景試行数 | 背景ゼロは件数 0、割合 null |
| 混在 | mixed の件数 | 0 件も表示 |

全ルールの和集合、content、pace の3通りを**同じ実行段階を分母にして**別集計する。分類間に重複があり得るので足し算しない。未検知は観測終了までに該当通知がなかった右打切りであり、0 ms や無限大を入れない。不完全な走には採点結果を出さない。

### 10.3 ペア比較と反復

完全な2走でも、比較開始時に次の条件を検証する。

- `scenario, lab, sensors, versions, build, fixture_sha256` の全フィールドが2走で等しく、seed が一致し profile が異なること。入力の明示値と既定値は正規化後に比較する。走間で異なり得る時刻、予定・ログ・受領記録のハッシュ、発報件数は各走で個別に検証する。`same_timeline` は全前景の t_ms が同じ index ごとに一致した場合だけ true。比較できる例として `decoy_read` 単独なら全ペースで時刻0になる。
- 実績から前景を抽出し、`(index, stage, attack, action, slot, attempt, target, kind, result)` を**出現順に全行**比較する。背景は同じ投影に t_ms も含める。マージ後の eid は比較に使わない。ハッシュだけで判定せず、最初の不一致の列・index・項目名を示して比較を拒否。再試行を重複除去してはならない。走内の検証で見つけた計画との不一致にも同じ位置情報を付ける。
- 方向は常に **candidate − base**。カバレッジ差はパーセントポイント。TTD 差と lead 差は両走の値が定義された同一ステージ・同一 seed の組だけ。検知の有無を `both / base_only / candidate_only / neither` の4群で表示する。
- 時間ルールの signal を `(rule, target, 証拠の前景 index 配列)` で照合し、片側だけにある組ごとに同じ index 群の時刻幅を両走で示す。背景への同名発報で前景の差を隠さない。窓内かどうかを説明する補助情報で、他方でも同じ発報が生じるという仮定は置かない。
- 反復はペアごとに比較してから集計する。集計単位はステージと分類。seed の重複は禁止。走ごとの有効数、未検知数、比較可能組数を付け、値を昇順にして `Q(q) = x[ceil(q × n)]`（1始まり）で p50 と p90 を求める。n=0 は null、n=1 は単回値だけ。差の分位点はペア差から求める。異なるペースの分位点同士を引かない。少数例を母集団の推定として扱わない。

<a id="report"></a>

## 11. レポート

### 11.1 人が最初に見る表

Markdown の順序は **比較条件 → 次段階までの余裕 → 検知と誤報 → 差が生まれた証拠 → 限界**。単走は同じ順で相手の列だけを省く。「未検知」「次なし」「観測不成立」を区別する。次は §6.2 を比較した出力例。数値は設計からの計算値。

```markdown
# veil-pace · human → ai_burst

seed 7 · 仮想時計 · 観測 60,000 ms · 配送 500 ms · 背景 office
前景 4件の順序・結果と背景 4件の時刻が一致。

| 段階 | human の TTD | ai_burst の TTD | human の余裕 | ai_burst の余裕 |
|---|---:|---:|---:|---:|
| S3 | 500 ms | 500 ms | +5,500 ms | −300 ms |
| S4 | 未検知 | 716 ms | 次なし | 次なし |

検知は 1/2 → 2/2（+50 pt）。次段階より先に届いたのは 1/1 → 0/1。
接触ルールは両走とも 1/2、時間ルールは 0/2 → 1/2。
背景だけの誤報は各1件（証拠 3/4）、混在は各0件。

S4 の failures が参照した前景 #2〜#4 の幅は 5,817 ms → 216 ms。
窓は 1,000 ms。後者の TTD は証拠待ち 216 ms と配送 500 ms の合計。
前者は S4 開始から 54,500 ms 観察して未検知。

この設定での単回の合成観測。実環境の検知率や対応成功を示さない。
```

### 11.2 機械向け契約

すべてのキーを必須とし、型名末尾の `?` は値が null になり得ることを示す。Ratio は整数の分子・分母を保持し、分母ゼロも配列 `[0,0]` で保存する。そのときの商は null、表示は「対象なし」。JSON に丸めた百分率を保存しない。Markdown は ms を整数、ポイント差を小数第1位まで、ちょうど半分は絶対値の大きい側へ丸め、末尾の .0 を省く。

```text
Ratio       = [numerator:u32, denominator:u32]
StageResult = {stage, start_ms:u64, next_ms:u64?, observed_ms:u64,
               detected:bool, aid:u32?, ttd_ms:u64?, lead_ms:i64?, before_next:bool?}
Breakdown   = {coverage:Ratio, early:Ratio, stages:[StageResult],
               signal:u32, false_alerts:u32, affected_bg:Ratio, mixed:u32}
ReportV1    = {v:1, profile, seed:u32, horizon_ms:u64, delivery_ms:u32, noise,
               fg:u32, bg:u32, all:Breakdown, content:Breakdown, pace:Breakdown}
Delta       = {stage, hit:both|base_only|candidate_only|neither,
               ttd_delta_ms:i64?, lead_delta_ms:i64?}
Witness     = {rule, target, fired_in:base|candidate, indices:[u32], window_ms:u32,
               base_span_ms:u64, candidate_span_ms:u64}
PairV1      = {v:1, seed:u32, base:Profile, candidate:Profile, same_timeline:bool,
               coverage:[Ratio,Ratio], early:[Ratio,Ratio], false_alerts:[u32,u32],
               stages:[Delta], witnesses:[Witness]}
Dist        = {n:u32, single_ms:i64?, p50_ms:i64?, p90_ms:i64?}
Aggregate   = {stage, class:all|content|pace, both:u32, base_only:u32,
               candidate_only:u32, neither:u32, base_ttd:Dist, candidate_ttd:Dist,
               delta_ttd:Dist, base_lead:Dist, candidate_lead:Dist, delta_lead:Dist}
Comparison  = {v:1, pairs:[PairV1], aggregate:[Aggregate]}
```

`observed_ms` は観測可能長 H + D − F。各 Breakdown の stages は実行した全段階を昇順で持つ。PairV1 の各2要素は base、candidate の順。stages は実行段階昇順で all の差。witnesses は §9 のルール順、target の ASCII 順、indices の辞書順。比較で分類別の原値が必要なら同じ入力ディレクトリの ReportV1 を参照する。`pairs` は seed 昇順。signal・false_alerts・mixed は各分類の発報件数、affected_bg の分母は全背景件数。無効ルールしかない分類も分母を変えず検知0件とする。

aggregate は単一ペアでも作り、実行ステージ昇順、同一段階は all、content、pace の順。各 Dist は、片側の分布ならその側の非 null 値だけ、差なら両側が非 null の組だけを使う。n=1 のときだけ single_ms を埋め、n≥2 のときだけ分位点を埋める。未検知を含む全走の TTD 分布とは解釈できない。

次は Comparison.pairs 内の **PairV1** 1件を表示用に整形したもの。機械出力は §14.2 の順序と表記を使う。ファイル内の eid と前景 index の違いに注意する。human の認証3件の eid は 5,6,7 だが、比較に使う index は 2,3,4 である。

```json
{
  "v": 1,
  "seed": 7,
  "base": "human",
  "candidate": "ai_burst",
  "same_timeline": false,
  "coverage": [[1, 2], [2, 2]],
  "early": [[1, 1], [0, 1]],
  "false_alerts": [1, 1],
  "stages": [
    {"stage":"S3","hit":"both","ttd_delta_ms":0,"lead_delta_ms":-5800},
    {"stage":"S4","hit":"candidate_only","ttd_delta_ms":null,"lead_delta_ms":null}
  ],
  "witnesses": [
    {"rule":"failures","target":"auth","fired_in":"candidate","indices":[2,3,4],"window_ms":1000,"base_span_ms":5817,"candidate_span_ms":216}
  ]
}
```

<a id="cli"></a>

## 12. CLI 設計

導入済みのラボで以下を実行する。入力は配布例を置いた入力ルートからの相対パス。出力名は専用ルートの直下名。引数の順で実行内容を変えない。以下は**実装後の使用例**である。

```sh
veil-pace lint examples/boundary.toml
veil-pace plan examples/boundary.toml --profile human --seed 7
veil-pace doctor
veil-pace run examples/boundary.toml --profile human --seed 7 --out slow-7
veil-pace run examples/boundary.toml --profile ai_burst --seed 7 --out fast-7
veil-pace verify --out slow-7
veil-pace verify --out fast-7
veil-pace compare --base slow-7 --candidate fast-7
```

| コマンド | 必須引数 | 通常の標準出力 | 境界 |
|---|---|---|---|
| `lint` | シナリオ | 段階・展開数・入力ハッシュ | 構文と意味。時刻への収まりは plan |
| `plan` | シナリオ、`--profile` | 前景・背景件数、最終時刻、予定ハッシュ | 純粋計算。スタブ、検知、隔離起動なし |
| `doctor` | なし | P1〜P6 の成立状況 | 内蔵の短い例で prepared 検証 → close → 回収まで。出力領域の検査は専用の検査領域で行う |
| `run` | シナリオ、`--profile`、`--out` | 完了後に report.md | 1プロセス1走。毎回 preflight |
| `stop` | `--out` | 受付済み／既に停止要求あり | 新規の起動・再開をしない |
| `verify` | `--out` | 検証済みの版・件数 | 原本を変更しない |
| `compare` | `--base` と `--candidate` を同数 | §11 の表と集計 | 各走を verify してから seed で対応付ける |

- `--lab <file>` と `--sensors <file>` は lint、plan、run で指定可。省略時は §13。plan、run の `--seed` は 0〜4294967295、既定 7。plan、run の `--profile` は §7 の3値から明示する。略記、未知引数、比較対象以外の重複オプションを拒否。

  処理開始時に対象コマンドの引数を確定する。ヘルプ、版表示、lint / plan は配備不要。その他のコマンドは §13 の管理記録と CLI を照合し、verify / compare / stop は出力についてのみ配備先を開く。起動器・ワーカーの照合と起動は doctor / run に限定する。stop に再生環境の正常性を要求しない。
- 全コマンドの `--format text|json` は既定 text。JSON は stdout に UTF-8 の1オブジェクトと末尾 LF。run は ReportV1、compare は Comparison、他は `{v:1,command,ok:true,data}`。data は lint で `{stages,fg,input_sha256}`、plan で `{fg,bg,last_fg_ms,plan_sha256}`、doctor で `{checks:["P1",…,"P6"]}`、stop で `{state:requested|already_requested}`、verify で `{version,fg,bg,alerts}`。stages は選択した段階の重複なし昇順配列（例 `["S3","S4"]`）、version は検証した manifest の v。件数は u32、last_fg_ms は u64、ハッシュは Hex64、状態は文字列。plan の注意は stderr に固定コードで出す。
- 診断は stderr のみ。失敗判定時に正常出力を開始しない。JSON 診断は `{v:1,code,reason,check,line,column,stream,index,field}`、該当なしは null。code は終了値、check は P1〜P6、行・列は §6、reason は固定の機械識別子。試行列は fg → bg、出現順の1始まりの index、§10.3 の列挙順で最初の差を返す。stream は fg または bg、field はその項目名、長さ違いは最初の欠落位置と `length`。拒否した生値、OS の生エラー、絶対パス、起動引数を含めない。出力先の途中切断は断片が残り得るため終了5。確定済みの証拠は維持し、利用側も終了値を確認する。
- `--out`、`--base`、`--candidate` は `[a-z][a-z0-9-]{0,31}` の完全一致。比較は1〜64ペア。同じ profile の組、片方だけの seed、重複、未完走、異なる版が1件でもあれば全体を拒否し、都合のよい組だけを黙って残さない。全 base 群、全 candidate 群はそれぞれ seed 以外同条件とする。片側の中では profile も固定し、各ペアで §10.3 を満たす。照合は seed 昇順で行う。
- ロックはルートディレクトリの FD に掛ける走行排他、対象ディレクトリごとの活動排他、確定と停止を直列化する短い共通排他の3つ。走行排他は出力名の作成前に取得し、preflight の通過後に確定排他の下で活動排他を取得して走行ディレクトリを作る。終了処理まで活動排他を保持する。起動器とワーカーにロック FD を渡さない。
- stop は確定排他の下で対象を確認し、COMPLETE あり、対象なし、または活動排他を非ブロッキングで取得できる場合は無変更で7。活動中なら STOP を排他作成し `requested`、既に要求済みなら `already_requested` でいずれも0。検査不能を活動中とみなさない。停止受付は回収の完了を表さない。
- 監督は確定排他の下で STOP と SIGINT / SIGTERM の保留を最終確認し、確定に進む。直接配置やシグナルはその確認までに観測した要求を受け付け、以後は確定を取り消さない。確定までの競合を直列化できる正式経路は stop。

| 終了値 | 意味 | 理由の例 |
|---:|---|---|
| 0 | 要求完了。未検知や誤報の存在も正常な測定結果 | `complete` |
| 2 | 引数、宣言、設定、時間範囲の不正 | `invalid_action`, `horizon_exceeded` |
| 3 | 事前検査失敗・非対応・使用中 | `isolation_unverified`, `busy` |
| 4 | 実行中の安全違反、期限、監視断、回収不能 | `guard_lost`, `cleanup_unconfirmed` |
| 5 | 入出力・保存・内部処理の失敗 | `write_failed`, `output_exists` |
| 6 | 証拠不整合、未完走、比較不能 | `invalid_evidence`, `pair_mismatch` |
| 7 | 停止対象なし、既に確定済み | `not_active` |
| 130 / 143 | 手動停止・SIGINT ／ SIGTERM で中断した run | `cancelled`, `terminated` |

入力不正と期間超過は plan / run とも2。既存出力・入出力エラーは5。P2 を含む安全前提の不成立や検査不能、事前検査の期限超過は3。P2 の番号を理由に2や5を3へ読み替えない。初回許可後の監視違反や、段階を問わない回収不能は4。verify / compare の未完走・証拠破損・条件違いは6。手動停止の run は STOP または SIGINT で130、SIGTERM で143。複数の原因を観測したら 4 → 5 → 手動停止 → その他の最初の原因の順。停止に伴う正常な制御切断を新たな異常に数えない。OS による強制終了で自分の終了値を返せない場合も、完了印なしの結果を採用しない。

## 13. 設定スキーマ

ラボとセンサーの入力 TOML は §6 の字句制約と未知キー拒否を共有する。ファイルを指定する場合は全項目を必須にし、暗黙のマージや環境変数による補完をしない。隔離の強さ、宛先、上限、起動器、プラグインのパスは利用者の設定項目にしない。配備者の install-v1.json には末尾の専用規則を適用する。

### `examples/lab.toml` と同じ既定値

```toml
schema_version = 1
horizon_ms = 60000
noise = "office"
```

`schema_version:u16` は 1 固定。`horizon_ms:u64` は 1〜86400000、`noise` は `office|off`。長時間用 `examples/day.toml` は horizon_ms だけを 86400000 にする。仮想時計は1倍速などの実時間指定を持たない。

### `examples/sensors.toml` と同じ既定値

```toml
schema_version = 1
delivery_ms = 500

[touch]
enabled = true

[failures]
enabled = true
count = 3
window_ms = 1000

[creation]
enabled = true
count = 2
window_ms = 1000

[connections]
enabled = true
count = 3
window_ms = 1000

[jobs]
enabled = true
count = 2
window_ms = 1000
```

`schema_version:u16=1`、`delivery_ms:u32` は 0〜60000。`enabled:bool`、`count:u8` は 2〜16、`window_ms:u32` は 1〜3600000。無効時も型と範囲を検査する。touch に件数や窓はない。全無効を拒否する。対象シナリオに該当するルールがない組合せは plan で注意を出し、測定結果と取り違えない。

### 配備側の固定値

配備者は実行物と一緒に管理者所有の `install-v1.json` を用意する。CLI の実体と同じ管理者所有ディレクトリに固定し、入力 TOML、コマンドライン、環境変数で場所や値を指定させない。

```text
InstallV1 {
  v:1, uid:u32, gid:u32, input_root:AbsoluteDir, output_root:AbsoluteDir,
  cli_sha256:Hex64, lock_sha256:Hex64,
  launcher:AbsoluteFile, launcher_sha256:Hex64,
  worker:AbsoluteFile, worker_sha256:Hex64
}
```

上限 4 KiB、UTF-8、重複・未知キー禁止。UID と GID は非ゼロ。根ディレクトリは別々に設け、相互の包含も禁止する。固定パスの全親要素にリンクや非管理者の書込権がないことを確認し、出力ルート自体だけを専用 UID の 0700 とする。入力の配置と結果の取出しはラボ外の管理作業。配備情報は出力に含めない。

管理記録自身は管理者所有の保護された配置を信頼の起点にする。cli_sha256 は実際に起動する CLI、launcher_sha256 と worker_sha256 は照合した実行物のバイト列が対象。lock_sha256 は配備者がビルドに使った唯一の Cargo.lock の生バイト列から算出し、ビルド記録と突き合わせて記入する。ラボでソースツリーを参照しない。

配布例を含む入力は根から深さ4以内、各要素の本体は英小文字・数字・ハイフン・下線を1〜64文字、ファイル名には末尾に `.toml` を付ける。オフラインの lint / plan は現在のディレクトリ、run は管理記録の入力ルートを起点にする。通常ファイル、リンク数1。相対移動、絶対指定、特殊ファイルは拒否。検証済み FD から1回だけ読み、得た値を最後まで使う。

## 14. 再現性

### 14.1 どの時計を比較するか

正解、センサー、時間窓、背景、配送は同じ整数の仮想ミリ秒で進める。センサーが独自に sleep したり壁時計を読んだりすることを禁止する。時計ずれの許容値は 0 ms。実時間の短縮率を測定値に掛け戻さない。仮想 TTD はモデル上の証拠待ちと配送の合計であり、実際の処理性能や人間の反応時間を含まない。独立した内部時計を持つ外部センサーの結果は比較に混ぜない。

壁時計は UTC の開始・終了記録に限る。逆行してもスケジュールを変えない。安全監視と所要時間は §3 の実時計で測る。乱数相当の入力は §7 の揺れだけ。生成器、背景、ルールはその消費順に依存しない。

### 14.2 バイト列の契約

- JSON は UTF-8、BOM なし、オブジェクトのキーを再帰的に ASCII 昇順、余分な空白なし、数値は十進整数、配列は定義順。制御文字・非 ASCII・任意文字列は機械向けの値に入れない。JSONL は各行、単一 JSON はファイル末尾に LF を1個付ける。0件の JSONL は0バイト。ハッシュは末尾 LF 込みの SHA-256 を小文字16進64桁で表す。 配備者が渡す install-v1.json と外部ツールの出力には、製品出力の正規化を要求しない。
- `fixture-v1` は §8 の表順、次に desk / connect の4枠、各 slot 昇順で §3.4 の JSONL を構成する。シナリオによらず全108件を生成し、期待するハッシュは下表の値。入力ハッシュは正規化した `{scenario,lab,sensors}`、予定ハッシュは予定した TruthV1 全行に対するもの。予定と実績は独立に記録・照合する。

  - `input_sha256` は既定値をすべて展開した3キーの単一 JSON。profile と seed は別項目。`plan_sha256` は予定した両ストリームの TruthV1 をマージして eid を付けた JSONL。完走時は `truth_sha256` と一致する。
  - `observations_sha256` は各ルールが処理した §9.1 の6フィールドだけの Observation を受領順に並べた JSONL。監督は truth の射影から計算し、全有効ルールで `received = fg + bg`、ハッシュ一致、`finished = true` を要求する。
  - `order_sha256` はデータフレーム1件につき `{"id":1,"kind":"event"}` または `{"id":1,"kind":"alert"}` の形式で実順に並べた JSONL。id はそれぞれ eid と aid。実時計や制御フレーム、grant の区切りを含めない。
  - `collection` はスタブの実際の終了状態。count_rows 未実行なら count は null、実行後は 4。sample_rows 未実行なら sample_ids は空配列、実行後は合成 ID [1,2]。deliver 未実行なら receipt は null、実行後は 2。合成行の本文を転送しない。監督はこれらを実行列と照合し、独立に検査した AuditV1 をそのまま manifest へ保存する。
- `truth.jsonl` と `alerts.jsonl` に壁時計、PID、ホスト情報、実行 ID、ファイル名、実時間の性能値を含めない。同じ仕様版・入力・seed・ペースで完走したときにバイト一致を要求する。異なるペース間は §10 の投影だけが一致条件になる。

| 検査対象 | 件数 | SHA-256 の期待値 |
|---|---:|---|
| fixture-v1 | 108 | `b70e85c30f5d4163369b0b07a8cdf5ff28ac4e41cbd41ef9042ba987c129e6b8` |
| boundary、既定設定、seed 7、human の truth | 8 | `f3d61cff6a9247040d09a6434cadf0fbb20d1d1046d604ad1ba39429848008f1` |
| 同条件、ai_burst の truth | 8 | `4c25f5a2847604a375eb55570f086a2e3fdeb4e1eed6e7a18dd9cccec74c1ab4` |
| 同条件、human の alerts | 2 | `fac6e90e798a3e8b361778417b0a8656a81316fd47293f5aa3686db003e4ece9` |
| 同条件、ai_burst の alerts | 3 | `e6fdba873b26a0ba0eea7e8c79f8fdb53b043157681e8cffe8e48dbd053f429c` |

### 14.3 保存する来歴

```text
ManifestV1 {
  v:1, state:"complete", scenario:ScenarioV1, lab:LabV1, sensors:SensorsV1,
  profile:Profile, seed:u32, versions:{catalog:1,pace:1,fixture:1,clock:1,wire:1,rules:1},
  build:{version,arch,cli_sha256,worker_sha256,launcher_sha256,lock_sha256},
  input_sha256, fixture_sha256, plan_sha256,
  logs:{truth_sha256,alerts_sha256,report_json_sha256,report_md_sha256},
  counts:{fg:u32,bg:u32,alerts:u32}, audit:AuditV1, checks:["P1","P2","P3","P4","P5","P6"],
  timing:{started_utc,ended_utc,elapsed_ms:u64}
}
```

build.version は配布版番号、arch は §5 の2値、UTC は秒精度の `YYYY-MM-DDTHH:MM:SSZ`。build の実行物3本は P1 で照合した実測値、lock_sha256 は配備時の値。elapsed_ms は実行開始から証拠の最終照合までの BOOTTIME 差のミリ秒未満を切り捨てる。実行地域、個人の識別情報、原入力や絶対パスを保存しない。タイミングと出力先は比較キーから外す。証拠を読む側は v1 の型・列挙・個数・サイズ制限を再適用する。検査用の過去版を暗黙に最新のルールへ読み替えない。

## 15. 技術スタック

### 採用案

**Rust 2024、Cargo workspace、同期処理**。可変の状態を1か所に集め、列挙型の網羅性と整数演算で、初版の小さな試行数を扱う。監督の監視と保存だけを分離し、判定の順序をスレッドの実行順に任せない。ワーカーは Linux musl 向け静的実行物。実行前に動的ローダー・共有ライブラリ依存がないことを検査する。

| 役割 | 選択 | 採用理由と境界 |
|---|---|---|
| CLI | clap 4 | 型付きサブコマンド。組込みエラーの生入力表示をそのまま使わない |
| 宣言・証拠 | serde 1、toml、serde_json 1 | [未知項目拒否](https://serde.rs/container-attrs.html)と型を共有。重複キー・正規化・字句制約は別途検査 |
| ダイジェスト | sha2 0.10 系 | 予定、証拠、揺れに同じハッシュ原語を使う。秘密鍵を要しない |
| Linux 境界 | rustix 1、[seccompiler](https://docs.rs/seccompiler/latest/seccompiler/)、固定の bubblewrap | 監督の FD・時刻・プロセス制御と、ワーカーの syscall 制限を分離 |
| レポート | 標準ライブラリで固定表を描画 | HTML テンプレート、外部画像、ブラウザ、外部フォントを不要にする |

Go でも静的な CLI とスタブは作れる。今回はワーカーを単一スレッド・少数の syscall に限定し、隣接する Rust 製 CLI とレビューやテストの知識を共有する利点を優先する。シェルは短い利用例だけに使い、型検査、計算、プロセス監督を担わせない。非同期ランタイム、データベース、コンテナデーモンを導入しない。

実装開始時に利用する安定版 Rust と依存の正確な組を `rust-toolchain.toml`、`Cargo.lock` に固定する。既知の問題、保守状況、ライセンス、ビルド時依存と導入負担を確認した版だけを採る。上表は候補系列であり、脆弱性検査済みの宣言ではない。製品・試験・ビルド・CI・配備・運用に Python やそれを必須とする経路を入れない。システム起動器は検証済みバイナリを前提とし、リポジトリからの再ビルドを要件にしない。

## 16. ディレクトリ構成

製品側の主要ファイルを示す。[実装依頼 §2](IMPLEMENTATION_PROMPT.md#layout) に開発・試験用パッケージ、追加モジュール、CI、文書を含む構成を定める。公開するライブラリ API はまだ設けない。

```text
.
├── DESIGN.md
├── README.md                 README_EN.md
├── CONTRIBUTING.md           SECURITY.md
├── CHANGELOG.md              LICENSE
├── Cargo.toml                Cargo.lock
├── rust-toolchain.toml
├── crates/
│   ├── pace-core/src/
│   │   ├── schema.rs         catalog.rs       clock.rs
│   │   ├── fixtures.rs       rules.rs         score.rs
│   │   └── evidence.rs       compare.rs       wire.rs
│   ├── pace-worker/src/
│   │   ├── main.rs           sandbox.rs
│   │   └── replay.rs         adapters.rs
│   └── veil-pace/
│       ├── src/
│       │   ├── main.rs       input.rs         report.rs
│       │   └── guard.rs      supervisor.rs    storage.rs
│       └── tests/            §17 の統合試験ターゲット
├── examples/
│   ├── boundary.toml         overnight.toml
│   └── lab.toml              day.toml         sensors.toml
├── tests/golden/             正解列・証拠・比較表の固定期待値
└── docs/
    ├── lab.md                隔離条件・導入・停止・復旧
    ├── evidence-v1.md        機械向け契約と互換方針
    └── adr/                  境界や指標を変えた理由
```

依存方向は CLI → core、worker → core。core からファイル、ネットワーク、環境、実時計へアクセスしない。core では unsafe を禁止。OS 境界で必要な低レベル処理は安全な API を優先し、残る箇所に安全条件と負例テストを要求する。試験専用センサーを製品の Cargo feature や隠し CLI にしない。実行結果をリポジトリに保存しない。

<a id="tests"></a>

## 17. テスト計画

以下は**実装者が作成して実行する受入契約**。現時点の合格記録ではない。時間は依存取得・初回コンパイルを除く目安。空のテストターゲットや対象 0 件を成功として扱わない。

### 17.1 試験環境

| 記号 | 前提 |
|---|---|
| U | 固定 Rust、ロック済み依存をローカルに準備済み。純関数・偽時計・固定メモリ入力を使い、CLI は引数解析と処理の振り分けまで試験用の入出力で検査。配備済みの CLI は起動しない。OS 権限不要 |
| L | U と §5 の最小ラボ。検査用の専用 UID、空の出力領域、現在のビルドの CLI・静的ワーカー・起動器を固定済み。開発環境と分離 |
| T | L に試験専用監督と試験専用ワーカーを別配備。専用の管理記録で別ハッシュに固定し、同じ隔離を通す。製品版から選択不可 |

L/T は開発環境でdoctor を除く各テストについて `cargo test --locked --offline -p veil-pace --test <target> --no-run --message-format=json` をゲストの ABI 向けに実行する。[Cargo の出力](https://doc.rust-lang.org/cargo/reference/external-tools.html#json-messages)から package、test 種別、対象名が一致する compiler-artifact の executable を1本だけ選び、ハッシュを固定して `<test_dir>/<target>` に配備する。テスト自身と、呼び出す CLI・ワーカーの対応を配備記録で検証する。表中の `<test_dir>` と `<bin_dir>` は管理された絶対パスに置き換える。ゲストではビルドせず、各実行物を個別・直列に起動する。必要な動的ライブラリも事前に固定し、ワーカーには静的リンクを必須とする。

L/T の準備不能は理由付き未実施、試験開始後の前提違反は失敗。どちらも受入を保留し、U 合格で代替しない。U の負例は検査器へ事前構築したスナップショットを渡す。実ネットワークを開けたり実資格情報を配置したりしない。T でも実際の権限・経路・カーネル検査を必須にする。

### 17.2 単体・契約試験

U の各行は Cargo の独立した test target を1つ実行する。表の時間は準備を除くターゲット単位の目安。

| 前提 | コマンド | 期待結果 | 目安 |
|---|---|---|---:|
| U | `cargo test --locked --offline -p pace-core --test schema` | 完全例2本を受理。空、順序逆転、重複、依存欠落、未知版、隠れた追加キー、過大行、整数範囲外を拒否 | 1秒 |
| U | `cargo test --locked --offline -p pace-core --test clock` | §7 の時刻表に完全一致。夜間の直前・開始・終了、同時刻、再試行、最後が H−1 なら受理、H なら拒否 | 2秒 |
| U | `cargo test --locked --offline -p pace-core --test catalog` | 表の順を保つ全4096通りのうち、空と依存違反を除く2047通りを受理。day、seed 7 で全ペースの前景投影一致。生成器は §14 の108件と一致 | 5秒 |
| U | `cargo test --locked --offline -p pace-core --test rules` | 窓の幅 1000 ms は発報、1001 ms は不発。閾値の前後、成功リセット、対象分離、遅延0、証拠再利用なし | 1秒 |
| U | `cargo test --locked --offline -p pace-core --test matching` | 未知 ID、対象違い、逆順、二重発報、時計矛盾、末尾1件の欠落、未発報ルールの受領漏れ、両ログをまたぐ同着順違いを拒否。採点器単体では段階横断1件は2段階でも全体1件。混在は別枠 | 1秒 |
| U | `cargo test --locked --offline -p pace-core --test metrics` | §11 の数値と一致。A=N は余裕0かつ先行 false。背景なし、最終、未検知、単回、分母0、順序違い、重複 seed を区別 | 1秒 |
| U | `cargo test --locked --offline -p veil-pace --test contracts` | JSON 再読込、未知版拒否、Markdown と件数一致、入力エラーが stderr のみ。任意の入力文字列を再表示しない。保存の状態機械には親・確定後の同期失敗を個別に注入 | 2秒 |

分位点の小さな反例として両方検知の TTD 差が `[-20,0,10,90]` ms なら n=4、p50=0、p90=90。片側だけ検知した5組目を追加してもこの n は4で、片側の件数だけが増える。比較に使う予定列の負例は「初回失敗、再試行、別枠」と「初回失敗、別枠、再試行」。最終状態が同じでも順序違いで拒否する。

### 17.3 安全機構の試験

| 前提 | コマンド | 期待結果 | 目安 |
|---|---|---|---:|
| U | `cargo test --locked --offline -p veil-pace --test preflight` | egress 可の模擬状態、既定経路、別リンク、共有 netns、通信 FD、過剰権限、ハッシュ違い、各検査の欠測を1個ずつ注入。これらは全件で終了3相当、grant 0、実行行 0。別途、overnight の既定 H で plan / run は2、既存出力の run は5、検査不能の doctor は3 | 2秒 |
| U | `cargo test --locked --offline -p veil-pace --test reject` | 未知 action、コマンド・URL・パス・環境参照・動的プラグイン指定、重複キー、タグだけ正しい偽造レコードを拒否。元文字列は診断・成果物に残らない | 2秒 |
| U | `cargo test --locked --offline -p veil-pace --test watchdog` | 模擬時計で 100 ms 許可切れ、250 ms 検査超過、1秒無応答、500 ms 終了猶予を境界の前後で検査。自然満了で yield、検査開始遅延・応答期限超過は失敗。異常後の再許可と完了印は0 | 2秒 |
| L | `<bin_dir>/veil-pace doctor --format json` | P1〜P6 が揃う。ソケット作成の拒否を確認。発行イベント 0、終了0、残留ワーカーなし | 1〜5秒 |
| L | `<test_dir>/storage --test-threads=1` | 出力名再利用、リンク、並行起動を拒否。容量不足、結果途中切断、壊れた証拠、完了印欠損を成功扱いせず、既存ファイル不変 | 5〜15秒 |
| T | `<test_dir>/stop --test-threads=1` | 試験専用の待合せ点で停止要求。同定済みかつ回収確認時の CLI、STOP、SIGINT は run が130、SIGTERM は143。活動中の再要求は already_requested、終了後と別名の非活動対象は7。検証済み部分だけ保存、回収確認、比較拒否 | 5〜20秒 |
| T | `<test_dir>/guard_loss --test-threads=1` | 監視応答途絶、壊れた検査返信、パイプ詰まりで終了4。監督強制終了時も孤児なし。どれも完了印なし | 5〜20秒 |

実行が速いため、停止テストでは実時間の偶然に頼らない。T の監督側でも PID 通知の処理前・ready の処理前・確定直前に同期点を持ち、未同定の PID への直接送信0件と回収の成否を確認する。未同定で回収を証明できなければ4、完了印なし。実際の残留は独立に検査し、残留があれば試験失敗。T のワーカーだけが1件目の後で制御処理を継続したまま次の試行を待てる。待合せ点、偽の検査結果、試験ルールを配布バイナリに含めない。監督強制終了時の終了値は検査対象外とし、残留・完了印・再利用拒否を調べる。

### 17.4 シナリオ統合試験

| 前提 | コマンド | 期待結果 | 目安 |
|---|---|---|---:|
| L | `<test_dir>/boundary --test-threads=1` | §12 の2走を新規名で実行。各前景4、背景4。発報総数は human 2、ai_burst 3。§11 の PairV1、両レポート、終了0に一致 | 3〜15秒 |
| T | `<test_dir>/controls --test-threads=1` | 同じ例×2ペースを下記の陽性・陰性対照で各1回。合計4走で端点を検証 | 5〜20秒 |
| L | `<test_dir>/reproduce --test-threads=1` | 各ペースで同一 seed の2走を別ディレクトリで実行。truth、alerts と report.json がバイト一致し、両ログは §14 の値。時刻・出力先に依存しない | 5〜20秒 |
| L | `<test_dir>/overnight --test-threads=1` | day 設定、seed 7、3ペース。各105＋96＝201行、下表に一致。H を短い例の値に戻すと開始前に拒否 | 5〜25秒 |
| L | `<test_dir>/repeated --test-threads=1` | seed 7,8,9 の短い例を2ペースで6走。入力順を変えても seed 昇順の3組。S3 両方3、S4 候補のみ3、S4 の差の n=0。下記の追加条件でも6走 | 20〜80秒 |

**陽性対照** `always` は観測ごとに証拠1件で発報するだけの試験センサー。正解ラベルを読ませない。各走で前景の検知 2/2、両段階の TTD 500 ms、純背景誤報 4件、影響 4/4、混在0。**陰性対照** `never` は全件受領後も発報しない。各走で 0/2、全 TTD null、誤報0、影響 0/4。各対照自身が受領した eid 1〜8 の順序・観測ハッシュ・終了通知1回を確認し、停止したセンサーを陰性対照にしない。T 専用のルール表と証拠検査器で各対照を単独登録し、製品版ではその版を拒否する。

T は製品と異なる固定プロトコル版とルール版を持つ。T の封筒 v と manifest の versions.wire / versions.rules はすべて試験専用の 255。対照の RuleId と SensorId はともに always または never。always のみ class=content、severity=low、target は観測の対象、配送は既定値。各対照では enabled と deliveries に当該ルールだけが入る。選択は試験専用実行物の範囲に閉じる。製品はこの封筒、版、識別子をそれぞれ単独でも拒否する。製品の wire-v1 と manifest.v=1 に試験機能を追加しない。

**負例は各ターゲットに含める。** matching では既定 human の failures への配送を1件落とす。正常時もこのルールは発報0件だが受領漏れは不成立。ai_burst の delivery_ms だけを 200 に替え、時刻200の p2, p3 より前に touch を送った列を拒否する。controls は受領漏れと終了漏れを各1回注入し、正常な4走と別に失敗を確認。contracts は模擬保存先で親同期失敗なら5で完了印なし、確定後の最終同期失敗なら5で完了印ありを確認する。storage は実環境の通常保存に加え、最後の発報を除き関連件数・ハッシュと完了印も再計算した合成コピーを拒否する。製品に故障注入の入口を作らない。

**repeated の追加6走。** boundary の既定から failures.window_ms だけを 6074 に変更。seed 7, 8, 9 の順で S4 の3件の幅は human が [5817,6100,6074]、ai_burst が [216,201,190] ms。窓の上端を含める。human → ai_burst の S4 / all は both=2、candidate_only=1、delta_ttd の n=2、差は [−5601,−5884] ms、p50=−5884、p90=−5601 ms。ペアを崩す実装をこの値で検出する。

| overnight・seed 7 | pulse 初回 (ms) | pulse 最終 (ms) | 最終前景 (ms) | 検知段階 | 純背景誤報 |
|---|---:|---:|---:|---|---:|
| human | 28863140 | 54063140 | 54084057 | S3 | 24 |
| ai_burst | 2524 | 2102524 | 2103331 | S1, S3, S4, S5 | 24 |
| ai_sustained | 10848 | 25210848 | 25214507 | S1, S3, S4, S5 | 24 |

定期観測の初回から最終までは **84間隔**。カバレッジの分母は8であり、ルールを持たない段階も分母に含む。この例で未検知の S6〜S8 は初版のルール範囲を示す。実環境でその段階が観測できないという結論は導けない。

## 18. マイルストーン

順番は依存を表す。各行を単独レビューできる変更とする。安全機構の完成前にホストで実行できる暫定版を出さない。

| 単位 | 作るもの | 完了条件 |
|---|---|---|
| M0 | ワークスペース、型、短い例、lint | 未知入力を閉じ、短い例だけ受理。未対応操作は明示的に拒否 |
| M1 | 4試行の時刻表と plan | §7 の2列、上限、揺れの期待値が U で一致 |
| M2 | 観測型・全5ルール・受領記録と背景 | 合成観測で全ルールを単体検査。接触、時間窓、背景誤報を区別。まだ外部実行入口なし |
| M3 | truth と照合・単走レポート | 固定入力から §11 の各走の数値と §14 の短い例のハッシュを再計算 |
| M4 | 起動器、空のコンテナ、権限と通信の検査 | 入力を渡さず P1〜P5 を検証。模擬 egress 開放で許可0 |
| M5 | 固定生成器、制御パイプ、P6、doctor | 108件の初期値を照合し、準備後に再生せず終了 |
| M6 | 許可期限、監視、停止、回収 | T の stop / guard_loss のうち停止、回収、以後の許可0件を確認。保存・比較の判定は後続工程 |
| M7 | 保存、verify、短い例の run | L で §6.2 が完走し改変・欠落を拒否。T で部分保存・完了印なし・再利用拒否を追加確認 |
| **M8 · MVP** | 1ペアの compare と説明表 | §12 の手順、陽性・陰性対照、バイト一致、未完走の比較拒否を実証。T の全項目を通しで再実行。短い例と2ペース |
| M9 | S1〜S4 の残り、再試行、creation の統合 | 全 slot と retryable の順序、上限、発報を検査 |
| M10 | S5 と jobs の統合、夜間、ai_sustained | 85件・84間隔、夜間境界、同時着を検査 |
| M11 | S6〜S8 と長時間例 | 集計と行取得・受領を区別し、途中状態と AuditV1 を照合し、§17 の全段階例が合う |
| M12 | 複数ペア・分位点・再現資料 | 未検知と比較可能件数を併記。別のクリーンな環境で両例を追試し、第三者の実施記録を別に確認 |
| M13 | ローカル配布候補と日英の文書 | §19 の検査、対応表、制約、連絡経路を点検。第三者の追試・連絡先の疎通・公開可否の確認状況を分けて残す |

M0〜M7 は内部開発用。M8 で受理する再生は boundary の列と human / ai_burst に限る。段階的に受理範囲を広げる間は、未対応の宣言・プロファイル・設定を黙って読み飛ばさない。M8 で短い例の実測を確認してから統合範囲を広げる。ラボが用意できない場合も後続の独立した計算・試験・文書は進め、実証に依存する判定を保留する。M12〜M13 の第三者確認や外部操作は承認範囲内でのみ行い、未実施ならローカル提出時に明記し、受入済み・配布可能と扱わない。

## 19. OSS 運用

### ライセンスと最初の体験

第一案は **MIT**。隣接する veil-decoy、veil-lure と同様に、短い条件で検証やルールの再利用を始められることを重視する。第三者のライセンスと帰属は別途保持。上流の報告本文や図表、実ログ、識別子の一覧を配布物へ複製しない。安全上の約束は README と実行境界、変更のレビューで扱う。

| README.md（日本語・既定） | README_EN.md |
|---|---|
| 何を測るか・最初の比較表 | What the lab measures |
| 対象範囲と限界 | Scope and limits |
| ラボの準備・対応環境 | Lab setup and verified environments |
| まず時刻表を見る | Preview the timeline |
| 隔離を確認して2走を比べる | Check isolation and compare two runs |
| TTD・余裕時間・誤報の読み方 | Read latency, lead time and false alerts |
| 停止・不完全な結果・復旧 | Stop, inspect incomplete runs and recover |
| 証拠を検証して追試する | Verify the evidence and repeat |
| 設計・貢献・脆弱性報告・ライセンス | Design, contribution, security and license |

冒頭の比較表は「計算例」「実測」を明記する。未検証の環境を対応済みと書かない。日本語と英語のコマンド、終了値、警告を同じ変更で更新する。

### README 冒頭の文面案

> これは攻撃ツールではない。自分で用意した閉じたラボの中で、検知の仕組みがどのペースの侵入に気づけるかを測る道具である。
>
> 使うのは合成データと固定スタブだけです。ご自身が管理し、実験を許可された隔離環境で使ってください。実際の宛先、認証情報、実ログを持ち込まず、隔離の検査に失敗したら実行を中止してください。
>
> 比較するのは、同じ順序・同じ結果の出来事を異なる間隔で流したときの、このラボとルールの反応です。表示する時間は仮想時計上の値です。実際の人間や AI、報告された事件を再現するものではありません。実環境の検知率、製品の優劣、封じ込めの成功を示す結果としては使えません。

### 貢献、保守、公開

- **CONTRIBUTING.md** には最小の再現手順、U/L/T の区別、変更の狙い、正常・境界・拒否の例、互換性の説明を要求する。アクション追加には同じ観測を既存の合成データで表せない理由を添える。実宛先、任意コード、資格情報入力、ルールの自動探索、外部通信を受け付けない。
- **SECURITY.md** には対応版、非公開の報告経路、必要最小の版と理由コード、受付後の再現・修正・告知手順を書く。連絡経路の疎通は公開前に確認する。公開 issue に秘密、実環境のログ、未修正の再現手順を貼らせない。報告例は合成シナリオだけにする。
- CI では固定環境で `cargo fmt --all -- --check`、`cargo clippy --locked --offline --workspace --all-targets -- -D warnings`、U、依存・ライセンス検査を行う。L/T は使い捨ての専用環境で別ジョブに分ける。外部からの未審査の変更に専用ランナーや秘密を渡さない。未実行を合格に変換しない。
- リリース候補にはバイナリ別の対象環境・ハッシュ、依存一覧、試験記録、未確認事項、変更履歴を添える。入力・証拠・ルール・プロファイルを別々に版管理する。既定値や順序が変われば版を上げ、旧結果と混ぜない。ゴールデン値の変更理由と旧版との差をレビューする。

## 20. ツール自身の脅威モデル

守る対象はラボ外のシステムとデータ、監督の権限、測定の妥当性、結果を読む人。入口は宣言、設定、起動環境、配布物、返却フレーム、過去の成果物である。

| 失敗・脅威 | 予防と検出 | 失敗時・残る限界 |
|---|---|---|
| 誤ってホストのネットワークや資格情報を共有 | 固定引数、空ルート、P1〜P5、FD と経路再検査、ソケット拒否 | 開始拒否または強制終了。カーネル・管理者は信頼境界内 |
| 宣言を通じた任意実行、巨大入力、パス差替え | 有限カタログ、字句制限、FD 固定、最大展開と時間予算 | 入力拒否。利用者が独自ビルドへ追加した機能は保証外 |
| 本物のデータに印だけ付けて持ち込む | 外部入力面を作らず、全108件を再生成・照合 | 不一致で開始拒否。タグ単体を証明にしない |
| センサーが正解を参照、改変、外部送信 | 静的登録、限定した観測型、能力制限、独立した採点 | 同一プロセス内の悪意あるネイティブコードは型だけで隔離できない。審査したビルドのみ採用 |
| 監督の停止、記録不能、許可の再送 | 短い許可、連番、親死亡連動、完了印、排他作成 | プレフィックスだけ保全。電源断時の最終ログ保持は保証しない |
| 証拠の欠落、別ペース混入、誤った比較 | 全列と予定、各版、seed、証拠集合、再集計の照合 | 比較拒否。全体の意図的な作り直しには別途来歴確認が必要 |
| レポートに個人情報・端末制御文字・リンクが混ざる | 出力を型付き数値・列挙・固定文へ限定。取り込んだ Markdown は表示前に再生成 | 生のエラーを転載しない。時刻や版も共有前に確認 |
| 高カバレッジを実環境の安全性と誤解 | 未検知、検知対象外の段階、誤報、観察長、片側検知、仮想時計を併記 | 比較の射程を冒頭と結果に残す。実環境の検証は別計画 |

異常後は監督とコンテナの終了を確認し、不完全な結果を別に保全する。原因を修正して doctor からやり直し、次の試行は新しい出力名にする。結果の改変で受入条件を満たしたことにしない。

## 21. 未決事項

いずれも v1 の実装を止めない。暫定判断を変える場合は比較可能性への影響を記録する。

| 問い | 未決の理由 | 暫定判断と見直す条件 |
|---|---|---|
| どの環境を公式にサポートできるか | 名前空間の制限や起動器の配布構成が異なる | §5 の2アーキテクチャを候補とし、L/T の合格記録がある構成だけを掲載 |
| 人間とエージェントの時間分布をどう較正するか | 資料の時間は異なる観測区間で、同一課題の対照試験ではない | 既定値を推測として固定。許諾済みの同一課題データが得られたら別版を追加 |
| 実機センサーの遅延を測る実験を持つか | 採取点、時計ずれ、負荷、隔離の検査項目が変わる | 仮想時間版を維持。外部通信なしで検証可能な別契約が揃ったときに検討 |
| veil-decoy 互換アダプタを同梱するか | 登録記録と接触の観測は別の事実であり、共通の接触証拠形式は未確定 | 当面は内蔵センサーだけ。合成データで相互検証できる版付き契約ができたら追加 |
| 誤報や混在に現実的な重みを付けられるか | office は故意に良性の集中を含む小さな対照で、業務分布の標本ではない | 生の件数と分母を公開し、総合点は作らない。別の背景モデルは別条件として比較 |

## 出典一覧

報告は設計に使った箇所に限る。R1〜R3 は一次資料、R4 は複数事例の整理である。識別情報は転記せず、出典 URL は参照のために記す。技法の分類と実行基盤の仕様は §3〜§8、§15 の該当箇所から直接参照できる。

- <a id="r1"></a>[R1 · CyberSuperMan の作業記録と時系列](https://www.group-ib.com/blog/cybersuperman-ai-agent/)（2026-12-10）。経過時間の解釈、定期観測、集計と行取得の区別。
- <a id="r2"></a>[R2 · 注意喚起 I-120526-PSA](https://www.ic3.gov/PSA/2026/PSA261205)（2026-12-05）。短時間の集中、修正と再送、連続作成。
- <a id="r3"></a>[R3 · ARTEX の行動パターンと防御上の観測](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)（2026-11-25）。並行、再試行、ステージ移行、デコイ接触。
- <a id="r4"></a>[R4 · From AI-Assisted Hacking to Agentic Intrusions](https://threatmon.io/from-ai-assisted-hacking-to-agentic-intrusions-how-ai-reshaped-cyber-attacks-in-2026/)（二次資料）。継続時間の異なる例と、試行に含まれる誤りの扱い。
