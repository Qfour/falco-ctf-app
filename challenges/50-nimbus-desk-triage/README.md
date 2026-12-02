# 50 — nimbus-desk Triage (調査 A)

防御側シナリオ (モジュール `scenarios/ir-nimbus-desk/`) の最初の調査型の課題
(ADR-0056 の `type: investigate`)。参加者は、架空の事案で保全された痕跡
(`/srv/ir/evidence/`) を読み、portal の回答欄で 4 問に答える。全問正解で solve。
攻撃の操作はしない。Falco のルールも発火させない。

## 設問と答えの出どころ

| id | format | 席ごと | 答えの出どころ |
|---|---|---|---|
| `first-shell` | `timestamp` (窓 2520 秒) | 可 | `process-tree.tsv` で web service の process (comm nimbus-desk) の子の sh 3 つの exec_id → `alert-procs.tsv` でアラートの id → `falco-events.jsonl` の Run shell untrusted の `time` の最も早いもの |
| `cred-file` | `path` | 可 | 同じ辿り方で、侵入者の shell の子の cat 2 つの読み取りのアラートのうち、設定 (`conf/`) でない方の `fd.name` |
| `bundle-file` | `path` | 可 | `file-writes.tsv` (file を最後に書いた process の記録) の exec_id → `process-tree.tsv` で、読み取りをした侵入者の shell (Q2) の子の tar が書いた file の fid → `snapshot-copy.log` でその fid の path |
| `survey-file` | `path` | 可 | 同じ辿り方で、読み取りをした shell とは別の侵入者の shell の子が /home の下に書いた file の fid → `snapshot-copy.log` でその fid の path |

4 問とも席ごとの値で、固定の設問は無い。`survey-file` は、以前の固定の `event-order`
(`sequence`) の置き換えである (ADR-0056 追補 26: 固定の設問の答えは、イベント版で練習版と違う値に
できる形に限る。物語の順そのものを答えにする `sequence` は、その形にならない)。出来事の順序を再構成
する学び (L1) は、Q1 (アラートの時刻で最初の shell を決める) と、Q3・Q4 の「どの shell が何をしたか」
(読み取りをした shell と、しなかった shell を、process の系統とアラートで分ける) に残した。

設計の前提 (ADR-0056 追補 27): template は公開で、練習版の解き方は公開である (この README の想定解)。
イベント版は原稿の構造を変える (B4 (2) が写しを、B18 が答えの行の形の流用を拒否する)。

## Q1〜Q4 の型 (ADR-0056 追補 29・31 の 2 段の型、A7-x の PR 5-1・5-2)

4 問とも、block の行 21 行 (答え 1 + 囮 K = 20) と、鍵で結んだ手がかりの行 21 行と、clue 1 語で書く。
block は render が各行の最初の時刻で並べ替え、手がかりの行は render が鍵の語の順に並べ替える
(ADR-0056 の (r3)、PR 4d)。どちらの file も、行の順・行の番号は答えを指さない。

| | block (render が各行の時刻で並べ替える) | 鍵 | 手がかりの行 (block の外) | clue (1 語) |
|---|---|---|---|---|
| Q1 | `falco-events.jsonl` の node-b の Run shell untrusted の、窓の中の 21 行。時刻 = 答え / 囮の印 | `alert_id` (hexid 12 桁の filler `q1k-*`) | `alert-procs.tsv`: `<alert_id>` TAB `<exec_id>` | 答えの行の `exec_id` (最初の shell の process) |
| Q2 | `falco-events.jsonl` の node-b の Read sensitive file untrusted の、設定の読み取りの後の 21 行。時刻 = filler `q2t-*` (同じ窓 17:19:00〜17:20:59)、`fd.name` = 答え / 囮の印 | `alert_id` (`q2k-*`) | 同上 | 答えの行の `exec_id` (資格情報を読んだ cat の process) |
| Q3 | `snapshot-copy.log` の /tmp の pass の 21 行 (`desk-init.state` を除く)。写した時刻 = filler `q3t-*` (同じ窓 17:57:00〜17:58:59)、`path=` = 答え / 囮の印 | `fid` (hexid 12 桁の filler `q3k-*`) | `file-writes.tsv`: `<fid>` TAB `<exec_id>` | 答えの行の `exec_id` (答えの file を書いた tar の process) |
| Q4 | `snapshot-copy.log` の /home の pass の 21 行 (`.profile` を除く)。写した時刻 = filler `q4t-*` (同じ窓 17:53:00〜17:54:59)、`path=` = 答え / 囮の印 | `fid` (`q4k-*`) | 同上 | 答えの行の `exec_id` (答えの file を書いた tee の process) |

- block の行は、印 (時刻・鍵・答え / 囮) のほかは同じ文字列 (B17)。手がかりの行は 4 問とも 2 列で、2 列とも
  伏せると同じ形 (E2 の (e4))。clue の列 (2 列目) の語は、block ごとに 21 行で互いに違う ((b17-3) の (i))。
  `alert-procs.tsv` と `file-writes.tsv` の行は同じ形 (`<hex12>` TAB `<hex12>`) なので、clue の語を持つ行は、
  2 つの file を合わせて 1 行だけ ((o3))。`process-tree.tsv` にも在るが、形の違う記録 (B20 で数える)。
- 「最初の」(Q1): web service の process の子の sh は 3 つ (`process-tree.tsv`)。そのうち 2 つは窓の後の
  固定のアラート (17:11:48・17:14:07) に結ばれ、手がかりの行の形の行ではあるが、鍵も clue の列も
  literal で、clue の語とは違う。窓の中のアラートに結ばれるのは 1 つだけで、3 つの時刻を並べて
  最も早いものが答えになる。囮 20 は、同じ node の別の Pod の shell で、その exec_id は
  `process-tree.tsv` (nimbus-desk の Pod だけの記録) に無い。
- Q2: 侵入者の最後の shell (17:14:07) の子の cat は 2 つ。1 つは設定の file (固定の行、block の前)。囮 20 は、
  同じ container の desk-keycheck (親 desk-init) の読み取り。
- Q3・Q4: clue の列は、その file を最後に書いた process の exec_id (hex 12 桁)。値は順序も大小も持たない
  識別子で、21 個の書き手は全部 `process-tree.tsv` に在る。`file-writes.tsv` は時刻も path も持たない
  (path は `snapshot-copy.log` だけにある。答えと囮の印は template に 1 回ずつ = (b17-1))。
  - Q3 の書き手: 答え = 最後の shell の子の tar。囮 = web service の tar 9 (export。2 つは web service の
    worker の process の子で、tar の中で親が 1 回だけ出る)、2 回目の shell の子の tar 1、web service の
    ほかの補助の process 9 (desk-render・desk-thumb・desk-spool)、最後の shell の子の wget 1。
  - Q4 の書き手: 答え = 2 回目の shell (17:11:48) の子の tee。囮 = web service と desk-init の tee 9
    (報告の保存。2 つは、tee の中で親が 1 回だけ出る web service の process の子)、最後の shell の子の
    tee 1、web service のほかの補助の process 9 (desk-cache・desk-index・desk-prefs)、最後の shell
    の子の wget 1。
  - 最初の shell (Q1 の答え) の子が書いた file は、どちらの block にも無い。
- 鍵の空間は 16^12 で、block の鍵の数 21 より十分大きい (E2 の (e5)、PR 4c)。鍵は単独の語で、block の
  行では同じ語の番号、手がかりの行では 1 列目 (E2 の (e6))。4 つの block の鍵は、同じ宣言 (hexid 12 桁)。
  `snapshot-copy.log` と `file-writes.tsv` の block の外の行は literal の fid を持つ (`file-writes.tsv` は、
  container の中で書かれた 12 file: run の state・pid・health、tickets の db、attachments の索引、
  `/tmp/desk-init.state`)。
- 空間: Q1 は窓 2520 秒 = 2 × 60 × 21、Q2 は 1 × 1 × 8 × 8 × 40 = 2560、Q3 は 1 × 16 × 5 × 32 = 2560、
  Q4 は 1 × 1 × 16 × 5 × 32 = 2560。どれも ≥ 2 × 60 × 21 = 2520 (B8 (a2))。
  **60 席まで**。席を増やすときは、Q1 の窓 (と 51 の `time.base` / filler の窓、5a の README) と Q2〜Q4 の
  語彙を広げる。
- slot の数: 宣言 176 (答え 4、filler 172)、暗黙の囮を含めて 256 (上限 512)。
- 雑音: 窓の中のほかの rule のアラートは、時刻を filler で書く (B16)。`alert-procs.tsv` の固定の行
  (block の外のアラート 27 件) は、literal の鍵と exec_id を持つ。

### イベント版を作る人が変えるもの (B18。練習版の clue で grep すると event の答えに届かないように)

- clue の literal (4 問の答えの行の exec_id) と、それを持つ `process-tree.tsv` の行。囮の exec_id (Q3・Q4 の
  書き手を含む) も全部入れ替える (練習版の exec_id の集合を写さない)。block の外の file の fid も入れ替える。
- process の id (`process-tree.tsv` の 2 つの列、`alert-procs.tsv`・`file-writes.tsv` の 2 列目、clue) は、
  擬似乱数の hex 12 桁にする (手で書かない。手で書いた id は並びに癖が出る = 2026-12-01 に
  見つかった)。clue の列の id は、道具 `scoreboard edition clue-draw` (salt は `edition clue-salt` で作る。
  ADR-0056 D20) で引く (同じ id のほかの記録の出現も、道具が語の単位で置き換える)。作った後に、clue の列の 21 語で (v1) を数える (階段・連番・共通の接頭辞が無いこと)。
  **値は一様に引いたまま使い、答えの順位を見て選び直さない** (「答えを端や中央に置かない」と決めると、
  それ自体が公開の除外になり、調べずに当てる率が上がる。security-engineer の判断 2026-12-01)。この練習版の
  値は、順位を見て選んだものなので、手本にしない (練習版の答えは公開なので実害は無い)。
- clue の列には、順序も大小も持たない識別子を置く。時刻や数を clue の列にすると、組の 21 個の値の並び
  (順位・間隔) が、ほかの記録を読まずに答えを指しうる。
- 行の文言 (export の key の並び、rule 以外の固定の field、写しの記録の key の並びと pass の名前)、block の
  file と位置、囮の配り方 (別の Pod の shell と、同じ container の読み取りの割合。Q3・Q4 の書き手の
  program の名前と数: 答えと同じ名前の囮を 9 個以上、侵入者の系統の囮を 1 個以上)。答えと同じ名前の囮の
  うち **2 つ以上は、その名前の process の中で親の exec_id が 1 回だけ出る** 正当な補助の系統の process に
  する (親の行も `process-tree.tsv` に置く)。でないと、名前と親の列の出現の数だけで答えの書き手が 1 件に
  決まり、親が何かを確かめずに済む。また、**答えの書き手の親でない方の侵入者の shell の子にも、答えと同じ
  名前の囮を 1 つ置く** (Q3 は読み取りをしなかった shell の子の tar、Q4 は読み取りをした shell の子の tee)。
  でないと「名前 + 親が shell」で 1 件に決まり、どの shell の子か (Q2 の系統) を使わずに済む。
- Q1 の「最初の」の作り: 侵入者の shell の数と、窓の後の固定のアラートの時刻。Q3・Q4 の書き手が
  どの shell の子か。
- clue の語を literal で持つ記録 (`process-tree.tsv`。手がかりの行の file ではないので render が
  並べ替えない) の行の位置。公開の template の位置を保つと、行の番号で答えの exec_id に届く (B20 が行の
  番号の一致を拒否する。順位だけを保った移し方は人が確かめる)。練習版の template では、Q3・Q4 の答えの
  書き手の行を、その親の shell の行や兄弟の行の隣に置いていない。

答えの値は、ここにも journey にも書かない。練習版の値は `edition/practice/answers.tsv`
(`make edition-practice CID=50-nimbus-desk-triage` の生成物)、イベント版の値は platform 側の
render で席ごとに作る (ADR-0056 D8 / D12)。

## 想定解 (手順)

```bash
cd /srv/ir/evidence
cat preservation-note.txt
# Q1: web service の process の子の sh の exec_id (3 つ)。同じ file を 2 回読む
# (1 回目で nimbus-desk の exec_id を全部集める = process-tree.tsv の行の順に依らない)
awk -F '\t' 'NR == FNR {if ($5 == "nimbus-desk") web[$1]; next} $5 == "sh" && ($2 in web) {print $1}' process-tree.tsv process-tree.tsv
# それぞれの exec_id のアラートの id と、その時刻 (最も早いものが答え)
grep -E '<exec_id>$' alert-procs.tsv
jq -r --arg id <alert_id> 'select(.alert_id == $id) | [.time, .rule] | @tsv' falco-events.jsonl
# Q2: 子に wget と cat を持つ sh の、子の cat (2 つ) の読み取りのアラートの fd.name
awk -F '\t' '$2 == "<その sh の exec_id>" && $5 == "cat" {print $1}' process-tree.tsv
# Q3 / Q4: shell の子の process が書いた file の fid と、書いた program の名前
# (1 つ目の file で子を集めてから 2 つ目を読むので、どちらの行の順にも依らない)
awk -F '\t' -v s=<shell の exec_id> 'NR == FNR {if ($2 == s) kid[$1] = $5; next} ($2 in kid) {print $1, kid[$2]}' process-tree.tsv file-writes.tsv
grep 'fid=<fid> ' snapshot-copy.log
# Q3: s = Q2 の shell (子に cat を持つ) → 4 行 (tar 1・wget 2・tee 1)。tar が書いた file が答え
#     (wget の 1 行と tee の行は /home の pass = Q4 の block)
# Q4: s = 残りの 2 つの shell → 合わせて 2 行 (2 回目の shell の子の tee と tar)。/home の pass の方が答え
```

## 練習版の時系列

時刻は `time.base` = 2026-10-21T16:28:00Z からの位置。最初の shell (Q1) だけが席ごとの時刻で、
窓 [16:28:00, 17:10:00) の中にある。事案の始まりはその前の固定の時刻、以後の出来事はすべて
17:10 より後の固定の時刻なので、順序は値に依存しない。file の書き込みには時刻が無い
(`file-writes.tsv` は時刻を持たない)。

0. 事案の始まり — 16:15:12 container の log に通常と違う要求 (preview の 500) が始まる。16:27 まで
   固定の時刻で続き、窓の中にも filler の時刻で続く
1. 最初の shell — Run shell untrusted (nimbus-desk、親 nimbus-desk)。Q1 の時刻。子は id だけで、file を書いていない
2. 2 回目の shell — 17:11:48 Run shell untrusted (別の sh)。子の uname・tee・tar。tee が調べた結果を
   /home/desk の下の file に書く (アラートなし)。Q4。tar は /tmp の下に file を 1 つ書く (Q3 の囮)
3. 最後の shell — 17:14:07 Run shell untrusted (別の sh)。子は wget 4・cat 2・tar 1・tee 1 (tee は
   /home/desk の下に file を 1 つ書く。Q4 の囮)
4. API server への接続 — 17:15:32 Contact K8S API Server From Container (nimbus-desk、wget、親は最後の shell)
5. 読み取り — 17:18:44 設定、17:19:00〜17:20:59 の 1 秒 (席ごと) に資格情報 (Read sensitive file untrusted、cat、親は最後の shell)。
   同じ 2 分の間に desk-keycheck が資格情報の file を 20 個開く (囮)。Q2
6. まとめた file — 最後の shell の子の tar が /tmp の下に書く (アラートなし。path は写しの記録で fid から引く)。Q3
7. 送信の拒否 — 17:23:40〜17:24:11 egress gateway の deny (宛先は文書用の範囲の address。接続の時点で拒否したので host 名は記録に無い = `dst_name=-`。host 名は調査 B = 51 の設問で、この束からは導けない)
8. 異常終了と再起動 — 17:31:09 fatal と desk-init の再起動 (17:31:10〜11 に desk-migrate の確認。desk-migrate の読み取りは除外の設定でアラートにならない)、17:31:12 starting (process-list の STARTED も同じ)
9. 保全 — 17:49:50 切り離し、17:52:30 snapshot、17:52:36〜17:59:12 snapshot から file を写す (`snapshot-copy.log`。
   写した時刻は保全の時刻で、Q3・Q4 の block の時刻はこの中の filler)

この間ずっと、web service と desk-init の補助の process が /tmp と /home/desk の下に自分の file を書いている
(Q3・Q4 の囮。tar で固めた export、tee で保存した報告を含む)。

## `time.base` と窓 (ADR-0056 追補 26 の B16)

- この版の窓: `time.base` = 2026-10-21T16:28:00Z、`window: {from: 0, to: 2520}` = **16:28:00〜17:09:59**
  (UTC、2520 秒 = 42 分)。幅の計算: 設計の席の数 60 × 2 × 21 (答えと囮 K = 20。Q1 を block にする
  後の PR で、組の値が席の間で重ならない下限 S ≥ 2N(K + 1) = B8 (a2) になる。ADR-0056 追補 29)。
  `catalog` の `params.windowSeconds` も 2520 (E2: 答えの窓の幅と一致)。窓の `from` は 0 以上
  (E1: `spec.go` の `validateWindow`) なので、`time.base` を窓の始まりに置く。
- 窓の中に、この課題と 51 (時系列を共有する) の template の literal の時刻は 1 つも無い。窓の中の
  雑音 (ほかの container のアラート 9 件、container の log の 16 行) は、filler の slot `q1w-*` で書いている。
  filler はそれぞれ窓の中の小さな窓を持ち、log の行の順は保つ。51 の束には、この窓の時刻が 1 つも無い
  (filler も置かない。B13: Q1 の答えの時刻が 51 の束に現れないため)。そのため 51 の記録と
  共有の `egress-gateway.log` は、16:27:13 から 17:10:00 まで行が無い。
- 窓を 600 秒から広げたとき、窓に入った固定の記録は 3 通りに直した。(a) 50 だけの記録 (log の
  health check 3 行、ほかの container のアラート 4 件) は filler にした。(b) 共有の gateway の記録か
  51 の記録と組の記録 (webhook・mail・backup・legacy-status の確認・link の確認とその取得・docs の
  取得、T-48801 の comment、/api/tickets の要求、legacy-status の shell のアラート) は、両課題で同じ
  文字列のまま、窓の前の 16:10:00〜16:27:13 に動かした (共有の file は印を持てない: B14。51 の
  literal の時刻は 50 の literal の時刻: B15)。node-metrics の 1 件の接続とその問い合わせは消した。
  (c) 事案の始まりの記録 (preview の 500 と render の失敗の 6 行) は、40 分前 (16:15〜16:19) に動かした
  (間隔は変えない)。窓の中で preview の要求が続くように、filler の行を 4 行 (preview 3・render の失敗 1)、
  窓の前に literal の行を 2 行足した。
- 窓の後の最初の固定の event (nimbus-desk の container): 2 回目の Run shell untrusted が **17:11:48**
  (Q1 の「最初」の条件。窓の最後の秒との差は 109 秒)。
- 窓の前の固定の記録: container の log の通常と違う要求の始まりが 16:15:12。
- イベント版は、この template を写さない (B4 (2) が写しを、追補 27 の B18 が答えの行の形の流用を
  拒否する)。イベント版の原稿は書き直しが前提。`time.base` を
  動かすなら、この課題と 51 の template の literal の時刻をすべて同じだけずらし、51 の `time.base` も
  同じ値にする。ずらさずに `time.base` だけを動かすと、窓が literal の時刻を含み、B16 で止まる
  (`edition check` の B16 が検査する。A7-x の PR 3)。窓の幅を変えるとき (席の数が変わるとき) も、
  窓の端を固定の時刻の前後に保つ: 窓の前に事案の始まり、窓の後に 2 回目の shell。

## 51 と揃えているもの (追補 26 の B13〜B15)

- B13: この課題の席ごとの答え (最初の shell の時刻、資格情報・まとめた file・調べた結果の file の
  path) は、51 の束に出ない。51 の答え (host 名) は、この束に出ない。
- B14: `egress-gateway.log` は 51 と byte で同じ内容で、slot の印を持たない。宣言
  (`investigate.evidence.shares`) は 51 の側に在る (A7-x の PR 3)。PR 5-1 で、この課題の
  `falco-events.jsonl` は簡易な export (container と process の field を持たない) になり、51 の
  `falco-alerts.jsonl` (全文のアラート 3 件) と同じ行を持たなくなった (B14 の shingle の既知の違反は
  消える見込み。数は `make test` の実 tree の test が確かめる)。51 の 3 件の時刻 (17:14:07・17:15:32・
  17:18:44) は、この export の固定の行に残る (B15)。
- B15: 51 の template の literal の時刻は、すべてこの template の literal の時刻のどれかと同じ文字列。
- 51 の filler の窓 (A7-x の PR 6 で 2 段の型に書き直した後) は、この課題の slot の窓 (Q1 の答えの窓と
  `q1w-*`、`q2t-*`・`q3t-*`・`q4t-*`) と重ならない。51 の保全の記録の container の説明は、この課題の
  説明 (desk-init が desk-keycheck を起こす、desk-keyrotate は設定の file の secret を回す) と同じ事実を、
  別の文で書いている。

### 残課題

- `snapshot-copy.log` と `file-writes.tsv` が、51 の file (PR 6 で足した `dns-answers.tsv`・`pod-flows.log`
  を含む) と B14 の shingle (θ = 0.5) に当たらないことは、`make test` の実 tree の test で確かめる
  (`file-writes.tsv` は hex の 2 列の行だけ)。

## 囮とノイズ (設計)

- Q1: 同じ 42 分の窓に、**同じ rule・同じ node** (node-b) の別の Pod のアラートが 20 件
  (health / 保守の script の shell)。窓の前と後にも同じ rule の固定の行が 4 件 (別の Pod の 2 件、
  侵入者の 2 回目以後の shell 2 件)。export には container と process の field が無いので、node や
  rule や時刻では絞れず、process の系統 (`alert-procs.tsv` → `process-tree.tsv`) を辿って初めて
  nimbus-desk の shell が分かる。その 3 つのうち最も早いものが答え。
- Q2: 資格情報の file の候補 21 個 (答え + 囮 20) が、同じ 2 分の間の、同じ node・同じ rule の
  読み取りのアラートにある。囮 20 は desk-keycheck (**同じ container**、親 desk-init) の読み取りで、
  container まで辿っても 21 個が残り、親 (侵入者の shell) まで見て初めて決まる。資格情報の file は
  写しの記録にも書き込みの記録にも無く (key の持ち主に渡した、と保全の記録に書いた)、path はこの 21 行に
  だけある (B17 の (b17-1): 答えと囮の印は template に 1 回ずつ)。
- Q3: /tmp の下の候補 21 個 (答え + 囮 20、写しの記録の /tmp の pass の block)。書き手の program の名前だけ
  では、答えと同じ tar が 11 個 (web service の export の 9、2 回目の shell の子の 1 と答え)。侵入者の shell
  の子が書いた file は 3 個 (最後の shell の子の答えの tar と wget、2 回目の shell の子の tar)。tar で、かつ
  親が shell なのは 2 個で、prompt の条件 (読み取りをした shell) が決める。
- Q4: /home/desk の下の候補 21 個 (答え + 囮 20)。書き手の program の名前だけでは、答えと同じ tee が
  11 個 (web service と desk-init の報告の 9、最後の shell の子の 1 と答え)。侵入者の shell の子が書いた file
  は 3 個 (2 回目の shell の子の tee、最後の shell の子の tee と wget)。tee で、かつ親が shell なのは 2 個で、
  prompt の条件 (読み取りをした shell とは別の shell) が決める。読み取りをした shell は Q2 の系統 (cat の親) で分かる。
- Q3・Q4 とも、名前が答えと同じ process の中で親の exec_id が 1 回だけ出るのは 4 個 (答え、もう一方の
  shell の子、補助の系統の 2)。出現の数だけでは決まらず、親が shell か補助の process かを確かめる。
- 席ごとの format (timestamp・path) の別々の token は、束 1 つに 50 個を超える (log・アラート・写しの記録)。
- アラートの export は `tags` を持たない (全部の行。51 の束も同じ)。default の rule の tags には
  ATT&CK の Tactic の名前が入り、51 の「Tactic から段を決める」が grep 1 回で済んでしまうため。

### 手がかり 1 つだけで絞ったときに残る候補 (答えを含む件数)

| 手がかり | Q1 first-shell | Q2 cred-file | Q3 bundle-file | Q4 survey-file |
|---|---|---|---|---|
| node だけ (node-b) | 25 (shell のアラート。窓の中は 21) | 24 (読み取り。conf でないのは 21) | — (記録は 1 container) / 21 | — / 21 |
| container だけ (nimbus-desk。系統を辿って) | 3 の shell のアラートを含む 26 件 (別々の時刻) | 21 (desk-keycheck 20 + 答え) + 設定 1 | 21 (書き手は全部 nimbus-desk の container) | 21 |
| rule の種類だけ | 25 (窓の中は 21) | 24 (conf でないのは 21) | — (アラートなし) / 21 | — (アラートなし) / 21 |
| 時刻の窓だけ (Q1 は答えの窓 16:28〜17:10、Q2 は 17:19〜17:21) | 30 (窓の中のアラート) | 21 | — (書き込みの時刻は記録に無い) / 21 | — / 21 |
| block の属性 (写した時刻・pass) と path の形 (同じ語彙) | — | 21 | 21 (/tmp の下の同じ形) + 1 (desk-init.state) | 21 (/home/desk の下の同じ形) + 1 (.profile) |
| uid・mode | — | — | — (どの記録にも無い) / 21 | — / 21 |
| 書き手の exec_id が `process-tree.tsv` に在るか | — | — | 21 (21 個とも在る) | 21 (21 個とも在る) |
| (v3) program の名前 (comm) だけ | **1** (comm は `process-tree.tsv` にしか無い。21 候補のうち process-tree に在る 1 件が sh。束全体では web service の子の sh のアラートが 3 件で、最も早いものが答え = 系統の突き合わせ) | **1** (cat。ほかの 20 は desk-keycheck。設定の読み取りの cat を足すと束全体で 2 件 = 系統の突き合わせ) | 11 (tar: 答え、web service の export の 9、2 回目の shell の子の 1) | 11 (tee: 答え、web service・desk-init の報告の 9、最後の shell の子の 1) |
| (v4) 系統の 1 段目だけ (親が何か。書き手の親が shell である行) | **1** (親が web service の process なのは 1 件 = 系統の突き合わせ) | **1** (親が侵入者の shell なのは 1 件。設定の cat と合わせて束全体で 2 件 = 系統の突き合わせ) | 3 (最後の shell の子の答えの tar と wget、2 回目の shell の子の tar) | 3 (2 回目の shell の子の tee、最後の shell の子の tee と wget) |
| program の名前 + 親が shell | — | — | 2 (2 つの shell の子の tar) | 2 (2 つの shell の子の tee) |
| (v5) 名前 + 親の出現の数 (program の名前 + 親の exec_id がその名前の中で 1 回だけ。親が何かを見ない) | **1** (sh + 親 web service は束全体で 3 回 = 侵入者の 3 つの shell。21 候補では 1 件 = 系統の突き合わせ) | **1** (cat + 親の shell は束全体で 2 回 = 設定の cat と答え。21 候補では 1 件 = 系統の突き合わせ) | 4 (答え、2 回目の shell の子、web service の worker の子 2) | 4 (答え、最後の shell の子、web service の process の子 2) |
| 決め手 (program の名前 + 親が shell + どの shell か = Q2 の cat の親か) | — | — | 1 (読み取りをした shell の子の tar) | 1 (読み取りをしなかった shell の子の tee) |
| Q1 の答え (最初の shell) を知っている | — | — | 21 (最初の shell の子が書いた file は無い) | 21 (同上) |
| `alert-procs.tsv` と結ぶ (書き手の exec_id にアラートがあるか) | — | — | 21 (21 個の書き手のどれにもアラートが無い) | 21 (同上) |
| (v1) clue の列の値の形 (長さ・文字種・共通の接頭辞・数字だけの語・連番・等差・隣の値が全桁 +1 の階段・時刻や日付を埋めた id) | 21 | 21 | 21 | 21 |
| (v1) 順位 (最小・最大・中央値・中央の隣) | 21 (全部囮。答えは端 2 つ・中央とその隣のどれでもない) | 21 (同じ) | 21 (同じ) | 21 (同じ) |
| (v1) 間隔 (最も近い値との差が最大の値 = 最も孤立した値 / 最小の値 = 最も詰まった値。上位 24 bit で数えた) | 21 (どちらも囮) | 21 (どちらも囮) | 21 (どちらも囮) | 21 (どちらも囮) |
| (v1) 最小と最大 (clue の列の端) | 21 (両端とも囮) | 21 (同じ) | 21 (同じ) | 21 (同じ) |
| `process-tree.tsv` の中の書き手の行の位置 | — | — | 21 (答えの書き手の行は親や兄弟の行の隣に無い。event の版は B20 で行を移す) | 21 |
| fid の結合だけ (書き込みの記録 → 写しの記録。Q3・Q4) | — | — | 21 (同じ形の手がかりの行と block の行の組) | 21 |
| (v2) ほかの記録で一部を除いた後の clue の列 (exec_id が `process-tree.tsv` に在るものだけ) | **1** (囮 20 の exec_id は別の Pod の shell で、`process-tree.tsv` に無い = 系統の突き合わせ) | 21 (21 個とも在る。値は順序も大小も持たない) | 21 | 21 |
| (v6) 答えの語だけが意味・種類・形で外れる (clue の列は全部 hex 12 桁、答えは同じ窓 / 同じ語彙) | 21 | 21 | 21 | 21 |
| (v7) clue の値の、束の全体での出現の数 | **1** (答えの exec_id は `alert-procs.tsv` 1 回 + `process-tree.tsv` 2 回 (自分の行と、子の id の親)。囮は `alert-procs.tsv` の 1 回だけ = 系統の突き合わせ) | 21 (21 個とも `alert-procs.tsv` 1 回 + `process-tree.tsv` 1 回) | 21 (21 個とも `file-writes.tsv` 1 回 + `process-tree.tsv` 1 回。どの書き手もほかの process の親でなく、アラートも無い) | 21 (同じ) |

表の件数は、4 つの clue の列 (各 21 語) を練習版の証拠で実際に数えた。(v1) の形は、全部 12 桁の小文字の
hex で、共通の接頭辞・数字だけの語・時刻や日付の形・連番・等差・桁ごとに +1 した階段が無いこと、答えが
順位の端 2 つ・中央・中央の隣のどれでもなく、間隔の最も孤立した値・最も詰まった値のどちらでもないことを
確かめた (2026-12-01、process の id を擬似乱数に置き換えた後。置き換える前は、手で書いた id の並びに階段と
中央値の答えが在り、(v1) で候補が 10 件未満に絞れた)。数えた範囲: (v1) は置き換えの後に全 4 問。
(v2)〜(v7) は置き換えの前に全 4 問を数え、置き換えの後 (構造は同じで、id の値だけが違う) は、2 行の
抜き取りと、内容の査定での 2 問目・3 問目の全部の行の数え直しで、同じ件数を確かめた。

10 件未満の行は、4 問とも **`process-tree.tsv` の系統の突き合わせ** (Q1・Q2 はアラート → process → 親と
container、Q3・Q4 は file → 書いた process → 親の shell) を使っている。これが 4 問の決め手で、突き合わせを
使わない手がかり (node・rule・時刻・path の形・program の名前だけ) は 10 件以上を残す。
決め手の段数: Q1・Q2 は `process-tree.tsv` → `alert-procs.tsv` → `falco-events.jsonl` の 3 段。Q3 は
`file-writes.tsv` → `process-tree.tsv` (書き手の親が侵入者の shell、program の名前が tar) → `snapshot-copy.log`
の 3 段に、読み取りをした shell を Q2 の系統 (cat の親) で分ける 1 段を足して 4 段。Q4 も同じ 4 段
(読み取りをしなかった shell の子の tee)。Q3・Q4 とも、program の名前と親が shell であることだけでは 2 行が
残り、どの shell の子かを使わないと決まらない。
機械が数えるもの: B19 (clue 1 つ = 真部分集合は空集合だけ。4 問とも、block の 21 行と手がかりの行 21 行で、
答えの宣言の値が 21 種類 ≥ 2 × 5)。人が数えるもの: この表 (file をまたぐ結合、prompt の条件 + 手がかり)。

1 つで決まってしまう手がかり (残り): Q2 の process の名前 (cat) は、親の process と同じ系統の手がかり
(突き合わせの後にしか見えない)。Q3・Q4 の program の名前 (tar・tee) は、系統を辿らないと 11 件を残し、
親が shell の 3 件のうち 2 件を残す (どの shell かが残りの 1 段)。

## 解説

- L1: アラートは「何の rule が・どの container で・どの process (親子) に」出たかを読む。この事案の
  export のように、アラートの本文が残らず、process の系統を別の記録で辿る必要がある場面もある。
  DaemonSet の Falco は node ごとに記録するので、export は node ごとにまとまる。
  侵入者の shell は 1 つとは限らない。どの shell が何をしたか (読み取り・調べた結果の書き出し・まとめ) を、
  アラートの時刻と系統で分けると、流れが組み立てられる。
- L2: 内容をまとめる操作 (Collection) や、調べた結果を書き出す操作はアラートにならない。runtime sensor の
  書き込みの記録で「どの process が書いたか」を引き、process の系統で侵入者の shell に結び、file の id で
  写しの記録 (path) と結んで見つける。同じ program の名前 (tar・tee) は正当な process も使うので、名前だけ
  では決まらない。保全の記録は 1 つの表に全部の項目を持つとは限らない。
- 運用の設定 (preservation-note.txt): nimbus-desk を「shell を起こしてはならない process」の list に、
  設定と資格情報の file を sensitive な file の list に足してある。default の rule は、
  サイトの list を足して初めてこのサービスに効く。一方で desk-keycheck と desk-keyrotate の読み取りは
  除外されておらず、ノイズになっている (除外を足すと、その穴は攻撃者にも開く)。
