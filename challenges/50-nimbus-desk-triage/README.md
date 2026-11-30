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
| `bundle-file` | `path` | 可 | `fs-inventory.tsv` (path を持たない file の表) で、資格情報の読み取り (17:19〜17:20 台) と最初の送信の拒否 (17:23 台) の間に mtime がある行のうち、`nimbus-desk.log` に同じ時刻の行が無いものの fid → `snapshot-copy.log` でその fid の path |
| `survey-file` | `path` | 可 | `fs-inventory.tsv` で、事案が侵入者の段に入った後 (最初の shell、API server への接続など。16:20〜17:15 のどこを区切りにしても同じ) から設定の file の読み取り (17:18:44) までの間に mtime がある fid → `snapshot-copy.log` で /home の pass の path に絞り、`nimbus-desk.log` に同じ時刻の行が無いもの |

4 問とも席ごとの値で、固定の設問は無い。`survey-file` は、以前の固定の `event-order`
(`sequence`) の置き換えである (ADR-0056 追補 26: 固定の設問の答えは、イベント版で練習版と違う値に
できる形に限る。物語の順そのものを答えにする `sequence` は、その形にならない)。出来事の順序を再構成
する学び (L1) は、`survey-file` の答えを特定する過程に残した: アラートの時刻を区切りにして、目録と
container の log を同じ 1 本の時系列に並べないと、囮と区別できない。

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
| Q3 | `snapshot-copy.log` の /tmp の pass の 21 行 (`desk-init.state` を除く)。写した時刻 = filler `q3t-*` (同じ窓 17:57:00〜17:58:59)、`path=` = 答え / 囮の印 | `fid` (hexid 12 桁の filler `q3k-*`) | `fs-inventory.tsv`: `<fid>` TAB `<mtime_utc>` TAB `10001` TAB `0644` | 答えの行の `mtime_utc` (読み取りと送信の拒否の間、log に行が無い) |
| Q4 | `snapshot-copy.log` の /home の pass の 21 行 (`.profile` を除く)。写した時刻 = filler `q4t-*` (同じ窓 17:53:00〜17:54:59)、`path=` = 答え / 囮の印 | `fid` (`q4k-*`) | 同上 | 答えの行の `mtime_utc` (侵入者の段の後、設定の読み取りの前、log に行が無い) |

- block の行は、印 (時刻・鍵・答え / 囮) のほかは同じ文字列 (B17)。Q1・Q2: 手がかりの行は 2 列とも伏せると
  同じ形 (E2 の (e4))。手がかりの行の clue の列 (2 列目) の語は、21 行で互いに違う ((b17-3) の (i))。
  clue の語を持つ行は、`alert-procs.tsv` に 1 行だけ ((o3))。`process-tree.tsv` にも在るが、形の違う記録。
- 「最初の」(Q1): web service の process の子の sh は 3 つ (`process-tree.tsv`)。そのうち 2 つは窓の後の
  固定のアラート (17:11:48・17:14:07) に結ばれ、手がかりの行の形の行ではあるが、鍵も clue の列も
  literal で、clue の語とは違う。窓の中のアラートに結ばれるのは 1 つだけで、3 つの時刻を並べて
  最も早いものが答えになる。囮 20 は、同じ node の別の Pod の shell で、その exec_id は
  `process-tree.tsv` (nimbus-desk の Pod だけの記録) に無い。
- Q2: 侵入者の最後の shell の子の cat は 2 つ。1 つは設定の file (固定の行、block の前)。囮 20 は、同じ
  container の desk-keycheck (親 desk-init) の読み取り。
- Q3・Q4: `fs-inventory.tsv` は path を持たない (path は `snapshot-copy.log` だけにある。答えと囮の印は
  template に 1 回ずつ = (b17-1))。clue の列は mtime で、手がかりの行の mtime は全部 literal、block ごとに
  21 個とも違う ((b17-3) の (i))。uid と mode は 21 行とも同じ (E2 の (e4))。size の列は持たない (手がかりの
  行は鍵と clue の列のほかが全部同じ = E2 の (e4) のもとでは、行ごとに違う偶然の属性を置けない)。clue の mtime は、目録の
  ほかのどの行 (同じ形の literal の行と、もう一方の設問の手がかりの行) にも無い ((o3) の「ちょうど 1 行」)。
  その mtime は `nimbus-desk.log` にも無い (答えの file は log に行を残さない) ので、clue の語を持つ
  記録は手がかりの行だけで、行を移す記録は無い (B20 で数える行が無い)。
- Q3 の「間」は、資格情報の読み取り (席ごと、17:19:00〜17:20:59) と最初の送信の拒否 (17:23:40) の間。
  設定の読み取り (17:18:44) から最初の拒否までの間に、目録の行は 3 行 (答えと、Q3 の囮の間の組 2。どの席の
  読み取りよりも後) で、囮の 2 行は `nimbus-desk.log` に同じ時刻の行がある (web service 自身の書き込み)
  ので、log の突き合わせで答えの 1 行になる。Q4 の「間」は、侵入者の段の後 (最初の shell・API server への
  接続など) と設定の読み取りの間。そこには目録の行が 19 行ある (答え、Q4 の囮の B 組 9、Q3 の囮の前の 9)
  ので、path (写しの記録の /home の pass) と log の突き合わせの両方が要る。
- 鍵の空間は 16^12 で、block の鍵の数 21 より十分大きい (E2 の (e5)、PR 4c)。鍵は単独の語で、block の
  行では同じ語の番号、手がかりの行では 1 列目 (E2 の (e6))。4 つの block の鍵は、同じ宣言 (hexid 12 桁)。
  `snapshot-copy.log` と `fs-inventory.tsv` の block の外の行 (41 file) は literal の fid を持つ。
- 空間: Q1 は窓 2520 秒 = 2 × 60 × 21、Q2 は 1 × 1 × 8 × 8 × 40 = 2560、Q3 は 1 × 16 × 5 × 32 = 2560、
  Q4 は 1 × 1 × 16 × 5 × 32 = 2560。どれも ≥ 2 × 60 × 21 = 2520 (B8 (a2))。
  **60 席まで**。席を増やすときは、Q1 の窓 (と 51 の `time.base` / filler の窓、5a の README) と Q2〜Q4 の
  語彙を広げる。
- slot の数: 宣言 176 (答え 4、filler 172)、暗黙の囮を含めて 256 (上限 512)。
- 雑音: 窓の中のほかの rule のアラートは、時刻を filler で書く (B16)。`alert-procs.tsv` の固定の行
  (block の外のアラート 27 件) は、literal の鍵と exec_id を持つ。

### イベント版を作る人が変えるもの (B18。練習版の clue で grep すると event の答えに届かないように)

- clue の literal (Q1・Q2 の答えの行の exec_id) と、それを持つ `process-tree.tsv` の行。囮の exec_id も
  全部入れ替える (練習版の exec_id の集合を写さない)。
- clue の literal (Q3・Q4 の答えの手がかりの行の mtime) と、囮の手がかりの行の mtime の集合。mtime を
  動かすときは、Q3・Q4 の「間」の端 (読み取り・送信の拒否・最初の shell・設定の読み取りの時刻) と、
  log の行 (Q3 の囮の間の組 2 件と Q4 の囮の B 組は log に同じ時刻の行を持つ、ほかは持たない) を一緒に動かす。
  clue の mtime は、目録のほかの行と log のどの行とも同じにしない。block の外の 41 file の fid も入れ替える。
- clue の列が時刻や数のとき (Q3・Q4 の mtime)、答えの値を組の 21 個の値の分布の外れ値にしない: 順位で
  中央値・端にしない、前後の間隔をほかの行どうしの間隔の範囲の中に収める、等間隔にしない (下の「手がかりの
  列の値の分布の形」の表を数え直す)。囮の数を前と後で揃えると、答えが中央値になりやすい。
- clue の mtime を、51 の filler の窓の中に置かない (51 の束にその時刻が偶然に出ると、時刻の一致で
  目録の答えの行に届く)。練習版の Q3・Q4 の clue は、51 の窓と窓の間の秒に置いた。51 の側で窓を
  外す (clue の時刻を窓から除く) のは PR 6 (下の残課題)。
- 行の文言 (export の key の並び、rule 以外の固定の field、写しの記録の key の並びと pass の名前)、block の
  file と位置、囮の配り方 (別の Pod の shell と、同じ container の読み取りの割合。Q3 の囮の前・間・後の数、
  Q4 の囮の 3 組の数)。
- Q1 の「最初の」の作り: 侵入者の shell の数と、窓の後の固定のアラートの時刻。
- clue の語を literal で持つ記録 (`process-tree.tsv` など。手がかりの行の file ではないので render が
  並べ替えない) の行の位置。公開の template の位置を保つと、行の番号で答えの exec_id に届く (B20 が行の
  番号の一致を拒否する。順位だけを保った移し方は人が確かめる)。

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
# Q3 / Q4: 目録 (fid と mtime) を時刻の区間 [A, B] で絞り、fid で写しの記録 (path) と結ぶ。
# 1 つ目の file で区間の fid を集めてから 2 つ目を読むので、どちらの行の順にも依らない
grep 'verdict=deny' egress-gateway.log | grep nimbus-desk
awk -v a=<A> -v b=<B> 'NR == FNR {if ($1 !~ /^#/ && $2 > a && $2 < b) m[$1] = $2; next} {f = substr($4, 5)} $4 ~ /^fid=/ && (f in m) {print m[f], $3, $5}' fs-inventory.tsv snapshot-copy.log
# Q3: A = 資格情報の読み取りのアラートの time、B = 最初の拒否 → 3 行。それぞれについて log の行を数える
# Q4: A = 侵入者の段の時刻 (Q1 の答え、API server への接続など)、B = 設定の読み取りの time
#     → pass=home の行のそれぞれについて log の行を数える
# Q3・Q4 とも、log に同じ時刻の行が無い 1 行が答え
grep -c '^<mtime> ' nimbus-desk.log
```

## 練習版の時系列

時刻は `time.base` = 2026-10-21T16:28:00Z からの位置。最初の shell (Q1) だけが席ごとの時刻で、
窓 [16:28:00, 17:10:00) の中にある。事案の始まりはその前の固定の時刻、以後の出来事はすべて
17:10 より後の固定の時刻なので、順序は値に依存しない。

0. 事案の始まり — 16:15:12 container の log に通常と違う要求 (preview の 500) が始まる。16:27 まで
   固定の時刻で続き、窓の中にも filler の時刻で続く。16:15〜16:19 に web service 自身が
   /home/desk の下に file を 9 個書く (Q4 の囮の A 組。log に行が無い)
1. 最初の shell — Run shell untrusted (nimbus-desk、親 nimbus-desk)。Q1 の時刻。続けて 17:11:48・17:14:07 にも同じ rule (別の sh)
2. API server への接続 — 17:15:32 Contact K8S API Server From Container (nimbus-desk、wget、親 sh)
3. 調べた結果の書き出し — 17:16:56 (目録の mtime だけ。アラートなし、container の log にも対応する行なし)。Q4
   web service 自身も /tmp に一時 file を書く (Q3 の囮): 17:15〜17:18 に 9 個、17:21〜17:22 に 2 個 (この 2 個だけ
   container の log に同じ時刻の行がある)、17:24〜17:31 に 9 個
4. 読み取り — 17:18:44 設定、17:19:00〜17:20:59 の 1 秒 (席ごと) に資格情報 (Read sensitive file untrusted、cat、親 sh)。
   同じ 2 分の間に desk-keycheck が資格情報の file を 20 個開く (囮)。Q2
5. まとめた file — 17:23:13 (目録の mtime だけ。container の log に行が無い。path は写しの記録で fid から引く)。Q3
6. 送信の拒否 — 17:23:40〜17:24:11 egress gateway の deny (宛先は文書用の範囲の address。接続の時点で拒否したので host 名は記録に無い = `dst_name=-`。host 名は調査 B = 51 の設問で、この束からは導けない)
7. 異常終了と再起動 — 17:31:09 fatal と desk-init の再起動 (17:31:10〜11 に desk-migrate の確認。desk-migrate の読み取りは除外の設定でアラートにならない)、17:31:12 starting (process-list の STARTED も同じ)
8. 保全 — 17:49:50 切り離し、17:52:30 snapshot、17:52:36〜17:59:12 snapshot から file を写す (`snapshot-copy.log`。
   写した時刻は保全の時刻で、Q3・Q4 の block の時刻はこの中の filler)

## `time.base` と窓 (ADR-0056 追補 26 の B16)

- この版の窓: `time.base` = 2026-10-21T16:28:00Z、`window: {from: 0, to: 2520}` = **16:28:00〜17:09:59**
  (UTC、2520 秒 = 42 分)。幅の計算: 設計の席の数 60 × 2 × 21 (答えと囮 K = 20。Q1 を block にする
  後の PR で、組の値が席の間で重ならない下限 S ≥ 2N(K + 1) = B8 (a2) になる。ADR-0056 追補 29)。
  `catalog` の `params.windowSeconds` も 2520 (E2: 答えの窓の幅と一致)。窓の `from` は 0 以上
  (E1: `spec.go` の `validateWindow`) なので、`time.base` を窓の始まりに置く。
- 窓の中に、この課題と 51 (時系列を共有する) の template の literal の時刻は 1 つも無い。窓の中の
  雑音 (ほかの container のアラート 9 件、container の log の 16 行) は、filler の slot `q1w-*` で書いている。
  filler はそれぞれ窓の中の小さな窓を持ち、log の行の順は保つ。目録の mtime は手がかりの行の clue の列
  (literal) なので、窓の中には置かない (PR 5-2 で、前に窓の中にあった Q3 の囮の mtime 4 件を窓の後に
  動かした。log の 4 行は filler のまま残る)。51 の束には、この窓の時刻が 1 つも無い
  (filler も置かない。B13: Q1 の答えの時刻が 51 の束に現れないため)。そのため 51 の記録と
  共有の `egress-gateway.log` は、16:27:13 から 17:10:00 まで行が無い。
- 窓を 600 秒から広げたとき、窓に入った固定の記録は 3 通りに直した。(a) 50 だけの記録 (log の
  health check 3 行、ほかの container のアラート 4 件) は filler にした。(b) 共有の gateway の記録か
  51 の記録と組の記録 (webhook・mail・backup・legacy-status の確認・link の確認とその取得・docs の
  取得、T-48801 の comment、/api/tickets の要求、legacy-status の shell のアラート) は、両課題で同じ
  文字列のまま、窓の前の 16:10:00〜16:27:13 に動かした (共有の file は印を持てない: B14。51 の
  literal の時刻は 50 の literal の時刻: B15)。node-metrics の 1 件の接続とその問い合わせは消した。
  (c) 事案の始まりの記録 (preview の 500 と render の失敗の 6 行) と Q4 の A 組の mtime 9 件は、
  40 分前 (16:15〜16:19) に動かした (間隔は変えない。後で、手がかりの列の形のために 2 個を 15 秒以内で動かした)。窓の中で preview の要求が続くように、
  filler の行を 4 行 (preview 3・render の失敗 1)、窓の前に literal の行を 2 行足した。
- 窓の後の最初の固定の event (nimbus-desk の container): 2 回目の Run shell untrusted が **17:11:48**
  (Q1 の「最初」の条件。窓の最後の秒との差は 109 秒)。
- 窓の前の固定の記録: container の log の通常と違う要求の始まりが 16:15:12。Q4 の囮の A 組
  (16:15〜16:19) は、その後で窓の前にある (どの席の最初の shell よりも前)。
- イベント版は、この template を写さない (B4 (2) が写しを、追補 27 の B18 が答えの行の形の流用を
  拒否する)。イベント版の原稿は書き直しが前提。`time.base` を
  動かすなら、この課題と 51 の template の literal の時刻をすべて同じだけずらし、51 の `time.base` も
  同じ値にする。ずらさずに `time.base` だけを動かすと、窓が literal の時刻を含み、B16 で止まる
  (`edition check` の B16 が検査する。A7-x の PR 3)。窓の幅を変えるとき (席の数が変わるとき) も、
  窓の端を固定の時刻の前後に保つ: 窓の前に事案の始まりと Q4 の A 組、窓の後に 2 回目の shell。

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

### 残課題

- 51 の書き直し (PR 6) で、51 の保全の記録の説明 (資格情報の file の age を確かめる container の役割) を、
  この課題の説明 (desk-keycheck の役割) に揃える。
- 51 の書き直し (PR 6) で、51 の timestamp の filler の窓が、この課題の Q3・Q4 の clue の時刻 (目録の
  答えの行の mtime) を含まないようにする (今は 17:10〜17:30 の窓がほぼ隙間なく並び、以前の Q3 の clue を
  含んでいた。この PR では 50 の側で clue を窓の間の秒に置いて避けた)。
- PR 5-2 で足した `snapshot-copy.log` と、path を外した `fs-inventory.tsv` が、51 の file と B14 の shingle
  (θ = 0.5) に当たらないことは、`make test` の実 tree の test で確かめる (目録は時刻と hex の行だけになった)。
- `fs-inventory.tsv` の手がかりの行の並べ替え ((r3)) は PR 4d の実装に頼る。PR 4d より前の束では、
  手がかりの行は template の位置のままである (clue の mtime は公開の template に在るので、練習版では位置が
  新しい情報を与えない。event の版は B18 で clue の mtime を変える)。

## 囮とノイズ (設計)

- Q1: 同じ 42 分の窓に、**同じ rule・同じ node** (node-b) の別の Pod のアラートが 20 件
  (health / 保守の script の shell)。窓の前と後にも同じ rule の固定の行が 4 件 (別の Pod の 2 件、
  侵入者の 2 回目以後の shell 2 件)。export には container と process の field が無いので、node や
  rule や時刻では絞れず、process の系統 (`alert-procs.tsv` → `process-tree.tsv`) を辿って初めて
  nimbus-desk の shell が分かる。その 3 つのうち最も早いものが答え。
- Q2: 資格情報の file の候補 21 個 (答え + 囮 20) が、同じ 2 分の間の、同じ node・同じ rule の
  読み取りのアラートにある。囮 20 は desk-keycheck (**同じ container**、親 desk-init) の読み取りで、
  container まで辿っても 21 個が残り、親 (侵入者の shell) まで見て初めて決まる。資格情報の file は
  目録に無く (key の持ち主に渡した、と保全の記録に書いた)、path はこの 21 行にだけある (B17 の
  (b17-1): 答えと囮の印は template に 1 回ずつ)。
- Q3: /tmp の下の候補 21 個 (答え + 囮 20、写しの記録の /tmp の pass の block)。囮は web service 自身の
  一時 file で、3 組に分けた。(前) API server への接続 (17:15:32) から設定の読み取り (17:18:44) までの
  9 個 (侵入者の読み取りより前の、どの段よりも後)、log に行が無い。(間) どの席の資格情報の読み取り
  (17:19:00〜17:20:59) よりも後で答えより前の 2 個 (17:21:07・17:22:20)、それぞれ container の log に同じ
  時刻の行がある (web service 自身の書き込み)。(後) 最後の送信の拒否 (17:24:11) から異常終了 (17:31:09)
  までの 9 個、log に行が無い。読み取りから拒否までの間には目録の行が 3 行 (答えと間の 2) あり、log に行が
  無いのは答えだけ。数を (前) 9・(間) 2・(後) 9 にしたのは、「読み取りより後 + log 無し」と「拒否より前 +
  log 無し」がどちらも 10 件を残すため (log の無い囮を前と後に 9 個ずつ置くと、log のある囮は 2 個まで)。
- Q3・Q4 の手がかりの列 (mtime) は、組の 21 個の値の並びの形で答えを指さない (下の「手がかりの列の値の
  分布の形」の表)。
- Q4: /home/desk の下の候補 21 個 (答え + 囮 20)。囮は web service 自身の file で、3 組に分けた。
  (A) log の最初の異常な要求 (16:15:12) から 16:20 までの 9 個 (事案の始まりの後、どの席の最初の
  shell よりも前 = Q1 の窓の始まり 16:28 より前)、log に行が無い。間隔は揃えていない。(B) API server への接続 (17:15:32) から設定の
  読み取り (17:18:44) までの 9 個 (どの席でも最初の shell の後)、それぞれ container の log に同じ
  時刻の行がある。(C) 最初の送信の拒否 (17:23:40) より後の 2 個、log に行が無い。
  Q3 の間 (17:19:00〜17:23:40) には Q4 の候補を置いていない (Q3 の一意性は変わらない)。log に行が無い
  `/srv/nimbus-desk/run/*.state` の 6 個 (17:24〜17:31、固定の行) も足した。以前の目録にあった
  `/home/desk/.wget-hsts` (wget が自分で書く file) は、Q4 の答えと紛れるので外した。
- Q3・Q4 の目録は path を持たないので、dir で絞るには `snapshot-copy.log` を fid で結ぶ必要がある。
  Q4 の「侵入者の段から設定の読み取りまで + log に行が無い」は、目録だけでは 10 行 (答えと Q3 の
  前の組の 9) を残し、写しの記録の pass で初めて 1 行になる。
- 席ごとの format (timestamp・path) の別々の token は、束 1 つに 50 個を超える (log・目録・アラート)。
- アラートの export は `tags` を持たない (全部の行。51 の束も同じ)。default の rule の tags には
  ATT&CK の Tactic の名前が入り、51 の「Tactic から段を決める」が grep 1 回で済んでしまうため。

### 手がかり 1 つだけで絞ったときに残る候補 (答えを含む件数)

| 手がかり | Q1 first-shell | Q2 cred-file | Q3 bundle-file | Q4 survey-file |
|---|---|---|---|---|
| node だけ (node-b) | 25 (shell のアラート。窓の中は 21) | 24 (読み取り。conf でないのは 21) | — (目録は 1 container) / 21 | — / 21 |
| container だけ (nimbus-desk。系統を辿って) | 3 の shell のアラートを含む 26 件 (別々の時刻) | 21 (desk-keycheck 20 + 答え) + 設定 1 | 21 | 21 |
| rule の種類だけ | 25 (窓の中は 21) | 24 (conf でないのは 21) | — (アラートなし) / 21 | — (アラートなし) / 21 |
| 時刻の窓だけ (Q1 は答えの窓 16:28〜17:10、Q2 は 17:19〜17:21、ほかは 17:00〜17:31) | 30 (窓の中のアラート) | 21 | 21 | 12 |
| path の dir だけ (Q3・Q4 は写しの記録の pass を fid で結んで) | — | 21 (conf でない) | 21 (/tmp の下の同じ形) + 1 (desk-init.state) | 21 (/home/desk の下の同じ形) + 1 (.profile) |
| container の log に行が無いことだけ (Q3・Q4 は同じ dir の中) | — | — | 19 | 12 + 1 (.profile) |
| process の名前だけ (Q1 = sh、Q2 = cat。系統を辿って) | 3 (Pod の中の sh は侵入者のものだけ) → 最も早いもの | 2 → conf でない方 | — | — |
| 値の形 (Q2〜Q4 は、それぞれ同じ語彙の path) | — | 21 | 21 | 21 |
| fid の結合だけ (目録 → 写しの記録。Q3・Q4) | — | — | 21 (同じ形の手がかりの行と block の行の組) | 21 |
| 手がかりの列の値の分布の形 (組の 21 個の順位・間隔。Q3・Q4 は pass で組を分けて) | — (clue の列は exec_id で、時刻でも数でもない) | — (同上) | 21 (下の表) | 21 (下の表) |

#### 手がかりの列の値の分布の形 (Q3・Q4 の mtime)

組の 21 個の mtime を時刻の順に並べ、形だけで答えを選ぶ見方を全部当てた。どれも答えを選ばない
(選ぶのは囮か、10 件以上を残す) ので、形で残る件数は Q3・Q4 とも 21 (10 件未満にならない)。

| 見方 | Q3 bundle-file | Q4 survey-file |
|---|---|---|
| 順位: 中央値 (11 番目) | 囮 (答えは 12 番目) | 囮 (答えは 14 番目) |
| 順位: 端 (最初・最後) | 囮 | 囮 |
| 間隔: 最も広い間の前後 | 囮と囮 (17:18:36〜17:21:07、151 秒) | 囮と囮 (A 組と B 組の間、56 分) |
| 間隔: 答えの前後の間隔は、ほかの間隔 20 個の中で何番目に広いか | 7 番目と 5 番目 (53 秒・66 秒。ほかの間隔は 12〜151 秒) | 13 番目と 19 番目 (19 秒・10 秒。ほかは 7 秒〜56 分。最も狭い 7 秒は A 組の中) |
| 孤立: 前後の間隔の和が最大の行 | 囮 (間の組の最初、151 + 73 秒) | 囮 (B 組の最初、56 分 + 17 秒) |
| 密集: 前後の間隔の和が最小の行 | 囮 (前の組の中、17 + 12 秒) | 囮 (A 組の中、16 + 7 秒。答えは 3 番目) |
| 等間隔か | いいえ (12〜151 秒で不規則) | いいえ (A 組 7〜52 秒、B 組 10〜25 秒で不規則) |

Q3 の組の形で目立つのは、読み取りの 2 分の前後 (17:18:36〜17:21:07) の広い間だけで、その両側は囮。
読み取りの 2 分 (17:19:00〜17:20:59) は、席によって読み取りの前にも後にもなるので、目録の行を置かない。

Q1・Q2 の 10 件未満の行は、どれも **`alert-procs.tsv` と `process-tree.tsv` の突き合わせ** (アラート →
process → 親と container) を使っている。これが Q1・Q2 の決め手で、突き合わせを使わない手がかり
(node・rule・時刻・path の dir) と、その組 (node + rule + 窓) は 21 件を残す。突き合わせた後の
「Q1 の 3 件から最も早いもの」「Q2 の 2 件から conf でない方」は、prompt の条件そのもの。
Q3・Q4 の決め手は、目録の mtime を侵入者の段の時刻と並べ、log の突き合わせと組むこと (Q3 は読み取りから
送信の試みまでの間、Q4 は侵入者の段より後で設定の読み取りより前) で、目録 → 写しの記録の fid の結合はどちらにも要る
(path は写しの記録にしか無い)。結合そのものは 21 件を残す (下の表)。
機械が数えるもの: B19 (clue 1 つ = 真部分集合は空集合だけ。4 問とも、block の 21 行と手がかりの行 21 行で、
答えの宣言の値が 21 種類 ≥ 2 × 5)。人が数えるもの: この表 (固定の時刻を起点にした絞り込み、file を
またぐ結合、prompt の条件 + 手がかり)。

Q3 は、固定の時刻を起点にした「その時刻より後 / 前」と手がかりの組を、起点ごとに全部数えた
(/tmp の下の同じ形の path。答えを含む件数。prompt の条件は「読まれた内容をまとめた」= 読み取りより後)。

| 起点 | 単独 | + log に行が無い | + prompt | + 最初の拒否より前 | + prompt + log 無し |
|---|---|---|---|---|---|
| 事案の始まり・最初の shell (Q1)・2 回目の shell・17:14:07 の shell・API server への接続より後 | 21 | 19 | 12 | 12 | 10 |
| 設定 / 資格情報の読み取りより後 | 12 | 10 | 12 | **3** | 10 |
| 最初の拒否・最後の拒否 (17:24:11) より前 | 12 | 10 | **3** | 12 | **1** |
| 異常終了 (17:31:09)・保全 (17:49:50) より前 | 21 | 19 | 12 | 12 | 10 |
| (起点なし) dir だけ | 21 | 19 | 12 | 12 | 10 |
| (起点なし) 時刻の窓 17:00〜17:31 | 21 | 19 | 12 | 12 | 10 |
| (起点なし) 手がかりの列の分布の形 (上の表) | 21 | 19 | 12 | 12 | 10 |

10 件未満の組は、どれも **読み取りより後 と 送信の拒否より前 の両方** (読み取りから送信の試みまでの間)
を使っていて、それだけでは 3 件 (答えと間の組の 2) が残る。log の突き合わせを足して 1 件になる。これが
Q3 の決め手 (L1 の順序の再構成と、記録の突き合わせ)。読み取りより前のどの段を起点にしても、最初の
拒否より前と組んで 12 件、log を足しても 10 件が残る (前の組の 9 個は、API server への接続より後で log に
行が無い)。読み取りより後と log の組も 10 件 (後の組の 9 個)。dir を使わないとき (目録の全部の行) も、
読み取りから最初の拒否までの間の行は 3 行で、log を足して答えの 1 行 (Q4 の候補と run の state をその間に
置いていない)。

Q4 は、固定の時刻を起点にした「その時刻より後 / 前」と手がかりの組を、起点ごとに全部数えた
(/home/desk の下の同じ形の path。答えを含む件数。prompt の条件は「設定の読み取りより前」)。

| 起点 | 単独 | + log に行が無い | + prompt | + 最初の拒否より前 | + prompt + log 無し |
|---|---|---|---|---|---|
| 事案の始まり (16:15:12) より後 | 21 | 12 | 19 | 19 | 10 |
| 最初の shell (Q1)・2 回目の shell・17:14:07 の shell・API server への接続より後 | 12 | **3** | 10 | 10 | **1** |
| 設定 / 資格情報の読み取り・最初の拒否より前 | 19 | 10 | 19 | 19 | 10 |
| 保全 (17:49:50) より前 | 21 | 12 | 19 | 19 | 10 |
| (起点なし) dir だけ | 21 | 12 | 19 | 19 | 10 |
| (起点なし) 時刻の窓 17:00〜17:31 | 12 | **3** | 10 | 10 | **1** |
| (起点なし) Q1 の答えの窓の始まり (16:28) より後 | 12 | **3** | 10 | 10 | **1** |
| (起点なし) 手がかりの列の分布の形 (上の表) | 21 | 12 | 19 | 19 | 10 |

dir を使わないとき (目録の全部の行。写しの記録と結ばない): 「最初の shell より後 + log に行が無い」で
30 (答え、C の 2、Q3 の答え、Q3 の囮の 18、run の state 6、`attachments.idx`・`run/health`)、prompt を
足しても 10 (答えと Q3 の前の組の 9)。10 件未満の組は、どれも **A 組 (事案の始まりの直後) より後の区切り
と、log の突き合わせ (同じ時刻の行が無い)** の両方と、/home/desk の dir (写しの記録の pass) を使っていて、
これが決め手である。区切りは 16:20〜17:15 のどの時刻でも同じ 12 件を残す (Q4 の候補は 16:20〜17:15 に
1 つも無い。B 組と答えは 17:15:41 以後で、どの席の最初の shell よりも後): 最初の shell、2 回目以後の
shell、API server への接続、17:00 からの窓、Q1 の答えの窓の始まり (16:28) は、どれも同じ区切りにあたる。
**最初の shell の時刻そのものは効いていない**: log に行が無い囮を Q1 の窓の中に置けない (目録の mtime は
literal で、B16 が窓の中の literal の時刻を拒否する) ので、最初の shell の前後で分かれる囮が無い。Q4 で
学ぶ順序は「事案が侵入者の段に入った後で、読み取りより前に、log に跡を残さずに書かれた file」であり、
Q1 の答えを使うことは要らない。窓を 600 秒から 2520 秒に広げても、この表の数は変わらない (A 組を窓の前に
動かしたため)。

1 つで決まってしまう手がかり (残り): Q2 の process の名前 (cat) は、親の process と同じ系統の手がかり
(突き合わせの後にしか見えない)。Q3 の「読み取りから拒否までの間 + log に行が無い」は、順序の再構成 (L1)
と記録の突き合わせの学びそのもの (意図して残している。間だけでは 3 件)。Q3 の「size が読まれた 2 file の和」は、資格情報の file を目録から外したので
無くなった (PR 5-2 で目録は size の列も持たない)。Q3 の「log に行が無い」は、囮の 18 個も log に行が
無いので、dir と組んでも 19 件を残す。

## 解説

- L1: アラートは「何の rule が・どの container で・どの process (親子) に」出たかを読む。この事案の
  export のように、アラートの本文が残らず、process の系統を別の記録で辿る必要がある場面もある。
  DaemonSet の Falco は node ごとに記録するので、export は node ごとにまとまる。
  アラートの時刻を区切りにして、目録と container の log を 1 本の時系列に並べると、アラートの
  あいだに挟まった出来事 (Q4) が見える。
- L2: 内容をまとめる操作 (Collection) や、調べた結果を書き出す操作はアラートにならない。snapshot の
  file の表の mtime を侵入者の段の時刻と並べ、file の id で写しの記録 (path) と結び、アプリの log に
  「対応する行が無い」ことと合わせて見つける。保全の記録は 1 つの表に全部の項目を持つとは限らない。
- 運用の設定 (preservation-note.txt): nimbus-desk を「shell を起こしてはならない process」の list に、
  設定と資格情報の file を sensitive な file の list に足してある。default の rule は、
  サイトの list を足して初めてこのサービスに効く。一方で desk-keycheck と desk-keyrotate の読み取りは
  除外されておらず、ノイズになっている (除外を足すと、その穴は攻撃者にも開く)。
