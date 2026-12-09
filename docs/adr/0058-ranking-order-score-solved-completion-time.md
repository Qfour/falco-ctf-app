# ADR-0058: 順位は「点の降順 → 解いた数の降順 → 完了の時刻 (最後の solve の時刻を時刻として比べる) の昇順」で決め、全部が同じなら同じ順位にする。締切は運営が scoreboard で付け、締切の後の記録は順位と点に数えない

- Status: **Proposed** (起草 2026-12-10)。Accepted になる条件は次の 4 つ。(1) 本 ADR の PR (A) が merge されている。(2) PR B・C1・C2 が merge され、V1〜V4 が緑。(3) Q1〜Q3 の CEO の回答が本 ADR の Advice に記録されている。(4) CTO の承認の記録 (private) がある。締切 (D6) は PR E1〜E3 の merge と V5 の緑をもって効く。それまで D6 は「決定済み・未実装」と書く。
- Date / Deciders: 2026-12-10 (起草) / CEO (順位の規則。2026-12-10 の決定と Q1〜Q3) + CTO (承認) + architect (起草・合意) + security-engineer (R1。採点の投影と admin route)
- 関連: CEO 決定 2026-12-10 (逐語は Context の C1)、app#303 (e74d871。09-03 の tiebreak の修正)、#40 (点を順位の主の鍵にした決定)、ADR-0005 (spec parity。I14)、ADR-0020 (migration は足すだけ)、ADR-0027 (どの課題のヒントも減点つきで開ける)、ADR-0029 (Proposed。Quest は採点に干渉しない = 提案 I17)、ADR-0032 (evade の attempt と capstone の正の証明)、ADR-0057 (unranked の lane)、compat-0903 golden (設計の決定 C6 / T13)。調査の記録は private の記録にある。

## Context

(file:line の版 = app origin/main `44c190c455dfc2dbe5f0eb8eb9728de1d0e08083`)

- C1. CEO 決定 (2026-12-10、逐語): 「得点でのランキングは正常でした、問題は解いた順、特典が一番高く、全てを解いた時間が一番早い人が１位であるべきです。」対象は 2026-09-03 の event の会場の画面で、上位の複数人が同点だった。読み: 点を第 1 の鍵にし、点の計算は変えない。同点は「全部を解き終えた時刻」が早い人を上にする。時間を点に足す案は採らない。
- C2. 順位を定めた ADR は今まで無い。規則は code のコメントと spec の description にしか無い (`internal/scoreboard/api/api.go:2936-2952`、`docs/openapi-scoreboard.yaml:3433-3446`)。
- C3. 今の計算の流れ (`computeLeaderboard`、`api.go:2991`)。
  - 点 = `grader.UserScore` (`api.go:3062` → `internal/scoreboard/scoring/scoring.go:479`)。中身は「solve の数 × PerSolve − 開けたヒントの減点の和」で、0 未満は 0 にする (`internal/scoreboard/scoring/points.go:130-143`)。
  - 同点の鍵 = その人の最後の solve の `at` を**文字列**で比べた昇順 (`api.go:3046`、`api.go:3072-3077`)。
  - 次の鍵は無い。`sort.SliceStable` の元の並び = `sort.Strings(users)` (`api.go:3021`) なので、seat の辞書順 (`user10` < `user2`) になる。
  - 順位は Solved > 0 の人にだけ 1 から連番で付く (`api.go:3085-3091`)。同じ順位は作らない。
- C4. 09-03 の事象。
  - event の開始のときの code (app `8c2f148`) は、同点の鍵が**最初の** solve の時刻だった。そのため「出だしが早く、終わるのが遅い人」が「先に終えた人」の上に並んだ。
  - event の最中に CEO の決定で `e74d871` (#303、2026-09-03 16:03 JST) が最後の solve の時刻に直した (`git show e74d871 -- internal/scoreboard/api/api.go` の `earliest` → `latest`)。
  - 今の main はこの修正の後の計算と同じ。どの版で最終の画面を出したかは private の記録にある。
  - 参加者の名前と実の順位は本 ADR に書かない。
- C5. 今の main に残る欠陥と穴。
  - H6: 時刻を文字列として比べている。書き手はどれも `Format(time.RFC3339Nano)` を使う (`scoring.go:524,840,1013` ほか)。この形式は小数の末尾の 0 を削り、小数が 0 なら `.` ごと削る。そのため 1 秒の中では文字列の順が時刻の順にならない (`"…:05Z"` と `"…:05.2Z"` は `'.' < 'Z'` で逆順になる。`".5Z"` と `".55Z"` も逆順)。`docs/db-schema.md:376-377` の不変条件 4 (「文字列の比較で時刻の順が正しい」) は 1 秒の中では誤り。同じ文字列の比較は `api.go:2217` (Me の solved の並び)・`3144` (課題ごとの solver と first_solver)・`3198` (recent_solves) にもある。
  - H7: 点も時刻も同じときは seat の辞書順になる。仕様にも test にも無い。
  - H3: 解いた課題のヒントも開けられ、開けると減点される。書き込み側の `openHint` は solved を見ない (`api.go:2011-2079`)。`UserScore` も開けた時刻を見ない (`scoring.go:479-492`)。これは ADR-0027 の決定 (どの課題も減点つきで開ける) と一致する。画面は開ける前に減点を確認する (`internal/scoreboard/view/templates/portal/pane-story.tmpl:1302`)。
  - H4: 締切が無い。scoreboard に event の終了・freeze の設定は無い (調査の grep。本 ADR では再確認していない)。終了の後の solve も順位に入る。
  - H5': exfil の自動 solve は sweep (5 秒ごと) の中で 1 件ずつ `g.now()` を取る (`scoring.go:840`、`scoring.go:1057-1090`)。対象の並びは `(user, challenge)` の辞書順 (`internal/store/store.go:712-716`) なので、同じ tick の中では seat の辞書順に早い時刻が付く。最終課題 `10-final-exfil` は exfil 型 (`challenges/10-final-exfil/falco-rule.yaml` が `requireExfil`) だから、全部を解いた人の完了の時刻はこの経路で決まる。
- C6. 記録の性質。
  - `solved` は最初の値が残り、UPDATE しない (`store.go:590-605`、`docs/db-schema.md` の不変条件 2)。`hint_views` も同じく最初の値が残る (`store.go:364-381`)。
  - `hint_views.at` は DB にある (`internal/store/migrations.go:92-98`、`at TEXT NOT NULL`)。ただし memory には読まない (`store.go:286` は `user, challenge, hint_idx` だけを読む)。
  - 順位は読むたびに `solved` と `hint_views` から計算し直す。だから規則を変えれば過去の DB も新しい規則で並ぶ。
- C7. 読み手。
  - 会場の画面 (`internal/scoreboard/view/templates/index.html:337-346,435-470`) と admin の pane (`portal/pane-scoreboard.tmpl:195-210,300-330`) は、admin 専用の `GET /api/state` の `rank` をそのまま出す。表彰台は上から 3 行を取り、メダルは `rank` で決める (`index.html:439,446`)。
  - 参加者は自分の `rank`・`score` だけを `GET /api/users/{user}/me` で見る (`api.go:2238-2258`、self-scope)。
  - compat-0903 golden は leaderboard の `user/solved/score/earliest/events/rank` を byte で固定している。後から足した field ではこの file は動かない (`internal/scoreboard/compat0903_golden_test.go:22-23,170-182`)。
  - platform の手順は `/api/state` を保存して jq で `solved` を見るだけで、`earliest` と `rank` は読まない (platform の docs の grep。private)。

## Options

論点ごとに書く。推奨には ★ を付けた。

**O1. 同点の鍵 (点の次)**
- ★ (a) 解いた数の降順 → 完了の時刻の昇順。変更点: 点が同じなら、多く解いた人 (全部を解いた人) が上。コスト: 比較が 1 行増え、test が 1 件増える。リスク: CEO の言葉の解釈に頼るので Q1 で確かめる。可逆。効き始める閾値: 点が同じで解いた数が違う 2 人が出たとき (ヒントの減点の合計がちょうど 100 の倍数違うとき)。
- (b) 完了の時刻だけ。変更点: 今の鍵のまま。リスク: 全部を解いていない人が、全部を解いた同点の人の上に来うる (「全てを解いた時間」と食い違う)。

**O2. 完了の時刻の定義**
- ★ (a) 数える solve の `at` の最大値。変更点: 今の意味のまま (`api.go:3046`)。コスト: 0。CEO の「全てを解いた時間」と字のとおりに一致し、画面に出して説明できる。
- (b) 最後の solve と、最後の減点つきのヒントの遅い方 (調査の案 A)。変更点: ヒントを開けると時刻も後ろにずれる。コスト: store が `hint_views.at` を memory に持つ必要がある。リスク: 点で既に罰しているヒントを時刻でも罰する二重の罰になる。「解いていないのに時刻が動く」ので説明しにくい。

**O3. 時刻の比較**
- ★ (a) store が読み込みのとき (`store.go:217`) と `MarkSolved` のときに parse して時刻を持ち、Snapshot の solve の時刻を string でない型にする。5 か所の比較は時刻で行う。コスト: Snapshot を読む約 10 か所に機械的な書き換えが要る。poll ごとの parse は要らない。リスク: 低。文字列の比較は compile error になるので戻れない。可逆。
- (b) 比較する所で helper で parse する。コスト: 小さい。リスク: 新しい比較の所で文字列の比較がまた入っても止まらない。
- (c) 書く形式を固定幅 (小数 9 桁) にする。却下: 既存の行が混ざるので parse はどのみち要る。不変条件 2 (UPDATE しない) のもとで古い行を直せない。

**O4. 最後まで同じとき**
- ★ (a) 同じ順位 (1, 2, 2, 4)。行の並びは seat の自然順で、表示のためだけに使う。コスト: 表彰台と spec の文言が要る。効き始める閾値: 点と解いた数が同じで、完了の時刻が ns まで一致したとき (sweep の同じ tick の中でも 1 件ずつ `now` を取るので、実際にはほぼ起きない)。
- (b) seat の順で決める (今の形)。却下: 順位を決める根拠が参加者の行いと関係なく、説明できない。
- (c) 最初の solve の時刻などの鍵を足す。却下: 09-03 の誤りの形 (出だしの早さが効く) を戻すことになる。

**O5. 締切 (freeze)**
- (a) 持たない (運営が workspace を止める)。却下: hint と sweep は止まらず、「最終」を後から再現できない。
- ★ (b) scoreboard の admin の操作で付ける。値は SQLite に足すだけの log に残す。コスト: route 1 本、migration 1 本、投影の cut-off、画面。リスク: admin が F を選べる = 表示の順位を変えられる。log・画面への表示・R1 で抑える。可逆 (消せる、付け直せる)。
- (c) platform の helmfile が env で終了の時刻を渡す。却下 (今は): クロスリポ契約が増える。値を変えると scoreboard が Recreate で再起動する (I1)。その再起動が、結果を映す event の終わりに重なる。終了の時刻は会場で決まることが多い。

**O6. 解いた後のヒント (H3)。点の計算に触れるので CEO に聞く (Q2)**
- ★ (a) 今のまま減点する。画面は既に開ける前に減点を確認している。D6 があれば、締切の後に開けたヒントは数えないので、event の後の振り返りは無料になる。コスト: 0 (test 1 件)。
- (b) 解いた課題のヒントは減点しない (`hint_views.at` > その課題の `solved.at`)。コスト: store と scoring の変更、ADR-0027 の一部の supersede。リスク: 対になった課題 (02→03 / 04→05。`store.go:50`) で、解いた方のヒントがもう一方の助けになる無料の経路ができる。採点の真正性の分析 (R1) が要る。
- (c) 解いた課題のヒントは開けられない (409)。却下: 想定解 (HINT3) を読み返す学びを止めてしまう。

## Decision

**推奨の組み合わせ = O1(a)・O2(a)・O3(a)・O4(a)・O5(b)・O6(a)**。理由を 1 文で: CEO の言葉を点の計算に触れずに比べられる全順序として書き切り、時刻の比較の誤りは型で再発しないようにし、「最終」を再現できる締切を契約を増やさずに置く。

- D1. 順位の全順序。対象は ranked の Store、catalog の scope、`HIDDEN_USERS` を除いた行 (今と同じ。`api.go:2996-3016`)。
  1. 点 (`score`) の降順。点は `scoring.ComputeScore` のままで、本 ADR は点の計算を変えない。
  2. 解いた数 (`solved`) の降順。Q1 が (b) ならこの鍵を除く。
  3. 完了の時刻 (D2) の昇順。比べ方は D3。
  4. 1〜3 が全部同じなら同じ順位にする (競技の順位 1, 2, 2, 4)。同じ順位の中の行の並びは seat の自然順 (数字の並びは数として比べ、残りは文字列で比べる)。これは表示のためだけで、順位の数には効かない。
  - `solved = 0` の行は順位を持たず (`rank = 0`、画面は「-」)、常に順位つきの全部の行の後に並ぶ。その中の並びは seat の自然順。
- D2. 完了の時刻 = その人の数える solve の `solved.at` の最大値。数える solve とは、catalog の scope の ranked の solve で、締切 F (D6) があれば `at ≤ F` のもの。ヒントを開けた時刻は入れない。
- D3. 時刻の比較。
  - 保存の形式 (`RFC3339Nano` の UTC の TEXT) と既存の行は変えない (不変条件 2)。
  - store は読み込みのときと書き込みのときに `time.Parse(time.RFC3339Nano, …)` で parse し、元の文字列と時刻の両方を持つ。Snapshot の solve の時刻は string でない型にする。そうすれば `<`・`>` での比較は compile できない。
  - 順序の比較は時刻の比較だけで行う。今の `api.go:2217,3046,3072-3077,3144,3198` の 5 か所が対象。
  - parse できない値は、比較では、どの正しい時刻よりも後として扱う (不正な値で得をさせない)。起動のときに件数を 1 行 log に出す。出力の `earliest` には元の文字列を返し、`completed_at` は null にする。
  - `docs/db-schema.md:376-377` の不変条件 4 は「`at` は RFC3339Nano の UTC。順序は parse した時刻で比べる。文字列の比較は 1 秒の中で誤る」に書き直す。
- D4. API (`docs/openapi-scoreboard.yaml`)。
  - `LeaderboardEntry` に `completed_at` を足す (date-time、required、nullable。`solved = 0` または parse できないときは null)。
  - `earliest` は `deprecated: true` にし、値は今と同じ (`"9999"` の番兵を含む)。消すのは、golden の写像と読み手を数えてからの別の決定にする。
  - `rank` と `Me.rank` の description に「全部の鍵が同じなら同じ値になる」と足す。
  - `make gen` を同じ PR に含める。
  - CHANGELOG の区分: D3 は PATCH (バグ修正)。D4 と D6 は MINOR (足すだけ。rank が重なりうることを明記)。MAJOR の集合 (`/falco/events` の payload、image の命名、challenges の schema) には触れない。
- D5. 変えないもの。
  - `HIDDEN_USERS` の扱い、unranked の lane、Me の self-scope (自分の行だけ返す。`api.go:2238-2258`)、点の計算、solve の記録の書き方。
  - ADR-0029 (Proposed) の Quest は採点の投影を読まない。本 ADR はこれと干渉しない。
- D6. 締切。Q3 が (a) のとき。
  - 持つ所は scoreboard。admin 専用・origin-guard つきの route (`POST /api/admin/freeze`、body は `{"at": "<RFC3339>" | null}`) で付け、消し、付け直す。
  - 過去の時刻も未来の時刻も (締切の予約として) 受ける。
  - 値は SQLite の足すだけの log の表に、「付けた時刻・F・admin の identity」として残す (migration は ADR-0020 の形)。効くのは最後の行。
  - admin の `Reset` (`store.go:1037`) は同じ transaction の中でこの log も消す (event の前の試しに付けた締切を本番に持ち込まない)。
  - F があるとき、順位と点の投影は `at ≤ F` の記録だけで計算する。対象は `/api/state` の leaderboard (`score`・`solved`・`completed_at`・`rank`)、Me の `rank`・`score`、journey の `score`。
  - 記録 (`solved`・`hint_views`) は F の後も今までどおり書く。課題ごとの solver・live feed・課題の CLEARED の表示は記録の表示なので live のままにする。
  - `/api/state`・Me・journey に `frozen_at` (nullable) を足し、画面に締切を出す。
  - そのため `hint_views.at` を memory に読む (`store.go:286` を変える)。
  - platform は値を渡さないので、契約表の行は増えない。platform の runbook に「終了の時刻に締切を付け、`/api/state` を保存する」の手順を足す (docs だけ)。
- D7. 解いた後のヒント。Q2 が (a) のとき: 今のまま減点する (ADR-0027 のまま)。test で固定する (V6)。
- D8. sweep の 1 tick の中の seat 順 (C5 の H5') は今回は変えない。上位の同点の完了の差は普通は 5 秒を大きく超えるので、実害が出るのは同点の完了が 5 秒の中に重なったときだけになる。Signpost S1 で見直す。
- D9. Hard Invariant は足さない。理由は 2 つ。
  - 時刻の比較の誤りは D3 の型で compile のときに止まるので、紙の規則が要らない。
  - 順序は CEO の製品の判断で、置き場は本 ADR・V1 の table・compat golden にする。
  - 順序を ADR なしで変える PR が 1 本でも merge されたら、I18「順位の鍵の列は ADR-0058 D1 と同じ。V1 の table が正」として昇格を提案する。
- D10. 09-03 の記録: C4 のとおり。原因は event の開始の時点の code の同点の鍵 (最初の solve の時刻)。点の計算は正しかった (CEO 2026-12-10)。

## Consequences

- 諦めたこと:
  - 時間を点に入れる「1 つの総合点」(調査の案 B) と ICPC 型 (案 C)。早く終えても、点で負けていれば下のまま。
  - 同じ順位を作らない「必ず 1 人の 1 位」。ns まで同じなら 1 位が 2 人になる。
  - sweep の tick の中の順 (D8)。
- 守るもの:
  - 順位は `computeLeaderboard` の 1 か所が決める (`api.go:2960` の doc の方針のまま)。
  - 時刻の順序は型を通してだけ比べる。
  - 締切は記録を消さず、投影を切るだけにする。
  - 順位は DB (`solved`・`hint_views`・締切の log) から再現できる。
- 画面: 表彰台は同じ順位のメダルを並べられるようにし、結果の画面に完了の時刻の列と規則の 1 文 (「点が同じなら、多く解いた人、次に最後の課題を早く解いた人が上」) を出す (CPO の受け入れ)。締切の帯は E3。
- 既存の test:
  - `server_test.go:1014` `TestLeaderboard_ScoreTie_BreaksByEarliest` のコメントは「first-solve」のままで古いので直す。
  - `server_test.go:1044` (09-03 の形) は V1 の table に取り込む。
- docs: `docs/db-schema.md` の不変条件 4 を直す。締切の表は migration の履歴に足す。
- runbook (platform、sre): 締切を付ける手順と、`/api/state` を保存する時点 (締切の後)。
- 採点の真正性:
  - 記録の書き方は変わらない。
  - 新しい力は admin の締切だけ。admin が F を選んで表示の順位を変えうるので、log (identity と時刻)・画面への表示・R1 で抑える。
  - 締切の後のヒントが無料になるのは、順位と点に入らないから。

## Signposts

- S1. 実の event の記録で、上位 3 位以内に点と解いた数が同じ 2 人がいて、完了の時刻の差が 5 秒 (sweep の間隔) 以下だった。→ sweep の時刻の規則 (1 tick に 1 つの時刻にする、または exfil の受け取りの時刻にする) を別の ADR で決める。
- S2. 実の event で同じ順位 (D1-4) が 1 回でも出た。または表彰台で同じ順位が見えたと運営から報告があった。→ 鍵を足すか、CEO に問う。
- S3. CEO または CPO が「早く終えた人は、点が少し低くても上」を求めた。→ 案 B / 案 C で supersede する。開始・終了の時刻が採点の入力になるので、両リポの契約が要る。
- S4. 締切を 1 回の event の中で 2 回以上付け直した記録が出た。または終了の時刻を事前に決めて運用するようになった。→ O5(c) (platform から渡す) を見直す。

## Verification

- V1. `computeLeaderboard` の順序を `/api/state` を通して見る table test。必要な case は次のとおり。
  - 点が先 (今の `server_test.go:974` の形)
  - 点が同じで解いた数が違う (D1-2)
  - 09-03 の形 (出だしが早く終わりが遅い人が下。今の `:1044`)
  - 1 秒の中の小数の形 (`…:05Z` 対 `…:05.2Z`、`.5Z` 対 `.55Z`)
  - ns まで同じ → 同じ順位で、次の順位が飛ぶ (1, 1, 3)
  - 同じ順位の中の並びが自然順 (`user2` が `user10` より前)
  - `solved = 0` は rank 0 で最後
  - 点が 0 に切られた solver は順位を持つ
  - parse できない `at` は同じ鍵の中で最後になり、`completed_at` は null
  - 同じ table を Me の `rank` でも引く
- V2. compat-0903 golden (`internal/scoreboard/testdata/compat-0903/*.golden.json`) が、B・C1・C2・E2 の各 PR で byte 単位で変わらない。golden の stream は 1 秒ずつ進み、同点の組の時刻はすべて違い、解いた数も同じ。だから新しい規則でも並びは変わらないはず (`nimbusbreach-full.golden.json` の leaderboard)。動いたら、それは規則の誤り。
- V3. store の時刻の型の test。乱数の時刻を RFC3339Nano で書いた列を、新しい比較で並べた結果が `time.Time` で並べた結果と常に一致すること (property)。あわせて、再起動 (`loadFromDB`) の後も同じ結果になること。
- V4. spec parity (I14 と ADR-0005 の key 集合の検査) が `completed_at`・`frozen_at`・新しい route を含んで緑であること。`make gen` の差分が 0 の出力を PR に貼る。
- V5. 締切の test。
  - F の後の solve とヒントで、`/api/state` の leaderboard、Me の rank・score、journey の score が変わらない。一方で記録の行は増える。
  - F を消すと元に戻る。未来の F は、その時刻までは効かない。再起動の後も F が残る。`Reset` で F が消える。
  - route は admin 以外に 403 を返し、Origin が無ければ 403 を返す。parity の件数は route 34、origin-guard 17。
- V6. 解いた後に開けたヒントは減点され (Q2 = (a))、締切の後に開けたヒントは減点されないこと。
- V7. 画面 (同じ順位の表彰台、完了の時刻の列、締切の帯)。ADR-0031 の browser harness で会場の画面を開けるなら case を足す。開けないなら PR に画面の記録を貼る (今は実機でのみ確認できる)。

## Advice

- 2026-12-10 CEO: C1 の決定 (逐語)。
- 2026-12-10 CoS: C1 の読み (点が第 1、同点は全部を解き終えた時刻、時間を点に足さない)。
- 2026-12-10 software-engineer (調査、読むだけ): 候補 H1〜H8 と案 A〜C (private の記録)。採ったもの: H1 (09-03 の原因)、H6・H7・H3・H4 の指摘、締切。採らなかったもの: 案 A の「完了の時刻にヒントの時刻を含める」(O2(b)。二重の罰になるため)。足したもの: H5' (sweep の tick の中の seat 順。`store.go:712-716`)。
- 2026-12-10 architect: 本文。
- Q1〜Q3 の CEO の回答: (未記録。回答を得たらここに足す)
