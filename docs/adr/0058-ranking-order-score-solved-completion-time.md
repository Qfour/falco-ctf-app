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

## 追補 1 (2026-12-10。architect の文案、承認 = CTO (記録は private)): Q1〜Q3 の CEO の回答、D1-2 と D6 の確定、D7 の置き換え (解いた課題のヒントは減点しない)、ADR-0027 の部分 supersede、V2・V6 の書き直し

本文は書き換えない。以下は本文の Q1〜Q3 を閉じ、D7 を置き換える決定で、本文と食い違えば以下が優先する。行番号の版は app origin/main `ee60e09a389b2d187d8d81ef4f9838c8c3beb6a1`。

**(1) 回答の記録と確定**
- CEO 回答 2026-12-10 (逐語): 「1. する 2. 減点しない 3. 数えない」。
- Q1 = する: D1-2 (解いた数の降順) を確定する。本文 D1-2 の「Q1 が (b) ならこの鍵を除く」は消えたものとして読む。
- Q3 = 数えない: D6 (締切) を確定する。本文 D6 の「Q3 が (a) のとき」は消えたものとして読む。D6 は E1〜E3 の merge と V5 の緑で効く (本文のまま)。
- Q2 = 減点しない: 本文 Decision の推奨の組のうち O6(a) を **O6(b)** に置き換える。architect の推奨 (a) とは違う、CEO の決定である。D7 は (2) で置き換える。

**(2) D7 の置き換え (D7′): 本人が解いた課題のヒントは減点しない**

判定の時点について 2 案を比べた。
- 案 T (読むたびに時刻で比べる)
  - 変更点: `hint_views.at` と `solved.at` を投影のたびに比べ、後なら無料にする。
  - コスト: migration は要らない。
  - リスク: 判定が時計に依存する。Recreate で移った node の時計のずれや、時計が後ろへ戻ることで、先に開けたヒントが「後」と判定されて無料になる (`server.go:307` で `h.now` と `g.now` は同じ `time.Now`)。新しい binary で読むだけで過去の DB (09-03) にも遡って効き、公表済みの点と順位が変わる。parse できない値を「後」と扱う `SolveTime.Compare` (`internal/store/solvetime.go:33-43`) を使い回すと fail-open になる。
  - 効き始める閾値: solve とヒントの間の Recreate が 1 回あり、node の時計のずれがその間隔を超えたとき。
- ★案 P (開けた時点で判定して永続化する)
  - 変更点: `RecordHintView` (`internal/store/store.go:368-382`) が、`MarkSolved` (`store.go:594-608`) と同じ `s.mu` の下で `s.solved` に (user, challenge) の行があるかを見て、`hint_views.after_solve` に残す。
  - コスト: migration が 1 本 (`ALTER TABLE hint_views ADD COLUMN after_solve INTEGER NOT NULL DEFAULT 0`、ADR-0020 の足すだけの形)、load での読み、store の読み出しが 1 つ。
  - リスク: 時計にも TOCTOU にも依存しない。既定値 0 は減点なので、古い行も読めない値も減点になる。列は消せないが、使わなくなっても既定が減点なので害は無い。
  - 効き始める閾値: 最初の deploy から。

**決定: 案 P**。一文の理由: 解いたかどうかは採点が書いた記録で決まる事実なので、同じロックの下で一度だけ判定して残せば、時計にも読み手の数にも左右されない。

規則 (図解の擬似コード。実装ではない):
```
hint (user, cid, idx) の扱い。F = 締切 (D6)、solve = (user, cid) の solved の行
  ch.NoHintPenalty                                  → 0 (今のまま)
  cid が catalog の scope の外                       → 数えない (今のまま。scoring.go:481-485)
  F が有り、hint.at が parse でき、hint.at > F       → 数えない (D6)
  after_solve = 1
    かつ solve を数える (scope の中、F が有れば solve.at ≤ F)
    かつ hint.at と solve.at がどちらも parse できる
    かつ hint.at > solve.at (厳密)                  → 0 (無料)
  それ以外                                           → 減点 (表の値)
```
- **fail-closed の向き**: 欠けた条件はすべて減点に倒す。
  - after_solve が 0、または 0/1 以外の値。
  - hint.at が parse できない。F の有無を問わず減点し、F が有るときは F の前として数える。
  - solve.at が parse できない。
  - 時刻が等しい。
  - 時刻が逆 (時計の戻り)。
  - solve が F の後で数えない。
- 時刻の条件は補助の条件で、時計がずれたときに無料に倒れないためだけに置く。時刻だけで無料にはしない。
- **ヒントの時刻の型**: ヒントの時刻に `SolveTime.Compare` を使い回さない。ヒントの時刻が答えるのは 2 つの問いだけにする。「F の前として数えるか」は parse できなければ数える。「solve より厳密に後か」はどちらかが parse できなければ「後でない」。
- **「解いた」の定義**: 開けた時点の ranked の Store に、(user, cid) の `solved` の行があること。これだけで決める。次のものはどれも「解いた」に当たらず、減点する。
  - proof と exfil が揃っているが sweep の前
  - evade の dirty、または proof が無い
  - investigate の一部だけ正解、または回数切れ
  - step の check
  - 投影の `status`
- `hint_views` は最初の値が残るので、解く前に開けて、解いた後に開け直したヒントは減点のまま (`store.go:372-374`)。
- **unranked の lane**: 別の Store (`scoring/unranked.go:61`) で、減点は元から 0 (`unranked.go:241-256`)。ranked の点はその Store を読まない。migration は同じ `store.Open` を通るので unranked.db にも列ができるが、使わない。
- **画面と点は 1 つの関数**: `Grader.UserScore` (`scoring.go:479-492`) と `missionDetail` の `hints.penalty` (`api.go:2813-2835`。ranked の `penaltyFor` は `api.go:2605`) は、上の規則を持つ同じ関数を通す。
  - 表示は「今開けたら作られる記録」(at = now、after_solve = 今の solved の有無) を仮に作り、その関数に通した値にする。
  - portal は penalty が 0 のとき、費用の表示も確認の dialog も出さない (`portal/pane-story.tmpl:779-785,1301-1302`)。この挙動は既にある。
- `openHint` (`api.go:2012-2079`) の本体・status code・応答の形は変えない。判定は store の中で閉じる。
- **過去の行 (過去の DB) には遡らない**。migration の既定 0 で、F1 より前の行はすべて減点のまま読む。理由は 3 つ。
  - 09-03 の結果は公表済みで、D10 の記録を新しい binary で読み直しても同じ点と順位を出すべき。
  - 当時の参加者は、画面が出した減点の確認に同意して開けた。
  - 遡るには、案 T の時刻の比較を一度だけ走らせて UPDATE する必要があり、捨てた案と不変条件 (最初の値を残す) の両方に戻る。
  - 可逆である。遡って当てる要求が出れば別の追補で扱う。
- **締切との合成と付け直し**:
  - F の後に開けたヒントは数えない (D6)。
  - F を後ろへ付け直すと、延長の間に開けたヒントも solve と同じく数え直す。延長は event の続きなので、solve と対称に扱う。表示はその時点の F で 0 を出していたので、運営は延長を告知してから付け直す (platform の runbook)。
  - 前へ付け直すと減点は減る側にだけ動く。
- 本文 Consequences の「採点の真正性: 記録の書き方は変わらない」は、「`hint_views` に `after_solve` を足す (足すだけ)。solve の書き方は変わらない」と読む。

**(3) ADR-0027 の部分 supersede**
- 対象: ADR-0027 の題と C4 の「どの課題でも**減点つきで**開ける」のうち、**本人に数える solve がある課題のヒント**の部分だけ。その課題のヒントは無料にする。未 solve の課題 (順序の外の先の課題を含む) は減点つきのまま。
- 変えないもの:
  - D1。投影は store の関数で `status` に依存しない。新しい penalty は `status` からではなく、store の solve の行と `after_solve` から導く。
  - D2。
  - D3。書き込み側は無変更で、新しい status code は無い。
  - D5 と D6。
- ADR-0027 の D4 (Score 無接触) と V4 (同じ `solved` と `hint_views` に対する Score が前後で一致する) は、P28-0b の PR の範囲を述べた記録として真のまま残る。後の ADR を拘束しない。
- ADR-0027 Consequences の残余「値段は全員同じ」は成り立ったままである (解いた課題のヒントは誰にとっても 0)。
- ADR-0027 の本文は書き換えない。`docs/adr/README.md` の索引だけを直す。
  - 0027 の行 (`README.md:38`) の「部分 supersede」列の末尾に足す文: 「。**題と C4 の『減点つき』のうち、本人に数える solve がある課題のヒント**を [0058](0058-ranking-order-score-solved-completion-time.md) 追補 1 が supersede (未 solve の課題は減点つきのまま。D1〜D3 は無変更)」
  - 0058 の行 (`README.md:67`)
    - 「何を決めたか」の「解いた後のヒントは今のまま減点 (D7)」を置き換える文: 「本人が解いた課題のヒントは減点しない (追補 1 の D7′。開けた時点で判定して `hint_views.after_solve` に残す、fail-closed、過去の行には遡らない)」
    - 「部分 supersede」列の文: 「ADR-0027 の題と C4 の『減点つき』を、本人に数える solve がある課題について supersede (追補 1)」

**(4) 残余 (受け入れる)**
- 解いた課題 X のヒントが、まだ解いていない課題 Y の手がかりになる経路がある。固定の順のまま自然に起きる組と、順を外して意図的に作る組がある。Y の正規の減点で数えると、1 人あたり HINT 数段ぶんに当たりうる。
- 受け入れる理由は 3 つ。
  - X を解いた人は、X の解き方を既に持っている。
  - 多くの組で、Y の無料の steps と briefing が同じ内容を既に出している。
  - 全員が同じ条件で使える。残る不公平は「無料だと知っているか」の情報の差だけで、それは (6) の 1 文で消す。
- **組ごとの表と上限の見積もりは本 ADR に載せない**。private の記録 (security-engineer、2026-12-10) にある。理由: 組の表は「どの課題を先に解いてヒントを読めば得か」の手引きになる。
- ヒントの文面の R1 (CLAUDE.md の R1 必須の範囲 = `journey.yaml` の `hints[]`) に、見る点を 1 つ足す。「X のヒントは、後の課題 Y の無料の文 (steps・briefing) を超えて Y の解き方を進めない」。これは文面のレビューで、機械の検査は無い。

**(5) API と互換**
- key の集合は変えない。V4 (parity) は無変更で緑のまま。
- spec の description を 2 か所変え、`make gen` を同じ PR に含める。
  - `MissionDetail.hints.penalty` (`docs/openapi-scoreboard.yaml:3059-3061`): 「今 `nextIndex` を開けたときに減る点。次のときは 0: nextIndex が 0 / 本人がこの課題の数える solve を持つ / NoHintPenalty / unranked の lane / 締切の後 (D6)」
  - `POST …/hints/{idx}` (`:1112-1114`): 「Revealing costs points unless the participant has already solved the mission」の旨。
- CHANGELOG は MINOR (architect の見解)。採点の規則の変更で、API の形は変えない。fork の点が変わりうるので PATCH とは書かない。MAJOR の集合には触れない。

**(6) 参加者への告知**
- portal のヒントの欄に 1 文を出す: 「解いた課題のヒントは減点されません」。文面と位置は CPO の受け入れ。
- 運営の開始の説明にも同じ 1 文を入れる (platform の runbook)。
- F2 (点が変わる PR) を F3 (この 1 文) の無い prod pin で event に出さない。

**(7) Hard Invariant**
- 足さない。判定の誤りは V6・V9 が test で止める。規則は CEO の製品の判断で、置き場は本 ADR である。
- 画面と点が別々の判定を持つ PR が 1 本でも merge されたら、「ヒントの減点の判定は 1 つの関数で、画面と点が同じ値を出す。V9 が正」を I18 として昇格を提案する (本文 D9 の I18 と番号が衝突するなら次の番号)。

**Verification (書き直しと追加)**
- **V2 (書き直し)**: compat-0903 golden (`internal/scoreboard/testdata/compat-0903/*.golden.json`) は、B・C1 (D1-2 を含む)・F1・E1・E2・E3・D・F3 の各 PR で byte 単位で変わらない。
  - 動いてよいのは F2 だけで、動いてよい行は次に限る。
    - 2 file の両方で、stream の中の「解いた後に開けたヒント」を持つ合成の参加者の `score` (participants の Me と state の leaderboard)。
    - その score の変化に伴う `rank` の行。
  - 読みからの見込み (未確認。test は実行していない): `compat0903_golden_test.go:286-288` (c01 の HINT2 を solve の後に開ける。+30) と `:303-319` (c03 の HINT3 を solve の後に開ける。+50)。
  - F2 の PR 本文に、動いた行を 1 行ずつ「どのヒントが、どの solve の後か」で説明する。それ以外の行が動けば規則の誤りである。
  - golden の participants の構造に `after_solve` を足さない (後から足した field でこの file は動かない、の原則)。
- **V6 (書き直し)**: 判定の関数の table test (scoring、時計を固定)。case は次のとおり。
  1. 解く前に開けた → 減点
  2. 解いた後に開けた → 0
  3. 解く前の HINT1 と解いた後の HINT2 → HINT1 だけ減点
  4. 解く前に開け、解いた後に開け直した → 減点のまま
  5. after_solve=1 で hint.at == solve.at → 減点
  6. after_solve=1 で hint.at < solve.at (時計の戻り) → 減点
  7. hint.at が parse できない → 減点。F 無しと F 有りの両方で、F 有りでは数える側になる
  8. solve.at が parse できない → 減点
  9. after_solve=1 で solve が F の後 → 減点 (hint も F の後なら数えない)
  10. F の後に開けた → 数えない。F を消すと元の判定に戻る。F を後ろへ動かすと数え直す
  11. NoHintPenalty → 0
  12. scope の外の課題 → 数えない
  13. after_solve の値が 0/1 以外 → 減点
- **V8 (追加) store**:
  - `RecordHintView` が `after_solve` を `MarkSolved` と同じロックの下で決める。solved の行があれば 1、無ければ 0。
  - 開け直しで値が変わらない (最初の値が残る)。
  - 再起動 (`loadFromDB`) の後も同じ値。
  - v3 の DB を開くと既存の行が 0 になる。
  - 列を読めない DB では `Open` が失敗する (起動で止まる)。
  - 起動のとき、after_solve=1 なのに時刻の順が逆か parse できない行の件数を 1 行 log に出す。
- **V9 (追加) API**: HTTP で届く V6 の各 case で、「開ける前の `hints.penalty`」=「開ける前と後の `score` の差」になる。対象は journey と Me の score。
  - 解いた / 解いていない / NoHintPenalty / unranked の lane。
  - evade の sweep の前・dirty・proof 無し。
  - investigate の一部だけ正解・回数切れ (いずれも減点)。
  - F の前後の case は E2 で足す。
- **V10 (追加)**: unranked の lane で開けたヒントは、ranked の score と rank を動かさない。
- **V11 (追加) 遡らない**: solve の時刻より後の `at` を持つが `after_solve` の列が無い (v3 の) ヒントの行を含む DB を新しい binary で開くと、score と rank が古い binary と同じになる。
- (4) のヒントの文面の R1 の観点: 機械の検査は無い。

**Signposts に足す行**
- S5. 実の event で、private の表の組 (X→Y) について、「X を解いた後に X のヒントを開けた人」の Y のヒントの開封率が、そうでない人より 20 ポイント以上低い (仮の値。`hint_views.after_solve` と `solved` から事後に出せる) → 無料の経路が効いている。組の文面の書き直し、または HINT3 だけを有料に戻す案 (private の記録の (iv)) を CEO に問う。
- S6. 参加者または運営から「解いた課題のヒントが無料だと知らなかった」の申告が 1 件でも出る、または (6) の 1 文が無い pin で event を開いた → 告知の位置を CPO が見直す。
- S7. 起動の log (V8) で、after_solve=1 なのに時刻の順が逆の行が 1 件でも出る → 時計を調べる。複数の event で続けば、時刻の補助の条件をやめて永続化の値だけで決めるかを見直す。
- S8. 締切を後ろへ付け直して、延長の間に開けたヒントが数え直された事例が 1 件でも出る → 開けた時点の「締切の後か」も永続化するかを見直す。

**Accepted の条件 (本文の Status を読み替える)**
1. PR A が merge されている (満たした)。
2. PR B と C1 (D1-2 を含む。C2 は C1 に畳んだ) が merge され、V1・V3・V4 と、書き直した V2 が緑。
3. Q1〜Q3 の回答の記録 = 本追補が merge されている。
4. CTO の承認の記録 (private)。本追補、ADR-0027 の部分 supersede、V2 と V6 の書き直しを含む。
- D6 は E1〜E3 の merge と V5 の緑で効く (本文のまま)。
- D7′ は F1・F2・F3 の merge と、V6・V8〜V11 と書き直した V2 の緑で効く。F2 と F3 は同じ prod pin に入れる。それまで D7′ は「決定済み・未実装」で、今の挙動 (解いた後のヒントも減点) が続く。

**Advice**
- 2026-12-10 CEO: Q1〜Q3 の回答 (逐語は (1))。本文 Advice の「未記録」はこれで埋まる。
- 2026-12-10 security-engineer (事前の分析、記録は private): 判定は「そのまま受け入れてよい、実装に条件」。採ったものは次のとおり。
  - fail-open の罠 (parse できない hint の時刻・等しい時刻・parse できない solve の時刻はすべて減点)
  - 画面と点を 1 つの関数に
  - V2 は成り立たない → 書き直し
  - 開けた時点で判定して `after_solve` を永続化
  - 締切の延長の告知
  - 過去の DB に遡らない
  - 要る test の一覧 (V6・V8〜V11 に割り付けた)
  - 告知の 1 文と、ヒントの文面の R1 の観点
  - 組の表は本 ADR に載せず private に置いた (architect の判断)
- 2026-12-10 architect: 本追補の文案。次の点は security の分析に architect が足した。
  - 永続化の値を主とし、時刻を補助の条件にする形
  - 締切を後ろへ動かしたときに数え直す対称の規則
  - golden の 2 つ目の入力 (`:303-319`。未確認)
  - 「解いた」を開けた時点の `solved` の行だけで決める定義
