# ADR-0057: 個別の課題を ATT&CK の Technique 単位のシナリオ (card) にし、イベントを Story (Chapter = act の列) で組む — 組み合わせの側の名前を `scenario` から `story` に改め、Story の外のシナリオは順位に入らない lane (`unranked`) で遊べるようにする

- Status: **Accepted** (2026-12-05。起草 2026-12-02)
  - Accepted にした記録 (2026-12-05、CTO 代行): 下の条件 (1)〜(5) が揃った。(1) app の main = merge commit `0546854e` (PR #722)。(2)(3) その head で required check が緑、9/3 の golden は B0 の値のまま緑 (`genValues` の 2 値だけ rename で差し替え)。(4) 最後にまとめて行った review (path で 6 つに分けた slice ごとの R1 / R4、どれも APPROVE with comments。MEDIUM 以上は修正して同じ担当が再査定) と、architect の条件なしの合意、CTO 代行の承認 = private の記録。(5) platform の対が merge され (platform の PR #370)、selftest と、helmfile の実描画の検査 (人の手で実行) の記録 = private。`pending-ceo` の keep は 0 行。
  - Accepted の条件: (1) 統合の branch `rebuild/story` の段 S2〜S10 (D9) の app の変更が main に merge されている。(2) 9/3 の golden (D6) が B0 と最終の版の両方で緑。(3) V1〜V16 と V-C9-1〜5 のうち app の部分が required check (`test` / `flag-guard` / `chart-lint`) の上で緑。(4) 最後にまとめて行う review (D9) の review-5x と security-engineer の R1 の記録、CTO の承認の記録 (どれも private)。(5) platform の対 (S9。両読みと期限 = D5) が merge され、platform の selftest を人が確かめた記録 (private)。
  - 統治文書の path の変更 (workspace の `ORGANIZATION.md` の content-engineer の path、`.github/CODEOWNERS` の `/scenarios/` の行) は CEO の手で、段 S4 の merge より前 (D9)。本 ADR の Accepted の条件ではないが、S4 の merge の条件。
- Date / Deciders: 2026-12-02 / CEO (C1〜C9 = CEO 決定 2026-12-02)、CTO 代行 = CoS (T1〜T15、C9 の設計の要判断 3 点)、architect (設計と段)、product-engineer (受け入れ条件 A1〜A13、Story の定義)、design-engineer (画面の構成)、security-engineer (S5c・S6b・S7a と最後の review の R1)
- 関連: ADR-0055 (Accepted。本 ADR が部分的に supersede する)、ADR-0056 (Proposed。本 ADR が amend する)、ADR-0014 (overlay)、ADR-0015 (D8 で追補)、ADR-0001 / 0003 / 0024 / 0026 / 0027 / 0029 / 0030 / 0032 / 0033 / 0040 / 0041 / 0050

## Context

(Context は起草の時点 = 統合の branch `rebuild/story` の起点の事実。段の後の姿は Decision に書く)

### C1 CEO 決定 2026-12-02
- **C1** 構成: 個別の課題 = シナリオ (MITRE ATT&CK ごと)、イベント = Story (シナリオの組み合わせ)。2026-09-03 の CTF と次回の CTF を Story にする。
- **C2** シナリオの単位は **Technique** (1 シナリオ = 1 つの手口。画面では Tactic の列に並べる)。
- **C3** 範囲: 構成と画面を作り直す (見た目も見直す)。
- **C4** review は、全部の対応の後にまとめて行う (途中で review-5x・R1 を回さない)。
- **C5** 進行中の調査型の残りのうち、review 済みの 3 本 (app#718・#719・#720) だけを先に入れる。4i (E2 の (e8) の group の検査を狭める + 課題 51 の 2 問目) と 4h-2 (clue の道具の I/O・CLI) は作り直しに含め、最後に review する。
- **C6** 2026-09-03 の CTF の構成は本編だけ (01〜10 の 10 課題) = 今の `nimbusbreach-full`。採点の互換の golden は、この組み合わせで固定する。
- **C7** 画面に出す言葉は英語の **Story / Chapter / Scenario** (「ミッション」をやめる)。
- **C8** 見た目は今の系統を保って磨く (glow・点滅・小さい字を外す、役割の token、light theme)。
- **C9** event の最中、Story の外のシナリオは**遊べるが、順位には入れない**。

### C2 今の構成 (ADR-0055)
- 3 層 = 課題 (`challenges/<id>/`) / モジュール (`scenarios/<id>/module.yaml`) / コース (`scenarios/<id>/course.yaml`)。生成物 `scenarios/<id>/scenario.yaml` を 6 つの消費者 (scoreboard の `SCENARIO_FILE`、`gen-values.sh`、`deploy-user.sh scenario:<name>`、`assert-flag-isolation.sh`、`validate-flags-file.sh`、platform の自動導出) が読む。
- `scenarios/` の dir は 5 つ: `nimbusbreach-full` (module、01〜10)、`nimbusbreach-with-tutorial` (course = `onboarding` + `nimbusbreach-full`、00〜10)、`onboarding` (module、00)、`tutorial-intro` (module、00・01・03)、`ir-nimbus-desk` (module、50・51)。
- ADR-0055 D1 は `scenario` を「コースを平らにした生成物」の実行時の名前として残した。

### C3 語の衝突
- CEO の言う「シナリオ」は**個別の課題**で、repo の `scenario` は**組み合わせ**である。同じ語が逆の意味になる。
- product brief の案 (code と契約の名前は変えず、画面と文書だけで語を入れ替える) では、`scenario.yaml` が「シナリオの組み合わせ」を指し続け、ADR・code・画面で読み違えが起きる (T1 で採らなかった理由)。

### C4 ATT&CK の実態 (起点の catalog の実測、architect)
- 16 課題のすべてが 1 Tactic × 1 Technique を持つ。異なる Technique は 11、異なる Tactic は 8。
- 同じ Technique の課題が複数ある: T1059.004 ×4 (00・06・50・51)、T1564 ×2 (03・09)、T1552.001 ×2 (04・11)。したがってシナリオの id は Technique の id にできない。
- `falco-rule.yaml` の rule の数: 10 が 8、05 が 2、50・51 (調査型) が 0、ほかは 1。
- `attack:` は今 `falco-rule.yaml` に在り、版は ADR-0024 の v19。

### C5 9/3 の互換
- 9/3 の採点の互換は、`nimbusbreach-full` (と、前置きつきの `nimbusbreach-with-tutorial`) の課題の範囲と順、`PointsPolicy` (一律の点とヒントの減点)、00 の `NoHintPenalty`、scope の digest (ADR-0056 B12 の `ScopeDigest`)、evade の taint の定義 (ADR-0003)、exfil の受け取り、gen-values の生成物の bytes で決まる。
- 起点の main には、これを「合成した入力の列を Grader に通した結果」で固定する test が無い。ADR-0055 D5 の golden は生成物の `challenges` と digest だけを固定する。

### C6 platform の pin
- platform は app を `APP_PIN` / `appImageTag` で pin し、prod の pin は今 HOLD (S4 より前の版) である。rename の後も、platform は当面 `scenarios/` を持つ app を読む場合がある。

### C7 ADR-0032 の attempt は app の code に無い
- ADR-0032 (Accepted) の明示的な attempt の開始操作 (`evade_attempt`) は、起点の app の code にまだ無い。evade の taint は、順序で決まる current の課題にだけ付く (ADR-0003 の Option 2)。
- したがって「採点はシナリオを開いた順に依存しない」(product brief の A11) は、今の evade では成り立たない。

### C8 ADR-0015 の原則
- ATT&CK の tag は「観測された挙動」にだけ付ける (ADR-0015。06 は Initial Access ではなく Execution)。調査型の課題 (50・51) は、参加者の操作を Falco が観測するのではなく、保全された証拠を読ませる。原則をそのまま当てると、調査型の tag の根拠が無い。

## Options

### 名前
- **N1**: `scenario` を実行時の名前として残し、画面と文書だけ語を替える (ADR-0055 D1 と product brief)。コスト最小。C3 の読み違えが残る。
- **N2**: `scenarios/` の path を個別の課題の置き場に使い直す (逆の意味で再利用)。git の履歴と ADR-0055・0056 の本文が読み違えられる。
- **N3**: `scenario` を識別子から無くし、組み合わせの側を全部 `story` に改める。個別の課題の code の名前は `challenge` のまま (画面では Scenario)。移行は 1 回で、中間の名前を置かない。**採る** (T1)。

### 層
- **L1**: モジュール層を残す (別 file の module.yaml)。
- **L2**: モジュール層を無くし、Story の中の `acts[]` (= Chapter) にする。再利用は `from: <story>/<act>` の 1 段だけ。**採る** (T2)。

### Story の外のシナリオ (C9)
- **U1**: 収録済みの全部のシナリオを開ける。端末の材料と requirements がプール全体になり、課題を 1 つ足しただけで、変更の無い Story の seat まで黙って変わる。CI の合成の検査が有限の宣言を相手にできない。
- **U2**: Story が宣言した一覧 (`unranked`) だけを開ける。**採る**。
- 開く条件: v1 は「ranked の全課題を解いた後」(`afterStory`) だけ (CoS の決定 2026-12-02)。
- 記録: 同じ Store に印を付ける案は、順位・`/api/state`・`me` の読み手すべてに除外の条件を要求し、1 つ漏れれば順位に入る (fail-open)。別の Store (別の file) は、ranked の読み手が unranked の Store を持たないことを source の検査で固定できる。**別の Store を採る**。

## Decision

**N3・L2・U2 を採る。** 個別の課題 = Scenario (code の名前は `challenge`)、その定義を `challenges/<id>/card.yaml` に置く。イベントの構成 = Story (`stories/<id>/story.yaml`)、Chapter は Story の中の `acts[]`。生成物は `stories/<id>/story.gen.yaml`。

### D1 用語と repo の中の名前、古い名前で止める仕組み

**用語 (画面と文書。英語の UI = C7)**

| 画面の語 | 意味 | repo の中の名前 |
|---|---|---|
| Scenario | 個別の課題 (1 つの手口) | `challenge` (`challenges/<id>/`・`cid`・API の path・flags の key・metric の label `challenge_id`・store の主キー) |
| Chapter | Story の中の幕 | story.yaml の `acts[]` の 1 要素 (`act`) |
| Story | イベントの構成 (Chapter の列) | `story` (`stories/<id>/`) |

- `challenge` を残す理由 (規模ではない): `/api/challenges/{cid}/submit|exfil` は参加者が workspace から curl で叩く公開の契約 (collector の forward 2 本・origin-guard)、flags は event × challenge id (ADR-0033)、store の主キーは (user, challenge) である。
- 日本語の文書では「シナリオ」は個別の課題だけを指す。組み合わせは「Story」と書く。

**名前の対応 (起点 → 新)**

| 起点 | 新 |
|---|---|
| `scenarios/<id>/` | `stories/<id>/` |
| `module.yaml`・`course.yaml` | `story.yaml` (source。D3) |
| `scenario.yaml` | `story.gen.yaml` (生成物。D3) |
| `SCENARIO_FILE` | `STORY_FILE` |
| chart の `env.scenarioFile` | `env.storyFile` |
| platform の `scoreboardScenario` | `scoreboardStory` |
| `deploy-user.sh` のモード `scenario:<name>` | `story:<name>` |
| `--scenarios-dir` / `--scenario` | `--stories-dir` / `--story` |
| `gen-scenarios`・`check-gen-scenarios`・`cmd/gen-scenarios`・`Dockerfile.gen-scenarios` | `gen-stories`・`check-gen-stories`・`cmd/gen-stories`・`Dockerfile.gen-stories` |
| `challenges/values-scenario-<id>.yaml` | `challenges/values-story-<id>.yaml` |
| `internal/catalog/scenario*.go`・`testdata/scenario-name-cases.tsv` | `story*.go`・`testdata/story-name-cases.tsv` |
| hintleak の scope `scenario/<id>` | `story/<id>` |
| Go の `Scenario` | `Story` |
| `challenges/`・`cid`・API の path・flags・store・metric の label | **変えない** |

- `mission` の語 (API の `missions`・`MissionDetail`・`?mission=`、docs の `/missions/<id>/`) は、この rename に含めない (D7)。
- 英語の総称の "scenario" (test の場面の意味) は、"case" などに書き換える (S4e)。
- `docs/adr/**` と CHANGELOG の過去の項は歴史として書き換えない。

**古い名前で止める仕組み (fail-closed)**
- scoreboard は、`SCENARIO_FILE` が環境に在れば (値が空でも) exit 1 する。
- `charts/scoreboard` は、`env.scenarioFile` が values に在れば `fail` で render を拒否する。理由: Helm は未知の値を黙って捨てるので、止めないと `STORY_FILE` が空のまま起動し、全課題が採点の対象になる (ADR-0055 C3 と同じ型の穴)。
- それ以外の古い名前 (`--scenario`・`--scenarios-dir`・`scenario:<name>`) は、既存の CLI が未知の引数・モードを使い方の誤りとして拒否することを、S4f の test で固定する (受けてしまう CLI があれば S4f で拒否を足す)。
- **検査**: code の path (`cmd/`・`internal/`・`charts/`・`scripts/`・`stories/`・`Makefile`・`images/`・`.github/`) で、語 `scenario` (大文字・小文字を問わない) が 0 件。ただし表示の path (参加者が読む文。`rename-map.tsv` の `display` の行) でだけ、文の中の単語としての表示の語 `Scenario`・`Scenarios` を許す (追補 5)。日本語の「シナリオ」は機械の検査の対象にしない (S4 の道具が `path:line` の一覧を出し、人が 1 行ずつ判断し、台帳を PR の本文に置く)。

### D2 card.yaml と ATT&CK v19 の表

`challenges/<id>/card.yaml` を新設する (strict decode。未知の key・重複した key・anchor / alias・2 つ以上の文書を拒否する。ADR-0030 D1・ADR-0055 D3 と同じ規律)。

    attack:
      primary: {tactic: <v19 の Tactic の名前>, techniqueId: <Txxxx か Txxxx.yyy>}
      also: []          # 任意。表の列には使わない
    minutes:            # 整数 >= 1。宣言した値で、実測ではない
    level:              # 1..5 (★)
    requires: {challenges: [], seatState: []}
    title:              # 公開の文
    summary:            # 公開の文

- **表の列は `attack.primary` だけ**で決まる。`also` は札の補足の表示だけに使う。
- `falco-rule.yaml` の `attack:` は card に移す (写しを残さない)。
- 型 (検知を踏む / 避ける / 調査 / 検知を書く) は宣言させず、`falco-rule.yaml` から導出する (ADR-0055 D6 と同じ考え方)。
- シナリオの id は今の challenge id (ADR-0041) のまま。同じ Technique の課題が複数在る (C4)。
- **前置きのシナリオ** (00、T4) は ATT&CK の表に載せない。前置きかどうかは card から決まり (Story からは決めない)、前置きの card は `attack` を持たず、前置きでない card は `attack.primary` をちょうど 1 つ持つ (key の形は S6a の PR が決める → 追補 4 (1) で確定: card の top-level の `prologue: true`)。
- **名前・★・型・主の Technique は card の 1 か所** (A9)。portal・`welcome.txt`・docs・handbook の表はここから引く。今の ★ の 3 か所の手書きを解消する (S6b)。
- `title`・`summary` は公開の文で、hintleak の「無料で見える側」に入れる (R1。表示の経路を作る PR と同時)。
- **ATT&CK v19 の表**: Tactic の順・Tactic の名前・Technique の id と名前・Technique がどの Tactic に属するかを、pin した data として vendor する。vendor の file の header に出所 (MITRE の公開の data の版) と取得の記録を書く (→ 追補 4 (3) で確定: MITRE の data の file は取得していない。header に書くのは、何を・誰が・いつ・何と照合し、何が残っているかの記録)。card の `techniqueId` が表に在り、`tactic` に属することを load と CI で検査する。表の列 (Tactic の集合と順) は data から作り、画面に直書きしない。
- **対象外の Tactic** (Initial Access = ADR-0015、Privilege Escalation = ADR-0016、Lateral Movement = ADR-0018、Impact) は、表に細い列と理由 1 文で出す (T9)。列の状態は `covered` / `none` / `excluded` の 3 つと `reasonKey` (文は content が持つ)。
- `scripts/gen-attack-layer.py` (Navigator layer) は card を読む。Navigator layer は Falco の検知の範囲なので、調査型を数えない (D8)。
- Tactic ごとの色は使わない (T12)。状態と型は icon と文字でも示す (A13)。

### D3 story.yaml と story.gen.yaml

**source: `stories/<id>/story.yaml`** (strict decode。未知の key は fail)

    id:                 # dir 名と一致
    title:
    summary:            # 必須 (→ 追補 3)
    outcomes: []        # 必須。3〜5 (→ 追補 3)
    acts:               # 順序付き。1 つ以上
      - id:             # Story の中で一意。from の参照に使う
        title:          # 必須 (→ 追補 3)
        intro:
        kind: prologue|main|extra   # prologue = 前置きの Chapter (T4)。最初の act だけ・1 つまで (→ 追補 1)。extra = 速い人向けに足した Chapter。順位に入る (ranked)
        challenges: []  # challenge id の列。from と排他 (key の名前 → 追補 3)
        from: <story>/<act>  # 他の Story の act を再利用する。challenges と排他
        bridge:
    epilogue: {title, text}   # 任意。結びの文 (形 → 追補 1)
    timebox: {minutes, introMinutes, closingMinutes}
    formats:            # 任意。<name>: {handsOnMinutes, debriefMinutes, playbook: <file>}
    shared: []          # 任意。ADR-0055 D7 の C1 のまま
    weights: {}         # 任意。<challenge id>: v1 は 1 だけ (→ 追補 3)。無ければ 1 (T7)
    unranked: {open: afterStory, challenges: []}   # 任意 (D4)。無ければ閉じる (key の名前 → 追補 3)

(この例は追補 1・3 で確定した形に直した。起草の時点の例は、前置きを top-level の key `prologue:` にし、act と unranked の課題の列の key を `scenarios` にしていた。)

- **モジュール層は無くす** (L2)。再利用は act の `from: <story>/<act>` の **1 段だけ**。`from:` の先の act が `from:` を持てば fail、循環も fail。`from:` の先の Story が無い・act が無い も fail。
- `formats` は今の module の `editions:` の改名 (ADR-0056 の「版 (edition)」と名前がぶつかるため)。format は時間と台本だけを変え、課題の範囲を変えない (ADR-0055 D3 のまま)。
- `requirements` は source に書かない (宣言させない。生成物だけが持つ。ADR-0055 D6)。
- `weights`: 既定は全課題 1 で、今の全体の `PointsPolicy` と同じ点になる。v1 の Story は宣言しない (9/3 の golden は変わらない)。
- overlay (narrative・quest) は Story が持つ。ADR-0055 D10 の「コース > モジュール > 課題」は「Story > 課題」になる。丸ごと置き換える規則 (ADR-0014 Consequences) は残す。`from:` で引いた act の overlay を引き継ぐか、引いた側の Story が書くかは S5a の PR が決め、本 ADR に追補で書く (T6 の「事案の再現」は、引いた側の Story の文で書く前提)。
- 学習成果・物語の文の置き場の詳細と、`prologue` / `epilogue` の key の形は S5a の PR が決める (→ 追補 1・3 で確定: 前置きは `acts[0]` の `kind: prologue`、結びは top-level の `epilogue: {title, text}`、`summary`・`outcomes` は必須)。
- 起点の 5 つの dir の行き先: `nimbusbreach-full` → Story (C6)。`nimbusbreach-with-tutorial` → Story (前置きの act = `from: onboarding/tutorial`、本編の act = `from: nimbusbreach-full/<act>`。生成される `challenges` は今の 00〜10 と一致する = D6)。`tutorial-intro` → 短編の Story (T4)。`ir-nimbus-desk` → Story (次回の `nimbus-desk-incident` の act の元。S10)。`onboarding` → **前置きの act (`kind: prologue`) 1 つだけの Story として dir を残す** (→ 追補 1 で確定。起草の時点の案「dir としては無くなり、前置きの Chapter になる」は採らなかった。理由 = 前置きの act を `from: onboarding/tutorial` で引くため。どの Story も、この act を前置きとして引ける)。

**合成の検査** (ADR-0055 D7 の C1〜C8 を引き継ぎ、置き場を `stories/` に移す。A12)
- C1 (参照の実在と一意、`shared`)・C2 (合計時間 ≤ `timebox.minutes`。宣言した値どうし)・C3 (`requires` の順。card の `requires.challenges` が Story の中で先に在る)・C4 (同じ Pod に同居できる。プール全体。変えない)・C5 (I11 の交差 test を全 Story に)・C6 (flags の key を持たない)・C7 (必要な機能 ⊆ 環境)・C8 (参照の閉包)。
- 追加: 前置きの Chapter のシナリオは前置きの card だけ、前置きでない Chapter に前置きの card を置かない。調べる型の後ろに避ける型を置かない (ADR-0056 V39) は lane ごと (D4)。
- C8 は、シナリオの文の全フィールド (journey の briefing・bridge・steps・hints、`welcome.txt`、README) に広げる (A7)。シナリオの文は、ほかのシナリオを番号・id・名前で参照せず、Story の物語の固有の語を含まない。物語は Story の overlay にだけ在る (S6b)。

**生成物: `stories/<id>/story.gen.yaml`** (`make gen-stories`、`--check` は required の `test`。ADR-0055 D5 の規律のまま)

    # GENERATED by gen-stories from stories/<id>/story.yaml — DO NOT EDIT
    id:
    title:
    challenges: []      # ranked。平らな列。今の scenario.yaml の challenges と同じ形 (block の列)
    source: {...}       # Story の source の要約 (形は S5a)
    requirements: {...} # ADR-0055 D6 の 4 key。導出の範囲は seat (D4)
    unranked: []        # unranked の列 (Story の宣言の順)。空でも key を書く
    seat: []            # challenges の後に unranked を並べた列。空でも key を書く

- key の順は `id`・`title`・`challenges`・`source`・`requirements`・`unranked`・`seat` で固定する。列は block の形 (1 行に `  - <id>`、行末の comment なし)。shell の読み手が今の形のまま読めるようにする (ADR-0055 D5 と同じ理由)。
- **端末に何を載せるかを読む shell の読み手は、`seat:` の 1 つの key だけを読む** (D4)。採点 (`catalog.LoadScored`) は `challenges` (ranked) を Order にし、`unranked` は別の Grader に渡す (D4)。
- `unranked` が空の Story では、`seat` = `challenges` で、gen-values の生成物・ScopeDigest の入力の bytes は今と同じ (D6)。
- 起動時に定義から生成し直して比べない (ADR-0055 D5 のまま。比べるのは CI の `--check`)。

### D4 unranked の lane (C9)

**data の形**: story.yaml の `unranked: {open: afterStory, challenges: [<cid>…]}` (列の key は `challenges` = 追補 3 で確定。起草の時点は `scenarios`)。無ければ閉じる (既定)。`open` の値は v1 では `afterStory` だけ。生成物は `unranked:` と `seat:` (D3)。名前は `unranked` (product の「追加」の Chapter = 順位に入る、とぶつからないように。Chapter の種類は `extra` = ranked)。

**開けるのは Story が宣言した一覧だけ** (U2)。収録済みの全部は開けない。
- 検査: `unranked` の各 id は catalog に在る、`challenges` と互いに素、`unranked` の中で重複しない、前置きの card でない。

**開く条件**: ranked の全課題が解けていること = `CurrentMission(order, rankedCat, solved) == ""` (`scoring.go` の 1 つの定義を使う。写しを作らない)。
- unranked が開いた時点で、ranked の状態はもう動かない (taint は current の課題にだけ付き、current は空)。
- unranked が閉じている間、その課題に Falco の発火・提出・exfil が来ても、ranked の scope の外の cid と同じに扱う。閉じている間も unranked の Grader に発火を渡すと、開く前の操作で unranked の evade に taint が付く (#124 の型の誤り)。
- v1 では運営が全員に開ける経路は無い (Signpost 1)。

**別の Store**: unranked の Grader は、自分の catalog (unranked の課題だけ)・自分の順序 (unranked の一覧の順)・別の DB file (`<DB の dir>/unranked.db`) を持つ。
- 順位・`/api/state`・`me` の score と rank・SolvesTotal は ranked の Store だけを読む。
- metric は新しい family `scoreboard_unranked_solves_total{challenge_id}` (起動直後から存在する = ADR-0040)。ranked の family に label を足さない。
- admin の reset は両方の Store を消す (`-wal`・`-shm` を含む)。
- scoreboard は 1 process・1 replica のまま (I1)。2 つの DB file のどちらも、その process の中の単一の writer が書く。
- 画面: 札に「Free play・順位に入りません」の印、ヒントの減点は 0 と表示する。運営の画面には別の列。Board の扱いは S8b で決める。

**端末 (seat Pod)**: unranked の課題の材料 (fixtures・plant・evidence) は **deploy の時から載る**。
- 開いた後に Pod を作り直す案は採らない (shell が切れる。scoreboard に k8s の書き込み権限が要り、ADR-0050 の境界を越える)。
- プール全体での同居の検査 (ADR-0055 C4 (i)(ii)) は、どの組み合わせでも成り立つので、unranked を足しても新しい検査は要らない。
- product brief の A10 の後半 (外の課題の材料を端末に置かない) は、unranked の課題には当てはまらない。unranked でも ranked でもない課題には、今のまま当てはまる。

**flag と版**:
- 避ける型 (evade) の unranked の課題の flag は event の値を使う。仕込みの scope に unranked が入るので、flags file の完全性の検査 (ADR-0033) がその分も要求する (仕込み側と採点側の両方で、scope = seat)。platform はもともと全部の evade id の値を生成している。
- 調査型の unranked の課題は event の版が要る。event のモードでは、練習版から Judge を作る経路に入れない (ADR-0056 D8 (iii))。`requirements` を seat で導出するので、platform の課金の前の gate (ADR-0056 P1b-1b) が自動で unranked の分も要求する (型を制限しない)。
- ScopeDigest は seat の列から計算する。label は v1 のまま (unranked が無い Story では入力の bytes が今と同じ = 9/3 の digest は変わらない)。

**security の境界** (R1 が見る点):
1. 開く条件は**表示と採点だけ**を止める。材料は最初から端末に在る。
2. hintleak の scope `story/<id>`: 無料で見える側 = ranked の journey + 全部の fixtures + card。検査するヒント = ranked のヒント。
3. unranked の hints・steps が ranked の課題の解き方を含まないこと (A7)。
4. 配置の規則 V39 (ADR-0056) は lane ごとに当てる。I11 の pin も lane ごと。
5. seat の namespace の Secret の閉じた集合 (`assert-flag-isolation.sh` の 3-10) を seat で数える。
6. 閉じている unranked の課題について、API は card の field だけを返す。書き込みの route は scope の外の cid と同じ応答を返す。
7. 単一の入口: unranked の Store に書くのは unranked の Grader だけ。ranked の読み手は unranked の Store を持たない (source の検査で固定する)。
8. 残余 (受け入れる): 開く前に材料を読んだ人にとって、unranked の evade の solve の意味は弱くなる (今の ranked にも同じ型の残余がある)。

**置く段**: model と配線と runtime は最初から入れ、Story の既定は閉じる。model と seat の配線 = S5 (S5a・S5c)、lane の runtime = S7a。9/3 の golden には影響しない (`nimbusbreach-full` は unranked を持たない)。次回の Story の unranked の一覧は content が案を出す (S10)。

### D5 契約の変更と、platform の両読み・期限

順 = **app → platform**。契約に触れる変更は両リポ同時 PR (相互リンク)。

| 契約表の行 (`.claude/rules/falco-ctf-app-conventions.md`) | 変更 | 段 |
|---|---|---|
| Challenges path | `scenarios/` → `stories/`、path の形 `/app/scenarios/<name>/scenario.yaml` → `/app/stories/<name>/story.gen.yaml`、`--scenarios-dir` → `--stories-dir`、`scenario:<name>` → `story:<name>`、`scoreboardScenario` → `scoreboardStory`、`SCENARIO_FILE` → `STORY_FILE`、source の名前 (`module.yaml` / `course.yaml` → `story.yaml`)、`make gen-stories`、名前の文法の表の path。platform から見える形 (`challenges:` の block の列、`<name>` の文法) は変えない。読み手が端末の材料を決めるときは `seat:` を読む | S4 (名前)・S5c (`seat:`) |
| コースの必要な機能 | 行の名前を「Story の必要な機能」に、file 名を `story.gen.yaml` に。4 つの key と形は変えない。導出の範囲を seat に (unranked が無い Story では値が今と同じ) | S4 (名前)・S5a (seat) |
| Flags | `validate-flags-file.sh` の 4 番目の引数 `<scenarios-dir>` → `<stories-dir>`。スコープ = seat (仕込み側と採点側の両方)。flags の key・値の文法・ADR-0033 の要件は変えない | S4・S5c |
| challenge id の文法と collector の 404 | `scenario:<name>` → `story:<name>`、`SCENARIO_PATTERN` → `STORY_PATTERN`、`scenario-name-cases.tsv` → `story-name-cases.tsv`。文法 (`^[a-z0-9]([a-z0-9-]{0,52}[a-z0-9])?$`) は変えない。challenge id の文法・collector の 404 は変えない | S4 |
| 痕跡束と版の検査 (CLI) | `edition render` / `edition check` の `--scenario <file>` → `--story <file>`、`SCENARIO_FILE` → `STORY_FILE`、`--corpus` の「scenarios の dir」→「stories の dir」。exit code・file の形・B12 の意味は変えない (scope = seat) | S4・S5c |
| 痕跡束と版の検査 (払い出し) | `assert-flag-isolation.sh` の 4 番目の引数「scenarios の dir」→「stories の dir」。3-10 の閉じた集合を seat で数える | S4・S5c |
| image の COPY (`scoreboard/Dockerfile` の `COPY … scenarios /app/scenarios`) | `stories /app/stories`。**R1** (Dockerfile) | S4 |
| chart の値と env (`charts/scoreboard`) | `env.scenarioFile` → `env.storyFile`、`SCENARIO_FILE` → `STORY_FILE`、古い値で `fail` (D1) | S4 |
| Hard Invariant の本文 (I11 の「実 scenario」、I16 の「scenario / `all` / 単一課題の 3 モード」) | S4 = 語を `story` に。その後の段で、主張 (I11 = evade の clean 判定は attempt スコープ、I16 = missions の fixtures の allowlist と fixtures のヒント非同梱) は変えず、次を変えた: **I11** の機械強制は lane ごと (ranked の `challenges:` と `unranked:` を別々の順序として交差ペアを pin。lane を跨ぐ交差は数えない。D4 の境界 4、fix の束 2 の C1)。**I16** の無料表示に全課題の card の field の値 (`title`・`summary`・`attack` の id) が入り、card の値も card を除いた無料表示に対してヒントの n-gram を含まない (追補 6 (3))。3-8 の story のモードの期待 id 集合は生成物の `seat:` (S5c)。V8 の対象に `challenges/*/card.yaml`。本文は architect の文案 (R4、2026-12-04) のとおり (architect の合意 + CTO の承認) | S4・S5c・S6a・最後の review の fix |
| Participant path 集合 (`charts/scoreboard/templates/ingress-journey.yaml`) | `/api/story` (Exact) を足す (D7・追補 8 (1)。I15 が mux と照合する)。path / pathType の変更なので両リポ同時 PR。platform の文書の一覧は S9 で直す | S7b |
| `.github/CODEOWNERS` の `/scenarios/` | `/stories/` (CEO の手。S4 の merge の前) | S4 の前 |
| (S4e で追加) workspace の namespace の label `falco-ctf/challenge-id` の値 (`deploy-user.sh` が challenge id の `:` を `-` にして書く) | `scenario-<name>` → `story-<name>` (rename の帰結。`all`・単一課題の値は変わらない。label の値の長さは `story-` の 6 + 54 = 60 で上限 63 の内)。platform にこの label を読む側 (teardown・verify・選択子) が在るかを S9 で確かめ、在れば両読みの対象に足す | S4 (値)・S9 (読み手の確認) |
| **追加だけ**: API | `GET /api/story` (新しい route)、journey の行に `attack` と `act` (D7) | S7b |
| **変えない** | Flags の key (challenge id)、challenge id、store の主キー、webhook payload、cookie domain、image の名前と tag、fixtures の絶対 path、collector の forward 集合、metric の label、`missions` の API | — |

**platform の両読み**:
- platform は、pin した app に在るのが `stories/` と `scenarios/` のどちらか**ちょうど 1 つ**かで読み分ける。両方在る・どちらも無い → 課金の前に止める (fail-closed)。
- (追補 9 の時点の platform の設計の事実の記録。app の挙動は変えない) platform の側では、operator が env の key `appLayout` (`story` | `legacy`) を書き、pin した app の clone の形 (上の `stories/` / `scenarios/`) と食い違えば platform が止める。
- 読み分けの対象は、helmfile の key (`scoreboardStory` / `scoreboardScenario`)、`deploy-user.sh` のモード、`--stories-dir` / `--scenarios-dir`、`edition render` / `check` の `--story` / `--scenario`、生成物の path、`assert-flag-isolation.sh` と `validate-flags-file.sh` の引数。
- 理由: prod の pin は HOLD で、rename の前の app を読む期間がある (C6)。
- **期限**: platform の prod の pin (`appImageTag` と `APP_PIN`) が、S4 を含む app の merge commit 以後になった時に、`scenarios/` を読む側を消す。消す PR は platform の対の PR (S9 の後続)。期限を過ぎて残ると Signpost 4。
- platform の作業は S9 (D9)。

### D6 9/3 の golden (B0)

- **B0** = S0 で review 済みの 3 PR (#718・#719・#720) を入れた時点の起点の commit。SHA は S3 の PR と golden の file の header に記録する。
- S3 で、B0 の上で次を literal で pin する (実 event の data は入れない。合成の data だけ):
  - (g1) 合成した入力の列 (Falco の event・提出・ヒントの開示・exfil の受け取り) を Grader に通した結果 = 参加者ごとの点・solve の集合・順位。evade の taint と ranked の順序の効き方を含む。
  - (g2) `ScopeDigest` (`nimbusbreach-full` と `nimbusbreach-with-tutorial`)。
  - (g3) gen-values の生成物の bytes (`challenges/values-all.yaml`、`values-scenario-nimbusbreach-full.yaml`、`values-scenario-nimbusbreach-with-tutorial.yaml`、各課題の `values.yaml`)。
  - (g4) 生成物の `id`・`challenges` の順・`requirements`。00 の `NoHintPenalty` の効き方 (with-tutorial)。
- id は `nimbusbreach-full` のまま (日付は event の側の属性で、Story は何度も使える)。C6 により 9/3 の Story は `nimbusbreach-full`。`nimbusbreach-with-tutorial` も golden で pin する。
- S4 の rename は golden の testdata にも同じ対応表を当てる (最終の版の golden = B0 の golden に対応表を当てたもの)。S3 より後の段は、毎段で golden を緑に保つ (G)。
- 最終の版でも (g1)〜(g4) が一致する (path の名前の違いだけを除く)。
- C9 の場面 (V-C9-1): `nimbusbreach-full` は unranked を持たないので、合成の Story (unranked を持つ) で「unranked で遊んだ後」の場面を足し、ranked の結果が変わらないことを確かめる。

### D7 API

- **新しい route は `GET /api/story` の 1 本** (scoreboard の route は 32 → 33。origin-guard は付けない (GET)、collector は forward しない (forward は 2 本のまま))。identity header 必須 (無ければ 403)。応答は**誰の seat の状態も持たない** (全員に同じ body。本人の状態 (行の solved / current / locked、unranked の lane が開いているか) は既存の `GET /api/users/{user}/journey` の行に置く。→ 追補 8 (1) で確定。起草の時点の文「応答は呼び手の seat の状態だけ」は採らなかった。理由 = I8 の self-scope を `{user}` の path と `selfOrAdmin` の 1 つの形で守るため)。`x-ctf-*` の値 (authz・rate-limit・audience) は S7b の PR が spec に書き、parity の test (ADR-0005) が固定する。matrix の endpoint は別に作らない。
- `GET /api/story` が返すもの (design の 11 点):
  1. 表の列 = `story.matrix.columns[]` (tacticId・名前・順・状態)。
  2. 札の `attack.primary`。Technique ごとのまとめは画面で行う。
  3. 列の状態 `covered` / `none` / `excluded` と `reasonKey` (文は content)。
  4. 非公開の札は持たない (札は公開の文。代わりに lane の状態)。
  5. 札ごとの `lane`・`ranked`・`locked`。
  6. `acts[]` と、行の `act`・`chapter`。
  7. `landing` (最初の画面。event 中は Story、Story が無いときは表 = T10)。残り時間は持たない (event の開始の時刻は platform の新しい契約が要る。作り直しの外)。
  8. 調査型の証拠は `mountDir` だけ (file の一覧は後で)。
  9. card の data のとおりに描く (07 の列が Execution になる、Persistence の列が空になる、を含む)。
  10. 自分の順位は既存の `me.rank` を使う (新しい field を作らない)。
- **journey は field を足すだけ**: 行に `attack` と `act`。`missions`・`MissionDetail`・`?mission=` は互換のため残し、別名を作らない (A5)。画面には `missions` の語を出さない (C7)。
- 閉じている unranked の課題・Story の外の課題 (seat に無い) について、API は card の field (名前・Technique・要約) だけを返し、briefing・steps・hints・設問を返さない (A10・D4 の境界 6)。
- 新しい response は生成型で組み立てる (`make gen`、Board / profile の型を手本に)。portal の hash (`#journey` → `#story` の別名を含む) と E2E の id (`#pane-journey-*`・`data-mission`) は S8 で保つ。

### D8 調査型の Tactic の tag (T5。ADR-0015 の追補)

- ADR-0015 の原則「観測された挙動にだけ tag を付ける」を、**調査型については「観測した者」を「保全された証拠」に広げる**。調査型の課題の tag は、参加者に読ませる証拠が記録している挙動の Technique とする。
- Navigator layer (Falco の検知の範囲。`gen-attack-layer.py`) には調査型を数えない (Falco の rule が観測した挙動ではないため)。ATT&CK の表 (画面) には札を置く。
- 課題 51 の Tactic を Execution から Exfiltration に移す (product の案)。採るのは S6 (S6a の検査と S6b の card)。Technique の id は content と R1 が決める。条件 = **id が設問の文より答えの空間を狭めないこと**。
- ADR-0015 の本文には、S6 の PR で本 ADR への pointer を 1 行足す。

### D9 段 S0〜S10 と、review を最後にまとめて行う進め方

- **統合の branch** = app・platform とも `rebuild/story`。段の branch = `rebuild-stage/sNN` (統合の branch と同じ階層にすると ref の名前がぶつかるので別の prefix)。commit の message の接頭辞 `[S5a] ` の形。tag は使わない。統合の branch は段の間 main に入れない (C4)。
- **G** = 毎段で緑を保つ検査: `go vet` + `go test ./...`、`make check-gen-*`、`make edition-practice`、chart-lint + check-flag-isolation + check-flags-file-validation + test-gen-values-*、`make e2e`。S3 より後は golden (D6) も。

| 段 | 目的 | 触る所 | 検査 | 担当 | 依存 | 並列 |
|---|---|---|---|---|---|---|
| S0 | review 済みの 3 PR (#718・#719・#720) を入れ、B0 を固定 | – | CI | CoS | – | – |
| S1 | 本 ADR | `docs/adr` | 文面だけ | architect (文) → software / content | S0 | S2・S3 と |
| S2 | 4i・4h-2 を wip から移す | `internal/edition`・`challenges/51` | G | software + content | S0 | S1・S3 と |
| S3 | B0 で golden を録る (full と with-tutorial) | golden・testdata | B0 の上で G | qa | S0 | S1・S2 と |
| S4 | 機械的な rename (D1) | 下の仕様 | G 全部 + 再実行で diff 0 | software + architect / content (日本語) | S2・S3 | 不可 |
| S5a | story.yaml の parser と合成、`unranked`・`seat`、A12 | `internal/catalog`・`cmd/gen-stories` | G | software | S4 | S6a と |
| S5b | Story を移し、module と course を消す | `stories/*` | G・golden | content + software | S5a | S6 と |
| S5c | 端末に何を載せるかの読み手を `seat:` に | gen-values・`charts/ctf-user` (validate・assert・deploy-user)・`scripts/check-*`・`flags.go`・scopedigest・hintleak の scope | G (R1) | software | S5a | S6 と |
| S6a | card の schema・v19 の表・検査・gen-attack-layer | `internal/catalog`・`scripts` | G | software | S4 | S5 と |
| S6b | card ×16、名前・★・型を 1 か所に、A7 の中立化、ミッション → Scenario の文 | `challenges/*`・`docs-site` | G (R1) | content | S6a | S5 と |
| S7a | unranked の lane (Store・Grader・ingest・API の閉じ方・metric) | `internal/scoreboard/{scoring,ingest,api}`・store・cmd | G (R1) | software | S5c | 不可 |
| S7b | `GET /api/story`、journey の field | spec・oapi・api | G・parity | software | S6a・S7a | 不可 |
| S8a | 画面の S0〜S2 (token・light theme・shell・端末の dock・Scenario の画面) | static・`templates/portal` | G・contrast・e2e | design + application | S7b | S9・S10 と |
| S8b | 画面の S3〜S6 (Story の画面・表・記録・運営・片付け) | templates・e2e | G・e2e の追加 | application + design + qa | S8a | 同上 |
| S9 | platform の対 (両読みと期限、`scoreboardStory`、`story:`、`--stories-dir`、`STORY_FILE`) | platform の scripts・docs | selftest | platform | S4 | S5〜S8 と |
| S10 | 次回の Story `nimbus-desk-incident` (3 幕、unranked を書くか決める) | `stories/` | G | content | S5b・S6b | S8 と |

**各段の入れるもの / 入れないもの**
- S2: 入れる = (e8) の (4) と address の group を「情報を持たない区分だけ」(各区分で、全部が 1 つの group か、全部が別々) に狭める。課題 51 の 2 問目を 1 つの /24 に。clue の道具の I/O・CLI。入れない = rename (S4 がまとめて)。
- S3: 入れる = D6 の (g1)〜(g4)。入れない = 実 event の data。
- S4: 入れる = 名前だけ (D1)、古い名前で止める仕組み。入れない = model の変更、`mission` の語。
- S5: 入れる = acts、`from:` (1 段だけ)、prologue と epilogue、formats、重み (既定は 1)、A3 と A8 の CI、`unranked`・`seat` の model と配線。入れない = 画面。
- S6: 入れる = T5 (D8)。調査型は Falco の layer に数えない。入れない = 新しい課題。
- S7: 入れる = API の field は足すだけ。`missions`・`MissionDetail`・`?mission=` は残し、別名は作らない。入れない = event の時計。
- S8: 入れる = E2E の id (`#pane-journey-*`・`data-mission`)、hash の別名。入れない = token の実値をハードコードした CSS。
- S10: 入れる = 検知を書く Scenario (D1・D2) が間に合わない場合の代案。

**S4 の道具の仕様** (段 S4 の review の対象 = 道具・再実行して diff 0・古い語 0 件。T15)
- 道具は Go で書き、gen の container の中で走らせる。置き換えの対応は data (`rename-map.tsv`: 種類・旧・新)。長い語から順に、大文字と小文字を区別する。
- path (`git mv`): `scenarios/*/scenario.yaml` → `stories/*/story.gen.yaml` を**汎用の規則より先に**当てる (後にすると S5 の source の名前 `story.yaml` とぶつかる)。続けて `scenarios/` → `stories/`、`cmd/gen-scenarios`、`Dockerfile.gen-scenarios`、`values-scenario-*`、`internal/catalog/scenario*.go`、`testdata/scenario-name-cases.tsv`、`scripts/test-gen-values-scenarios.sh`。
- 語: 固有の識別子 (`SCENARIOS_DIR`・`SCENARIO_FILE`・`SCENARIO_*`・`scoreboardScenario`・`scenarioFile`・`--scenarios-dir`・`--scenario`・モードの文字列 `scenario:`・hintleak の `scenario/`・`gen-scenarios`) を先に、その後に `Scenarios` / `Scenario` / `scenarios` / `scenario` / `SCENARIOS` / `SCENARIO` を語の境界で。
- 対象から除く: `docs/adr/**`、CHANGELOG の過去の項、`challenges/*/{journey.yaml,README.md,fixtures/**}` (参加者に見える文 = S6b の content と R1)、binary。
- commit は 6 つ: S4a = 道具と対応表 / S4b = `git mv` / S4c = 語の書き換え / S4d = `make gen-*` で生成し直す (生成物は手で書き換えない) / S4e = 手直しと日本語 / S4f = 止める仕組みと、語が 0 件であることの test。
- 道具を S4f の木に対して再び走らせ、diff 0。golden の testdata にも同じ対応表を当てる。
- 日本語の「シナリオ」は、道具が `path:line` の一覧を出すだけ (書き換えない)。人が 1 行ずつ「組み合わせの意味なら Story / 個別の課題の意味ならそのまま / どちらでもなければ書き直す」を決め、判断の台帳を PR の本文に置く。
- S4 の PR は、1 PR 400 行・15 file の目安の **1 回限りの例外** (T15)。(→ 下の「merge の単位」(2026-12-04) で、例外の範囲を作り直し全体の 1 本の PR に改めた。)

**review の進め方** (C4・T14)
- 段の間は review-5x・R1 を回さない。全部の段の後に、統合の branch の段ごとの範囲から PR を開き、review する。WIP の stacked の深さ 2 を守るため、PR は 2 本ずつ順に開く。(→ 下の「merge の単位」(2026-12-04) で改めた: 段ごとの PR は開かず、統合の branch を 1 本の PR にする。最後の review は統合の branch の slice ごとに行った。)
- R1 が必要な段: S5c (端末の読み手・hintleak の scope)、S6b (参加者に見える文・hints)、S7a (unranked の lane)、S4 の Dockerfile の行、S2 (`internal/edition`・課題 51 の fixtures)。
- **CEO の手が要るもの** (S4 の merge より前): workspace の `ORGANIZATION.md` の content-engineer の path、`.github/CODEOWNERS` の `/scenarios/`、workspace の `CLAUDE.md` の R1 の一覧の path (`scenarios` を含む行が在れば)。CoS は draft を出すだけ。
- **merge の条件: `cmd/rename-story/rename-map.tsv` に `# pending-ceo:` の comment を持つ keep の行が 0 行**。CEO の手を待つ間だけ、その古い literal を期限つきの keep の行で許し (後の段の検証を止めないため)、CEO の手が入ったらその行を消す。行が残る間は、統合の branch を main に merge しない。

**最後の査定 (architect の R4、2026-12-04) の合意**: architect は、本 ADR の契約の変更 (D5 の表の各行、`story_seat_ids`、namespace の label、`/api/story`) と I11・I16 の改訂に **yes, if** で合意した。条件 = C1 (I11 の pin を lane ごとに。test を含む) / C2 (I11・I16 の本文を architect の文案どおりに。card の n-gram の検査) / C3 (Flags 行・Participant path 集合の行と D5 の表) / C4 (`enterprise.tsv` の照合の記録) / C5 (本文と追補の矛盾を直す)。card の n-gram の検査は fix の束 1 (`scope.CardHintLeaks`) で、ほかは fix の束 2 で入れた (満たしたかは最後の review の記録で確かめる)。

**merge の単位** (CTO 代行 = CoS の決定、2026-12-04。architect の推奨):
- `rebuild/story` を **1 本の PR として merge commit で**入れる。理由 (architect): review の記録は統合の branch の slice に結び付く / 段の branch が互いに merge されていて、段の範囲を切り出すと誰も review していない中間の木ができる / platform の対は S4 と S5c を一緒に前提にする。
- 1 PR 400 行・15 file の目安の例外は、**この作り直しに限る** (前例にしない)。
- review の間は、app の main に他の PR を入れない。
- `cmd/rename-story/rename-map.tsv` の `# pending-ceo:` の行が消えるまで merge しない (上の merge の条件のまま)。

**`cmd/rename-story` の残し方** (architect の R4、責務の境界): **check (`--mode check`、V2) だけを残す**。plan / apply と、path・word の行は、D5 の期限 = platform の `scenarios/` (legacy) の枝を消す PR と同時に消す。

## supersede と amend

- **ADR-0055 (Accepted) を部分的に supersede する。** 対象 = D1 (3 層の用語と、`scenario` を実行時の名前として残す決定)、D2 (`scenarios/<id>/` の置き場と module / course の名前空間)、D3 (module.yaml)、D4 (course.yaml)、D9 (file を動かさない移行)。
  - 残すもの: D5 (生成と golden。名前は `gen-stories`・`story.gen.yaml` に読み替える)、D6 (導出。範囲を seat に広げる = D4)、D7 の C1〜C8 (置き場を `stories/` に移す。C8 を A7 の範囲に広げる)、D8 (score は Story ごと。unranked の Store は同じ Story の中の別の lane で、複数の Story を同時に採点するものではない)、D13 の順序の型 (契約の行は D5 の表のとおり改める)。
  - D10 (overlay の 3 層) は「Story > 課題」になる (D3)。D11 の S3b〜S5 の残り (C2・C3、overlay、solo の CI) は本 ADR の S5 が引き継ぐ。
  - ADR-0055 の冒頭に pointer を 1 行足す (本文は変えない)。本 ADR が Accepted になるまでは、ADR-0055 の文言が有効。
- **ADR-0056 (Proposed) を amend する。** 対象 = CLI の flag の名前と path (`--scenario` → `--story`、`scenarios/` → `stories/`、`SCENARIO_FILE` → `STORY_FILE`、`scoreboardScenario` → `scoreboardStory`) と、unranked の調査型の課題に event の版を要求すること (`requirements.answers` を seat で導出する = D4)。判定・形式・exit code は変えない。ADR-0056 の本文への pointer は S4 の PR で足す。
- **ADR-0014 (Accepted)**: overlay の置き場は Story に移る (ADR-0055 D12 の部分 supersede の先を、本 ADR の D3 が引き継ぐ)。丸ごと置き換える規則は変えない。
- **ADR-0015 (Accepted) に追補する** (D8)。原則を調査型について広げるだけで、Initial Access の除外は変えない。pointer は S6 の PR で足す。
- ADR-0033・ADR-0001 / I12 は変えない (scope の読み手が `seat:` を読むだけで、flag の到達経路と要件は同じ)。ADR-0032 は変えない (attempt の実装は作り直しの外。Signpost 1)。

## Consequences

- **諦めたもの**:
  - 契約の名前を変えないこと (ADR-0055 D1)。platform に両読みの期間ができる (D5)。
  - モジュール層での再利用。`from:` は 1 段だけで、act の一部だけを引くことはできない。
  - Story の外のシナリオを全部開けること (U1)。
  - 1 つの Story の中で、unranked を ranked と同時に開くこと (v1 は `afterStory` だけ)。
  - 段ごとの review (C4)。問題が最後に見つかると、複数の段をまたいで直す。
- **新たに守る規則**:
  - 端末に何を載せるかを読む shell の読み手は `seat:` だけを読む (S5c)。
  - ranked の読み手は unranked の Store を持たない (source の検査)。
  - code の path に `scenario` の語が 0 件 (S4f)。
  - card の `attack.primary` は v19 の表に在り、Tactic に属する (S6a)。
- **Hard Invariant への影響**: 違反なし。I1 (replicas=1、単一 writer) は保つ (2 つの DB file を 1 process の中で、それぞれ単一の writer が書く)。I5 (新しい image なし)、I6 (Story は app の `stories/`)、I11 (本文の語と、機械強制の pin が lane ごと = D5 の表の行)、I12 (読む列が `seat:` になるだけ)・I16 (3-8 の読む列が `seat:` になり、無料表示に card の field の値が入る = D5 の表の行) は主張を変えない。新しい Hard Invariant は提案しない (「`seat:` の単一の読み手」と「unranked の単一の入口」を昇格するかは、V-C9-5 が required の上で 2 イベント緑の後に再訪)。
- **R1 の対象**: S2・S4 (Dockerfile)・S5c・S6b・S7a。最後にまとめて行う review で受ける。
- **runbook**: 新しい Story のチェックリスト = story.yaml → `make gen-stories` → `make gen-values` → image の再 build → `appImageTag` と `scoreboardStory`。
- **残余**: D4 の境界 8 (開く前に材料を読める)。evade の採点は順序に依存する (C7。A11 は trigger と調査型に限る)。

## Signposts

1. 2 回の event で、unranked を開いた参加者が 10% 未満 → 運営が全員に開ける案 (ADR-0032 の attempt の実装が前提)。
2. unranked が開いた後に ranked の書き込みが 1 件でも観測された → 不変条件の破れ (D4 の開く条件の再訪)。
3. unranked の調査型の event の版が間に合わず、stand-up が 2 回止まった。
4. 席ごとの evidence の合計が 2 MiB (契約表の上限) に近づく。
5. 参加者が `/api/challenges/` という語で混乱したと報告する (challenge の名前を残した判断の再訪)。
6. primary を 1 つに保てない課題が出る (D2 の再訪)。
7. `from:` が 3 Story 以上で使われる、または act の改変が他の Story を壊す (モジュール層を戻す)。
8. prod の pin の HOLD が 2 イベント以上続き、platform の両読みが残る (D5 の期限の再訪)。
9. 2 回の event で、どの Story も unranked を宣言しない → S7a〜S7c の runtime (別の Store・lane の Grader・API の閉じ方) を見直す (残すだけの費用に見合うか。architect の R4、2026-12-04)。
10. 課題の名前か主の Technique を手で書いた面 (`welcome.txt` の見出し、docs、handbook の表) で、card との食い違いが 1 件でも見つかる、または面が 1 つ増える → 名前の同一の規則を決め、その面の抽出の test を足す (V13 の残り、追補 10 (2))。
11. シナリオの文がほかのシナリオや Story の物語を参照した事例が、review の後に 1 件でも見つかる → A7 の機械の検査 (少なくとも id と「Mission NN」の逐語) を書く (V14、追補 10 (3))。
12. Story を足す PR が `challenges/<id>/` を生成物の外で触った事例、または単独の Story で flag の隔離の検査が落ちた事例が 1 件でも出る → A3 の差分の CI・A8 の shell の部分を作る (追補 10 (4))。
13. `APP_PIN` を `0546854e` (S4 を含む merge commit) より前に戻す PR が出る → 追補 12 (1) の条件が崩れる。D5 の trigger を本文の読み (両方の pin) に戻す。
14. 参加者が `Scenario NN` を Story の中の順番と読み違えた報告が 1 件でも出る (例: 06 の後に 02 を遊ぶ Story) → 追補 12 (2) を再訪する。NN を `welcome.txt` と scoreboard の画面の両方から外すか、Chapter の番号との見分けを画面に付ける。
15. portal に 2 つ目の言語が入る、または Story によって対象外の Tactic が変わる (Initial Access を扱う Story が出る) → 追補 12 (3) の data を、言語ごと・Story ごとの形にする。
16. 公開の repo に無い card (private の event だけの課題) が現れる → 追補 12 (4) の「隠しても守れない」の前提が崩れる。範囲外の card の見せ方を再訪する。

## Verification

(app は `make test` / `flag-guard` / `chart-lint` = required。exit status で判定する。故意の違反で赤になる case を常設する)

- **V1 (S4)**: `SCENARIO_FILE` が環境に在ると scoreboard が非ゼロで終了する (値が空の場合を含む)。`env.scenarioFile` を渡すと `helm template charts/scoreboard` が失敗する。`--scenario`・`--scenarios-dir`・`scenario:<name>` を各 CLI が使い方の誤りとして拒否する。
- **V2 (S4)**: code の path (D1 の検査) で `scenario` の語が 0 件 (表示の path の、文の中の表示の語 `Scenario`・`Scenarios` を除く = 追補 5)。故意に 1 語を足したコピーで赤。表示の path でも小文字・全部大文字・識別子の形 (`{{.Scenario}}`・`data-scenario`・`scenarioFile` など) は赤。表示の path でない file の表示の語は赤。抽出の対象の file が 0 件なら fail。file に 1 つも当たらない `display` の行は fail。
- **V3 (S4)**: 道具を S4f の木に再び走らせて diff 0 (CI で再実行する)。
- **V4 (S3 / 毎段)**: D6 の (g1)〜(g4) が B0 の literal と一致する。最終の版では、対応表を当てた literal と一致する。Grader の結果の 1 値を変えたコピーで赤。
- **V5 (S5a)**: story.yaml の strict decode (未知の key・`challenges` と `from` の両方 (列の key = 追補 3)・どちらも無い act・2 段の `from:`・循環・無い参照) がそれぞれ fail する。
- **V6 (S5a)**: A12 の合成の検査 (C1〜C3・C8、前置きの Chapter、V39) に故意の違反 1 件ずつの負の case。
- **V7 (S5a)**: `unranked` の検査 (catalog に無い id・`challenges` との重複・一覧の中の重複・前置きの card) が fail する。`seat` = `challenges` ++ `unranked`。key の欠落を拒否する。
- **V8 (S5b)**: 生成された Story の集合と、`nimbusbreach-with-tutorial` の `challenges` が 00〜10 (B0 の literal) と一致する。
- **V9 (S5c)**: 端末の材料を決める shell の読み手が `seat:` だけを読む (source の検査。`challenges:` を読む読み手を故意に足したコピーで赤)。
- **V10 (S6a)**: card の strict decode。v19 の表に無い id、Tactic に属さない id、前置きでない card の `attack.primary` が 0 個・2 個、前置きの card が `attack` を持つ、でそれぞれ fail (A1)。
- **V11 (S6a)**: 表の data は catalog から生成され、表の札の集合 = 前置きを除くシナリオの集合 (A2)。シナリオの id を列挙した literal が表の側に無い。
- **V12 (S6a)**: Navigator layer の technique の集合に調査型の課題の Technique が入らない (D8)。
- **V13 (S6b)**: 名前・★・型・主の Technique が、portal・`welcome.txt`・docs・handbook の表で card と一致する (面ごとに抽出して比べる。A9)。(→ 追補 10 (2): `welcome.txt` の ★ と型は test がある。名前と主の Technique の比較は先送り = Signpost 10)
- **V14 (S6b)**: A7 の検査 (シナリオの文の全フィールドが、ほかのシナリオを番号・id・名前で参照しない)。今の「Mission NN」の予告 6 か所が 0 件。(→ 追補 10 (3): 機械の test にしない。文面の査定 = Signpost 11)
- **V15 (S7b)**: spec と実装の parity (route 33、origin-guard 16、collector forward 2)。`GET /api/story` の応答のキー集合が spec と一致。identity header が無いと 403。
- **V16 (S9、platform)**: `stories/` と `scenarios/` が両方在る・どちらも無い app の clone で、platform の gate が課金の前に止まる。どちらか 1 つなら、その名前で読む。
- **V-C9-1 (S3 / S7a)**: golden + 「unranked で遊んだ後」の場面で、ranked の結果 (点・solve・順位) が同じ。
- **V-C9-2 (S7a)**: 閉じている間、unranked の Store への書き込みは 0 (発火・提出・exfil を送っても)。開いた後、ranked の Store の snapshot は byte で一致する。
- **V-C9-3 (S5c)**: 合成の Story (unranked に evade と調査型) で、flags の欠落・seat の namespace の Secret の集合・`requirements.answers` が seat で効く (unranked の evade の flag が欠けた file を拒否する、を含む)。
- **V-C9-4 (S7a / S7b)**: 閉じている unranked の課題と、Story の外の課題について、API の応答のキー集合が card の field だけ。書き込みの route の応答が scope の外の cid と同じ。
- **V-C9-5 (S7a)**: 単一の入口の source の検査 (unranked の Store に書くのは unranked の Grader だけ。ranked の読み手の閉包に unranked の Store が無い)。故意の違反で赤。

## 受け入れ条件 (product brief §6 の A1〜A13。A6・A10・A11 は本 ADR で書き直した形)

| # | 条件 | 判定の仕方 | Verification |
|---|---|---|---|
| A1 | 前置きを除く全部のシナリオが、主の Technique (Tactic・id・名前) をちょうど 1 つ持ち、Tactic は v19 の名前、id は v19 の表に在る | catalog の load と CI の検査。0 個・2 個・v19 に無い id で fail | V10 |
| A2 | ATT&CK の表の data は catalog から生成される。札の集合 = 前置きを除くシナリオの集合、各札の列 = 主の Tactic | 生成物と catalog を突き合わせる test。id の literal の一覧が表の側に無い | V11 |
| A3 | Story を足す・組み替える PR は、シナリオの file (`challenges/<id>/`) を触らない | CI: Story の dir だけが変わった PR で、`challenges/<id>/` の差分が生成物 (`challenges/values-story-<id>.yaml`) を除いて 0 件 | S5 |
| A4 | 9/3 の Story の採点が今と同じ | D6 の golden | V4 |
| A5 | 参加者の URL が壊れない (portal の hash と別名 `#journey` → `#story`、API の経路、docs の `/missions/<id>/`、各席の ttyd の host) | 既存の route の検査 (ADR-0021 / 0022) + hash の一覧の test | S7b・S8 |
| **A6 (書き直し)** | platform との契約の diff は、**本 ADR の D5 の表にある分だけ** | 契約表 (`conventions.md`) の diff を D5 の表と突き合わせる (review)。両リポの parity の test が緑 | D5・V16 |
| A7 | シナリオの文が、ほかのシナリオを参照せず、Story の物語の固有の語を含まない | ADR-0055 C8 の検査を全フィールドに広げる | V14 |
| A8 | 「単独で遊べる」シナリオは、そのシナリオ 1 つの Story で scoreboard が起動し、flag の隔離の検査が通る | CI が全シナリオを列挙して起動を試す。列挙が 0 件なら fail | S5 |
| A9 | 名前・★・型・主の Technique は 1 か所 (card) | 面ごとに抽出して比べる test | V13 |
| **A10 (書き直し)** | event の間、**seat に無い** (Story の外で unranked でもない) シナリオと、**閉じている unranked** のシナリオについて、API は card の field だけを返す。seat に無いシナリオの材料は端末に無い。unranked のシナリオの材料は最初から端末に在る (D4 の境界 1) | API の test、`assert-flag-isolation.sh` | V-C9-4 |
| **A11 (書き直し)** | **trigger 型と調査型の**採点は、シナリオを開いた順に依存しない (同じ操作の集合を、Story の順で行っても違う順で行っても、点と solve の集合が同じ)。evade 型は ADR-0032 の attempt の実装まで順序 (current) に依存する (作り直しの外。C7) | 順序を入れ替えた case の test (trigger と調査型) | S7a・追補 10 (1) |
| A12 | Story の定義の検査: 合計時間 ≤ 枠、前提の順、V39 (lane ごと)、同じシナリオは 1 回だけ、前置きの Chapter のシナリオは表に載らない、unranked の検査 | 生成器の検査 (CI) と起動時の検査 | V5・V6・V7 |
| A13 | 表と Story の画面で、状態 (解いた / 挑戦中 / 未着手 / 外 / Free play) と型が色だけで区別されない。phone の幅で横にはみ出さない | browser の E2E (ADR-0031) と a11y の検査 | S8 |

## Advice

- CEO 決定 2026-12-02: C1〜C9。
- CTO 代行 (CoS、2026-12-02): T1〜T15。C9 の設計に対して、開く条件は `afterStory` だけ (v1)、A6・A11 の書き直し、次回の Story の unranked の一覧は content が案を出す。
- architect (2026-12-02): 名前の対応・card・Story・契約・段の設計と、C9 の設計 (判定 = yes, if: lane は 1 つ、別の Store、`seat:` の単一の key、seat の範囲の計算、golden に unranked の場面、S5c・S7a に R1)。
- product-engineer (brief、2026-12-02): 受け入れ条件 A1〜A13、Story の定義 (9/3 と次回)、前置きの位置 (T4)、課題 51 の Tactic の案 (T5)。
- architect (最後の査定 R4、2026-12-04): slice C (model・契約・ADR) の判定 = REQUEST CHANGES → C1〜C5 で APPROVE (yes, if。D9 の「最後の査定の合意」)。設計から外れた点 (a)〜(i) に合意 (key `challenges`、前置きの act だけの Story としての `onboarding` (正の単体 case を足す条件つき)、weights は 1 だけ、`from:` は id だけ、表示の語、S7a・S7b、ATT&CK は v19 に pin、上限・label・`appLayout`・`story_seat_ids`)。catalog は今は分割しない、`cmd/rename-story` は check だけを残す、merge の単位は 1 本の PR を推奨。
- CTO 代行 (CoS、2026-12-04): merge の単位 (D9) と ATT&CK の表を v19 に pin のままにする決定 (architect と合わせて。追補 4 (3))。
- design-engineer (draft、2026-12-02): 画面の構成、API の field の 11 点、対象外の Tactic の列 (T9)、最初の画面 (T10)、端末の dock (T11)、Tactic の色を使わない (T12)。
- 入力の間の食い違いの扱い: (1) product の「code と契約の名前は変えない」は T1 で採らない。(2) architect の「9/3 の Story は with-tutorial を新しい id で凍結する」案は C6 で採らない (id は `nimbusbreach-full` のまま、with-tutorial も golden で pin)。(3) architect の「Story は配点を持たない」は T7 で「重みを宣言できる形、既定 1」に。(4) product の「追加」の Chapter (ranked) と C9 は、語を `extra` (ranked) と `unranked` に分けた。(5) design の「00 を Execution の列に置く」は T4 で採らない。design の「非公開の札」は持たない。(6) A10 の後半は unranked に当てはまらない (A10 を書き直した)。(7) 設計の段の表の「route 31 → 32」は、起点の main の route の数 (32。ADR-0056 の答えの route を含む) に合わせて「32 → 33」と書いた。(8) architect の契約の行の一覧に無かった「Flags」行 (`validate-flags-file.sh` の引数) と「challenge id の文法」行 (`scenario:<name>` の文法の表)、I16 の本文の語を、D5 の表に足した。

## 追補 (段 S5a が決めた点、2026-12-03。最後にまとめて行う review で受ける)

### 追補 1 — 前置き (prologue) と結び (epilogue) の key の形、生成物の `source` の形 (D3 が S5a に任せた点)

- 前置きは top-level の key `prologue:` ではなく、`acts[]` の**最初の act** に `kind: prologue` と書く。前置きの act は 1 つまで、最初の位置だけ。`extra` の act は `main` の act の後に置く。
  - 理由: 前置きも Chapter で、D3 は「`onboarding` はどの Story の前置きにも書ける」とする。top-level の key では `from: <story>/<act>` の形で指せない。act の 1 つにすれば、id・title・intro・bridge・`challenges` / `from`・生成物の `source.acts` の形が 1 つで済む。
- `from:` と kind: 前置きの act は前置きの act だけを引き、前置きでない act (`main`・`extra`) は前置きの act を引かない。
- 前置きの card かどうかの検査 (D2・D3: 前置きの act の課題は前置きの card だけ、ほかの act と unranked に前置きの card を置かない) は、card を読む `catalog.CheckCards` に置き、生成器が全 Story に当てる (追補 3)。
- 結び: top-level の任意の key `epilogue: {title, text}`。書くなら 2 つとも書く。書かなければ結びは無い。
- `onboarding` の dir は残し、前置きの act 1 つの Story にした (D3 の「dir としては無くなる」と違う)。理由 = CoS の委譲 (S5、2026-12-03): `nimbusbreach-with-tutorial` の前置きを `from: onboarding/tutorial` で引く形にするため。生成物 `stories/onboarding/story.gen.yaml` と `challenges/values-story-onboarding.yaml` は今のまま残る。
- 生成物の `source` の形 (D3 が S5a に任せた): `source: {acts: [{id, kind, from, challenges}]}`。`from` は引いた act だけが書く。`challenges` は各 act が出す課題 (先の act が出した課題 = `shared` は出さない。何も出さない act は `[]`)。acts の `challenges` を順に並べると、生成物の `challenges` に一致する (`DecodeStory` が検査する)。起動 (`LoadStory`) は、同じ dir の `story.yaml` の acts の id・kind・from と一致することも確かめる (手書きの生成物と、source と食い違う生成物を拒否する)。

### 追補 2 — `from:` で引いた act の overlay の引き継ぎ (D3 が S5a に任せた点)

- `from:` が引くのは、先の act の課題の id の列 (順序を含む) だけ。act の title・intro・bridge は引いた側の Story が書く (title は必須)。
- 先の Story の `narrative.yaml` (ADR-0014 の overlay) は引き継がない。scoreboard は `STORY_FILE` の dir の `narrative.yaml` だけを読む (今と同じ)。引いた課題の briefing / bridge を Story の物語に合わせるなら、引いた側の Story の `narrative.yaml` に書く (T6 の「事案の再現」の前提)。丸ごと置き換える規則 (ADR-0014) は変えない。
- 帰結: `nimbusbreach-with-tutorial` は今と同じく overlay を持たない (`nimbusbreach-full` の 3 課題の overlay は入らない。ADR-0055 D10 の注意の今の姿のまま)。参加者に見える文は変わらない。
- 検査 (C8): 生成器は、各 Story の `narrative.yaml` の challengeId が、その Story の ranked の課題であることを確かめる (`catalog.CheckNarrativeScope`)。unranked の課題の overlay は、unranked の journey を返す段 (S7a / S7b) で決める。

### 追補 3 — S5a が決めた細部 (D3・D4 の書き方の調整を含む)

- **act と unranked の課題の列の key は `challenges`** (D3・D4 の本文の例は `scenarios`)。理由: D1 (code の path で語 `scenario` が 0 件 = V2、個別の課題の repo の中の名前は `challenge`) を D3・D4 の例より優先した。`stories/**`・`internal/**` は V2 の検査の範囲で、`scenarios` の key は V2 を赤にする。`rename-map.tsv` の keep の行で許すと、止める仕組みでない語が keep に入る。
- `weights`: key は ranked の課題 id、値は v1 では 1 だけを受ける。生成物に重みの key は無く、採点に重みを渡す経路が無い。1 以外を受けると黙って無視される (fail-open) ため。重みを採点に渡す段で緩める。
- `requires`・`requirements` は `story.yaml` の key にしない (strict decode が拒否する)。課題の前提は card の `requires.challenges` (D2)、requirements は導出 (D3)。
- `story.yaml` に無い key (旧 source から消したもの): `version`・`level` (★ は card = D2)・`duration` (時間は `timebox`。移行では、旧 source の hands-on と debrief の和を `timebox.minutes` に、debrief を `closingMinutes` にした)・`missions`・`modules`・`editions` (`formats` に改名)・`requires.modules`。
- `timebox`: `minutes` は 1 以上、`introMinutes`・`closingMinutes` は 0 以上で、2 つの和は `minutes` より小さい。format の名前は Story の名前の文法、playbook は Story の dir の regular file (生成器が検査)。
- act の `intro`・`bridge` は任意 (書くなら空白だけは不可)。act の `title` は必須。`summary` と `outcomes` (3〜5) は全 Story で必須 (旧 course の `nimbusbreach-with-tutorial` には、2 つの旧 source の文から書いた)。
- requirements の導出の範囲 = seat (D3) を、生成器 (`Compose`) と起動 (`LoadScored`: seat に Restrict した catalog から導出し直す) の両方で同じにした。採点の catalog と Order は ranked のまま (unranked の lane は S7a)。
- 生成物の `unranked` と `seat` は `requirements` の後に、空でも書く (D3)。欠落・null・list でない値は拒否する。unranked の無い Story では `seat` = `challenges` で、ScopeDigest (Order = `challenges`) と gen-values の生成物は変わらない (9/3 の golden)。生成物の bytes は変わる (header の source の file 名、`source:` の形、`unranked: []` と `seat:`)。
- 合成の検査のうち card を読むもの (C2: ranked の課題の `minutes` の和 + intro + closing ≤ `timebox.minutes`。unranked の時間は数えない / C3: ranked の課題の前提は ranked の中で先、unranked の課題の前提は ranked か unranked の中で先 / 前置きの検査 (追補 1)) は、C2 と前置きを `catalog.CheckCards`、C3 を `catalog.CheckRequiresOrder` に置き、どちらも負の test を持つ。seat の課題に card が無ければ fail (`ErrNoCard`)。生成器は card (`catalog.LoadCards`、追補 4) を読み、**`CheckCards` (C2・前置き) を全 Story に当てる** (CI の `--check` と `go test` で効く)。**C3 も生成器につないだ** (2026-12-03、S5a の続き。`CheckCards` の後に `CheckRequiresOrder` を全 Story に当てる。負の test = 前提が Story の中で後ろに在る・Story に無い・ranked の課題が unranked の課題を前提にする)。S5a の時点では実の木が通らなかった (`tutorial-intro` は `03-stealth-read` を出し、その card は `02-credential-files` を前提にするが、Story は 02 を持たない)。content の決定で 16 枚の card の `requires.challenges` は全部 `[]` になり (追補 4 (7) の申し送りへの答え)、実の木はそれで通る。
- 生成器の C8 の検査は `narrative.yaml` の challengeId だけを読む (`catalog.NarrativeOverrideIDs`。override の文を返さず、適用もしない)。override を読んで適用するのは `catalog.LoadHintInputs` の 1 か所のまま (ADR-0056 V89。2 つは同じ parse の関数を使い、1 つの file を 2 通りに読まない)。
- V39 は lane ごと (D4): ranked の列と unranked の列を、それぞれ単独で検査する (生成器)。起動は今と同じく Order (ranked) を検査する。
- A8: 全課題をそれぞれ 1 act の Story にして生成し、`LoadScored` が受けることを `cmd/gen-stories/realtree_test.go` が確かめる (列挙が 10 件未満なら fail)。flag の隔離の検査 (shell) はこの test に入れていない。
- A3: 生成器が `stories/<id>/story.gen.yaml` 以外の file を書かないことを、Story を足した合成の木で確かめる (`challenges/` の file は byte で同じ)。PR の差分を見る CI の検査は作っていない。
### 追補 4 (段 S6a、2026-12-03): 前置きの印、C2 の左辺、v19 の表の置き場、card の検査

D2 が「S6a の PR が決める」とした 2 点と、S6a で決めたこと。

**(1) 前置きの印** = card の top-level の `prologue: true`。
- 前置きの card は `prologue: true` を持ち、`attack` を持たない。前置きでない card は `prologue` を書かず、`attack.primary` をちょうど 1 つ持つ。両方・どちらも無い は拒否。
- `prologue: false` は拒否する (書き方を 1 つにする。無いことが「前置きでない」)。
- 前置きかどうかは card だけで決まる (Story の側からは決めない = D2)。Story の検査 (前置きの Chapter には前置きの card だけ。D3) は S5a がこの印を読む。

**(2) C2 の左辺の出所** = card の `minutes`。
- 左辺 = `timebox.introMinutes` + (Story の ranked の `challenges` の各 card の `minutes` の和。前置きの Chapter を含む) + `timebox.closingMinutes`。右辺 = `timebox.minutes`。どちらも宣言した値 (実測でない)。
- unranked は数えない (ranked を解き終えた後に開くので、時間割の外。D4)。
- `formats` の時間はこの検査に使わない。format は時間と台本だけを変え範囲を変えない (D3) ので、一部の課題を運営の実演にする format (今の `2h`: handsOn 60 分 < 01〜10 の card の和 100 分) が成り立つ。
- 検査の実装は S5a (`card` は `catalog.LoadCards` が返す)。

**(3) ATT&CK の表の置き場と形** (`internal/attack/`)
- `enterprise.tsv` = MITRE の data の vendor (`version 19` の行、Tactic の全部を表の列の順に、card が使う Technique と sub-technique の行 (id・自分の名前・属する Tactic))。sub-technique の表示名は「親の名前: 自分の名前」で、親の行を必須にする。Go が embed し、`scripts/gen-attack-layer.py` が同じ file を読む (写しを作らない)。header に出所・取得・照合の記録を置く。**照合の記録** (最後の査定 R4 の C4、2026-12-04。header の `retrieved:`・`verified:` の行が正): MITRE の data の file は取得していない (S6a が repo の対応 (ADR-0024) と知識から書いた)。Tactic の 15 行 (id・名前・順) = attack.mitre.org の Enterprise の Tactic の一覧 (2026-12-03 に CoS が照合。site の現行は v20.1 で、v20 の更新の記録に Tactic の変更は無い)。Technique の行 = architect が v20.1 の更新の記録を読み、repo が使う Technique は patch / minor の変更だけ・rename と deprecate は 0 と確認 (2026-12-04)。T1685.006・T1027.010 は site の現行の値と一致。**v19.x の STIX の file の sha256 との照合は未実施** = 後続の作業 (ADR-0024 の追補で v20 に上げる時に、file の名前と sha256 を記録して行う)。決定 (architect + CTO 代行、2026-12-04): **v19 に pin のまま**。
- Tactic は 15 (v19 で Defense Evasion が Stealth (TA0005) と Defense Impairment (TA0112) に分かれた = ADR-0024。「14」は v18 までの数)。
- `excluded.tsv` = この kit の判断 (MITRE の data ではない): 対象外の Tactic と `reasonKey`。D2 の 4 つ (Initial Access・Privilege Escalation・Lateral Movement・Impact) に、Reconnaissance と Resource Development (侵入の前の活動で container の中の syscall に現れない。`pre-compromise`) を足した。列は data の Tactic を全部出し、この 6 つは細い `excluded` の列になる。`reasonKey` の文は content が持つ。
- 列の状態: `excluded` は表の側 (`excluded.tsv`)。`covered` / `none` は、与えた scope の課題の card の `attack.primary` から計算する (`catalog.BuildMatrix`。scope を Story の ranked にするか seat にするかは S7b)。札は前置きを除く全部の card (scope の外も。`InScope` で区別)。型は card に書かず、`falco-rule.yaml` の `type:` から引く。

**(4) card の検査** (`internal/catalog/card.go`)
- `catalog.LoadCards(dir, Load(dir) の全 catalog, 表)`: card の無い課題 (fail-closed)・課題の無い card・全 catalog でない catalog・symlink を拒否。strict decode (未知の key・重複した key・anchor / alias / merge key・2 つ目の文書・CR)。title / summary は空でない 1 行 (80 / 300 rune まで)。`minutes` >= 1、`level` 1..5。`requires` は 2 つの key を必ず書く。`requires.challenges` は catalog に在り、自分でなく、重複せず、card 全体で循環しない。`requires.seatState` の語彙はまだ空 (値を足すのは、何を誰が確かめるかの決定と同時)。
- 表に無い Technique・Tactic に属さない Technique・`excluded` の Tactic に置く `attack.primary` を拒否する。`attack.also` は表に在り、Tactic に属し、primary と重複しないこと (excluded の Tactic を `also` に書くのは許す: 調査型の証拠が Initial Access の段を記録することがある)。
- `title`・`prologue`・`attack.primary` の行は、`gen-attack-layer.py` が行で読む 1 つの形 (plain、key の行に値、行末に何も無い、block の mapping) に固定する。2 つの読み手が 1 つの file を 2 通りに読まない。
- `falco-rule.yaml` の top-level の `attack:` は消した。残っていれば `catalog.Load` が全部の型で拒否する。`rule.yaml` の `tags:` (参加者向けに抜粋した upstream の rule の MITRE の tag) は card と一致を求めない: upstream の tag は rule の粒度で、シナリオの手口の粒度ではない (07 の rule は `mitre_persistence`、card は Execution。02 の rule は T1555、card は T1003.008)。選んだ Technique の理由の comment は `falco-rule.yaml` に残した (card は公開の文の置き場なので、解き方に触れる comment を置かない)。

**(5) D8 の実装**: Navigator layer (`challenges/attack-navigator-layer.json`) は前置きと調査型を数えない。`ATTACK-COVERAGE.md` と Story ごとの `attack-coverage.md` には調査型の行が載り、前置きは載らない (Story の md は前置きの id を 1 行で示す)。commit された layer が card と一致することを `internal/catalog` の test (required の `test`) が確かめる (gen-diff-check は required でないため)。

**(6) S5c への申し送り**: hintleak の「無料で見える側」に入れるのは card の field の値 (`title`・`summary`、表示する Technique の名前) で、card.yaml の file の bytes ではない (comment は無料の側でない)。

**(7) C3 との関係 (S5a・S6b への申し送り)**: 入れた `requires.challenges` は product の対応表の「推奨の前提」(03 ← 02、05 ← 04、08 ← 06、09 ← 02、10 ← 03・05、51 ← 50)。C3 を「Story の中で先に在る」と強制すると、`tutorial-intro` (00・01・03) が 03 ← 02 で落ちる。S5a が C3 を実装する前に、S6b が `requires` を「強制する前提」だけに絞るか、C3 を「Story の中に在れば先」に読むかを決める。

### 追補 5 (段 S7 の前、2026-12-03。CTO 代行の決定): 表示の語 `Scenario` と V2 の検査

**衝突**: D1 の V2 は code の path (`cmd/`・`internal/`・`charts/`・`scripts/`・`stories/` ほか) で語 `scenario` を大文字・小文字を問わず 0 件にする。一方 C7 (CEO 決定 2026-12-02) は、参加者の画面の語を英語の Story / Chapter / Scenario にする。portal の template (`internal/scoreboard/view/templates/**`)、`stories/**` の文 (`narrative.yaml`・`story.yaml` の title や intro・`debrief.md`・playbook)、`internal/` に写される docs の生成断片 (home・rule-explain = `homefragments_gen.go`、tutorial = `tutorialfragments_gen.go`) は、どれも V2 の範囲にあり、表示の語 "Scenario" を書けない。

**決定**: 表示の語 `Scenario`・`Scenarios` (S だけ大文字) を、文の中の単語の形でだけ、表示の path でだけ許す。
- 文の中の単語 = 前後の byte が識別子の文字 `[A-Za-z0-9_$]` でも `-` `.` `/` `:` でもない (file の端は可)。正規表現: `(^|[^A-Za-z0-9_$./:-])Scenarios?([^A-Za-z0-9_$./:-]|$)`。前後の byte は見るだけで消費しない (`Scenario Scenarios` は 2 語)。日本語の文字に接していても単語 (`このScenarioを`)。表示の path が Go の file (literal の行) のときだけ、語の直前の Go の escape `\n`・`\t`・`\r` (backslash が奇数個 = backslash 自体は escape されていない) を境界として扱う (文が Go の string literal に入り、行の頭の語が `\nScenario` になるため。`\\nScenario` は literal の n の後なので赤のまま。template・YAML・Markdown では `\n` は 2 文字の literal なので変えない)。
- 表示の path でも拒否のまま: 小文字の `scenario`、全部大文字、大文字小文字の混在、識別子の形 (`scenarioFile`・`StoryScenario`・`ScenarioFile`・`Scenario_x`・`--scenario`・`scenario:`・`Scenario:`・`scenario/`・`{{.Scenario}}`・`data-scenario`・`$Scenario`)。表示の path でない file では、表示の語も拒否。
- 表示の path の一覧は data: `cmd/rename-story/rename-map.tsv` の `display<TAB><glob><TAB>-` の行。今の行 = `internal/scoreboard/view/templates/**`・`internal/scoreboard/view/homefragments_gen.go`・`internal/scoreboard/view/tutorialfragments_gen.go`・`stories/*/narrative.yaml`・`stories/*/story.yaml`・`stories/*/story.gen.yaml`・`stories/*/*.md`・`stories/README.md`。
- Go の source は pattern でまとめて許さない: `display` の行の最後の段が `*.go`・`*_test.go`・`*_gen.go` に当たる pattern なら map の読み込みで拒否、`**` などの pattern が実の Go の file に当たれば `--mode check` が赤 (`display-go`)。Go の file は 1 行に 1 つの literal の path でだけ表示の path になる (今は生成された断片の 2 つだけ)。view の test file は一覧に入れない (期待値は template から読む。どうしても literal が要る file だけを、理由の note つきで 1 行ずつ足す)。
- `display` の行が `--mode check` の読む file に 1 つも当たらなければ赤 (`stale-display`)。表示の語がまだ 1 つも無いことは赤にしない (行を足す時点では語は書かれていない)。
- 道具の plan / apply (V3 の再実行) は、表示の path の表示の語を `Story` に書き換えない (語の行 `Scenario`→`Story`・`Scenarios`→`Stories` を、上の形に限って当てない)。ほかの形は今までどおり書き換える。

**理由**: V2 の目的は、同じ語が逆の意味 (組み合わせ) の識別子として repo に戻ることを防ぐことで、その検査 (識別子の形・小文字・code の file) は保つ。画面の語は CEO 決定 (C7) に従う。表示の形 (S だけ大文字、前後が識別子の文字でない) と表示の path の両方を条件にすれば、template の field (`{{.Scenario}}`)・属性 (`data-scenario`)・YAML の key (`scenario:`)・path は今までどおり赤のまま。残る穴: 表示の path の中で、空白に挟まれた識別子 (template の関数名、JS の変数名 `const Scenario`) は表示の語と区別できない。表示の path を template と文の file と生成された断片に限ることで狭める (Go の source を pattern で入れない理由も同じ)。

**V2 の修正**: Verification の V2 と D1 の検査の文に、この例外を書き足した。
### 追補 6 (段 S5c、2026-12-03): 端末に何を載せるかの読み手を `seat:` に、ranked を読むものの表

D3 の「shell の読み手は `seat:` の 1 つの key だけを読む」と D4 (d) の「seat の範囲で計算する」を実装した。最後にまとめて行う review (R1) で受ける。

**(1) 読み手の表** (どちらを読むかの正。足す読み手はこの表に行を足す)

| 読み手 | 読む列 | 何のために |
|---|---|---|
| `challenges/gen-values.sh` (`values-story-<id>.yaml` の plant・mounts・`story.missions`) | `seat:` | 端末に載せる材料 (fixtures・plant・evidence の mount) |
| `charts/ctf-user/deploy-user.sh` | `seat:` (読めなければ kubectl / helm の前に exit 2) | 払い出しの scope (values の file はこの列から生成される) |
| `charts/ctf-user/validate-flags-file.sh` | `seat:` | flags file の完全性 (仕込み側。unranked の evade の flag も必須) |
| `charts/ctf-user/assert-flag-isolation.sh` | `seat:` (builtin の自前の読み手 `collect_story_seat`) | 3-8 の期待の id、3-10 の Secret の閉じた集合 (values の evidence の項が seat の外なら止まる) |
| `scripts/check-flag-isolation.sh`・`check-missions-allowlist-assert.sh`・`check-flags-file-validation.sh` | `seat:` | 上の読み手の自己検査 |
| `catalog.LoadScored` の flags の検査 (`Scored.SeatCatalog`) | seat | flags file の完全性 (採点側)。event の値は seat の全部に当てる |
| `catalog.LoadScored` の requirements の比較 | seat | ADR-0055 D6 (S5a のまま) |
| `edition.Load` (起動時の Judge)、`edition render` / `check` (`CheckEvent`・`RenderEvent`) | seat (`Scored.SeatView()`) | 答え表・痕跡束・版の検査の scope、ScopeDigest (B12) |
| `internal/catalog` の V53 の test (`evidence_mount_parity_test.go`) | seat | values の evidence の mount と catalog の突き合わせ |
| `catalog.LoadScored` の `Catalog`・`Order`、scoreboard の Grader・journey・順位・`/api/state` | `challenges:` (ranked) | 採点 (unranked の lane の Grader は S7a) |
| `catalog.Scored.UnrankedLane` → `scoring.Unranked` (S7a、追補 7) | `unranked:` (seat の `challenges:` の後ろ。flags は seat のもの) | unranked の lane の採点 (別の Store) |
| `catalog.LoadScored` の V39 (`checkPlacement`) | ranked の列と unranked の列を別々に | 配置の規則は lane ごと (S5c で unranked の列にも起動時に当てた) |
| `internal/hintleak` の scope `story/<id>` | 検査するヒント・無料の journey = ranked、unranked の hints・steps = 検査の対象 (targets) | D4 の境界 2・3 (下の (3)) |
| `scripts/gen-attack-layer.py` (Story ごとの `attack-coverage.md`) | `challenges:` (ranked) | Story の表の範囲。表の scope を ranked にするか seat にするかは S7b (追補 4 (3)) |

**(2) shell の読み方は 1 つ**: `charts/ctf-user/story-seat.sh` (sourced) の `story_gen_list` が `story.gen.yaml` の列を読む 1 つの awk で、`story_seat_ids` が `challenges:`・`unranked:`・`seat:` を読み、`seat:` が無い・空・`[]`・key の行が `<key>:` / `<key>: []` 以外 (flow の列・値・comment) ・2 回・`challenges:` の後に `unranked:` を並べた列と違う、を rc 2 で拒否する (読み手は exit 2)。assert は builtin だけなので同じ形の自前の読み手を持ち、`scripts/check-missions-allowlist-assert.sh` が 14 行の case 表で 2 つの読み手の判定を突き合わせる。V9 は `scripts/check-story-seat-readers.sh` (make check-flags・CI flag-guard): shell の file が列を自分で parse しない (`^challenges:` などの regex、`'seat:'*` の case pattern)、`story_gen_list` は lib だけ、`collect_story_list` は assert だけ、7 つの読み手がそれぞれの seat の読み手を呼ぶ。故意の違反 8 つ (awk で `challenges:` を読む、呼び出しを消す、ほか) で赤。assert については `challenges:` を読む mutant が unranked の材料の欠けを通すことも確かめる。

**(3) hintleak の scope (境界 2・3)**: 無料の側 = ranked の journey (briefing・steps・設問の prompt)・rule の表示部分 + **全課題の card の field の値** (`title`・`summary`・`attack.primary` / `attack.also` の Tactic と Technique の id)。card の file の bytes (comment) は無料でない。表示する Technique の名前 (v19 の表の値で card の field ではない) は入れない (追補 4 (6) より狭い側: `scope.Assemble` に表を渡さない)。検査するヒント = ranked のヒント。fixtures は全部 target (今のまま)。**境界 3 の機械の検査**: unranked の hints と steps (label・detail) を target に足す (`scope.Assemble` の `unranked`)。ranked のヒントの 10-rune の n-gram を逐語で含めば赤 (無料の文に在る n-gram を除く)。**書けない部分 = R1 の文面の査定**: 言い換えたヒント、unranked の briefing・設問が ranked の解き方を示すこと、card の文が解き方を示すこと (card の値は無料の側に入るので、card に解き方を書くと検査を弱める)。`edition check` の B5 は seat の全課題を ranked と同じに扱い (ヒントを検査し journey を無料)、card は入れない (B5 の無料の範囲を変えるのは ADR-0056 の決定)。

**(4) 受ける範囲が変わった点**
- 狭く (fail-closed): unranked の evade の flag を必須にした (shell と Go)。unranked の調査型の課題に event の版を求める (event のモードで答え表が無ければ起動しない、練習のモードでは練習版の Judge)。`seat:` の読めない `story.gen.yaml` を shell の全部の読み手が拒否する (`deploy-user.sh` は flags file の無い呼び出しでも)。assert は values の evidence の項が seat の外なら止まる。起動時に unranked の列にも V39 を当てる。key の行の形を `<key>:` / `<key>: []` に絞った (S5c の前の shell の読み手は `challenges:` で始まる行を何でも開いた)。
- 広く: hintleak の無料の側に card の field の値を足した (境界 2 の決定どおり。その値と同じ n-gram はヒントの漏えいとして数えない)。
- 変わらない: 出荷する 5 つの Story (unranked は空) の生成物 (`values-story-*.yaml`・`story.gen.yaml`)、ScopeDigest の入力の bytes と label (v1)、9/3 の golden、採点。

**(5) S7a・S9 への申し送り**
- S7a: unranked の Grader は `Scored.SeatCatalog` (flags を当てた seat) の unranked の課題と、`edition.Load` が seat で作った Judge を使える。ranked の Grader・journey・順位は `Scored.Catalog`・`Order` だけを読む (`SeatView` を渡さない。V-C9-5 の source の検査で固定する)。閉じている間の採点の扱い (D4) は S7a。
- S9: platform が端末の範囲を決めるときは `seat:` を読む (今 platform は `challenges:` を読む読み手を持つか、S9 で確かめる)。`validate-flags-file.sh`・`assert-flag-isolation.sh` の引数・exit code は変えていない (seat の読めない story の file は exit 2 = 使い方の誤り・読めない入力の類)。`edition render` / `check` の scope digest は seat の列 (unranked の無い Story では今と同じ)。

### 追補 7 (段 S7a、2026-12-04): unranked の lane の runtime

D4 の lane の採点を実装した。最後にまとめて行う review (R1) で受ける。決めた点:

**(1) Store と file**
- file = `<SCOREBOARD_DB の dir>/unranked.db` (`scoring.UnrankedDBFile`。scoreboard.db・board.db と同じ PVC)。`cmd/scoreboard` の `openUnranked` が、`catalog.Scored.UnrankedLane` (seat の `challenges:` の後ろ、flags は seat のもの) が空でないときだけ開く。unranked の無い Story (今の 5 つ全部) では開かず、file を作らない。
- Store の handle は不透明: `scoring.OpenUnrankedStore` が返す `*scoring.UnrankedStore` の exported の method は `Close`・`SolvedCount` だけで、中の store を読み書きするのは `internal/scoreboard/scoring/unranked.go` だけ。D4 の「unranked の Grader」= `scoring.Unranked` (lane の Grader と、lane の entry = feed・hint の記録・reset-dirty・admin の reset)。`scoring.Unranked` は store・Grader・`UnrankedStore` を返さない。
- 2 つの file を 1 process の中で、それぞれの store の単一の writer が書く (I1 のまま)。1 つの操作で 2 つを書くことはない。

**(2) 開く条件と lane の選び方**
- 開く = ranked の Grader の `Finished(user)` = `CurrentMission(order, rankedCat, solved) == ""` (同じ order・catalog・store。写しを作らない)。user は seat の文法。lane が ranked の Grader に `Attach` できない (課題が ranked と重なる、ranked が空) とき、lane は誰にも開かない (起動は続け、error の log を 1 行)。
- Falco の event: ingest が attribution の後で lane を 1 つ選ぶ (`laneFor`)。lane が開いた participant の event は全部 lane へ (feed・event の数・rate limit の判定・taint・trigger の solve)。ranked の Store には行かない (ranked の current は空で、もう動かない)。閉じている participant の event は今までどおり ranked だけ (lane の Grader に渡さない = 開く前の taint は無い)。lane の entry 自身も、閉じた lane には `ErrUnrankedClosed` を返して何も書かない (二重の門)。

**(3) API: 閉じている間の応答の正確な形**
- 閉じている lane の課題は、scope の外の cid と同じ: status 404、body `{"error":"unknown challenge"}`、submit の metric `scoreboard_api_submissions_total{challenge_id="_unknown",outcome="unknown_challenge"}` と audit の行も同じ。hint・reset-dirty・回答 (identity が証明された route) は、identity の検査の後で、ranked の catalog → 開いた lane の順に cid を引く (`api.Handler.resolve`)。
- submit と collector の exfil (identity は body の自己申告): body を読み (1 KiB まで)、lane の evade の課題・seat の文法の user・**その課題の flag**・開いた lane の全部が揃ったときだけ lane が受ける。どれかが欠ければ何も書かず、上の 404。開いた lane でも flag が違えば 404 (他人の名前だけでは、その人の lane が開いたかを読めない。flag を持つ人が名前を変えて Grader の答えを読めるのは ranked の submit と同じ残余)。lane の trigger・調査型の課題への submit / exfil は 404。lane の exfil は正しい flag の receipt だけを保存する (ranked は任意の値を保存して submit で落とす)。
- 開いた lane の応答の body の形は ranked の route と同じ (新しい key は無い。lane・ranked・locked は S7b)。admin の reset の応答も今の 2 key (`cleared_solves` は ranked の数)。
- submit-detect と step check は lane を見ない (lane の課題は 404)。lane に detect の課題は無く、step check は journey と一緒に S7b。

**(4) hint と点**: lane の hint は記録する (開いたままの表示と、順に開く検査のため)。減点は 0 (`Unranked.HintPenaltyFor` は常に 0、`Unranked.Progress(user).Score` = 1 解の点 × 解の数)。journey は課題の `journey.yaml` (Story の narrative の overlay は ranked の課題だけを名指す = 追補 2 の C8 の検査なので、lane には当たらない)。

**(5) metric**: `scoreboard_unranked_solves_total{challenge_id}`。assembly (`scoreboard.NewHandler`) で lane の課題ごとに 0 の series を作る。lane の無い Story では series 0 本。lane の solve・提出は `scoreboard_solves_total`・`scoreboard_api_submissions_total` を動かさない (ingest と HTTP の request ごとの family は、ほかの request と同じに数える)。platform は読まないので契約表の family ではない。

**(6) admin の reset と sweeper**: reset は lane の Store を先に消し、それから ranked。lane の reset が失敗すれば何も消さずに 500、ranked が失敗すれば lane は空・ranked は元のまま (閉じた lane に lane の結果が残る状態を作らない)。ranked を消した後に、lane をもう一度消す (fix B-L2、2026-12-04。1 回目と ranked の間は、ranked を解き終えた participant の lane がまだ開いていて、その間に届いた書き込みが lane に残りうるため。ranked が空になれば lane は誰にも開かない)。2 回目が失敗すれば 500 (reset は何度でもやり直せる)。順序の定義は `api.resetInOrder` の 1 つ。ingest は、`laneFor` が lane を選んだ後に lane が閉じた event (lane の entry が `ErrUnrankedClosed` を返し、何も書かない) を、500 にせず ranked の lane に 1 回だけ回し直す (記録の拒否でも、Grader の拒否でも。event を失わない。`ingest.Handler.fireOn`。V-C9-5 の `laneNameFiles` に `ingest.go` を足した)。lane の sweeper は、lane が閉じた participant の receipt を飛ばす (別の ranked の列で再起動した場合など)。

**(7) 起動 log**: `msg="unranked lane"` (INFO、1 起動に 1 回。`challenges`・`store_opened`、開いたときは `path`・`solved_loaded`)。app の内部の記録で、契約表の起動ログの行には足さない (platform は読まない)。

**(8) 検査**: V-C9-1 = `internal/scoreboard/compat0903_unranked_test.go` (9/3 の 2 つの Story の ranked の列に、外の 3 課題 11・12・13 を unranked に足した合成の Story で、9/3 の入力の列を流し、全部を解いた alice が lane を遊んだ後も、`compat-0903/<id>.golden.json` の order・steps・participants・state が一致する。lane の側は新しい file `compat-0903/<id>.unranked.golden.json`。既存の golden は変えない)。V-C9-2・V-C9-4 = `internal/scoreboard/unranked_lane_test.go`、V-C9-5 = `internal/scoreboard/unranked_door_test.go`。

**(9) S7b に渡す点**: API に足す field (lane・ranked・locked、`GET /api/story`)、lane の journey と me の値 (`Unranked.Progress`: solve・hint・taint・current・score、`Unranked.IsOpen`、`Unranked.HintPenaltyFor`)、submit-detect と step check の lane、閉じた lane の課題の card の field だけの応答 (V-C9-4 の S7b の側)。

### 追補 8 (段 S7b、2026-12-04): 応答の形、Story が無い起動の応答、本人の状態の置き場

D7 を実装した。最後にまとめて行う review (architect = API の契約、R1 = 下の (4)(5)) で受ける。spec (`docs/openapi-scoreboard.yaml`) が正で、ここは決めた点と理由だけ。

**(1) `GET /api/story` は全員に同じ body、本人の状態は journey に置く**
- D7 の「応答は呼び手の seat の状態だけ」を、「誰の seat の状態も持たない」で満たす。`/api/story` は Story の定義と表と card だけを返し、本人の状態 (行の solved / current / locked、unranked の lane が開いているか) は既存の `GET /api/users/{user}/journey` (self-or-admin) の行に置く。理由: I8 の self-scope は `{user}` の path と `selfOrAdmin` の 1 つの形で守られている。`{user}` の無い route に本人の状態を載せると、header から seat を導く別の形 (board の `boardIdentity` の型) が読みの route に増える。全員に同じ body なら self-scope の対象が無い。
- 認可 = `authenticated` (identity header が無い・空なら 403、`requireAuthenticated`)。origin-guard なし (GET)、rate-limit なし、collector は forward しない。route は 32 → 33、origin-guard は 16 のまま、forward は 2 のまま、`authenticated` の route は 6 → 7。
- 参加者の ingress (`charts/scoreboard/templates/ingress-journey.yaml`) に `/api/story` (Exact) を足した (I15 が mux と照合する)。**契約表の「Participant path 集合」の行の変更** (path の追加) で、platform の文書の一覧は S9 で直す。
- body は start-up に 1 回だけ作る (`api.NewStoryView`。入力 = `catalog.LoadScored` が読んだ story.gen.yaml と story.yaml、全課題の card、v19 の表)。request は何も読まない。生成型 `oapi.Story` で組み立てる。作れない (card が無い・表が読めない・ranked の列が Story と違う・acts が story.yaml と違う) と scoreboard は起動しない (`story view failed`)。

**(2) body の key** (`Story`): `id`・`title`・`summary`・`landing` (`story` | `matrix`)・`acts[]` (`id`・`number`・`title`・`kind`・`intro`・`bridge`・`challenges`)・`epilogue` (`title`・`text`)・`timebox` (`minutes`・`introMinutes`・`closingMinutes`)・`unranked` (id の列)・`matrix` (`version`・`columns[]` = `tacticId`・`name`・`order`・`state`・`reasonKey`・`challenges`)・`cards[]` (`id`・`type`・`lane` = `ranked` | `unranked` | `outside`・`ranked`・`card`)。
- `card` (`Card`) = `title`・`summary`・`minutes`・`level`・`prologue`・`attack` (前置きの card は null。`primary` と `also` = `tacticId`・`tacticName`・`techniqueId`・`techniqueName`。名前は v19 の表の値、sub-technique は「親: 自分」)。型は card に書かない (行と `cards[]` の `type`)。
- 列の `state` の scope = **seat** (追補 4 (3) が S7b に任せた点): ranked と unranked の課題の card の primary が在る列が `covered`。表の札は scope の外の card も全部載せ (`lane: outside`)、列の `challenges` は外の card も含む (画面の「この Story だけ」の filter は `lane` で行う)。理由: unranked の課題も event の中で遊べる (端末に材料が在る) ので、表の上で「この Story で触れる Tactic」に数える。
- `cards[]` = 表の全部の card (前置きを除く) と、Story の前置きの課題の card。どの id も、body のどこか (acts・unranked・列) に出るなら `cards[]` に在る。
- `epilogue` の文は body に入れる。story.yaml は公開の repo に在る文で、隠す境界ではない。product brief §4.2 の「結びは ranked を全部解いた後に読める」は表示の規則として画面 (S8) が journey の `current` が null かを見て守る (API の境界にはしない)。
- `number` = Chapter の番号: 前置きの act は 0、ほかは 1 から順。
- 持たないもの (design の 11 点の 7・8・10): 残り時間 (event の開始の時刻は platform の契約が要る)、自分の順位 (`me.rank` が 1 か所)、調査型の証拠の file の一覧 (`mountDir` は表示の段で card か journey に足す。今は持たない)。

**(3) Story が無い起動** (`STORY_FILE` が空 = 全課題の練習の mode): `id`・`title`・`summary` は `""`、`acts`・`unranked` は `[]`、`timebox` は 0、`epilogue` は空、`landing` は `matrix` (T10)、全部の card が `lane: ranked`、列の `covered` は全課題で数える。journey の行は `act` が `""`、`chapter` が null。

**(4) journey の行に足した key** (`MissionSummary`、足すだけ): `card`・`act`・`chapter` (`number`・`title`。act が無ければ null)・`lane` (`ranked` | `unranked`)・`ranked`・`locked`。既存の 8 key は同じ順・同じ bytes で先頭に在り、top-level の 11 key・`detail` は変わらない (test が byte で固定)。`missions`・`MissionDetail`・`?mission=` の名前は変えず、別名を作らない。
- **unranked の lane の行**は ranked の行の後に lane の順で並ぶ (`total`・`solved_count`・`current`・`score`・`detail` は ranked のまま)。**閉じている間** (ranked に未解決が在る) の行は `id`・`card`・`lane`・`ranked`・`locked` の 5 key だけ (`locked: true`。journey の文・状態を返さない = D4 の境界 6、V-C9-4)。**開いた後**は ranked の行と同じ key で、`status` は lane の Store (`Unranked.Progress`: solved、lane の順で最初の未解決が current、その後ろは locked)。`?mission=` は ranked の行だけを選ぶ (lane の id は `current` に落ちる)。
- spec の `MissionSummary.required` は 2 つの形の共通の 5 key にした (前は 8 key)。閉じた行に無い key を required と書くと spec が嘘になるため。oneOf は生成器が runtime の依存を足すので使わない。生成型 `oapi.MissionSummary` の 8 field は pointer になる (どこからも参照されていない)。
- 行の `locked` (lane が閉じている) と `status: locked` (ranked の順の案内の label、何も止めない) は別物 (spec に書いた)。

**(5) V-C9-5 の source の検査の変更** (`internal/scoreboard/unranked_door_test.go`): journey の route を、ranked の投影 `rankedJourney` (lane を名指さない) と、lane の行 `laneRows` (`unranked.go`、lane を名指す) に分け、`journey` は 2 つを合わせるだけにした。検査: `rankedJourney`・`getStory` を ranked の読み手に足し、`journey` は `laneRows` だけを出口として許す (`readerLaneExits`。`rankedJourney` は出口なしの読み手なので、`laneRows` を `rankedJourney` から呼ぶと赤)。`laneRows` を lane を名指す関数の一覧に足した。故意の違反 4 つ (ranked の投影が lane を名指す、journey が `laneRows` 以外で lane に届く、ranked の投影が `laneRows` を呼ぶ、`/api/story` が lane を名指す) で赤。

**(6) S7b に入れなかった点 (要判断)**: 開いた lane の課題の `detail` (`?mission=`) と lane の step check、submit-detect の lane。`missionDetail` は ranked の読み手で、`AnswerAttempts` の読みは `missionQuestions` の 1 か所 (`mission_questions_static_test.go`) という 2 つの source の検査と、lane の Store の読みの method (step・exfil・proof・発火・回答の回数) の追加を同時に設計し直す必要がある (R1 の境界)。それが無いと、開いた lane の課題の briefing・steps・hints を画面に出せない (hint の route は動く)。別の段 (S7c) で入れる案。

**(7) 検査**: `internal/scoreboard/story_api_test.go` = golden (`testdata/story-api/nimbusbreach-full.golden.json` と、9/3 の ranked に 11・12・13 を unranked に足した合成の Story の `synthetic-unranked.golden.json`。9/3 の golden と同じ規律で test は file を書かない)、V15 (body と行の key の集合 = spec、閉じた行 = `required`)、V-C9-4 (閉じた行の key・`?mission=`・本人ごとに開く・lane の solve が ranked を動かさない)、表 (15 列、excluded 6 列の `reasonKey`、card から計算し直した `state`、9/3 の Persistence が none、Defense Impairment は 9/3 で none・合成の Story で covered)、行の既存の bytes、認可 (header 無し・空で 403、どの identity でも同じ bytes、lane が開いても同じ bytes、view が無ければ 503)、`NewStoryView` の拒否 7 件。spec の parity は route 33・`authenticated` 7・string の node 156 → 187。

**(8) `make e2e-serve STORY=<id>`**: seed した scoreboard が採点する Story を選べる (既定 = `nimbusbreach-full`。`catalog.ValidStoryName` で検査)。seed の `fresh` はどの Story でも使え、`clean-05`・`dirty-05` は 05 を持つ Story だけ (無ければ seed が誤りを返す)。

### 追補 9 (段 S7c、2026-12-04): 開いた lane の課題の detail と step check、契約表の小さい追記

追補 8 (6) が分けた点を入れた。最後にまとめて行う review (R1 = 採点と hint の境界、下の (1)〜(4)) で受ける。

**(1) detail (`?mission=`)**
- lane が開いた participant (`Unranked.IsOpen`) の `GET /api/users/{user}/journey?mission=<lane の課題>` は、その課題の `detail` を返す。形は ranked の `MissionDetail` と同じ 22 key (spec は説明だけ。新しい key・route は無い)。
- 中身の出所: 課題・journey (`journey.yaml` の briefing・steps・hints・設問の prompt)・rule の抜粋は lane のもの (cmd/scoreboard が lane の catalog で `catalog.LoadHintInputs` を呼んだ結果。V89 の単一の入口のまま、journey と並んで返っていた `Excerpts` を捨てずに渡す)。本人ごとの値 (step の tick・開いた hint・exfil の受け取り・proof・trigger の発火の表示・taint・回答の残り回数) は **lane の Store だけ**から読む。`hints.penalty` は 0 (`Unranked.HintPenaltyFor`)、`status` は lane の Store の値 (行と同じ)、`leadIn` は lane の順で 1 つ前の課題の bridge (最初の課題は空)。
- `?mission=` が無い・lane に無い id のときの `detail` は今と同じ (lane が開いている = ranked を全部解いた = ranked の `current` は空なので null)。top-level の `current`・`total`・`solved_count`・`score` は ranked のまま。
- 閉じている間・他人の lane・lane に無い id: 今と同じ応答 = scope の外の id と同じ (`?mission=` は ranked の `current` に落ち、body の bytes は `now` を除いて scope の外の id のときと同じ。lane の journey の文は body に出ない)。test が固定する (下の (5))。

**(2) 1 つの detail の投影、2 つの入力**: `missionDetail` は handler の catalog・Store を自分で読まず、入力 `detailSource` (課題・journey・rule の抜粋・hint の値段・本人の値の読み口 `progressReads`) だけを読む。ranked の入力は `rankedDetailSource` (ranked の catalog・journeys・抜粋・Grader の値段・ranked の Store)、lane の入力は `laneRows` が作る (lane の catalog・journeys・抜粋・値段 0・`*scoring.Unranked`)。`progressReads` の method の名前と引数は ranked の `store.Store` と同じで、`scoring.Unranked` に同じ名前の読みを足した (閉じた lane には空を返す)。こうすると、投影が 2 つに分かれて片方だけ直る drift が起きず、`missionQuestions` が `AnswerAttempts` を読む 1 か所 (`mission_questions_static_test.go`) もそのまま保てる。

**(3) step check**: `POST /api/users/{user}/challenges/{cid}/steps/{idx}/check` は hint の route と同じに `resolve` で cid を引き (ranked の catalog → 開いた lane)、journey を `journeyOf` で引き、tick を `setStepCheckOf` で lane の Store に書く (`Unranked.SetStepCheck`。閉じた lane は `ErrUnrankedClosed` で何も書かない = 二重の門)。閉じている間は scope の外の cid と同じ 404。ranked の Store には書かない。応答の形は今のまま。

**(4) hint の開封**: S7a のまま (前の段を開いてから = 409、記録は lane の Store、減点 0、応答の形は ranked と同じ)。S7c は test を足しただけ。

**(5) source の検査 (V89・V-C9-5) の変更** — 許可の一覧を 1 つ広げた:
- V89 (`hintinputs_source_test.go`): 変えない。lane の rule の抜粋は、cmd/scoreboard/unranked.go がもともと呼ぶ `catalog.LoadHintInputs` の結果。
- V-C9-5 (`unranked_door_test.go`): lane の field を名指してよい api の関数 (`apiLaneFuncs`) に `setStepCheckOf` を足した。**理由**: step check の書き込みは lane の Store に届く必要があり、既存の入口 (`resolve`・`journeyOf`・`hintViewsOf`・`recordHintView`・`resetDirtyOf`) のどれも「tick を書く」に当たらない。hint (`recordHintView`) と reset-dirty (`resetDirtyOf`) と同じ形の helper を 1 つ足すのが最小で、route 自身 (`stepCheck`) は lane を名指さない (名指せば赤)。detail は新しい入口を足さず、既存の出口 `laneRows` (journey が lane に届く唯一の関数) が作る。lane の field に `unrankedRules` (lane の rule の抜粋) を足した (検査は狭くなる側)。ranked の読み手の一覧に `rankedDetailSource` を足した。故意の違反を 3 つ足した (投影が lane の Store を自分で読む、ranked の入力が lane の抜粋を渡す、step check の route が lane を名指す)。
- `mission_questions_static_test.go`: 変えない (`AnswerAttempts` の呼び出しは `missionQuestions` の 1 か所、`missionQuestions` は `missionDetail` の 1 か所のまま。読む Store が引数になった)。

**(6) submit-detect は lane を見ない (未対応)**: 理由 = 実の課題に detect 型の unranked の課題が無い (detect 型の課題自体が出荷されていない。route は 503 / 呼び手なし)。detect 型の課題を lane に置く Story を作るときに、`submitDetect` を `resolve` に通し、lane の Grader に `SubmitDetect` を足す (その時の段の R1)。それまでは lane の cid は今と同じ 404。

**(7) 検査**: `internal/scoreboard/unranked_detail_test.go` = V-C9-4 (閉じた lane の `?mission=` と step check = scope の外の id と同じ status・key・bytes、lane の文が出ない、lane の Store の file が変わらない)、開いた lane の detail (key の集合 = spec、journey・抜粋・lane の Store の値、tick・hint・taint・受け取り・残り回数が detail に出る、`?mission=` が無い・lane に無い id で null)、本人の lane だけ (他人は閉じたまま・他人の journey は 403・admin は読める)、hint の順と減点 0 (ranked の値段が 0 でないことも確かめる)、ranked の Store が変わらない (snapshot・tick・回答の行・file の bytes)。`scoring/unranked_test.go` に lane の tick と読みの単体 test。9/3 の golden・S7b の golden は変えない (新しい期待値の file は無い)。

**(8) 契約表の小さい追記 (platform の担当の依頼)**: 契約表の「Challenges path」の行に、platform が使う app の面として `charts/ctf-user/story-seat.sh` の関数 `story_seat_ids` (引数 = `story.gen.yaml` の path 1 つ、stdout = seat の id を 1 行 1 つ、読めない file・seat の読めない file は rc 2 と stderr の診断) を書いた。platform は pin の app の checkout のこの file を source して `seat:` を読む = **この関数の名前・引数・rc はクロスリポ契約**。`scripts/check-story-seat-readers.sh` に契約の検査 (C1 = lib が `story_seat_ids` を定義する、C2 = 読めない file に rc 2・stdout 空・stderr に診断) と故意の違反 2 つ (関数の rename、別の rc) を足した (前は名前の定義だけを main で見ていて、self-test と rc の検査が無かった)。D5 の読み分けの節に、platform の側の env の key `appLayout` を記録した (app の挙動は変えない)。

### 追補 10 (最後の査定 R4 の F5、2026-12-04): 受け入れ条件の test の穴の埋め方

architect の R4 が「test が見つからない」とした受け入れ条件を、test で埋めたものと、先送りにしたものに分ける。

**(1) A11 (test を足した)**: `internal/scoreboard/scoring/order_a11_test.go` の `TestA11_TriggerAndInvestigateScoringDoesNotDependOnTheOrder`。trigger の課題 1 つと調査型の課題 2 つ (同じ lane) について、同じ操作の集合 (Falco の発火・設問の答え) を、lane の順と、逆順・調査型を先に・順の最後の課題を先に、の 3 つの順で、それぞれ別の実の Store に流し、solve の集合と点が同じ。基準の順で全部が解けることも確かめる (solve の集合が空なら、どの順でも「同じ」になるため)。evade は対象外 (A11 の書き直しのとおり。taint は current の課題にだけ付く = ADR-0003、C7)。

**(2) V13 / A9 (一部に test を足し、残りは先送り)**:
- test を足した部分: `internal/catalog/card_welcome_test.go` の `TestCards_TheWelcomeStarsAndTypeAreTheCards`。各課題の `fixtures/welcome.txt` の難易度の行の ★ の数 = card の `level`、同じ行の型 = 課題の型 (`falco-rule.yaml` の `type:`)。読み手の負の case は `TestWelcomeStarsAndType_TheReader`。fixtures は変えていない。実の木の 16 課題で、食い違う課題は 0 (2026-12-04 に file を読んで照合。test の実行の結果ではない)。
- portal の ★ は card の `level` から描く (`core-util.tmpl` の `'★'.repeat(level)`、値は API の card) ので、写しが無く、比べる対象が無い。
- **先送り**: 名前と主の Technique を `welcome.txt`・docs・handbook の表の面ごとに抽出して card と比べる部分。理由: 名前は面ごとに書き方が違い (`welcome.txt` の英語の見出しと card の `title`)、どの形を「同じ名前」とするかの規則が無い。docs-site と handbook には今 ★ も card の写しの表も無い。Signpost 10。

**(3) V14 / A7 (先送り)**: シナリオの文が、ほかのシナリオを番号・id・名前で参照せず、Story の物語の固有の語を含まないこと。機械の test にしない。理由: 参照か否か (同じ語が手口の一般名である場合など) は文面の査定が要り、逐語の検査は言い換えを捕まえない (I16 の n-gram と同じ限界)。最後の review の content と R1 の文面の査定が受ける。Signpost 11。

**(4) A3 (PR の差分を見る CI)・A8 (flag の隔離の shell の部分)**: 追補 3 の記録のまま作っていない。先送り (Signpost 12)。

**Signposts に足した行**: 10・11・12 (Signposts の節)。

### 追補 11 (2026-12-07): welcome.txt の見出しと card の title の照合、D5 の期限の trigger、Signpost の番号の誤記

本文は書き換えない。以下が本文の該当の行 (D5 の期限 = 263 行、Signposts = 393〜406 行、V13 = 424 行、追補 10 (2) = 681 行) に優先する。

**(1) Signpost 10 の発火と、V13 / A9 の `welcome.txt` の名前の分 (test を足した)**:
- 発火の記録: app#728 (2f176a4) で、16 課題の `fixtures/welcome.txt` の 2 行目 (見出し) が card の `title` と食い違っていたので、手で揃えた。Signpost 10 の「card との食い違いが 1 件でも見つかる」に当たる。review-5x (R4・R2) が、名前を比べる test も追補も無いことを MED とした。
- 名前の同一の規則 (Signpost 10 が求めたもの): 2 行目は `│ CTF Company · [Scenario NN — ]<title>` + 右の `│` (00〜13 は `Scenario NN — ` が付き、調査型の 50・51 は付かない。右は空白で詰める)。抽出 = 左右の `│`、左の `│` の次の空白 1 つ、右の詰めの空白、先頭の `CTF Company · `、あれば `Scenario NN — ` (NN = 数字 2 桁) を外した残りが、card の `title` と**完全一致**する。形が違う行 (枠が無い・brand が違う・title が空) は、食い違いとは別の理由で赤にする。箱の幅 (68 桁、CJK は 2 桁) は見た目の事柄で、名前ではないので検査しない。
- test: `internal/catalog/card_welcome_test.go` の `TestCards_TheWelcomeTitleIsTheCardsTitle` (実の木の全 `welcome.txt`。`examined == 0` で fail)。読み手の負の case は `TestWelcomeTitle_TheReader` (title の 1 字違い、2 行目の形違い、series の形違い、title が空、行が無い)。fixtures は test が書き換えない (食い違いは報告し、直すのは content)。
- 閉じた分: V13 / A9 の `welcome.txt` の名前。追補 10 (2) の先送りのうち、この分を解消する。**先送りのまま**: docs と handbook の表の名前、主の Technique の比較 (Signpost 10 の残りの条件 = 面が 1 つ増える、docs・handbook に写しが現れる、はそのまま有効)。

**(2) D5 の期限の trigger は `appImageTag` だけ**:
- 本文 (263 行) の「platform の prod の pin (`appImageTag` と `APP_PIN`) が、S4 を含む app の merge commit 以後になった時」の読みを、**`appImageTag` が S4 以後になった時**とする。`APP_PIN` は単独では trigger にならない。
- 理由: CI の `APP_PIN` は deploy に使わず、event の pin に当たらない (ADR-0056 追補 24、ADR-0048 の Status の 2026-11-24 の明確化)。`scenarios/` を読む側を消してよいのは、`scenarios/` の app を deploy する可能性が無くなった時 = event が使う pin (`appImageTag`) が S4 以後になった時である。
- 事実: platform#376 (2026-12-07) で `APP_PIN` だけが S4 以後になった (c98b8f94)。`appImageTag` は S4 の前のままなので、**期限は始まっていない**。platform の `docs/operations.md` の期限の文 (254 行) も、同じ trigger の読み (`appImageTag` と `APP_PIN` が両方 S4 以後) で、実効の trigger は `appImageTag` になる。
- 本文の「消す PR は platform の対の PR」は変えない。

**(3) 263 行の「期限を過ぎて残ると Signpost 4」は誤記**: Signposts の一覧で 4 は「席ごとの evidence の合計が 2 MiB に近づく」(398 行)。両読みが期限を過ぎて残る場合を指す Signpost は **8** (402 行。「prod の pin の HOLD が 2 イベント以上続き、platform の両読みが残る」)。263 行は「Signpost 8」と読む。

### 追補 12 (2026-12-07。architect の文案、CTO の承認): D5 の trigger の前提、`welcome.txt` の `Scenario NN — ` の NN、対象外の Tactic の理由の文の置き場、範囲外の card を表で見せる原則

本文と追補 1〜11 は書き換えない。以下は追補 11 (1)(2)、D2 (136・138 行)、D7 の 4 (286 行)、追補 8 (2) (628 行) に足す決定で、食い違えば以下が優先する。app#728・#730 の review の follow-up。

**(1) 追補 11 (2) の前提 (D5 の期限の trigger の条件)**
- 条件: **追補 11 (2) の「D5 の期限の trigger は `appImageTag` だけ」は、platform の CI の `APP_PIN` が、S4 を含む app の merge commit `0546854eba56fcfc92d9014a81d4f4f8340e46ff` (PR #722) と同じか、その子孫である (`APP_PIN` の clone が `stories/` だけを持つ) 間だけ成り立つ。**
- 理由: D5 の期限は「platform が読む app の pin が全部 S4 以後になり、legacy の app を読む経路が 1 つも残らない時」である。本文 (263 行) が 2 つの pin を挙げたのはこのためで、`APP_PIN` が先に S4 以後になった (`c98b8f94`、2026-12-07) ので、残る pin が `appImageTag` だけになった。追補 11 (2) はこの事実からの帰結であり、`APP_PIN` が S4 以後に在ることを前提にする。
- 条件が見るのは、各 pin が S4 の前か後かだけである。2 つの pin どうしの前後 (どちらが祖先か) は、D5 の条件ではない。
- 崩れる場合 (`APP_PIN` を `0546854e` より前に戻す): 追補 11 (2) の読みは効力を失い、D5 本文の読み (`appImageTag` と `APP_PIN` の両方が S4 以後になった時に期限が始まる) に戻る。legacy の枝を消した後に戻すなら、その PR は枝を戻す PR を兼ねる (枝の無い platform は S4 の前の clone を読めない)。
- 事実 (2026-12-07、確かめた範囲): `APP_PIN` = `c98b8f94` は `0546854e` の子孫である (`git merge-base --is-ancestor` で確認)。この条件を機械で確かめる検査は、platform の CI に無い (grep した範囲)。
  - `ci.yaml` の APP_PIN の祖先の検査は、app の origin/main との関係だけを見る。
  - `scripts/test-legacy-real.sh` と `scripts/lib/app-layout.sh` には、S4 との前後の検査が無い。
  - `scripts/test-app-layout.sh` はどちらの形も受ける。そのため `APP_PIN` を S4 の前に戻しても、今の CI は緑のまま通る (Story の形の読み手が、実物の app に当たらなくなる)。
- 後続 (platform の PR、要件):
  - legacy の枝が在る間、CI が「`0546854e` は `APP_PIN` の祖先である」ことを確かめ、崩れれば本追補 (1) を名指して FAIL する。`APP_PIN` を戻す PR は、この検査を外し、D5 本文の読みに戻ることを PR の本文に書く。
  - legacy の枝を消す PR は、`scenarios/` だけを持つ clone を `app_layout` が拒否する case を selftest に残す。

**(2) `welcome.txt` の `Scenario NN — ` の NN は課題の id の番号 (test で照らす)**
- 決定: NN は、その課題の id の先頭の 2 桁 (ADR-0041 の文法 `^[0-9]{2}-`) と同じ値でなければならない。照らすのは NN が在るときだけ。今は 00〜13 に在り、調査型の 50・51 には無い。在るか無いかは content が決める。
- 理由:
  - NN は Story の中の位置ではなく、id の一部である。id は Story に依存しない (D1・ADR-0041) ので、NN を id に結べば、Scenario の文は Story の順番に依存しない (D3 の C8、178 行)。
  - id の番号は、端末の path (`/opt/ctf/missions/<id>/`、`charts/ctf-user/templates/pod.yaml`) と、scoreboard の画面の `Scenario NN` (`pane-scoreboard.tmpl` が id の先頭から作る) にも出る。`welcome.txt` から NN を外しても、参加者の目から番号は消えない。外せば `welcome.txt` だけが別の名乗りになる。
  - 照らさないと、別の課題の `welcome.txt` を写して作った新しい課題が、ほかの課題の番号を名乗れてしまう。これは A7 (ほかのシナリオを番号で参照しない) の違反と同じ形で、機械で捕まえられる。「NN は飾り」として gap を受ける案は、この誤りを検査の外に残すので採らない。
- 規則: Story の中の位置を表す番号は、Chapter の番号 (`GET /api/story` の `acts[].number`、追補 8 (2)) だけとする。Scenario の文 (`welcome.txt` を含む) には、Story の中の位置の番号を書かない。
- 後続の PR (test だけ。fixtures は変えない):
  - `internal/catalog/card_welcome_test.go` の 2 行目の読み手が NN も返し、実の木の test が NN を id の先頭の 2 桁と比べる。
  - 比べた NN の数が 0 なら fail にする (抽出が空のまま緑にならないように)。
  - 読み手の負の case に「NN が id と違う」(`03-…` に `Scenario 04 — `) を足す。今の正の case と負の case (1 桁・ASCII の hyphen ほか) は残す。
  - これで V13 の `welcome.txt` の分に NN が加わる。
- 実の木: 00〜13 の 14 本では、NN がどれも id の先頭の 2 桁と同じである (2026-12-07 に 2 行目を読んで照合した結果で、test を実行した結果ではない)。

**(3) 対象外の Tactic の理由の文の置き場**
- 現状の記録 (`f5f227be`):
  - key: `internal/attack/excluded.tsv` (6 行、`reasonKey` は 5 つ)。header には「文は content のもの」と書いてある。
  - 参加者に見せる文: `internal/scoreboard/view/templates/portal/pane-matrix.tmpl` の `reasonText()` の switch に直書きされている (5 つの文と、未知の key に出す一般の文)。`GET /api/story` が返すのは `reasonKey` だけ (spec の `MatrixColumn`)。
  - docs の表: `scripts/gen-attack-layer.py` の `INTENTIONAL_GAPS` (作者向けの別の文で、ADR の参照つき) から `challenges/ATTACK-COVERAGE.md` を作る。検査は「Tactic の集合が `excluded.tsv` の部分集合であること」だけで、Reconnaissance と Resource Development は載っていない。
  - 食い違いを止める検査: `excluded.tsv` の key の集合と `reasonText()` の case の集合を照らす test は無い。key を足しても、画面は黙って一般の文を出す。e2e (`internal/e2e/e5_test.go`) が見るのは「key をそのまま出していない」ことだけである。
- 決定: 参加者に見せる文を、content の path の data `challenges/attack-excluded-reasons.tsv` (`<reasonKey>` TAB `<文>`) に移す。`GET /api/story` の `MatrixColumn` に `reason` (表示の文。`excluded` の列でだけ空でない) を足して、画面に渡す。key (`reasonKey`) は残し、画面の分岐は `state` と `reasonKey` で行う。
- 理由:
  - 文の持ち主は content (D2 の 138 行、追補 4 (3) の 519 行、`excluded.tsv` の header) なのに、置き場は application の path にある。app#728 では、content が文を直すために template を触った。境界が曖昧になる実害が、もう出ている。
  - key の集合の食い違いが黙って通る (上の記録)。data に移せば、起動時と test で 2 つの file の key の集合が一致することを確かめられる。
  - API に載せる理由: `GET /api/story` は、すでに content の公開の文 (card の `title`・`summary`、act の `intro`・`bridge`、`epilogue`) を返している。同じ経路を使えば経路は 1 つで済み、body は起動時に 1 回だけ作られる (追補 8 (1))。template に文を流し込む別の経路 (生成した Go の断片) は、生成の手順を踏み忘れる余地を 1 つ増やす。
- 移す時期: 条件を待たず、後続の PR で移す。移す理由になる条件 (2 つ目の面が文を持つ、key の食い違いに検査が無い) は、すでに成り立っている。
- 後続の PR の要件:
  - data の key の集合は、`excluded.tsv` の `reasonKey` の集合と過不足なく一致する。多い・少ない・重複・空の文は、起動 (`api.NewStoryView`。scoreboard は起動しない = fail-closed) と `go test` の両方で拒否する。`excluded.tsv` は `internal/attack/` に残す (どの Tactic を外すかは kit の判断で、文の持ち主の決定ではない)。
  - spec: `MatrixColumn.reason` を足す。required とし、`excluded` 以外の列では `""` にする。`x-ctf-text-origin` は card の `title` と同じ値にする。説明に「表示の文で、安定を約束しない。分岐は `state`・`reasonKey` で行う」と書く。`make gen`、`story-api` の golden、parity の test は同じ PR で直す。足すだけの変更で、既存の key・route・認可・origin-guard・collector の forward は変えない。
  - 画面: `reasonText()` の switch を消し、`esc(col.reason)` を描く (空なら今の一般の文)。`scripts/check-portal-payload.js` に `reason` の payload を足す。
  - docs: `gen-attack-layer.py` は、docs の表の Tactic の集合が `excluded.tsv` と**一致する**ことを確かめ (部分集合でなく)、参加者向けの文を同じ data から引く。作者向けの詳しい理由 (`INTENTIONAL_GAPS` の ADR の参照) は残してよい。
  - I16: 理由の文の扱いは今の template の固定の文と同じで、hintleak の無料の側にも target にも足さない (変えるなら R1 の決定)。

**(4) 範囲外の card を表で見せる原則**
- 決定: card の field (`title`・`summary`・`attack`。今の `Card` の形) は Story に依存しない公開の文である。どの Story の表でも、範囲外の card (`lane: outside`) を含めて見せる (今のまま。D7 の 4、A10、追補 8 (2))。Story ごとに card を隠す仕組みは作らない。画面の「この Story の Scenario だけを表示」の filter は見やすさのためのもので、境界ではない。
- 理由:
  - `card.yaml` は公開の repo に在り、event の最中でも読める。画面で隠しても何も守れない。
  - Story ごとに隠すと、同じ Scenario の公開の顔が Story によって変わる。これは Scenario と Story の分離に反する。
  - hintleak は、すでに全課題の card の field を無料の側に数えている (追補 6 (3)、574 行)。画面で見せる範囲を、それと同じにそろえる。
- 帰結 (守る規則): card の `title`・`summary` は、自分の課題だけでなく、kit のどの課題の設問も易しくしない文で書く (`card.yaml` の header の「no hint, no answer」を kit 全体に広げる)。易しくすると判断したら、直すのは card の文か設問で、card を隠すことではない。
- 判断の担当と置き場:
  - 文を書くのは content、設問を易しくするかを判断するのは product (CPO)。設問が調査型 (ADR-0056 の版) なら、security-engineer が R1 で文面を査定する。
  - 判断の記録は、設問を持つ課題の README の、設問の設計の節 (候補の件数の表の近く) に置く。ほかの課題を番号・id・名前で名指さず、「公開の card の文 (どの Story でも表で読める)」との関係として書く (A7、D3 の C8)。
  - 判断をやり直すのは、どれかの card の `title`・`summary` を変える PR と、調査型の設問 (prompt や答えの空間) を変える PR。PR の本文に、調査型の設問の記録と照らしたかを書く。
- 機械の検査: 無し。文が設問を易しくするかは文面の判断で、I16 の n-gram は逐語の一致しか捕まえない。したがって Hard Invariant にはしない。
- 今の事例: 課題 51 の設問の 1 つと、範囲外の課題の card の文との関係 (51 の README の「表に見える 01 の card」の項が記録した事実)。判断は product の領分で、本追補は決めない。

**(5) 51 の README の 01 への参照**: 51 の README の「表に見える 01 の card」の項は、01 を番号で名指し、画面の filter の挙動まで書いている。この項は、既存の後続作業「Story の順番に依存する文の整理」(A7、D3 の C8、Signpost 11 の系) に送る。書き直すときは (4) の記録の形にする。

**Signposts に足した行**: 13〜16 (Signposts の節)。

### 追補 13 (2026-12-08。architect の文案、承認 = CTO 代行 (CoS、記録は private)): Story の文の型 (overlay は bridge だけ)、`from:` で引いた act の overlay の引き継ぎ (追補 2 を改める)、A7 の構造の検査

本文と追補 1〜12 は書き換えない。以下は D3 (171・178 行)、追補 2 (482・483 行)、追補 10 (3) (687 行) に足す・改める決定で、食い違えば以下が優先する。ADR-0014 (Accepted) の Consequences (64〜65 行) を (2) の範囲で amend する。app#740 (A7 PR0) の review-5x (R4、498b9dd2) の MED 2 件への答え。

**(1) 文の持ち主 (field ごと)**
- 課題の `journey.yaml`: `title`・`tagline`・`briefing`・`steps`・`hints` は課題の文で、Story に依存しない (A7)。手口・課題の rule の名前・CLEARED の条件 (`forbiddenRules`・`requireExfil`・positive-proof の扱い) はここにだけ書く。`bridge` は書かない (bridge は「次の課題」への引きで (`internal/catalog/journey.go` 24〜27 行)、次の課題は Story が決める)。
- Story の `narrative.yaml`: 課題ごとの `bridge` だけ。portal は直前の課題の bridge を次の課題の briefing の上に「前回からの引き」として出し (`api.go` 2475〜2486 行、`pane-story.tmpl` 810 行)、解いた時の banner に出す (同 1462 行)。Story の声 (被害組織の名・SOC・前の課題を受けた語り) は、この bridge と story.yaml の act の `intro`・`bridge` に置く。
- overlay の bridge には、物語の上で何が起き、次に何をしに行くかを書き、手口と採点の条件を書かない (文面の査定。機械の検査は無い。Signpost 19)。
- 理由: overlay が briefing を丸ごと置き換える限り、Story の声を足すには課題の事実も overlay に写すことになり、同じ技術の説明を 2 か所に恒久に持つ。portal は既に bridge を次の課題の導入として出しているので、briefing を置き換える必要が無い。事実を 1 か所にすれば、どの Story でも同じ事実が出て、hintleak の無料の側の n-gram も Story によって変わらない。

**(2) overlay の schema と移行 (ADR-0014 の amend)**
- 最終の形: `overrides: {<challengeId>: {bridge: <空でない文>}}`。strict decode (未知の key・`briefing`・空の bridge を拒否。今の `yaml.Unmarshal` (`narrative.go` 114 行) は未知の key を黙って捨てるので、strict にする)。overlay は課題の文を消さず、課題が持たない bridge を足すだけになる。ADR-0014 の「丸ごと置き換え、フィールド単位の部分マージ禁止」は、置き換える相手 (課題の bridge) が無くなる形で満たされる。
- 移行の間 (PR0b-1 から PR2b まで): entry は `briefing` を持てる。`briefing` を持つ entry は今の意味 (2 つとも丸ごと置き換え、bridge の省略は空)。持たない entry は bridge だけを置き換え (briefing に触れない)、bridge は空にできない。触れずに残る課題の briefing は、その課題の A7 の中立化と同じ PR で overlay の briefing を消すので、他の課題・Story を指さない。PR2b で `briefing` を schema から消す。移行の schema の実装 = app#742 (strict decode は story の source file と同じ読み手 `readRegular` + `sourceDocument`。`HintInputs.Overridden` は briefing の置き換えの意味を保ち、bridge だけの entry は `BridgeOverridden`)。

**(3) `from:` で引いた act の overlay (追補 2 を改める)**
- old (482 行): 「先の Story の `narrative.yaml` は引き継がない。scoreboard は `STORY_FILE` の dir の `narrative.yaml` だけを読む (今と同じ)。」/ old (483 行): 「帰結: `nimbusbreach-with-tutorial` は今と同じく overlay を持たない…参加者に見える文は変わらない。」
- new:
  - `from:` を持つ act に `narrative: inherit` と書いた時だけ、先の Story の `narrative.yaml` の entry のうち、その act が出す課題 (生成物の `source.acts[].challenges`。shared を除く) の entry を引き継ぐ。書かなければ引き継がない (既定は追補 2 のまま = T6)。値は `inherit` だけ。`from:` の無い act の `narrative:` は strict decode が拒否する。
  - 引いた側の `narrative.yaml` に同じ課題の entry があれば、引き継いだ entry を丸ごと置き換える (課題の単位。field の merge はしない)。先の Story の entry のうち act の外の課題のものは使わない。`from:` が 1 段 (167 行) なので引き継ぎも 1 段。
  - 境界の規則 (生成器の検査): 引き継いだ act の最後の課題について、次の ranked の課題 (無ければ「無し」) が引いた側の Story と先の Story とで違うなら、引いた側の `narrative.yaml` にその課題の entry が無ければ fail (bridge は act の外を指しうるため)。
  - act の `title`・`intro`・`bridge` は今のまま引いた側の Story が書く (追補 2 の 481 行は変えない)。
  - 解決の場所: `catalog.LoadHintInputs` だけ (ADR-0056 V89。scoreboard の起動・`edition check` の B5・hintleak の実の木の test が同じ関数で読む)。起動は story.yaml の acts を既に読んでいる (`story.go` 229 行)。生成器は id だけを読む関数 (`NarrativeOverrideIDs` と同じ parse) で境界の規則と C8 を確かめる。`story.gen.yaml` の形は変えない (shell の読み手は `seat:` だけ = 192 行)。
  - 生成時に平らにした overlay を出す案 (ADR-0055 D10 213 行の形) は採らない。読み手が 1 つなので検査が強くならず、生成物・`Dockerfile.gen-stories` の export・A3 の test (追補 3、500 行) を変える費用だけが増える。
  - scoreboard は `STORY_FILE` の dir の外 (先の Story の dir) の `narrative.yaml` も読む。どちらも image の中にある (`scoreboard/Dockerfile` 25 行は `stories/` を丸ごと焼く)。
  - 帰結: `nimbusbreach-with-tutorial` の act `killchain` に `narrative: inherit` を書く。01〜10 の briefing・bridge は `nimbusbreach-full` と同じになる (CPO の決定。(7))。

**(4) 契約表の行の文 (痕跡束と版の検査の行)**
- `.claude/rules/falco-ctf-app-conventions.md` の 452 行の「story と同じ dir の narrative.yaml (check のヒントの検査の入力)」を「story の narrative (story と同じ dir の narrative.yaml と、story.yaml が `narrative: inherit` で引く act の先の Story の narrative.yaml。どちらも同じ image の中)」に直す。主張 (check と scoreboard が同じ出所の story を読めば、ヒントの検査の入力が一致する) は変わらない。platform の `scripts/lib/edition-gate.sh` 235 行の comment を同時に直す (両リポ同時 PR、相互リンク。platform の挙動は変えない)。
- architect の合意 = yes, if: (i) 上の文と platform の comment を PR0b-2 と同時に直す、(ii) 解決が `LoadHintInputs` の外に無い (`hintinputs_source_test.go` が緑)、(iii) V17 が緑。CTO の承認 = CTO 代行 (CoS、記録は private)。

**(5) 検査**
- **V17 (PR0b-2)**: `LoadHintInputs` で `nimbusbreach-with-tutorial` と `nimbusbreach-full` の scope を読み、01〜10 の briefing と bridge が一致する。負の case: `narrative: inherit` を消した copy では一致しない / 境界の規則に反する合成の Story で生成器が fail / `from:` の無い act の `narrative:` で decode が fail / act の外の課題の entry が当たらない / 引いた側の entry が引き継いだ entry を丸ごと置き換える。
- **V18 (PR2b)**: `challenges/*/journey.yaml` に空でない `bridge` が 0 件。読んだ file が 16 未満なら fail。bridge を 1 つ足した copy で赤。
- **V19 (PR2b)**: `narrative.yaml` の strict decode。`briefing`・未知の key・空の bridge で fail。
- **V20 (PR1 の前。PR0b-2 と同時か別の PR)**: hintleak の n-gram 検査に、overlay 適用後の各 ranked の課題の `bridge` を Target として足す (Free には入れない = hint を bridge に書いても洗えない)。その課題の hints − その課題が無料で見せる文、と照らす (今の briefing と同じ形)。根拠 = app#742 の R1#1 (既存: bridge は参加者に無料で見えるのに `internal/hintleak/scope` の Free にも Target にも無い)。
- 追補 10 (3) の「V14 は機械の test にしない」は、文面の部分 (briefing・steps・hints の参照) について有効のまま。V18・V19 は A7 の構造の部分 (bridge は Story にだけ在る) を固定する。

**(6) A7 の PR の順への帰結**
- PR0 (app#740) はそのまま。header の今後の計画の文 (15〜19 行の「この overlay が killchain の声を持ち続ける」) は PR1 で書き直す。
- V20 は PR1 の前 (PR0b-2 と同時か別の PR)。
- PR0b-1 (移行の schema + strict decode) → PR0b-2 (引き継ぎ、with-tutorial の `narrative: inherit`、V17、(4) の行と platform の comment)。どちらも PR1 の前。合わせて 400 行・15 file 以内なら 1 本にしてよい。PR0b-2 は R1 (B5 の無料の範囲が with-tutorial で変わる。ADR-0055 252 行)。
- PR1: 棚卸しの範囲 + `nimbusbreach-full/narrative.yaml` の 01〜05 の briefing を消す (bridge は残す) + header の書き直し + `tutorial-intro/narrative.yaml` を消す。
- PR2: 棚卸しの範囲 + 06〜10 の overlay の briefing を消す + `nimbus-desk-incident/narrative.yaml` の 06・02 を bridge だけに (02 の枠付けは 06 の bridge へ、06 の枠付けは act `reenact` の既存の intro へ)。
- PR2b: `briefing` を schema から消す、V18、V19。
- PR1 と PR2 は同じ file を触るので直列 (棚卸し §6 の「並行可」を改める)。PR3・PR4a・PR4b は変えない。

**(7) 参加者に見える文の変化 (CPO の決定)**
- `nimbusbreach-with-tutorial`: 02・03・06 の briefing・bridge が `nimbusbreach-full` の文 (呼び戻しの語り) に変わる (PR0b-2)。01・04・05・07〜10 は変わらない (PR0 の写しが今の journey の文と同じ)。
- 全 Story: 01〜13・50・51 の briefing は課題の事実だけの中立の文になる。`nimbusbreach-full` では briefing の中の声 (CTF Company・SOC・02・03・06 の呼び戻し) が消え、声は bridge (前回からの引き) と、書くなら act `killchain` の intro に移る (PR1・PR2)。
- `tutorial-intro`: 03 の前の「前回からの引き」(01 の bridge) が無くなる。要るなら tutorial-intro の `narrative.yaml` に書く (PR1)。
- `nimbus-desk-incident`: 06・02 の防御者の声は act `reenact` の intro と 06 の bridge に移る (PR2)。
- prod: `appImageTag` が 9eb3948 の間は変わらない。pin を上げた時に出る。

**Signposts に足す行**
17. Story の声を act の intro と前回からの引き (bridge) では書けず、課題の briefing を書き換えたい事例が 1 件でも出る (content か CPO の報告、または event の後の参加者の声) → overlay に、前に足すだけの field (`lead`) を設計する。briefing の置き換えには戻さない。
18. `narrative: inherit` の Story が、引き継いだ act の課題の過半に自分の entry を書く、または境界の規則が実の Story で fail する → 引き継ぎの単位 (act の全部) が合っていない。課題ごとに外す形か、引き継ぎをやめる形を再訪する。
19. journey の文の中の事実 (禁止ルールの数・rule の名前・requireExfil) が `falco-rule.yaml` と食い違う事例が review で 1 件でも見つかる、または `forbiddenRules`・`expectedRules`・`requireExfil` を変える PR が出る → journey の中の事実の検査 (書かれた rule の名前 ⊆ その課題の rule、数の literal = 集合の大きさ) を足す。

**Advice**
- architect (2026-12-08): 本追補の文案。B1 + (b')。案 (a) の写し、B2 の事実の照合、B3 の lead、生成時に平らにする案は採らなかった (理由は上)。

### 追補 14 (2026-12-08。architect の文案、承認 = CTO 代行 (CoS、記録は private)): 2 つ以上の課題の間の契約の記述の置き場と、A7 との関係

本文と追補 1〜13 は書き換えない。以下は D3 の C8 (178 行) と追補 13 (1) (784 行) の README への当て方を定める決定で、食い違えば以下が優先する。app#745 (A7 PR4b) の review-5x の R4 の MED (Story に固有の pointer) と R3 の LOW (「もう一方の束」) への答え。

**(1) 置き場の規則**
- 2 つ以上の調査型の課題の間の契約 (ADR-0056 追補 26 の B13〜B16 の、その組での中身。共有する file と時系列、分離、窓、イベント版で一緒に変えるもの、残課題) は、課題の事実である。記述は、宣言する課題の README の「共有の契約」の節に置く。宣言する課題とは、`investigate.evidence.timeline` を宣言する課題を言う。`timeline` が無い組では、`shares` を宣言する課題を言う。両側が `shares` を宣言するなら、それぞれが自分の宣言の分を書く。
- 理由: 宣言は課題の catalog に在り (ADR-0056:416)、検査の材料は 2 つの課題の template と束だけで (`crosschallenge.go:3-8`)、Story は検査が発火するかだけを決める (`investigate.go:236-238`)。窓と `time.base` は課題の `edition.yaml` に在る。
- 共有される側 (`timeline` の星形の根。`investigate.go:258-264`) の README は、相手を列挙しない。自分の id で宣言を逆に引く grep を 1 行と、「相手の README の共有の契約の節」への参照だけを持つ。根は相手を複数持てるので、列挙すると相手が増えたときに drift する。
- 宣言する側の README には、相手の窓の値を写してよい。写すときは「正は相手の `edition.yaml`」と書く。重なりの正しさは B13 (席ごとの値) と B16 が検査する。

**(2) 50・51 への適用**
- 51 の README が「共有の契約」の節を持つ。50 の README は、逆に引く grep と参照だけを持つ。
- `stories/ir-nimbus-desk/README.md` は置かない。nimbus-desk-incident にも置かない。

**(3) A7 との関係 (例外ではない)**
- 課題の README は、相手の課題を番号・id・名前で名指さない。役割の語「共有の相手」で呼ぶ。相手の id を書くのは、機械の宣言 (`falco-rule.yaml` の `timeline`・`shares[].with`) だけにする。
- 自分の id を含む grep の 1 行は、A7 の参照に当たらない。
- 課題の README は、どの Story がその課題を含むかを書かない。Story の id も path も書かない。含む Story を知りたいときは `stories/*/story.gen.yaml` を引く。
- `edition/edition.yaml` の comment は C8 の列挙 (178 行) の外である。そこにある相手の id はそのまま残す (版の原稿の作者向けの機械の近くの注記)。
- hintleak と sourcehygiene は README を読まないので、矛盾しない。

**(4) Story の README の役割**
- Story の README は既定では置かない。
- Story の構成の事実 (act の選び方・順・時間の配分・unranked を閉じる理由) は、`story.yaml` の comment、`playbook-*.md`、`debrief.md`、`stories/README.md` が持つ。
- 将来 Story の README を置くときも、持つのは構成の事実だけとする。課題の間の契約は写さず、課題の README の節を参照する。

**(5) 検査**
- 新しい機械の test は足さない。契約そのものは既存の検査が守る: catalog の load、`edition check` の B13〜B16、V107〜V110。README の文は文面の査定で守る (追補 10 (3) のまま)。
- Signpost 20: PR4a と PR4b の後に、課題の README に他の課題の完全な id (`NN-slug`) か `stories/<id>` の文字列が戻った事例が 1 件でも見つかる。そのときは、V14 の逐語の部分を README に限った test として足す。この部分は判断が要らない。
- Signpost 21: 1 つの根を `timeline` で宣言する課題が 2 つ以上になる。そのときは、根の README の逆引きの grep を、catalog から相手の一覧を出す道具に置き換えるかを再判断する。

### 追補 15 (2026-12-09。architect の文案、承認 = CTO 代行 (CoS、記録は private)): bridge の n-gram 検査の範囲 (V20 を改める)、Story の本文の文の検査 (V21)、unranked の bridge と B5 の扱い

本文と追補 1〜14 は書き換えない。以下は追補 13 (5) の V20 (813 行) を置き換え、追補 13 (1) の「機械の検査は無い」(786 行) を逐語の部分について改める決定で、食い違えば以下が優先する。V20 の実装 (`cff571bc`) の review-5x の R1・R4 の MED と R2 の LOW への答え。

**(1) bridge が見える範囲 (code の事実)**
- journey の応答は、ranked の全行に `bridge` を status (solved / current / locked) に依らず載せる (`internal/scoreboard/api/api.go` 2447〜2461 行)。scope の参加者は、ranked の全 bridge を最初から受け取る。
- portal はそれを 3 か所に出す: 次の課題の detail の「前回からの引き」(`api.go` 2483〜2487 行、`pane-story.tmpl` 810 行)、「続きから」の欄 (`pane-story.tmpl` 402 行)、解いた時の banner (同 1462 行)。
- したがって bridge の露出の単位は「直後の課題」ではなく「scope の ranked の全課題」で、順序に依らない。card (D4 の境界 2) と同じ型の、無料で見えて Free に入らない文である。

**(2) V20 の定義 (追補 13 (5) の V20 を置き換える)**
- Target: scope の ranked の各課題の `bridge` (overlay を当てた後の値。`catalog.LoadHintInputs` が返す journeys。空の bridge は Target にしない)。
- 照らすヒント: 席の全課題 (ranked と unranked) の hints。ヒントの課題ごとに、Hints = その課題の hints、Free = その課題の `challengeFree` (briefing・step の label と detail・設問の文・rule.yaml の表示の部分)、Targets = ranked の全 bridge で `hintleak.Check` を回す。`CardHintLeaks` と同じ形で、Target の集合だけが違う。
- Free に数えないもの: bridge 自身、ヒントの課題以外の課題の無料の文 (bridge の持ち主の課題の文を含む)、card。
  - 理由: scope 全体の Free を引く形 (fixture の規則の形) では、ヒントの文を別の課題の briefing か step に書けば bridge が通る。別の課題の無料の文にヒントの語があること自体が、どの検査も Target にしない漏えいであり (Free は Target にならない)、それに 2 つ目の漏えいを洗わせない。「ヒントの課題が無料で見せていない語」の定義を card と bridge で 1 つにする。
- 直後の課題とだけ照らす案は採らない。露出は順序に依らず ((1))、順序から「次」を求める 2 つ目の定義を検査の側に作ることになる。
- 結果は act の順序に依らない (並べ替えで赤・緑が変わらない)。
- unranked の課題のヒントも照らす理由: card と同じ持ち主の集合にして、無料で見えて Free に入らない文の検査の定義を 1 つにする。
- 例外・除外の list を持たない。違反は bridge の文を直して解く。

**(3) unranked の lane の bridge は Target にしない**
- lane の行の bridge は、lane が開いた後にだけ返る (閉じている間は card だけ。`unranked.go` 118〜123 行・147 行・160 行)。開く時点で ranked の状態はもう動かない (D4、203〜204 行)。lane のヒントの減点は 0 (D4、213 行)。開いた後の bridge が運ぶ語から得られるものが無い。
- lane の bridge は課題の `journey.yaml` の値で、overlay は ranked の課題だけを名指す (`unranked.go` 99〜100 行)。PR2b の V18 の後は、lane の bridge は構造上空になる。

**(4) 入れ場所: `make test` だけ。`edition check` の B5 は変えない**
- B5 の Target は、event の時に作る席の束の file である (`internal/edition/checkevent.go` 416〜420 行)。bridge と Story の文は pin した app の SHA で決まり (narrative は image の中。追補 13 (4))、event の時の入力では変わらない。その SHA の木の全 scope を `make test` (required check `test`) が見る (`internal/hintleak/content_test.go` 246〜261 行)。
- B5 に足すと B5 の Targets と無料の範囲 (ADR-0056 の領分) が変わり、同じ入力を 2 か所で検査するだけになる。ADR-0056 は改めない。

**(5) Story の本文の文 (V21、新設)**
- `GET /api/story` の body は起動時に 1 回作られ、Story の `title`・`summary`、各 act の `title`・`intro`・`bridge`、`epilogue` の `title`・`text` を、進み具合に依らず返す (`internal/scoreboard/api/story.go` 163〜172 行・250〜254 行)。追補 13 (1) は Story の声を act の `intro`・`bridge` にも置くとした。これらは bridge と同じ型の文だが、今はどの検査も見ていない。
- V21 の定義: 上の値を Target にし、(2) と同じ形 (ヒントの課題ごとに、その課題の `challengeFree` を引く) で照らす。読むのは scoreboard の起動と同じ story の読み手。照らす field は 1 つの表に列挙する。`oapi.Story` の string の field のうち、表で「検査する」にも「文でない」にも分類されていないものがあれば、test が赤になる。
- 置く段: V20 の後、PR2 の前 (PR2 は 06 の枠付けを act `reenact` の intro に移す。追補 13 (6))。別の PR。

**(6) 言い換えの残り (機械の外)**
- n-gram は逐語の一致しか捕まえない (ADR-0026 の残余)。bridge と Story の本文の言い換えによる漏えいは、文面の査定が持つ (追補 13 (1) の「手口と採点の条件を書かない」)。査定は security-engineer の R1 が行う (ADR-0026 V8 と同じ理由)。
- 今の規則では、`stories/*/narrative.yaml` と `stories/*/story.yaml` は R1 が必須の path (I16 の機構 (4)、review-5x の Tier の下限) に無い。I16 の機構 (4) にこの 2 つを足すのは、review-5x の Tier の下限 (T2) に 2 つの規則 (1 規則 1 path) を足す workspace の PR と同時か、その後にする。下限が無いうちに I16 に書くと紙の規則になる。

**(7) I16 の文 (Hard Invariant の追記。V20 の PR で同時に)**
- I16 の card の文の次に足す: 「ranked の課題の `bridge` (Story の overlay を当てた後の値) は無料表示に数えず、席の各課題のヒントについて、そのヒントの課題が card を除いて無料で見せる文 (briefing・steps・設問・rule.yaml の表示の部分) に無い n-gram を含まない (`scope.BridgeHintLeaks`。同じ V5 の test が全 scope に当てる。ADR-0057 追補 15)」。

**(8) 検査**
- **V20 (改)**: (2) の定義。合成の scope の test で、少なくとも次を固定する。
  - 別の課題のヒントの語を持つ bridge は赤。
  - ヒントの課題が自分の briefing で見せる語なら緑。
  - bridge の持ち主の課題だけが見せる語なら赤。
  - 第 3 の課題の step だけが見せる語なら赤。
  - unranked の課題のヒントの語を持つ ranked の bridge は赤。
  - unranked の bridge は Target にならない。
  - ヒントを持たない課題の bridge も照らす。
  - ids を並べ替えても結果が同じ。
  - card は Free にしない。
  - 実の木の写しの test: ある Story の overlay の bridge に、順序で直後の課題のヒントの語を入れた case と、直後でない課題のヒントの語を入れた case で、その bridge を見せる scope だけが赤になる。
- **V21**: (5) の定義。act の intro・bridge と epilogue に入れたヒントの語で赤、ヒントの課題が無料で見せる語なら緑、表に無い string の field で赤。

**Signposts に足す行**
22. 実の bridge か Story の本文が、ヒントの課題でない課題 (bridge の持ち主を含む) が無料で見せる語のために V20・V21 で赤になり、書き直すと物語が損なわれるという content か CPO の報告が 2 件以上出る → bridge の持ち主の課題の無料の文を Free に数える形を再訪する。scope 全体の Free には戻さない。
23. bridge か Story の文を pin した image の外から読む経路ができる (platform が narrative か story を渡す、`edition check` の `--story` が image の外の file を指す) → V20・V21 を B5 に足す (ADR-0056 の追補)。
24. narrative の entry が unranked の課題を名指せるようになる、または unranked のヒントに減点か順位が付く → unranked の lane の bridge を Target にする。
25. 課題の無料の文 (briefing・step・設問) に、別の課題のヒントにしかない語がある事例が review で 1 件でも見つかる → 各課題の `challengeFree` を Target にし、ほかの課題のヒント − その課題の `challengeFree` と照らす検査を足す (fixture の規則の Free が scope 全体である穴を塞ぐ)。

**Advice**
- architect (2026-12-09): 本追補の文案。案 (c) で、ヒントの課題ごとに Free を引く形。(a) 今のまま・(b) 直後の課題だけ・scope 全体の Free を引く形は採らなかった (理由は (2))。
- review-5x の R1・R4 (MED) と R2 (LOW) の指摘 (2026-12-09)。

### 追補 16 (2026-12-09。architect の文案、承認 = CTO 代行 (CoS、記録は private)): Story の本文の n-gram 検査 (V21)、journey の title・tagline (V20 を広げる)、追補 15 (6) の訂正

本文と追補 1〜15 は書き換えない。以下は追補 15 (5) の V21 の定義を具体にし、追補 15 (2) の V20 の Target を広げ、追補 15 (6) と同 §合意の (vi) の前提を訂正する決定で、食い違えば以下が優先する。V20 の review の R1 が残した穴 (journey の title・tagline は無料で見えるのに Free にも Target にも無い) への答え。

**(1) 見える範囲 (code の事実)**
- `GET /api/story` の body は起動時に 1 回作られ、誰にも同じものを返す (`internal/scoreboard/api/story.go` 6〜10 行・241〜256 行・306〜317 行)。Story の文の出所は `catalog.LoadScored` が読む `StoryDef` で (`internal/catalog/flags.go` 100〜108 行、`cmd/scoreboard/story.go` 29 行)、`STORY_FILE` の Story の `story.yaml` の値である。`from:` で引いた act も、title・intro・bridge は引いた側の文 (追補 13 (3)、799 行)。
- API の水準で進み具合によって出し分ける field は無い。epilogue は portal が ranked を終えた後に出すが、API は最初から返す (UI の出し分けは境界ではない)。
- journey の行は ranked の全行に `title`・`tagline`・`bridge` を status に依らず載せる (`api.go` 2447〜2461 行)。unranked の行は lane が開くまで card だけ (`unranked.go` 118〜123 行)。

**(2) V21 の定義と、`oapi.Story` の string の field の閉じた表**
- Target: 下の表の「Target」の行の値 (空の値は Target にしない)。
- 照らすヒントと Free: V20 と同じ (追補 15 (2))。席の全課題 (ranked と unranked) のヒントについて、ヒントの課題ごとに Hints = その課題の hints、Free = その課題の `challengeFree` だけ。
- 表の分類は 3 つ。Target / card (`CardHintLeaks` が持つ。V21 では二重にしない) / 対象外 (理由つき)。表の正は test の表で、下はその初版。表に無い string の field (leaf) と、field に当たらない表の行は test が赤にする。

| field (JSON の path) | 分類 | 理由 |
|---|---|---|
| `title` / `summary` | Target | 作者の文、起動時から見える |
| `acts[].title` / `acts[].intro` / `acts[].bridge` | Target | 同上 (journey の行の `chapter.title` は `acts[].title` と同じ値) |
| `epilogue.title` / `epilogue.text` | Target | API は進み具合に依らず返す |
| `cards[].card.title` / `cards[].card.summary` / `cards[].card.attack.{primary,also[]}.techniqueId` / `.tacticName` | card | 木の全 card は `CardHintLeaks` の Target (同時に `Assemble` の Free)。`tacticName` は card の `attack.*.tactic` と同じ値 |
| `id` / `acts[].id` / `acts[].challenges[]` / `unranked[]` / `cards[].id` / `matrix.columns[].challenges[]` | 対象外 | 識別子。文法が閉じている (`ValidStoryName`、ADR-0041) |
| `landing` / `acts[].kind` / `cards[].type` / `cards[].lane` / `matrix.columns[].state` | 対象外 | enum |
| `matrix.columns[].reasonKey` | 対象外 | key (`^[a-z][a-z0-9-]*$`、`internal/attack/attack.go` 30 行)。文は portal の template が持つ |
| `matrix.version` / `matrix.columns[].tacticId` / `.name` / `cards[].card.attack.*.tacticId` / `.techniqueName` | 対象外 | pin した ATT&CK の表の値。作者の文ではない。どの technique かは card の `techniqueId` (card の行) が決める |

- 結果は act の順序と ids の順序に依らない。例外・除外の list を持たない。違反は Story の文を直して解く。

**(3) journey の title・tagline (V20 を広げる)**
- V20 の Target を、ranked の各行の `title`・`tagline`・`bridge` にする。照らすヒントと Free は (2) と同じ。関数名は見える面に合わせて `scope.JourneyRowHintLeaks` に改める (旧 `BridgeHintLeaks`)。
- Free には入れない。Free は fixtures の n-gram を洗う集合で (`hintleak.go` 116〜132 行)、title にヒントの語を書けば同じ語を持つ fixture が通るから。D5-1 の厳しい側 (`scope.go` 11〜12 行) を保つ。
- 外す案は採らない。title・tagline は bridge と同じ露出 (全行・status に依らない) で、外すと V20 の review の R1 の穴が残る。
- unranked の行の title・tagline は Target にしない (追補 15 (3) と同じ理由。lane が開くまで返らない)。
- 短い文と n-gram: 空白を除いて 10 rune 未満の値は n-gram を持たず、構造上赤にならない (`hintleak.go` 167〜182 行)。長い値が赤になるのは逐語の 10 rune の一致だけで、その課題の `challengeFree` (briefing など) に同じ語があれば緑。

**(4) scope**
- Story ごと: Target = その Story の本文、ヒント = その Story の席 (ranked ∪ unranked) の全課題。V20 の scope と同じにする。
- Story に入っていない課題のヒントは照らさない。その deployment では買えない (scope の外の cid は 404。`unranked.go` 5〜9 行)。`CardHintLeaks` も席のヒントだけと照らしている (`content_test.go` 207 行)。
- `narrative: inherit` の Story: V21 は引いた側の `story.yaml` を読む。先の Story の act の文は、その Story の scope で検査される。引き継いだ overlay の bridge は V20 の受け持ち。
- Story の無い scope ("full"): `/api/story` の Story の field は空なので、V21 の Target は 0。

**(5) Free の定義と、Story の文を Free にしない理由**
- Free は V20 と同じで、ヒントの課題の `challengeFree` だけ。
- Story の文を Free にしない。
  - Free にすると、その文の n-gram は V21 自身で検査されなくなる。
  - scope の Free に入れると、act の intro にヒントの語を書けば fixture が通る。
  - V21 が緑なら、Story の文のヒントの n-gram はヒントの課題の Free に既にあるので、Free に足しても得るものが無い。

**(6) 入れ場所**
- `make test` だけ。`edition check` の B5 は変えない (理由は追補 15 (4) と同じ。Signpost 23 も同じ)。

**(7) 追補 15 (6) の訂正と I16 の機構 (4)**
- `stories/` (.md を除く) は、review-5x の下限の T2 (R1 を含む) に既に入っている (workspace の `.claude/workflows/review-5x.js` 272 行、2026-12-05)。同じ path に同じ Tier の規則を重ねない規約 (同 145 行・164 行) があるので、追補 15 の合意の (vi) の workspace の PR は出さない。
- I16 の機構 (4) に `stories/*/story.yaml`・`stories/*/narrative.yaml` を V21 の PR で足す。272 行の `why` に「I16 (4)、bridge と Story の本文」を足す修正は任意 (workspace、review の仕組み = Class-2)。
- journey の title・tagline の変更は、`journey.yaml` の下限 (同 153 行) で既に R1 を通る。

**(8) I16 の文 (Hard Invariant の変更)**
- V21 の PR で、I16 の bridge の文の次に足す: 「Story の本文 (`GET /api/story` が進み具合に依らず返す、`story.yaml` の `title`・`summary`、各 act の `title`・`intro`・`bridge`、`epilogue` の `title`・`text`。`STORY_FILE` の Story の値で、`from:` で引いた act でも引いた側の文) も無料表示に数えず、同じ規則に従う (`scope.StoryTextHintLeaks`。同じ V5 の test が全 Story の scope に当てる。`oapi.Story` の string の field は 1 つの閉じた表で Target・card・対象外に分かれ、表に無い field は test が赤。ADR-0057 追補 16)。」
- 同じ PR で I16 の機構 (4) の列挙に「`stories/*/story.yaml`・`stories/*/narrative.yaml`」を足す。
- V20 を広げる PR で、bridge の文の「ranked の課題の `bridge` (Story の overlay を当てた後の値)」を「ranked の課題の `title`・`tagline`・`bridge` (journey の行が status に依らず返す文。`bridge` は Story の overlay を当てた後の値)」に改め、`scope.BridgeHintLeaks` を `scope.JourneyRowHintLeaks` に改める。冒頭の「無料表示 = … ranked の journey」の後に「(briefing・steps・設問。title・tagline・bridge は含まない)」を足す。

**(9) 検査**
- **V21**: 合成の scope の test で、少なくとも次を固定する。
  - 赤になる case:
    - Story の title・summary、act の title・intro・bridge、epilogue の title・text のそれぞれにヒントの語を入れると赤 (field ごとに 1 case)。
    - `from:` で引いた act と、prologue の act の intro も赤。
    - unranked の課題のヒントの語でも赤。
    - 別の課題の briefing だけが見せる語なら赤。card だけが見せる語なら赤。別の Story の field にも同じ語があっても赤 (Story の文は Free でない)。
  - 緑になる case と、その他の固定:
    - ヒントの課題自身の briefing・step・設問・rule.yaml が見せる語なら緑。
    - 席の外の課題のヒントの語なら緑。
    - ids を並べ替えても結果が同じ。
    - Story が無ければ (nil, 0, nil)。
    - 不可視文字は error。
    - V21 の Target の Source に、journey の行と card のものが無い (二重にしない)。
  - 実の木: 全 Story の scope で違反 0、各 Story の scope で検査した文の数 ≥ 2 (title と summary は必須。`storydef.go` 293〜296 行)。
  - 閉じた表: `oapi.Story` の string の leaf の集合と表の行の集合が一致する。全 field に印を入れた合成の Story で `NewStoryView` の body を作り、Target の path の印の集合 = `scope.StoryTextItems` の文の集合 (全単射)。
- **V20 (改 2)**:
  - title と tagline にヒントの語で赤。
  - ヒントの課題が自身の briefing で見せる語なら緑。
  - unranked の行の title・tagline は Target にならない (checked の数で確かめる)。
  - 既存の bridge の case は全部そのまま。
  - journey の行 (`missionView`・`closedRow`) の string の field の閉じた表: title・tagline・bridge = V20、card の field = card、`chapter.title` = V21 (act の title)、`docsUrl` = 対象外 (URL。docs-site はヒントを描かない。`docs-site/gen-pages.py` 13〜16 行)、id・act = 識別子、type・status・lane = enum。

**(10) 段の順**
- V21 の本体 (PR-A1) は PR2 の前に入れる (追補 15 (5))。
- 閉じた表 (PR-A2) と V20 (改 2) (PR-B) は、PR2b の前、かつ `appImageTag` を上げる前に入れる。

**Signposts に足す行**
26. 1 つの scoreboard が 2 つ以上の Story の本文を返すようになる (`GET /api/story` が Story を選ぶ parameter を持つ、または STORY_FILE が複数) → V21 の scope を「返す全 Story の本文 × それらの Story の席の全課題のヒント」に広げる。
27. ATT&CK の表の名前 (`techniqueName`・`tacticName`・列の `name`) と同じ 10 rune が、ヒントにある事例が review で 1 件でも見つかる。または表の版の更新で、名前が card の値と別の綴りになる → 表の名前の行を、ヒントの課題の Free に数えるか Target にするかを再判断する (security-engineer)。
28. 識別子の文法 (Story・act の名前、challenge id、reasonKey) が空白か ASCII 以外を許すように変わる。または識別子にヒントの語を入れた事例が review で 1 件でも見つかる → 識別子の行を Target に移す。
29. `GET /api/story` か journey の行が、Story の本文の一部 (epilogue・act の intro) を席の進み具合で伏せるようになる → その field を対象外に移してよいかを再判断する。移してよいのは、出る時点で ranked の状態がもう動かないことを code で示せる場合だけ (追補 15 (3) と同じ論法)。

**Advice**
- architect (2026-12-09): 本追補の文案。title・tagline は Target (Free に入れる案・外す案は採らない。理由は (3))。関数は見える面ごとに 1 つ。追補 15 (6) の前提を訂正した。
- V20 の review の R1 の指摘 (title・tagline の穴、2026-12-09)。

### 追補 17 (2026-12-09。architect の文案、承認 = CTO 代行 (CoS、記録は private)): 閉じた表の test 2 本の R1、journey の `detail` と Story の `outcomes` の Signpost、追補 16 の実装の状態

本文と追補 1〜16 は書き換えない。以下は 3 つから成り、食い違えば以下が優先する。(a) I16 の機構 (4) に足した決定 (2026-12-09、CTO 代行) の記録。(b) その決定と追補 15 (6) の「下限が無いうちに I16 に書かない」の食い違いを、期限つきの例外とする記録。(c) V21・V20 (改 2) の review の指摘を受けた Signpost。

**(1) 閉じた表の test 2 本を R1 必須にする (決定の記録)**
- 対象は次の 2 本。この 2 本を変える PR には、I16 の機構 (4) の security-engineer review (R1) が要る。
  - `internal/scoreboard/api/storytext_table_test.go` (`oapi.Story` の表。追補 16 (2))
  - `internal/scoreboard/api/journeyrow_table_test.go` (journey の行の表。追補 16 (9))
- 理由: 表の正は test の表である (追補 16 (2))。行を Target から対象外か card に移すと、V20・V21 の Target が黙って減る。つまり、検査を弱める変更が test だけの PR で入る。`internal/hintleak/**` の test を消す PR を R1 にした理由 (ADR-0043) と同じ。
- 2 本は 1 組で扱う。journey の行の表は、card の行を `oapi.Story` の表から写している (`journeyrow_table_test.go` 63〜67 行)。片方だけ review すると、card の分類の変更を見落とす。
- 書いた場所: conventions の I16 の機構 (4) と、dev-flow.md の security-engineer レビューの行。#755 (`6ac6640`) で入った。両方の出所の表記は本追補に改める。

**(2) review-5x の下限が入るまでの扱い (追補 15 (6) の原則への期限つきの例外)**
- 今の下限は、2 本を `^internal\/` の T1 としか見ない (workspace の `.claude/workflows/review-5x.js` 69 行)。T2 の規則 (同 139〜210 行) に、2 本の path は無い。
- それでも I16 に残す。2 本は追補 16 で新しく出来た file で、I16 に書かなければ R1 の要求がどこにも残らない。
- 下限が入るまで、CoS は 2 本を触る PR に手で T2 を当て、その事実を private の査定に記録する。
- 閉じる条件: workspace の PR が、2 本の path に T2 の規則を 1 規則 1 path で足す (同 145 行・164 行の規約)。規則の追加は workspace の PR と CEO の手。Signpost 33。

**(3) journey の応答の `detail` (code の事実と、表に入れる条件)**
- `detail` は `missionDetail` が組む `map[string]any` である (`internal/scoreboard/api/api.go` 2626 行・2779〜2826 行)。生成型 `oapi.MissionDetail` (`internal/scoreboard/oapi/types.gen.go` 926 行) では組み立てない。
- 閉じた表の walker は、map に当たると読まずに error を返す (`storytext_table_test.go` 46 行・99〜100 行)。journey の行の表が walk するのは `missionView`・`closedRow` の型だけである (`journeyrow_table_test.go` 73 行)。したがって、今の 2 つの表は `detail` を見ない。
- hintleak の検査は応答を読まず、catalog の値を読む。`detail` の string の出所ごとの、今の扱いは次のとおり。
  - Free (`challengeFree`。`internal/hintleak/scope/scope.go` 226〜238 行、`ruleItems` 57〜82 行): `briefing`・`steps[].label`・`steps[].detail`・`questions[].prompt`・`falcoRule` の表示の部分。
  - V20 の Target:
    - `title`・`tagline`: journey の行と同じ値。
    - `leadIn`: ranked の 1 つ前の課題の `bridge` (`api.go` 2483〜2486 行)。
    - lane の `leadIn` (`unranked.go` 160 行) は、追補 15 (3) と同じ理由で Target にしない。
  - ヒントそのもの (買った後だけ返る): `hints.opened[].text`。
  - 対象外 (journey の行と同じ値。(6) を見よ): `docsUrl`。
  - どの検査も見ない:
    - `expectedRules`・`detectedRules`・`dirtyRules`: `falco-rule.yaml` の rule の名前 (`internal/catalog/catalog.go` 113 行)。trigger では status に依らず返る。
    - `hints.opened[].kind`・`ruleRefs[]`・`cheatsheetRef`: 買った後だけ返る (field は `internal/catalog/journey.go` 55〜59 行、開けたヒントだけを載せるのは `internal/scoreboard/api/api.go` 2664〜2670 行)。
  - 識別子と enum: `id`・`status`・`type`・`questions[].id`・`questions[].format`。
- 表に入れる条件 (Signpost 30): `detail` に、作者が書く string で、Free・V20 の Target・ヒントの本文・識別子・enum のどれでもないものが、status に依らず載るようになった時点。そのときは `detail` を型で組み立て直し、3 つ目の閉じた表に入れる。

**(4) Story の `outcomes`**
- `outcomes` を読むのは `StoryDef` だけである (`internal/catalog/storydef.go` 94 行)。検査は件数 (3〜5) と、空でないことだけ (同 297〜304 行)。
- origin/main の `*.go` で `Outcomes` を読むのは `storydef.go` だけで、`oapi.Story` に field は無い。`cmd/gen-stories` (`story.gen.yaml`) と `docs-site/gen-pages.py` も読まない。
- したがって、参加者に見える経路は無い。公開リポの file としては見えるが、それは ADR-0026 の残余 1 である。
- 表示の経路を持った時点で、V21 の Target に入れる (Signpost 31)。

**(5) 追補 16 の実装の状態 (2026-12-09、app の main `146e0cb`)**
- 追補 16 の本文の実装前の言い方 (962 行・986 行・990〜992 行・1018〜1019 行) は、次の PR で実装済みである。本文は書き換えない (本 ADR の作法)。
  - PR-A1 = #753 (`ed67eb8`): V21 (`scope.StoryTextHintLeaks`)、I16 の Story の本文の文、機構 (4) の `stories/*/story.yaml`・`stories/*/narrative.yaml`。
  - PR-A2 = #754 (`9d67734`): `oapi.Story` の閉じた表と、V21 の Target との全単射。
  - PR-B = #755 (`6ac6640`) と #756 (`146e0cb`): V20 (改 2) (`scope.JourneyRowHintLeaks` と I16 の文の改め) と、journey の行の閉じた表。
- (10) の順は守られた。PR2・PR2b は `146e0cb` の時点で main に無い。`appImageTag` についての条件は platform の側で確かめる (本追補は確かめていない)。

**(6) 追跡に残す未決 (決定ではない)**
- `docsUrl` の扱い:
  - journey の行の表では対象外 (URL) に分類している (`journeyrow_table_test.go` 56 行)。
  - しかし値は `journey.yaml` の作者が自由に書く文字列で、catalog は文法を検査しない (`internal/catalog/journey.go` 124 行)。`http://`・`https://` で始まる値は、そのまま返る (`api.go` 2539〜2549 行)。
  - 文法を閉じるか、Target にするかは未決。決まるまでは、`journey.yaml` の下限 (R1) が変更を見る。
- review-5x の下限: (2) のとおり。

**(7) 検査**
- 新しい機械の test は足さない。
- (1) を機械で確かめる手段は、(2) の下限の規則が入るまで無い (CoS の手で当てる)。入った後は、review-5x の Tier の判定が 2 本の path で T2 を返すことを、workspace の check の case で確かめる。

**Signposts に足す行**
30. `detail` に、(3) の分類のどれにも入らない作者の string が status に依らず載る (新しい key か、既存の key の出所の変更)。または、rule の名前にヒントと同じ 10 rune がある事例が review で 1 件でも見つかる → `detail` を型で組み立て、閉じた表に入れる。rule の名前を Target にするか Free に数えるかは、security-engineer が再判断する。
31. `outcomes` が API・portal・docs-site・生成物のどれかで参加者に見えるようになる → 同じ PR で、`outcomes[]` を V21 の Target と、その面の閉じた表に入れる。
32. `docsUrl` に、docs-site の外の host か、path でない文が入った事例が 1 件でも見つかる → (6) の未決を決める (文法を閉じる案を先に見る)。
33. 2 本の閉じた表の test を R1 なしで変えた PR が 1 件でも merge される。または、(2) の T2 の規則が 2026-12-23 までに workspace の main に入らない (起票だけでは閉じない) → それまで 2 本を触る PR を止め、下限の規則を CEO に求める。

**Advice**
- architect (2026-12-09): 本追補の文案。(1) に合意する。(2) は、追補 15 (6) の原則との食い違いを、期限と Signpost で閉じる形にした。表の data を `internal/hintleak/**` に移して下限を不要にする案は採らない。hintleak が API の JSON の path を知ることになり、api の側の test の関数を消す変更も残るので、下限の規則は結局要る。
- V21・V20 (改 2) の review の指摘 (2026-12-09)。

### 追補 18 (2026-12-09。architect の文案、承認 = CTO 代行 (CoS、記録は private)): A7 PR1 (#758) が残した 2 点と PR の順の改め、ヒントの本文の中の他の課題への言及、PR1 が前倒しした `bridge` の削除

本文と追補 1〜17 は書き換えない。以下は追補 13 (6) の PR1・PR2・PR2b (820〜822 行) の範囲と順を改める決定で、食い違えば以下が優先する。以下の `internal/hintleak` の行番号は、書き直しの前 (`a37267a`) のもの。書き直しの後は、case を `t.Run` の名前 (「narrative override REPLACES the briefing」「bridge-only entry」) で指す。

**(1) PR1 (#758、`a37267a`) が追補 13 (6) の範囲から残した 2 点**
- `stories/nimbusbreach-full/narrative.yaml` の `01-initial-recon` の `briefing` (33 行) と、`stories/tutorial-intro/narrative.yaml` の file そのもの (entry は消した。header 10〜13 行に理由を書いた)。
- 理由: `internal/hintleak/hintleak_test.go` の replica (416 行、bridge-only) は 2 点の両方に依存する。file を消すと `appendFile` (`content_test.go` 317〜323 行) が Fatal になる。01 の briefing を置き換える overlay は nimbusbreach-full (と、それを `narrative: inherit` で引く with-tutorial) だけなので、消すと RED の側が 0 件になり、自明かどうかの検出 (343〜344 行) が Fatal になる。`internal/hintleak/**` の test は R1 必須 (ADR-0043) なので、文面の PR では触らない。
- 同じ型の依存がもう 1 件ある。replica (402 行、overlay が briefing を置き換える) の RED の側は、`02-credential-files` の briefing を置き換える `stories/nimbus-desk-incident/narrative.yaml` 33 行だけである。PR2 がこれを消すと 0 件になる。

**(2) 順の改め (追補 13 (6) の 820〜822 行を改める)**
- 新しい順: PR1b (402・416 行の replica の書き直し + (1) の 2 点の削除。R1) → PR2 → PR2b。
- replica の形: 実の Story の overlay が briefing を持つことにも、特定の file が在ることにも依存しない。test は replica の木の copy に合成の entry を書き込み (file が無ければ作る)、RED と GREEN の両方の側をそこから作る。343〜344 行の検出は残す。
- PR2b で schema から `briefing` が消えると、402・416 行の case が区別するもの (briefing の置き換え) が無くなる。PR2b で、briefing を置き換える case (REPLACES) は V19 の負の case (`briefing` を持つ entry を decode が拒否する) に置き換える。bridge-only の case は、bridge だけの entry と narrated の検査を残し、RED の側を別の出所から取って、RED の下限を保つ形に作り直す (test の comment の印と同じ)。R1 が要る。
- 順を機械で担保する: PR1b より先に PR2 が入ると、343〜344 行の検出で `make test` が赤になる (fail-closed)。PR1b の検査 = 2 点を消した木で `make test` が rc 0。

**(3) ヒントの本文の中の他の課題への言及 3 か所**
- 課題 02・04・05 の `journey.yaml` の `hints[]` の 3 か所。A7 の棚卸しは PR1 に割り付けたが、#758 は `hints[]` を変えていない (#758 の commit の本文)。
- 別の PR で直す (ヒントの本文の変更 = R1 の文面の査定。ADR-0026 V8)。PR1b・PR2 とは触る file が重ならないので、順は問わない。
- A7 の完了の条件に含める。PR2b の merge だけでは A7 を完了と記さない。

**(4) PR1 が前倒しで入れたもの**
- 課題 01〜05 の `journey.yaml` から `bridge` の key を消した (`a37267a` で `^bridge:` を持つ file は 06〜10 の 5 本)。V18 の検査そのものは PR2b のまま (追補 13 (5)、811 行)。

**(5) 追跡に残す点 (決定ではない)**
- nimbusbreach-full の `02-credential-files` の overlay の bridge (42 行) が、追補 13 (1) の型 (前回からの引きだけ) に沿うか。PR1 は 01・03・04・05 の bridge を書き直したが、02 は書き直していない。PR2 で見直す。
- `welcome.txt` の 2 行目の会社名を A7 のどの PR が扱うかは未決。この語は、追補 11 (1) の名前の規則 (699 行) と `internal/catalog/card_welcome_test.go` 36 行が見出しの形として固定している。消す PR は、追補 11 (1) を改める追補と、その test の変更を伴う。
- bridge-only の case は、書き込み先に「`01-initial-recon` の entry を持たない Story」を実の木から選ぶ (今は tutorial-intro だけ)。全部の Story が 01 の entry を持つようになる文面の PR (例: tutorial-intro に 01 の bridge を書く) は、この test の選び方の変更 (R1) を先に伴う。

**Signposts に足す行**
34. `internal/hintleak` の replica の case が、実の Story の overlay の内容か、特定の file の存在を前提にする形に戻った事例が、review で 1 件でも見つかる → replica の合成の木を作る helper を 1 つにまとめ、実の `stories/` を読む case を control (無変更の copy) に限る規則を I16 の機構に書く。
35. 文面の PR が、R1 の範囲の test の前提を守るために範囲の文を残す事例が再び出る → 棚卸しに「その文に依存する test」の列を足し、test の PR を文面の PR の前に置く。

**Advice**
- architect (2026-12-09): 本追補の文案。決定 (1)〜(4) に合意する。(1) の「replica 2 件」を内訳に直した (416 行は 2 点の両方に依存し、402 行は PR2 で落ちる)。(2) に、PR2b での 2 件の扱いと、順を機械で担保する仕組みを足した。

### 追補 19 (2026-12-09。architect の文案、承認 = CTO 代行 (CoS、記録は private)): A7 PR2b (#763・#764) が ADR と食い違った点、bridge を Story だけに置く読み手の規則 (V22)、unranked の lane の bridge (V23)、課題の名前の持ち主 (V24)、Scenario の文の会社名と `welcome.txt` の見出し

本文と追補 1〜18 は書き換えない。以下は 4 つを改める決定で、食い違えば以下が優先する。
- 追補 13 (2) の `HintInputs.Overridden` の文 (791 行)
- 追補 9 (1) の lane の `leadIn` (655 行)
- 追補 15 (3) の「構造上空」の根拠 (892 行)
- ADR-0056 (Proposed) D1 の V25 の範囲 (journey の top level を strict にするのは investigate だけ)

また (6) の決定の後に、追補 11 (1) の見出しの形 (699 行) を改める。行番号は app の main `1cf22e7` のもの。

**(1) PR2b で消えた `HintInputs.Overridden` (追補 13 (2) を読み替える)**
- 事実: PR2b は 2 本に分けて入った。
  - #763 (`6718aef`): V18 (`internal/catalog/narrative_test.go` の `TestJourneys_V18_NoBridgeInTheChallenges`) と、hintleak の bridge-only の replica の作り直し。
  - #764 (`1cf22e7`): schema から `briefing` を消し、V19 を入れた (`TestLoadNarrative_V19_StrictSchema` ほか)。あわせて `NarrativeOverride.Briefing`・`.BridgeOnly`、`ApplyNarrativeOverrides` の briefing の枝、`HintInputs.Overridden` を消した。
  - `HintInputs.BridgeOverridden` は、narrative が名指す全部の id (自分の entry と、引き継いだ entry) になった (`internal/catalog/hintinputs.go` 64〜67 行・151 行)。
- 食い違い: 追補 13 (2) は「`HintInputs.Overridden` は briefing の置き換えの意味を保ち、bridge だけの entry は `BridgeOverridden`」と書いた。
- 読み替え:
  - この文は、移行の間 (PR0b-1 から PR2b まで) についてだけ読む。
  - PR2b の後は、briefing を置き換える entry が無い (V19 が decode で拒否する)。置き換えを報告する field も要らない。
  - field を消したのは追補 13 (2) の最終の形からの帰結で、決定を変えたのではない。
- 名前: `BridgeOverridden` の名前は変えない。改名すると、挙動を変えないのに `internal/hintleak/**` (R1) と test を触ることになる。意味は field の comment (64〜66 行) に書いてある。
- 追補 18 (2) の「REPLACES の case を V19 の負の case に置き換える」は、#764 で満たされた (commit の本文)。
- 追補 18 (3) の、ヒントの本文の 3 か所は #760 (`e26fca2`) で直った。
- A7 を完了と記すのは、(6) の決定の後とする (案 B なら、PR-F2 の merge の後)。

**(2) unranked の lane の bridge (追補 9 (1) と追補 15 (3) を改める)**
- 事実:
  - lane の行の `bridge` と detail の `leadIn` は、lane の journeys の `Bridge` を読んでいる (`internal/scoreboard/api/unranked.go` 147 行・160 行)。
  - lane の journeys は Story を渡さずに読む (`cmd/scoreboard/unranked.go` 48 行)。そのため overlay は当たらず、値は課題の `journey.yaml` の bridge になる。
  - V18 の後、この repo の木ではこの値は常に空である。
- 追補 15 (3) との関係:
  - 15 (3) の結論 (lane の bridge を V20 の Target にしない) は変えない。
  - ただし「構造上空」の根拠は、この repo の木を見る V18 だけである。別の木 (fork) や、lane の読み込みに Story を渡す変更があると成り立たない。そうなると、lane の bridge は、どの n-gram 検査も見ない文として参加者に出る。
- 決定: lane の行の `bridge` と detail の `leadIn` は、journey を読まずに、常に空の文字列を返す。
  - key は残す (追補 8 (4) の「開いた後は ranked の行と同じ key」を保つ)。
  - spec の説明も「lane の行では常に空」に直す。
- 理由:
  - 15 (3) の前提を、2 つの別の規則 (V18 と、lane の読み込みに Story を渡さないこと) からの帰結ではなく、code の事実にする。
  - 空の値を読む経路を残すと、そこを埋める変更が 1 つ入っただけで、検査の外の文が参加者に出る。
- 採らない案:
  - (a) 空のままを仕様と書くだけ: 読む経路が残る (上の理由)。
  - (b) Story の overlay が lane の課題を名指せるようにする: C8 を seat に広げ、lane の行を V20 の Target に足すことになる。これは Signpost 24 の発火と同じである。今、lane に bridge を求める content・CPO の要求は無い。空を返す形から (b) へは、足すだけで移れる。
  - (c) API から field を消す: lane の行の形が ranked の行と変わり、spec の互換を壊す。
- 追補 9 (1) の「`leadIn` は lane の順で 1 つ前の課題の bridge (最初の課題は空)」は、「`leadIn` は空」と読む。

**(3) V18 を読み手の規則にする (journey.yaml の top level を全部の型で strict に読む)**
- 事実:
  - `Journey.Bridge` の yaml の tag は `bridge` のままである (`internal/catalog/journey.go` 126 行)。
  - trigger・evade の journey は lenient に decode される (`parseJourney` の `yaml.Unmarshal`、334〜347 行)。未知の key は黙って捨てられる。strict に読むのは investigate だけである (260〜263 行)。
  - V18 は repo の木を見る test で (`narrative_test.go` 494〜529 行)、読み手そのものは bridge を拒まない。
- fork で起きる失敗:
  - journey.yaml に bridge を書いた木では、overlay が名指さない課題は journey の bridge を出し、名指す課題は overlay の bridge を出す (`ApplyNarrativeOverrides` は名指した課題だけを書く。`narrative.go` 240 行)。bridge が 2 か所から来る。
  - lane では (2) の経路で出る。
- 決定:
  - `journey.yaml` の top level を、全部の型で strict に decode する (`checkJourneyStrict` を全部の型に当てる。hints[] の mapping の要素も同じ)。ADR-0056 D1 の V25 の「investigate だけ」を全部の型に広げる。検査を強める側の amend である。
  - `bridge` の key は schema に無い。値 (空・null を含む) を問わず error にし、file の path と理由 (「bridge は Story の `narrative.yaml` に書く。ADR-0057 追補 13 (1)・追補 19 (3)」) を名指す。V19 が narrative の `briefing` を名指して拒むのと同じ形にする。
  - `Journey.Bridge` は、Story の bridge を API に運ぶ field として残す。file からは読まない (yaml の key から外す)。値を入れるのは `ApplyNarrativeOverrides` だけである。
- 理由:
  - app は再利用する kit で、`challenges/` は fork が書く。repo の木を見る test は、fork の木を見ない。
  - 読み手で止めれば、scoreboard の起動・`edition check`・`make gen-stories`・hintleak が、同じ 1 か所 (`LoadJourneys`) で止まる。
  - 未知の key を黙って捨てる decode は、key の綴りの誤りで文を落とす (title 以外は空のまま通る)。bridge だけを名指す案より、全部の key を閉じる方が穴が少ない。
  - main の 16 本の top level の key は、`challengeId`・`title`・`tagline`・`briefing`・`steps`・`hints`・`docsUrl` と、investigate の `questions` だけである。bridge を持つ file は無い。
- 契約: challenges スキーマは公開 contract (CHANGELOG の冒頭) で、受けていた key を拒むのは破壊的変更である。CHANGELOG に MAJOR と書く。platform は journey.yaml を書かないので、両リポの同時 PR は要らない。
- 採らない案:
  - test のままにする: fork の木を守らない。
  - bridge だけを名指して拒み、ほかは lenient のまま: key の綴りの誤りが残る。
- V18 の test は残す。repo の木の floor の検査になり、読み手の規則が戻されたときの二重の検査にもなる。

**(4) narrative.yaml の header の「次が detect か evade かを言わない」**
- 事実:
  - `stories/nimbusbreach-full/narrative.yaml` 13〜17 行は追補 13 (1) を引き、「bridge は次の課題が detect か evade かを、言い換えても言わない」と書いている。
  - 追補 13 (1) にこの文は無い。13 (1) が書くのは「手口と採点の条件を書かない」だけである。`nimbus-desk-incident` の header にも、この文は無い。
- 型は、参加者に無料で見えている:
  - journey の行の `type` (`api.go` 2451 行)
  - `GET /api/story` の `cards[].type` (`story.go` 233 行)
  - detail の見出しの badge (`pane-story.tmpl` 738・805 行)
  - `welcome.txt` の 3 行目の `Type:`
- 決定: 規則にしない。機械の検査も足さない。header からこの句を消し、追補 13 (1) の文 (手口・狙い・CLEARED の条件を、言い換えても書かない) だけを引く。
- 理由:
  - bridge で型を伏せても、同じ画面と端末に型が出ているので、守るものが無い。
  - 守るもののない規則は、文面の査定の手間を増やすだけで、守る意味のある規則と見分けにくくなる。
  - `detect` は kit の別の型の名である (`internal/catalog/catalog.go` 68 行)。header はこの語を trigger の意味で使っている。
- 同じ PR で、2 つの header の「State of this file (A7 PR2) … leaves the schema in PR2b」を今の状態に直す (PR2b は main に在る)。

**(5) 課題の名前の持ち主を card にする (V24)**
- 事実:
  - 16 課題のうち 12 課題で、`card.yaml` の `title` と `journey.yaml` の `title` が違う (同じなのは 10・11・12・13)。
  - portal は同じ課題について、パンくず・前後の移動・解いた時の banner では card の `title` を先に使い (`pane-story.tmpl` 476・522・1459 行)、detail の見出しでは journey の `title` を出す (同 738・805 行)。1 つの画面に 2 つの名前が並ぶ。
  - `welcome.txt` の見出しは、card の `title` と一致する (追補 11 (1)、test)。
  - hintleak は、journey の `title` を V20 の Target に、card の `title` を `CardHintLeaks` の Target に、別々に数えている。
- 決定:
  - 課題の名前の持ち主は、card の `title` だけにする。`journey.yaml` から `title` を消す。
  - API の journey の行と detail の `title` の key は残し、値は card の `title` にする。値は API が既に持つ card (`unranked.go` 149 行の `rowOf(id).card` と同じ出所) から取る。spec の説明にもそう書く。経路の細かい点は engineer が決め、architect の助言を記録する。
  - 課題ごとの味付けの語が要るなら、`tagline` に置く。
- 理由:
  - 名前は D2 で card に置いた (名前・★・型を 1 か所に)。
  - 2 つ目の名前があると、面ごとの食い違い (Signpost 10 が一度発火した型) と、A7 の中立化の対象 (50・51 の journey の title に幕の名が入っていた。#762) が、それぞれ 1 つずつ増える。
  - 持ち主が 1 つなら、名前の検査は card の規則 (`CardHintLeaks`、全部の scope) だけで足りる。
- 契約: (3) と同じく challenges スキーマの破壊的変更で、MAJOR と書く。
- I16 の文の変更 (Hard Invariant):
  - 変更の中身: 「ranked の課題の `title`・`tagline`・`bridge`」を「ranked の課題の `tagline`・`bridge`」に改める。さらに「journey の行の `title` は card の `title` と同じ値で、card の field の規則が持つ」を足す。
  - architect の合意 = yes, if 次の 3 つ。
    - (i) journey の行と detail の `title` が、全部の行で card の `title` と等しいことを、test が固定する (V24)。
    - (ii) `journeyrow_table_test.go` の `title` の行を card に移す PR に R1 が付く (追補 17 (1))。
    - (iii) `scope.JourneyRowItems` から title を外す変更と、I16 の文の変更を、同じ PR に入れる。
  - CTO の承認 = CTO 代行。
- 参加者に見える変化: detail の見出しが、12 課題で card の名前に変わる。この変化を受け入れるかは、実装の最初の PR の前に CPO が決める。CPO が受け入れなければ (5) は実装に進まず、次の追補で 2 つの名前の役割を書き分ける。

**(6) Scenario の文の会社名と、`welcome.txt` の見出し**
- 事実:
  - 架空の会社名は次の所に在る:
    - 16 本の `welcome.txt` の 2 行目の先頭 (`CTF Company · `)
    - 50・51 の journey の briefing
    - 50・51 の証拠の file (`edition/*/preservation-note.txt`)
    - `nimbusbreach-full` の bridge
    - handbook と発表の資料
  - A7 の PR1 (#758) は、01〜04 の briefing から会社名を「Story の声」として消した (追補 13 (7))。
  - 見出しの形は、追補 11 (1) と `card_welcome_test.go` 36 行の定数が固定している。
- 決定 (i) (今、決める):
  - Scenario の文 (journey・README) に会社名を書いてよいのは、その課題の事実 (証拠・端末の中身) がその名を持つときだけとする。
  - 50・51 はこれに当たる (証拠の file がその名を書いている)。01〜13 の journey は、今これを満たしている。
  - Story の声としての会社名は、Story の文 (overlay の bridge・act の intro) に置く。
  - 機械の検査は無い (文面の査定で守る。理由は追補 10 (3) と同じ)。
- 決定 (ii) (CEO の判断を待つ): `welcome.txt` の見出しの先頭。
  - 案 A: 会社名を kit 全体の固定の舞台とし、見出しは今のまま。費用は 0。ただし別の会社を舞台にする Story を作ると、全部の端末の見出しと食い違う。
  - 案 B (推奨): 見出しの先頭を、物語の中の会社ではない kit の名 `Falco CTF · ` にする (値は CPO が変えてよい)。追補 11 (1) の形と test の定数を改める。
  - 推奨の理由: 今の test は、物語の中の会社名を、kit の書式として全部の課題に固定している。物語の語が kit の検査に入り込み、境界が曖昧になっている。課題が増えるほど、後から案 B に移る費用が増える。
- 案 B の実装の順 (1 PR 15 file の上限のため 2 本):
  - PR-F1 = test が古い先頭と新しい先頭の両方を受ける形にする + 00〜07 の見出し 8 本。
  - PR-F2 = 08〜51 の見出し 8 本 + test が新しい先頭だけを受ける形にする (V25)。
  - 箱の幅は、右の詰めの空白で保つ (検査はしない。追補 11 (1))。

**(7) 検査**
- 番号の読み: ADR-0056 も V22〜V25 を別の検査に使っている。本追補の V22〜V25 は、ADR の外 (test の名前・code の comment・CHANGELOG・PR の本文) では必ず `ADR-0057 V22` のように ADR の番号を付けて書く (test の名前は `A57V22` の形)。本追補の中で「ADR-0056 D1 の V25」と書いたものは ADR-0056 の検査である。
- **V22 ((3))**:
  - `LoadJourneys` は、`bridge` の key を持つ journey.yaml (空・null を含む) を、path と理由を名指して拒否する。
  - trigger・evade・detect・investigate のどの型でも、未知の top level の key と、hints[] の要素の未知の key を拒否する。
  - 実の木の 16 本が読める (floor 16)。V18 は残す。
- **V23 ((2))**:
  - lane の journeys に空でない `Bridge` を入れても (メモリの中の Journey)、開いた lane の行の `bridge` と detail の `leadIn` は空になる。
  - `unranked_detail_test.go` の今の期待 (`leadIn` = 前の課題の bridge、236 行) を、この期待に置き換える。
  - 閉じた lane の V-C9-4 は変えない。
- **V24 ((5))**:
  - ranked と lane の全部の行と detail で、`title` = card の `title`。
  - `journey.yaml` の `title` の key は、理由を名指して拒否する (最後の PR)。
  - `journeyrow_table_test.go` の `title` の行は card に分類する。
- **V25 ((6)。案 B のときだけ)**: `welcome.txt` の 2 行目の先頭が、kit の名の定数と完全に一致する。古い先頭の行は赤になる。
- (4) と (6) (i) は、規則にしないか文面の査定に置くので、機械の検査は無い。Hard Invariant には上げない。

**(8) 後続の PR (順)**
1. PR-J (R1): (2)(3)(4) をまとめて入れる。触る file:
   - `internal/catalog/journey.go`
   - `narrative_test.go` (V18 の隣に V22)、journey の strict の test、`hintinputs_test.go` (journey の file に `bridge:` を書いている 27 行)
   - `internal/catalog/investigate_test.go` (ADR-0056 の V25 の test のうち、trigger の journey の未知の key が通ると固定している assert を、拒否の case に反転する。消さない)
   - `internal/scoreboard/api/unranked.go`、`unranked_detail_test.go`
   - `docs/openapi-scoreboard.yaml` (説明だけ。`make gen`)
   - `stories/nimbusbreach-full/narrative.yaml` と `stories/nimbus-desk-incident/narrative.yaml` の header
   - `stories/README.md`、CHANGELOG
2. PR-E1 (R1。CPO の受け入れの後): 読み手が journey の `title` を任意にし、無いときは card の `title` を返す。code だけ。
3. PR-E2a・PR-E2b (R1): 00〜07 と 08〜51 の journey から `title` を消す。どちらも story-api の golden を同じ PR で直す。
4. PR-E3 (R1、I16): 次をまとめて入れる。
   - `title` の key を拒否し、`Journey.Title` を消して、値を常に card から取る。
   - `scope.JourneyRowItems` から title を外す。表の行と spec の説明を直す。
   - I16 の文を改め、V24 を足す。
5. PR-F1・PR-F2 (R1。案 B のときだけ): (6) のとおり。
- PR-E1 と PR-E3 は `journey.go` を触るので、PR-J の後に入れる。PR-F と、PR-J・PR-E は、触る file が重ならない。

**Signposts に足す行**
36. content か CPO が、unranked の lane の課題の間に bridge (前回からの引き) を求める → (2) の案 (b) に移る: overlay が lane の課題を名指せるようにし、C8 を seat に広げ、V20 の Target に lane の行を足す (Signpost 24 と同時に)。
37. 全部の型を strict にしたことで、fork か新しい課題が、表示に要る key を持てずに止まる事例が 1 件でも出る → その key を schema に足す追補を書く。lenient の decode には戻さない。
38. 課題の型を参加者に見せる前に伏せる画面か Story が出る (型が card・行・badge・welcome のどれかから消える) → (4) を見直し、bridge が型を言わない規則と、その検査を足す。
39. (6) で案 A を選んだ後に、別の会社を舞台にする Story が計画される。または案 B の後に、証拠を共有しない 2 つ以上の課題の事実が、同じ会社名に依存する → 会社名を kit の 1 か所の定数として持つかを、もう一度判断する。

**Advice**
- architect (2026-12-09): 本追補の文案。(2) は空を返す形、(3) は全部の型を strict にする形、(4) は規則にしない、(5) は card を持ち主にする、(6) (ii) は案 B を推奨する。ADR-0056 V25 の範囲は `journey.go` 260〜263 行の comment から引いた (ADR-0056 の本文とは照合していない)。

### 追補 20 (2026-12-09。architect の文案、承認 = CTO 代行 (CoS、記録は private)): `welcome.txt` の見出しの先頭は案 B (CEO 決定)、追補 11 (1) の読み替え、ADR-0057 V25、A7 の完了

本文と追補 1〜19 は書き換えない。以下は追補 19 (6) (ii) の「CEO の判断を待つ」を閉じ、追補 11 (1) の見出しの形 (699 行) を読み替える決定で、食い違えば以下が優先する。

**(1) 決定の記録**
- CEO 決定 2026-12-09 (記録は private): 案 B。`welcome.txt` の 2 行目の先頭を、物語の中の会社名 `CTF Company · ` から、kit の名 `Falco CTF · ` にする。案 A は採らない。
- 追補 19 (6) (i) (Scenario の文に会社名を書いてよいのは、その課題の事実がその名を持つときだけ) は変えない。
- 先頭の値を CPO が変える作業は、`card_welcome_test.go` の定数 `welcomeBrand` と 16 本の見出しを同じ PR で変えるだけで、追補は要らない。形を変える (先頭の句を無くす、位置を移す) なら追補が要る。

**(2) 追補 11 (1) の読み替え**
- 追補 11 (1) の 2 行目の形 `│ CTF Company · [Scenario NN — ]<title>` と、抽出の「先頭の `CTF Company · `」は、それぞれ `│ Falco CTF · [Scenario NN — ]<title>` と「先頭の `Falco CTF · `」と読む。
- ほかの規則は変えない。左右の `│`・空白・`Scenario NN — `・card の `title` との完全一致・箱の幅は検査しない、のとおり。

**(3) 実装と ADR-0057 V25**
- PR-F1 (#768): 課題 00〜07 の見出し 8 本。test は古い先頭と新しい先頭の両方を受ける。
- PR-F2 (本追補と同じ PR): 残りの 8 本 (08〜13・50・51)。test は新しい先頭だけを受ける。
- **ADR-0057 V25**: `welcome.txt` の 2 行目の先頭が、kit の名の定数と完全に一致する。古い先頭 (`CTF Company · `) の行は赤になる。

**(4) 契約への影響 (architect の見解)**
- MINOR。公開 contract の外にある。`welcome.txt` は端末に置く fixture で、行を decode する code は無く、見出しの形を見るのは `card_welcome_test.go` だけである。`/falco/events` payload・image 命名・challenges スキーマ (読み手が受ける key) は変わらない。
- PATCH とは書かない。fork が自分の課題に古い先頭を持つと V25 で `make test` が赤になり、fork の手直しが要るため。その直し方は 2 行目の先頭を `Falco CTF · ` にすること。

**(5) A7 の完了**
- 追補 18 (3) と追補 19 (1) が A7 の完了に求めた条件は 3 つ。
  - PR2b (#763・#764)。
  - ヒントの本文の 3 か所 (#760 `e26fca2`)。
  - (6) の決定の後 (案 B なら PR-F2 の merge の後)。
- 初めの 2 つは main に在り、3 つ目は (1) で決まった。**PR-F2 の merge で A7 (課題の文の中立化) は完了とする。**
- 残るのは、追補 19 (5) (課題の名前の持ち主。V24。CPO の受け入れの後) と follow-up である。これらは A7 の完了の条件に入らない。

**Signposts に足す行**
40. 別の名の見出しを使いたい fork または Story が現れる、または V25 が赤になる fork の事例が 1 件でも出る → 先頭の句を test の定数から、木ごとの 1 か所の設定に移す追補を書く (Signpost 39 の案 B の側と同じ判断)。

**Advice**
- architect (2026-12-09): 本追補の文案。(1) は CEO の決定の記録で、architect の判断を足していない。(4) は MINOR とした。公開 contract の外だが、fork の test が赤になる以上、PATCH では足りない。(5) は ADR の条件の文だけから引いた。

### 追補 21 (2026-12-10。architect の文案、承認 = CTO 代行 (CoS、記録は private)): PR-E3 — ADR-0057 V24 の定義、I16 の文の改訂、card が無いときの扱い、V20 の floor の根拠、PR-E3 を 3 本に分ける

本文と追補 1〜20 は書き換えない。以下は追補 19 の (5)、(7) の V24、(8) の 4 (PR-E3) を具体にする決定で、食い違えば以下が優先する。行番号は app の main `bd13095` のもの。

**(1) 今の状態 (code の事実)**
- 木の 16 本の `journey.yaml` は、どれも `title` の key を持たない。PR-E2a・E2b で消した。`git grep -E '^title:' -- 'challenges/*/journey.yaml'` は 0 件である。
- 読み手は `title` の key を任意で受ける。値が空なら拒否する (`internal/catalog/journey.go` 347〜383 行、PR-E1)。
- API の名前は `rowTitle` が決める。順は journey の `title`、card の `title`、id である (`internal/scoreboard/api/api.go` 2540〜2554 行)。
  - 呼ぶ所は 3 つ: ranked の行 (2440 行)、detail (2703 行)、lane の行 (`unranked.go` 132 行)。
- `Journey.Title` は V20 の Target に残っている (`internal/hintleak/scope/scope.go` 271〜280 行)。ただし木では常に空である。名前を実際に持っているのは `scope.CardHintLeaks` だけである (同 256〜263 行)。
- したがって、PR-E3 は木の値も、参加者に見える値も変えない。変えるのは次の 3 つである。
  - fork が書ける入力の集合
  - 検査の形
  - I16 の文

**(2) V24 の定義**

V24-a 読み手 (`journey.yaml` の `title` を拒否する)
- 何を拒否するか: top level の `title` の key。
  - 値は問わない (文、`""`、`title:`、`~`)。
  - 型も問わない (trigger・evade・detect・investigate の全部)。
- どこで拒否するか: `checkJourneyStrict` (journey.go 312 行) の中。`bridge` と同じく、strict な decode の前に key の名で拒否する (321〜325 行と同じ形)。
- どの error か: 新しい `errJourneyTitle`。
  - 文: 「title is not in the schema of journey.yaml: a challenge's name is its card's title (challenges/<id>/card.yaml; ADR-0057 addendum 19 (5), V24)」。
  - 行番号を前に付け、`LoadJourneys` が file の path を付ける (253 行)。
- 経路は 1 つしかない (strict と lenient の 2 経路は無い)。
  - `parseJourney` は、`checkJourneyStrict` を通した bytes だけを lenient に decode する (364〜370 行。V22 で strict の検査が先になった)。
  - 次の読み手は、全部この 1 か所を通る: scoreboard の起動、`edition check` と hintleak (`LoadHintInputs` から `LoadJourneys`、`hintinputs.go` 127 行)、e2e (`internal/e2e/harness/seed.go` 56 行)。
  - lenient に読む経路を別に足さない。
  - test の helper `editJourney` (`internal/hintleak/content_test.go` 368 行) も lenient に decode するが、これは読み手ではない。書いた後に、本物の読み手が読む。
- 消すもの: `errJourneyTitleEmpty` と `journeyHasTopKey` (347〜403 行)。どちらも title のためだけにある。
- `Journey.Title` (124 行) は PR-E3c で消す。field も yaml の tag も残さない。

V24-b API (名前は card の `title` だけ)
- 次の 3 つの `title` は、その課題の card の `title` と等しい。journey は読まない。
  - ranked の行
  - 開いた unranked の lane の行
  - それぞれの detail
- 名前を決める関数は、handler に 1 つだけ置く。3 つの呼ぶ所は、それを呼ぶ。
- card が無いときの扱いは (3) のとおり。
- 閉じた lane の行は、今のまま `title` を持たない (D4 境界 6)。

V24-c 検査の表と hintleak
- `scope.JourneyRowItems` は `tagline` と `bridge` だけを返す。`rowItems` から title を外す。
- `internal/scoreboard/api/journeyrow_table_test.go` の `title` の行 (52 行) を card に分類する。
  - 理由の文: 「card の `title` の写し。全部の行で `card.title` と同じ値 (ADR-0057 V24)。`scope.CardHintLeaks` が持つ」。
- 「card」の分類を、検査を外す抜け道にしない。同じ test に次の 2 つを足す。
  - card の印 (`@cNNN@`) を持つ leaf は、card に分類されていなければならない。`storytext_table_test.go` 305 行と同じ検査である。これが無いと、`title` を「対象外」に移す変更が赤にならない。今の 162〜182 行は journey の印と story の印しか見ていない。
  - `card.` の下に無い leaf を card に分類するときは、写し元の `card.` の leaf を表に宣言する (今は `title` から `card.title` の 1 つだけ)。印を入れた全部の行で、2 つの値が等しくなければならない。宣言の無い leaf を card に分類すると赤になる。

**(3) card が無いとき (fail-closed)**
- card の無い課題では、scoreboard は起動しない。
  - `LoadCards` が拒否する (`internal/catalog/card.go` 20 行・102〜105 行)。
  - `NewStoryView` が拒否する (`internal/scoreboard/api/story.go` 111〜113 行)。
  - scoreboard は exit する (`cmd/scoreboard/main.go` 256〜260 行)。
  - card の `title` は空を許さない (`card.go` 196 行・229〜230 行)。
- 残る経路は 2 つで、扱いを分ける。
  - story view の無い handler (test の fixture だけ。`story.go` 299〜300 行): `title` は課題の id にする。
    - id は文法の閉じた識別子で (`challenges/README.md` 5 行)、閉じた表では対象外に分類されている (`journeyrow_table_test.go` 57 行)。
    - spec の今の説明 (`docs/openapi-scoreboard.yaml` 2826 行) と、view の有無を比べる test (`internal/scoreboard/story_api_test.go` 700〜719 行) をそのまま保つ。
  - story view が在るのに、行の id の card が無い (`rowOf` が zero 値を返す、`story.go` 73〜78 行): 配線の誤りとして、journey の読みを失敗させる。
    - 応答は今の固定の 500 (`errMsgJourneyFailed`、`api.go` 180〜182 行。経路は 2501〜2504 行と同じ)。
    - log には id を名指す。
    - card が無いことは、`errors.Is` で判定できる専用の sentinel error で表し、log の message も investigate の設問の読みの失敗とは別の文にする (Signpost 44 を log の grep で観測できるようにするため。review の指摘の反映)。
    - id でも、空でも、journey の文でも代えない。
- 理由:
  - 「名前の出所は card の 1 つだけ」という主張を、「出所が無ければ出さない」で守る。代わりの値を出すと、配線の誤りが黙って通る。
  - 今の起動の構成では、この経路には届かない。view の行は `scored.Order` と Story の unranked から作り (story.go 129〜135 行)、handler の順も同じ `scored.Order` から来る (main.go 218 行)。それでも、届かない経路に fail-soft の値を置かない。
- 採らない案:
  - (a) どの場合も id にする (今の PR-E1 の形): 配線の誤りが、名前の欠けとして黙って出る。
  - (b) 空の文字列にする: portal の予備の枝 (`pane-story.tmpl` 476・522・1459 行の `|| row.title`) と組んで、空の見出しになって黙る。
  - (c′) handler を作るときに view を必須にする: test の handler の大半を作り直すことになり、PR-E3 の範囲を超える。Signpost 44 で見直す。

**(4) API の `title` の経路 (architect の助言、非拘束。追補 19 (5) が「engineer が決め、architect の助言を記録する」とした点)**
- 推奨: handler が既に持つ `h.story.rowOf(id).card` (`story.go` 64〜78 行) から取る。
  - 行の `card` の key と同じ pointer なので、V24-b の等しさは作りの上で成り立つ。
  - 名前を決める method を 1 つにする (例: `rowName(id) (string, error)`)。3 つの呼ぶ所がそれを呼ぶので、1 つの test で 3 か所の誤りを捕まえられる。
- 採らない案:
  - catalog の読み手が card の `title` を `Journey` に写す: 名前を運ぶ field が 2 つに戻り、hintleak がどちらを数えるかの問いがまた出る。
  - API から `title` の key を消す: 追補 19 (5) が key を残すと決めた。spec の互換も壊れる。
  - spec に「写し」を示す `x-ctf-*` の印を足す: 照合する検査が無ければ紙の宣言になる。等しさは V24-b の test で足りる。
- spec の変更:
  - `MissionSummary.title` (2823〜2826 行) と `MissionDetail.title` (3142 行) の説明を、次の文にする。「課題の card の `title` (`card.title` と同じ値、ADR-0057 V24)。journey.yaml は title を持たない。story view の無い scoreboard (test の fixture) だけ課題の id」。
  - `make gen` を走らせる。
  - key・型・`required`・`x-ctf-text-origin` は変えない。

**(5) hintleak の test の整理**
- `heldRowNames` (`content_test.go` 232〜261 行):
  - journey の枝を消す。
  - 数えるのは、席の全部の行 (ranked と unranked) のうち、次の 2 つを満たす行である。card の `title` が空でない。`scope.Assemble` の Free に card の item (`<id> card.yaml title`、`scope.go` 144 行) として在る。
  - floor は「ranked の行の数 + unranked の行の数」にする。今は ranked の数だけである (`fixtures_test.go` 98 行)。
  - lane の行も含めてよい。`CardHintLeaks` の Target は木の全部の card なので (`scope.go` 257 行)、lane の行の名前も検査されている。
  - item の Source の書き方が変われば、数が減って赤になる (fail-closed の向き)。
- `editJourney` の title の除去 (`content_test.go` 376〜384 行):
  - PR-E3c で消す。field が無くなれば、encode は title を書かない。
  - PR-E3b の時点では、まだ要る。encode が `title: ""` を書き、それを読み手が拒否するからである。
- title の replica (`hintleak_test.go` 524〜547 行):
  - 「title は free でない」の正の case を消し、次の 2 つに置き換える。
  - 負の replica を足す: 木の copy の journey.yaml 1 本に、`title:` の行を file に直接書き足す (`appendFile`、content_test.go 350 行。`editJourney` は使わない)。scope の読み (`LoadHintInputs`) が V24 の理由で止まることを確かめる。形は V19 の replica (425 行) と同じ。
  - 名前の正の replica は、既に在る card の title の case (`seat_test.go` 56 行) が持つ。comment でそこを指す。
  - tagline と bridge の case は残す。
- V20 の floor (`fixtures_test.go` 101〜106 行):
  - 今の floor の根拠は「木の journey は全部 tagline を書いている」という content の習慣である。読み手は tagline を要求しない (journey.go 13 行)。journey.yaml が無い課題も読める (5〜6 行・249 行)。
  - per-scope の floor を「ヒントを持つ scope では、`s.rowTexts` が、席の ranked の行の空でない `tagline` の数と空でない `bridge` の数の和に完全に一致する」に改める。数は `shown.Journeys` の field から、`rowItems` を通さずに数える。
  - full の scope では、tagline の数を catalog を通さない読み (`yaml.Node`) でも数え、上の数の tagline の分と一致させる。`independentFixtureCount` と同じ型の、独立な抽出である。
  - 「全 scope で 0 なら赤」(124 行) は残す。
  - 行ごとの floor は、`heldRowNames` (card の名前) が持つ。
  - tagline を schema で必須にする変更はしない。CPO の判断に関わり、検査の正しさにも要らない。
- comment の書き直し:
  - 対象: `fixtures_test.go` の header (40〜53 行)、`content_test.go` 52〜61 行、`scope.go` 8〜24 行と 265〜312 行。
  - 内容: 名前は card が持ち、V20 は tagline と bridge だけを見る。
  - `scope.go` 296〜297 行の「portal は title と tagline を mission map に出す」は、今の portal の形 (card の tile) に合わせる。
- `bridgeleak_test.go`:
  - 187〜262 行のうち title の case を外す。
  - `wantChecked` を「3 行 × 2 文」に直す。
  - 「unranked の行は Target でない」の case は tagline で保つ。

**(6) I16 の文の改訂 (Hard Invariant の変更)**
- 入れる PR: PR-E3c。`rowItems` の変更と同じ PR に入れる (追補 19 (5) の条件 (iii))。
- 置き場: app の `.claude/rules/falco-ctf-app-conventions.md` 37 行。app の `CLAUDE.md` には I16 の文は無い。
- 太字が、変わる語である。

(a) 無料表示の定義
- 改訂前: 「無料表示 = story ごとの scope の ranked の journey (briefing・steps・設問。**title・**tagline・bridge は含まない)・…」
- 改訂後: 「無料表示 = story ごとの scope の ranked の journey (briefing・steps・設問。tagline・bridge は含まない。**journey は title を持たない**)・…」

(b) journey の行の文
- 改訂前: 「ranked の課題の **`title`・**`tagline`・`bridge` (journey の行が status に依らず返す文。`bridge` は Story の overlay を当てた後の値) は無料表示に数えず、… (`scope.JourneyRowHintLeaks`。同じ V5 の test が全 scope に当てる。ADR-0057 追補 15・追補 16 (3))。」
- 改訂後: 「ranked の課題の `tagline`・`bridge` (journey の行が status に依らず返す文。`bridge` は Story の overlay を当てた後の値) は無料表示に数えず、… (`scope.JourneyRowHintLeaks`。同じ V5 の test が全 scope に当てる。ADR-0057 追補 15・追補 16 (3)**・追補 21**)。**起動した scoreboard の journey の行と detail が返す `title` (ranked と、開いた unranked の lane) は、その課題の card の `title` と同じ値で、`journey.yaml` は `title` の key を持たない (読み手が理由を名指して拒否する)。課題の名前は上の card の field の値の規則が持つ (ADR-0057 追補 19 (5)・追補 21、ADR-0057 V24)。**」

(c) 機構 (3) の末尾に足す文
- 「**名前が card の値であることは ADR-0057 V24 が固定する (`internal/catalog` の読み手の `title` の拒否と、`internal/scoreboard/api` の全部の行と detail で `title` = card の `title` の test)。**」

(d) 機構 (4) の閉じた表の文
- 改訂前: 「(行を「対象外」に移すと検査の Target が減る。ADR-0057 追補 17 (1)。…)」
- 改訂後: 「(行を「対象外」に移すと検査の Target が減る。**「card」に分類してよいのは、`card.` の下の leaf と、写し元の card の leaf を表に宣言し、全部の行で値が等しいと test が固定する leaf だけ (ADR-0057 追補 21)。** ADR-0057 追補 17 (1)。…)」

変わらないもの:
- 主張 (missions の fixtures の allowlist と、fixtures のヒント非同梱)
- 機構 (1) と (2)
- 例外を持たないこと
- 残余 1〜4

追補 19 の時の architect の文案 (private) は採らず、この (6) を正とする。違いは 3 つある。
- title の文を、括弧の中ではなく独立の文にした。
- lane の行と detail を含めた。
- V24 の検査を機構 (3) で名指した。

**(7) 古い記述**
PR-E3b で直すもの:
- `challenges/README.md` 12 行
  - 今: `(title / tagline / briefing / steps / hints / docsUrl)`
  - 新: `(tagline / briefing / steps / hints / docsUrl。investigate は questions。名前は持たない = card の title。title の key は読み手が拒否する、ADR-0057 V24)`
- `stories/README.md` 18〜19 行
  - 今: `` (`title`, `tagline`, `briefing`, `steps`, `hints`) ``
  - 新: `` (`tagline`, `briefing`, `steps`, `hints`; the challenge's name is its card's `title`, and the reader refuses a `title` key: ADR-0057 addendum 19 (5), V24) ``
- `internal/catalog/journey.go` の comment: schema の header (11〜12 行)、215 行、307 行、356〜358 行。

PR-E3c で直すもの:
- `internal/scoreboard/api/journey_title_test.go` の header (3〜12 行)
  - 6〜7 行の「The real tree's 16 journeys all have a title today」は、PR-E2a・E2b の後は偽である。
  - header を V24-b の文に書き直し、test の名前を `…_A57V24_…` にする。
- `internal/scoreboard/api/api.go` の `errMsgJourneyFailed` の comment (180〜181 行) と、journey の読みの 500 の経路の comment と log の文 (2349〜2355 行)
  - 今は「investigate の設問の読みだけがここに来る」と書いている。card が無い場合もここに来るので、両方を書き、log の文を 2 つに分ける ((3) の sentinel error)。

**(8) 契約と互換**
- PR-E3b: challenges スキーマが受けていた key を拒むので MAJOR (CHANGELOG に書く)。
  - この repo の木は影響を受けない (PR-E2 で title は消えている)。
  - fork の直し方: journey.yaml の `title:` の行を消す。残したい名前は `card.yaml` の `title` に書く。参加者に見える名前は、PR-E1 の時点で既に card の値になっている。
- PR-E3c: 公開 contract は変わらない (PATCH)。
  - PR-E3b を通る木では、API の key・形・値は変わらない。
  - story-api の golden 2 本は 1 byte も変わらない。
- platform は journey.yaml を書かない (追補 19 (3))。
  - 両リポの同時 PR は要らない。
  - platform#370 (Story の名前の両読み) とは、触る契約が重ならない。
- pin と rollback: PR-E1 (#771) 以後の image は、title の無い journey.yaml を読める。したがって PR-E3 の前後のどの pin でも木は互換で、pin を戻してもよい。
- release の tag は、PR-E3b と PR-E3c の間で切ってもよい。PR-E3b の後は読み手が title を拒むので、title が黙って無視される期間は無い。

**(9) PR の分け方と順**
- 1 PR は 400 行・15 file が上限なので、追補 19 (8) の PR-E3 を 3 本に分ける。
- 3 本は同じ file を触るので、直列に入れる。
- PR-E3a (test だけ。挙動は変わらない): 名前を見ない test の入力から title を消す。
  - 名前を見る test は触らない (journey_test.go の E1 の test、journey_title_test.go、bridgeleak_test.go の title の case)。
  - 対象は、journey.yaml の中身を `title` つきで書く入力の全部である。`_test.go` だけでなく、test が使う fixture の package (`internal/edition/editiontest/editiontest.go` の `Journey`) を含む。実装の時に `git grep` で全数を数え、PR 本文に一覧を貼る。PR-E3b の読み手が拒む入力が 1 つでも残れば、PR-E3b の `make test` が赤になる。
  - 15 file を超えるなら、PR-E3a を package の単位で 2 本に分ける。
- PR-E3b: V24-a を入れる (MAJOR)。
- PR-E3c: V24-b と V24-c を入れ、I16 の文を改める。

**(10) 検査 (Verification)**
- **ADR-0057 V24-a** (`internal/catalog/journey_test.go`。PR-E1 の `TestLoadJourneys_A57E1_TitleIsOptional` を置き換える)
  - 赤になる case: `title: x`・`title: ""`・`title:`・`title: ~` の 4 つ × trigger・evade・detect・investigate の 4 型。どれも `errors.Is(err, errJourneyTitle)` が真で、error の文に file の path がある。
  - 緑になる case: title の無い file は読める。木の 16 本が読める (floor 16)。
  - 同じ所で止まること: hintleak の負の replica で、`LoadHintInputs` も同じ error を返す。
  - mutant: 名で拒否する検査を消すと、strict の decode が別の文で拒否するので `errors.Is` が赤になる。
- **ADR-0057 V24-b** (`journey_title_test.go`。合成の木: ranked 3 課題と lane 1 課題、journey の有る課題と無い課題を混ぜる)
  - view が在る: 全部の行と、全部の課題の detail で、`title` が card の `title` と等しい。比べた数の floor は、行 4 と detail 4。
  - view が無い: `title` は id。
  - view が在り、ある行の card が無い: `rankedJourney` と `laneRows` が error を返し、HTTP は 500 で `errMsgJourneyFailed`。error は (3) の sentinel に `errors.Is` で一致し、log に card が無いことを示す文が出る。
  - 実の木: Story の無い full の scope で、全部の行と detail の `title` が、同じ行の `card.title` と等しい。行の floor は 16 で、この数は `challenges/*/card.yaml` を数えて独立に取る。
  - mutant と、それを殺す case:
    - view が在るのに id に落ちる → 500 の case。
    - view が無いのに空を返す → view が無い case。
    - detail だけ別の経路で名前を作る → detail の case。
    - journey を読む → field が無いので compile が通らない。
- **ADR-0057 V24-c**
  - `journeyrow_table_test.go`: `title` の行が card に分類されている。card の印を持つ leaf は card に分類されている。`card.` の下に無い card の leaf は、写しの宣言があり、値が等しい。
  - 表の mutant と、それを殺す検査:
    - `title` を「対象外」に移す → card の印の検査。
    - `title` を target に移す → `JourneyRowItems` との全単射。
    - `rowItems` に title を戻す → 同じく全単射。
    - 写しの宣言の無い card の leaf を足す → 宣言の検査。
  - hintleak: `bridgeleak_test.go` の checked が 6 になる。`heldRowNames` の floor が ranked と unranked の行の数の和になる。V20 の floor が (5) の完全一致になる。V24 の負の replica が入る。
- 木の検査:
  - `git grep -n -E '^title:' -- 'challenges/*/journey.yaml'` が 0 行。
  - PR-E3c で `internal/scoreboard/testdata/story-api/*.golden.json` の差分が 0。
- 上の test は全部、`make test` (required の `test`) で走る。機械で確かめられるので、I16 に書いてよい。

**Signposts に足す行**
41. 課題の名前を Story ごとに変えたいという要求か、そうしたい fork が 1 件でも出る → journey.yaml に title を戻さない。Story の overlay に名前を足すなら、Story の文として V20 か V21 の Target に入れる追補を書く。
42. 課題の名前を card の `title` 以外から出す面 (API・portal・docs-site・生成物) が 1 つでも現れる。または Signpost 10 の型の食い違いが再び出る → その面を V24 の検査に足す (閉じた表か、等しさの test)。
43. 2 本の閉じた表のどちらかで、`card.` の下に無い leaf を card に分類する宣言が 2 つ目になる → 「card」を「card」と「card の写し」の 2 つの分類に分けるかを、security-engineer が再判断する。
44. journey の読みが「card が無い」で 500 を返した log が、どの環境でも 1 件でも出る。または、story view の無い handler を本番の経路で作る変更が入る → (3) の案 (c′) に移る (handler を作るときに view を必須にする)。

**Advice**
- architect (2026-12-10): 本追補の文案。
  - card が無いときは、view が在れば 500、view が無ければ id とする。
  - API の名前は `rowOf(id).card` から取り、method は 1 つにする (非拘束の助言)。
  - 閉じた表の「card」の分類に、写しの宣言と等しさの検査を足した。
  - V20 の floor の根拠を、content の習慣から独立な数え方に移した。
  - PR は 15 file の上限のため 3 本に分けた。
- PR-E2a・E2b の review (2026-12-09): 9 点を PR-E3 に回した。答えは (2)〜(7)。
