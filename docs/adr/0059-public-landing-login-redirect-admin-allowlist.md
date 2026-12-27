# ADR-0059: `/` は認証なしの公開の概要の page にし、scoreboard 本体ではなく同じ image の公開専用の Deployment が配る。`/login` は参加者の門の後ろで役割に応じた定数の path へ送り、運営の dashboard は `/admin` に移す。app の host の Ingress は catch-all を持たず、互いに素な path の allow-list 3 つ (公開・参加者・運営) にする

- Status: **Accepted** (2026-12-14。起草 2026-12-14、rev1・rev2・rev3 2026-12-14)。Accepted の条件は次の 4 つで、すべて満たした。(1) 本 ADR の PR (app#797) が 2026-12-14 に main に merge された。(2) CTO の承認の記録がある (記録は private)。(3) security-engineer の R1 が review-5x の 3 回目 (対象 4ceba522) = APPROVE with comments で本 ADR の D6〜D9 を見ており、条件の MED 2 件は rev3 で反映済み (Advice)。(4) 本 ADR の「CEO への問い」Q1〜Q4 に CEO が 2026-12-14 に回答し (4 問とも既定の案のとおり)、Advice に記録した。各決定は、D12 の段の merge と、その段の V の緑をもって効く。
  - rev1 は review-5x の 1 回目 (対象 49a5218d) を反映し、公開の配り手を別の Deployment に変えた。
  - rev2 は 2 回目 (対象 5e20f3c2) を反映した。label と selector の規則、probe、主張の範囲、host の規則、path の振り分けの正典、段の表、package の境界を足した。対応は Advice の表。
  - rev3 は 3 回目 (対象 4ceba522、merge 推奨) の MED 6 件と LOW の一部を反映した。対応は Advice の表。
- Date / Deciders: 2026-12-14 (起草・rev1・rev2・rev3) / CEO (`/` を公開にする方針と Q1〜Q4) + CTO (承認。契約・I1 の解釈・I8・I14・I15・新しい Deployment) + architect (起草・合意) + security-engineer (R1。ingress の認証・NetworkPolicy・selector・CSP)
- 関連: CEO 決定 2026-12-14 (逐語は C1)、ADR-0005 (I14。Decision 3 を限定 supersede する)、ADR-0013 (P19 単一 origin)、ADR-0021 / ADR-0022 (I15)、ADR-0023 (client IP)、ADR-0028 (`/static/` の 1 route)、ADR-0029 (表示の層の失敗で起動を止めない型)、**ADR-0031 (browser E2E の harness。D1 (b) の Upstream の閉集合を本 ADR が 1 つ広げる)**、ADR-0034 (I8。auth-url の固定。同 ADR の V12)、ADR-0039 D9 と ADR-0056 D15 (Hard Invariant の提案の採番)、ADR-0050、ADR-WS-0006 (webhook の共有 secret)、#95・#235、architect の 2026-12-11 の提案 (段 1 (a)。記録は private)。フェーズ: 未割当。実装の前に、CoS が REFACTORING.md に本 ADR の項を足し、D12 の段の表を完了条件として参照する

## Context

(file:line の版 = app origin/main `ad10670`、platform origin/main `89a57cb`)

- C1. CEO 決定 (2026-12-14、逐語): 「app.ctf-event.dev/ にはログインなしでも見れるFalco CTFの概要として公開しログイン画面へ遷移できる形式とする。app.ctf-event.dev/login などでログインできるようにしたいです。進めてください」。architect の 2026-12-11 の段 1 (a) は、この決定で置き換わる。段 2 (運営を `admin.<suffix>` に移す) と段 3 (Terminal を同じ origin の path に移す) は本 ADR では決めない。
- C2. 今の `/` は運営の Ingress の catch-all (Prefix `/`、auth-url `/check-admin`) (`charts/scoreboard/templates/ingress.yaml:42,62-63`)。未ログインの参加者は、login に成功した後に 403 で終わる (2026-12-10 の本番)。
- C3. 認証の境界は、同じ host の Ingress の path の具体性に依存している (`ingress.yaml:15-41`)。#95 と #235 (本番) で事故が起きた。運営の Ingress は I15 の対象外 (`docs/adr/0021-*.md:60`)。
- C4. scoreboard の `GET /` は、運営の dashboard と未登録の path の 404 を兼ねる (`internal/scoreboard/view/view.go:225-235,320-323`、`docs/openapi-scoreboard.yaml:251-289`)。`/static/` の形の外れはここに落ち、`r.URL.Path != "/"` の 1 行が 404 にしている (`view.go:311-319`)。
- C5. ServeMux の pattern は method を持つ (`internal/apispec/specparity/routelabel.go:17-33`)。Go 1.22 の ServeMux は、path が合って method が合わない要求に 405 と `Allow` を返す (Go の文書)。
- C6. auth-url は Ingress オブジェクトごとの annotation (`ingress.yaml:47-55`)。
- C7. **内部の route の browser の経路の拒否は、header の有無に依存している**。
  - `httpx.HasProxyIdentityHeader` は「ingress は browser の経路の要求に必ず `X-Auth-Request-*` を付け、cluster 内の呼び手は付けない」ことを前提にしている (`internal/scoreboard/httpx/httpx.go:36-49`)。
  - この判定を `POST /falco/events` (`internal/scoreboard/ingest/ingest.go:320-334`) と `POST /internal/exfil/{cid}` (`internal/scoreboard/api/api.go:1834-1842`) が最初の門に使う。
  - webhook の共有 secret の検証 (ADR-WS-0006) を `enforce` にしていない環境では、header による拒否が、`/falco/events` に対する browser の経路の唯一の門になる (`warn` の挙動は `ingest.go:320-334` のコメントが説明している)。
- C8. I8 の前提と platform の rego は、auth-url を持たない Ingress を oauth2-proxy と dex だけ例外にしている (`policy/key-guards.rego:211-213,233,316-321`)。役割と endpoint の対応は、rego・`preflight-identity.sh` と ADR-0034 V12 (`internal/apispec/ingressparity/authurl_test.go:117`) が固定している (`key-guards.rego:250-254,299-307`、`preflight-identity.sh:261-263,294`)。
- C9. 静的な資産は参加者の Ingress の `/static/` の後ろにあり、未認証は 302 になる (ADR-0028 D4、`docs/adr/0028-*.md:86`、platform `docs/prod-deploy.md:577-599`)。ADR-0028 は「`/static/` を認証なしの Ingress に分ける案は、匿名の通信を採点権威のプロセスまで届かせるので採らない」とした (`docs/adr/0028-*.md:88`)。資産の配信名は content-hash で、build ごとに変わる。
- C10. scoreboard は SQLite の単一 writer で、`replicas: 1`・`Recreate` (I1、`charts/scoreboard/templates/deployment.yaml:10-11,49-51`)。probe は readiness・liveness とも `httpGet /healthz` (`deployment.yaml:225-232`)。
- C11. subcommand の前例がある (`scoreboard edition`、`cmd/scoreboard/main.go:29-32`)。
- C12. sign-in の rd は `$scheme://$host$escaped_request_uri` (platform `helmfile/releases/scoreboard/values-prod.yaml.gotmpl:22`)。
- C13. audience は 4 つ (`internal/apispec/route.go:64-71`)。route は 33 (`internal/scoreboard/apispec_parity_test.go:222`)、auth-policy は 5 (`internal/authpolicy/server.go:103-127`)。audience `operator` の operation は `/` (`docs/openapi-scoreboard.yaml:251`)・`/api/state` (`:1710`)・`/api/admin/` の下の 7 本 (`:1748-2094`) だけ。
- C14. platform の script が appHost 経由で使う path は `/api/state` と `/portal` だけ (`scripts/verify-auth.sh:549-553` ほか)。
- C15. **label と selector**:
  - 本体の Pod の label は `app.kubernetes.io/name: scoreboard` と `part-of: falco-ctf` (`deployment.yaml:56-59`)。
  - 本体を選ぶものは、どれもこの name の 1 つで選ぶ。Service `scoreboard` の selector (`charts/scoreboard/templates/service.yaml:10-11`)、NetworkPolicy `scoreboard-allow` の podSelector (`templates/networkpolicy.yaml:12-14`)、PDB (`maxUnavailable: 0`、`templates/pdb.yaml:12-15`)、ServiceMonitor (Service を `app.kubernetes.io/name: scoreboard` で選ぶ、`templates/servicemonitor.yaml:13-15`)。
  - object の label は共通の helper `falco-ctf-common.labels` (name・part-of・managed-by) が作る (`charts/falco-ctf-common/templates/_helpers.tpl:149-153`)。
  - ns 全体の default-deny (`podSelector: {}`、両方向) が先にある (`networkpolicy.yaml:4`、`_helpers.tpl:102-113`)。
- C16. **chart の既定値の host**: `ingress.enabled: true`、`ingress.host: scoreboard.example.invalid`、`ingress.journeyHost: ""` (`charts/scoreboard/values.yaml:212-214,246`)。journeyHost が空なら参加者の Ingress を描かない (`:232-233`)。「将来 host-split を望む環境のために 2 つの key を分けておく」という注記がある (`:241-244`)。
- C17. **image の中身**: scoreboard の image は binary と並べて `/app/challenges` と `/app/stories` を入れる (`scoreboard/Dockerfile:24-25`)。どちらも公開 repo の bytes (flags の既定値 `FALCO{dev-…}` と練習版の答えを含み、公開済み = 漏えい済みの扱い)。イベントの flags と答えは Secret の mount で本体の container にだけ入る (`deployment.yaml:234-249`)。
- C18. **静的資産の registry** `staticAssets` は、portal と dashboard と同じ view package の process 全体の変数 (`internal/scoreboard/view/staticassets.go:370`)。依存は avatar と httpx (`staticassets.go:15-16`)。
- C19. **e2e の harness の proxy** は、閉じた interface `Upstream` (実装は `*Scoreboard` と `*Site` だけ) の 1 つにだけ転送する (`internal/e2e/harness/proxy.go:30-37`、ADR-0031 D1 (b)・V8)。compose は scoreboard を直接 publish し、振り分けの proxy を持たない。UI の確認の経路は `make e2e-serve` で、compose ではない (ADR-0031 D1 (a))。
- C20. import の閉包で境界を検査する前例がある (`internal/apispec/e2e_boundary_test.go:41-79,121`、違反を植える case つき)。
- C21. 既存の決定との関係:
  - ADR-0013 の「`/` は運営の catch-all」を部分 supersede する。
  - ADR-0005 Decision 3 (1 サービス = 1 spec を「同じ binary・同じ mux」から導いた前提) を、「同じ binary = 1 spec (mode と mux が複数でも)」に限定して supersede する (D8)。
  - ADR-0021 C3 を supersede する。
  - ADR-0028 D4 は置き場だけを supersede し、理由は守る (D7)。
  - **values.yaml:241-244 の「host-split を保つ」という注記の判断を、段 2 の ADR まで取り下げる** (D6)。
  - ADR-0031 D1 (b) の閉集合を 1 つ広げる (D11)。
  - REFACTORING.md の「マイクロサービス化しない」とは矛盾しない (同じ binary と image で、domain も data の持ち主も分けない、状態の無い読み取り専用の面)。
  - I5 は変わらない。

## Hypotheses (未検証の前提)

| # | 内容 | 確かめる項 | 崩れたときの影響 |
|---|---|---|---|
| H1 | ingress-nginx は、Prefix `/` の無い host で Exact `/` を `location = /` として描き、allow-list の外を default backend の 404 にする | V14 (a)、V13 | 公開の `/` が Prefix に描かれると、公開の Pod が全 path の受け手になる。公開の Pod は公開の route しか持たないので、内部の route には届かない (D7)。安全性は崩れない |
| H2 | (rev1 で取り下げ) auth の応答に無い header を ingress-nginx が空で上書きする | — | どの決定も依存しない |
| H3 | Cloudflare は拡張子の無い HTML を既定で cache しない | V13 (`cf-cache-status`) | `/` は `no-cache` なので、cache されても再検証される (D9)。影響は無い |
| H4 | 運営の手順に、appHost 経由で `/metrics`・`/healthz`・`/falco/events` を使う箇所は無い (script は実測、文書は未棚卸し) | P2 の棚卸し | その手順が 404 になる。port-forward に直す |
| H5 | 企業の proxy では多人数が 1 つの出口 IP を共有する | S2 | 公開の page が 429 になる。採点には影響しない |
| H6 | stand-up していない期間は app.ctf-event.dev が応答しない | Q1 | 告知が要るなら別の ADR (Q1 の回答 (2026-12-14) で受け入れた前提になった) |
| H7 | 匿名の flood が ingress-nginx に与える負荷は、今の未認証の `/portal` (auth の subrequest を伴う) への flood より小さい | V14 (b) | edge の rate limit を公開の前の条件に上げる (S1) |
| H8 | platform の ingress-nginx の status 別の要求数 (metrics か access log) を、event 中に運営が読める | P2 の棚卸し | S1・S2 を観測できない。参加者の報告だけが信号になる |

## Options

**O1. rev0 の案: scoreboard 本体の Pod で公開の page を出し、公開の Ingress の auth-url を `/check-public` にする**
- 変更点: 公開の Ingress の backend を本体にする。
- コスト: auth-policy に route を 1 本足す。公開の要求ごとに subrequest が走る。
- リスク:
  - 公開の Ingress が、`X-Auth-Request-*` を持たない要求を本体に届ける最初の経路になる。C7 の前提が崩れる。
  - 匿名の flood が採点のプロセスと auth-policy に届く。
  - 補償の候補 (a) 同じ Pod に別の listener を置く: CPU・flags を採点と共有したまま。
  - 補償の候補 (b) 内部の route に積極的な証明を要求する: 今ある 2 本だけを守る。
- 可逆性: 前の tag に戻せる。
- 効き始める閾値: 公開の要求が 1 つ届いた時点から。

**O2 (推奨). 同じ image を公開専用のモード `scoreboard serve-public` で動かす別の Deployment `scoreboard-public` が、`/` と `/static/` を配る。公開の Ingress は auth-url を持たず、backend はこの Deployment だけ**
- 変更点: chart に Deployment・Service・NetworkPolicy と公開の Ingress を足す。binary に subcommand と package を足す。運営の Ingress を allow-list にする。
- コスト: Pod が 1 つ増える。e2e の harness の振り分け (D11)。image と auth-policy は増えない。
- リスク: portal の見た目が公開の Pod の可用性と rollout の時刻に依存する (Consequences)。selector が重なると隔離が崩れる (D7 の規則と V9・V12 (b) で固定する)。公開の Pod は app の origin の `/` と `/static/` を配るので、origin の TCB に入る (D7 の残余と SRI)。
- 可逆性: 前の tag と platform の revert で戻せる。
- 効き始める閾値: 公開の要求が 1 つ届いた時点から。

**O3. 公開の page を cluster の外か docs chart に置く**
- 変更点: scoreboard と Ingress を変えない。
- コスト: I14・I15 の外になる。
- リスク: docs の image は「攻略と解説」を含む。
- 効き始める閾値: stand-up していない期間の告知が要るとき (Q1)。
- 今は採らない (S4)。

O2 の中で検討して採らなかったもの:
- (a) `/login` を `/oauth2/start?rd=<定数>` に 302 する案: 新しい env が要り、login 済みでも IdP を往復し、役割で分ける identity が手に入らない。
- (b) 公開の page の CSS を inline にする案: token の写しが drift する。
- (c) docs-site から公開の文を生成する案: 注入点が増える。
- (d) 本体の mux にも `/static/{asset}` を残す案: mode の分割に例外ができる。
- (e) 公開の Pod の probe を `/healthz` にする案: infra の route が 2 つの mode に跨がる (D7)。

## Decision

**O2 を採る。** 理由は 1 文で言うと、「公開の経路が届く先を、イベントの秘密・DB・identity・内部の route を構造として持たない Pod にすると、匿名の要求が採点権威のプロセスにも認証の門にも届かず、公開の面の安全性が path の allow-list と正規化の一致に依存しなくなるから」。

- **D1. 公開の mode は専用の package `internal/scoreboard/publicface` に置く。**
  - 入口は `cmd/scoreboard` の `serve-public` の分岐 1 つ。`edition` と同じく `main()` の最初で分岐し、`publicface` だけを呼んで終わる。本体の起動 (DB・catalog・flags・答え・Story・ロスターの読み込み) には進まない。本体の mode は引数を受けない。未知の第 1 引数と `serve-public` の後ろの引数は、stderr に理由を出して exit 2 で止める (今は `edition` 以外の第 1 引数を黙って無視して本体を起動する: `cmd/scoreboard/main.go:32`)。
  - 公開の page は go:embed の html/template で描く。入力は起動時の設定 (D3) だけで、出力はその純関数にする。描画は起動時に 1 回だけ行い、bytes を配る。
  - 静的資産の registry は、葉の package `internal/scoreboard/assets` に移す。view と publicface の両方がこれを import する (C18)。
  - **publicface の import の閉包のうち、module の中の package は allowlist の 6 つだけ**: `internal/scoreboard/publicface`・`internal/scoreboard/assets`・`internal/scoreboard/avatar`・`internal/scoreboard/httpx`・`internal/scoreboard/ratelimit`・`internal/serverutil`。ADR-0029 の quest の閉包と同じ allowlist の型にする。
    - ほかの module の中の package は入らない。たとえば `internal/board` は、禁止の package を import しないまま自分で SQLite を開く。この種の package を列挙なしで閉め出すため、allowlist にする。
    - module の外では、標準の `database/sql`・`os/exec`・`plugin` と、第三者の `modernc.org/sqlite`・`k8s.io/*` を含まない。
  - **閉包のうち module の中の package は、filesystem を開かない** (資産と template は `embed.FS`)。
    - `os` の識別子は `Getenv`・`LookupEnv`・`Exit`・`Args`・`Stdout`・`Stderr` だけを使う。
    - `net/http` の `Dir`・`FS`・`ServeFile`・`FileServer`、`io/fs` の Open 系、`os/exec` を使わない。
    - env は `serverutil.Env` を通して読み、key は `LISTEN_ADDR` と D3 の 2 つだけ。`os.Getenv` を直接呼ぶのは `serverutil` だけ (`internal/serverutil/serverutil.go:21-42`)。
    - 標準と第三者の package の中身は、この主張の外とする。そこは上の禁止の import だけを確かめる。
- **D2. 公開の境界。** 公開の page に次のものを出さない。
  - 課題の名前・id・数
  - Story の題・章・本文
  - 順位
  - 参加者の名前・数
  - flags とその形 (`FALCO{`)
  - ヒント
  - 運営と内部の URL (`/admin`・`/api/`・`/docs-admin`・seat の host・cluster の名前)
  - event ごとの自由文

  リンクは `/login` だけ (資産を除く)。`<script>`・inline の `<style>`・`style=`・`<form>`・`<iframe>`・外部の資産を置かない。I16 の文は変えない (V2 が直接固定する)。
- **D3. event の日程。**
  - env `PUBLIC_EVENT_STARTS_AT` / `PUBLIC_EVENT_ENDS_AT` (RFC 3339、offset 付き、秒は 0) は、公開の Deployment にだけ渡す。chart の値は `publicFace.eventStartsAt` / `publicFace.eventEndsAt` で、既定は空 (I7)。
  - 有効なのは「両方空」か「両方が文法に合い、開始 < 終了 (瞬間の比較)」だけ。
  - それ以外は **fail-soft**: ERROR の log `public event schedule invalid` を 1 回出し (値は出さない)、日程の行を出さずに配り続ける (ADR-0029 と同じ型)。
  - 表示の規則:
    - 各値を、それ自身の offset の現地時刻で `YYYY年M月D日 HH:MM (UTC±hh:mm)` と描く。
    - 開始と終了の offset が同じで、その offset で同じ日付のときだけ、終了の日付と offset を省いて `HH:MM` だけにする。
    - offset が違えば、両方を完全な形で描く。
    - page は時刻を入力に持たない (D1) ので、終了の後も同じ行を出す (値を空にするのは platform)。
- **D4. `/login`。**
  - 参加者の Ingress に Exact `/login` を足す。handler は本体にある。
  - auth-policy が上書きした header の `isAdmin` が真なら `302 Location: /admin`、そうでなければ `302 Location: /portal`。Location は相対の定数 2 つだけで、query・Host・その他の header を読まない。`Cache-Control: no-store`。
  - 未ログイン: 401 → sign-in (rd = `/login`)。login 済み: 即 302。ロスターにいない identity: 403。
  - `x-ctf-audience: participant`、`x-ctf-authz: none`。
- **D5. 運営の dashboard は本体の `GET /admin` (operator / admin) に移す。**
  - P18-1 の門 (`view.go:339-352`) は残す。今の門は `isAdmin` が nil なら開く (`view.go:347`) ので、S3 で nil のときも 403 にする形 (fail-closed) に直す。
  - 本体の mux は `GET /` を持たない。未登録の path は mux の既定の 404。
  - **POST だけの path への GET (例 `GET /api/admin/reset`) は、404 から 405 (`Allow` 付き) に変わる** (C5)。
  - 公開の mode の `GET /` は、root 以外に 404 を返す。
- **D6. app の host の Ingress は 3 つの allow-list にし、互いに素にする。catch-all は置かない。**

  | Ingress (scoreboard ns) | 描く条件 | rule の host | path | auth-url | auth-signin | annotation の passthrough | backend の Service | 届く audience |
  |---|---|---|---|---|---|---|---|---|
  | `scoreboard-public` (新) | `journeyHost` が空でない | `.Values.ingress.journeyHost` | `/` Exact、`/static/` Prefix | なし | なし | 受けない | `scoreboard-public` | `public` |
  | `scoreboard-journey` | `journeyHost` が空でない (今と同じ) | `.Values.ingress.journeyHost` | 今のもの − `/static/` + `/login` Exact | `/check-participant` | あり | `journeyAnnotations` | `scoreboard` | `participant` |
  | `scoreboard` | `ingress.enabled` (今と同じ) | `.Values.ingress.host` | `/admin` Exact、`/api/state` Exact、`/api/admin/` Prefix | `/check-admin` | あり | `annotations` | `scoreboard` | `operator` |

  - **公開の Ingress は、専用の host の key を持たない。rule の host は `.Values.ingress.journeyHost` で、空の host の rule は描かない。**
  - **`ingress.enabled` で `ingress.host` が空の描画は `fail` する** (host の無い rule は全部の host に当たるため。`journeyHost` の有無に依らない)。**`journeyHost` が空でなく、かつ `ingress.host` と違う値の描画も `fail` する** (相対の `/login`・`/admin` が別の host を指さないため)。chart の既定値 (`host` は `scoreboard.example.invalid`、`journeyHost` は空) は運営の Ingress だけを描き、`fail` しない。
  - values.yaml:241-244 の host-split の注記は、段 2 の ADR まで取り下げる。段 2 の ADR がこの `fail` を外す。
  - `internal`・`infra` の route は、どの Ingress からも届かない。
  - 3 つの allow-list と docs の `/docs-admin`・予約の `/oauth2` は、Ingress の名前を区別して互いに素にする。
  - **公開の path の正典は `charts/scoreboard/templates/ingress-public.yaml`** (Participant path と同じ型)。Go の `publicface.IngressPaths` はその写しで、V7 が完全一致を確かめる。harness はこの Go の表だけを読む (D11)。
- **D7. 公開の Deployment `scoreboard-public` の形と隔離の規則。**
  - Pod の形:
    - 同じ scoreboard の image で、`args: ["serve-public"]`。
    - `replicas: 1`、`RollingUpdate` (`maxUnavailable: 0`、`maxSurge: 1`)。状態が無いので I1 の対象外とし、I1 は SQLite の writer の Deployment `scoreboard` の規則と読む (CTO の承認事項)。
    - **pod と container の securityContext は、本体と同じ `falco-ctf-common.podSecurityContext` (fsGroup なし) と `falco-ctf-common.containerSecurityContext`** (runAsNonRoot・65532・seccomp RuntimeDefault・readOnlyRootFilesystem・allowPrivilegeEscalation false・drop ALL)。
    - `automountServiceAccountToken: false`、volume なし。env は `LISTEN_ADDR` と D3 の 2 つだけ。resource の上限は小さくする。
  - **probe**: readiness と liveness は `tcpSocket` (http の port)。公開の mode は page を描き、registry を読んだ後にだけ listen する。だから「socket が開いている = 配れる」になる。`/` は limiter を通るので使わない。`/healthz` は mode の分割を崩すので使わない。
    - liveness は、process の死と port が閉じたことしか見ない。listen の後に固まった process は検出しない。replicas 1 なので、その間は `/` と `/static/` が止まる。
    - 検出の出所は ingress-nginx の Ingress `scoreboard-public` の 5xx と upstream の timeout の数で、S1・S2 と同じ出所 (H8)。運営が Pod を再起動する。
  - Service `scoreboard-public` (port `http` 80 → 8000)。
  - **label と selector の規則 (隔離の前提)**:
    - 公開の Pod の label と、公開の Deployment・Service・NetworkPolicy の object の label は `app.kubernetes.io/name: scoreboard-public` (`falco-ctf-common.labels` に name `scoreboard-public` を渡す) と `part-of: falco-ctf`。`app.kubernetes.io/name: scoreboard` を持たない。
    - 公開の Deployment の selector、Service の selector、NetworkPolicy の podSelector は `app.kubernetes.io/name: scoreboard-public` だけ。
    - 本体を選ぶ 4 つ (Service `scoreboard`・`scoreboard-allow`・PDB・ServiceMonitor) は今の `app.kubernetes.io/name: scoreboard` のまま。
    - selector は `matchLabels` の等号だけを使う (`matchExpressions` は使わない)。
    - 結果として、各 selector が選ぶ集合は次のとおりになる。

      | selector | 選ぶもの |
      |---|---|
      | Service `scoreboard` | Deployment `scoreboard` の Pod |
      | `scoreboard-allow` | Deployment `scoreboard` の Pod |
      | PDB | Deployment `scoreboard` の Pod |
      | Service `scoreboard-public` | Deployment `scoreboard-public` の Pod |
      | `scoreboard-public-allow` | Deployment `scoreboard-public` の Pod |
      | ServiceMonitor | Service `scoreboard` |
      | default-deny | 両方の Pod |

  - NetworkPolicy `scoreboard-public-allow`: ingress は ingress-nginx の ns から 8000 だけ。egress の規則は持たない (ns の default-deny で全拒否)。公開の Pod には PDB も ServiceMonitor も置かない。
  - これにより次が成り立つ。
    - 匿名の要求は採点権威のプロセスに届かない (ADR-0028 D4 の理由を守る)。
    - 公開の経路から内部の route と identity を読む route には、構造として届かない。
    - **本体の Service を backend にする Ingress は、`/check-participant` か `/check-admin` の auth-url を持つものだけ**。これで C7 の前提を保つ。
  - **公開の Pod が持つもの (主張の範囲)**:
    - env は `LISTEN_ADDR` と D3 の 2 つだけで、volume・secret・DB を持たない。publicface の閉包のうち module の中の package は filesystem を開かない (D1)。標準と第三者の package の中身は、この主張の外。
    - image には `/app/challenges` と `/app/stories` が在る (C17)。これは公開 repo の bytes (flags の既定値と練習版の答えも公開済み) で、イベントの flags と答えは無い。
    - 残余 (読み取り): 公開の Pod の process を乗っ取られても、その Pod の中で読めるのは公開 repo の bytes だけ。
    - 残余 (同じ origin の内容): 公開の Pod は、app の origin の `/` と `/static/` の内容に責任を持つ。
      - 乗っ取られれば、`/` に script を含む HTML (CSP も自分で付ける) を、`/static/` に別の CSS・フォント・画像を返せる。
      - `/` を開いた運営の browser では、その script は同じ origin として、session の権限で `/api/admin/*` を呼べる (origin-guard は同じ origin を通す)。
      - つまり公開の Pod は、ingress-nginx・oauth2-proxy と同じく、app の origin の TCB に入る。
      - portal は `/static/` から script を読まない。registry は `.css`・`.woff2`・`.svg` 以外を拒否する (`internal/scoreboard/view/staticassets.go:36,83-87`)。ただし、乗っ取られた process はその検査を通らない応答を返せる。
    - この残余を受け入れる理由は 4 つ。
      - (1) CEO の決定 (C1) が `/` を app の origin に置くことを求める。
      - (2) 受け口は、前もって描いた bytes を返す GET 2 本だけ。要求の body を読まず、要求の値を応答に写さない。
      - (3) image は distroless (shell なし)・readOnlyRootFilesystem・SA の token なし・egress の全拒否。乗っ取った後に道具を持ち込むことと、Pod から外へ送ることを止める (被害者の browser からの持ち出しは止めない)。再起動で元の bytes に戻る。
      - (4) 同じ権限を持つ ingress-nginx と oauth2-proxy のほうが受け口が広い。
    - 緩和 (SRI、S5a): portal と運営の dashboard の `<link rel="stylesheet">` に `integrity` を付ける。値は、registry が起動時に埋め込みの bytes から計算する sha384。本体が描く HTML が指す CSS は、公開の Pod が差し替えても browser が読み込まない。
      - SRI が覆わないもの: CSS の中から読むフォント (`url()` の先に integrity を付けられない)、`<img>` の avatar の svg (`<img>` の svg は script を動かさない)、公開の Pod が描く `/` そのもの (top-level の document)。
      - これらは上の理由 (1)〜(4) で受け入れる。
    - 緩和: readOnlyRootFilesystem・egress の全拒否・route 2 本・SA の token なし。
  - I8 の前提の文は、「app の chart の Ingress のうち backend が scoreboard (本体)・ttyd・docs のものは全部、auth-url が auth-policy を指し…」とし、「公開の Ingress `scoreboard/scoreboard-public` は auth-url を持たず、backend は公開の Deployment だけで、その Pod は D7 の label の規則で本体の selector に選ばれず、identity を読む route を持たない」を足す。
- **D8. API の契約。**
  - `x-ctf-audience` に `public` を足す。
  - specparity の規則 (scoreboard の spec): `public` の route は、authz `none`・origin-guard `false`・collector forward `false`・identity を指す path の引数なし、のすべてを満たす。
  - **I14 の分割**: scoreboard の binary は 2 つの mode で mux を 1 つずつ作る。`public` の route は公開の mode の mux にだけ、それ以外は本体の mux にだけある。2 つの和 = spec の operation の集合。
  - spec を Service (公開の Deployment と本体) ごとに分けない。spec の単位は binary (同じ build・同じ route の型・同じ release) であり、1 つの spec の上でなら「和 = spec」と「audience による mode の分割」を 1 つの検査で確かめられるから。2 つの spec に分けると、同じ operation が両方に載る誤りや、どちらにも載らない誤りを、spec を跨ぐ別の検査でしか捕まえられない。
  - spec の変更: `/` を公開の page (`public`、root 以外の 404 を残す) にする。`/admin`・`/login` を足す。`/static/{asset}` を `public` にする。info に mode の分割を書く。
  - 件数 (最終): 本体の mux 33、公開の mux 2、spec 35、origin-guard 15、collector forward 2、auth-policy 5。途中の段の件数は D12。
- **D9. 公開の mode の応答。**
  - `GET /` の 200:
    - CSP は定数 `default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`。
    - `X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`X-Robots-Tag: noindex` (Q4)。
    - **`Cache-Control: no-cache` と `ETag`** (bytes の hash。一致すれば 304)。page は build ごとに変わる資産名を指すので、古い HTML を再検証なしで使わせない (C9)。
  - 公開の mode が返す 404 と 429 には、mux の外側の wrapper が `Cache-Control: no-store` を付ける (本体と共有の limiter は変えない)。
  - `/static/` は今と同じ (`immutable`)。302 が無くなるので、C9 の危険は消える。
  - 流量: `GET /` を client IP ごとの token bucket (`ratelimit.ClientIPKeyed`、caller の label は `public_page`、初期値 10 req/s・burst 100) で包む。影響は公開の Pod に閉じる。
- **D10. 不変条件。**
  - **I1**: 公開の Deployment は対象外と書く (D7)。
  - **I8**: 前提の文を D7 のとおりにする。
  - **I14**: D8 の分割を足す。
  - **I15**: 次の文に置き換える。「scoreboard の chart が `journeyHost` を渡して描く app の host の Ingress は、公開・参加者・運営の 3 つ。各 Ingress の allow-list が届かせる route の audience は、それぞれ `public` (公開の mode の mux)・`participant`・`operator` (本体の mux) に限る。逆に、各 audience の route はすべて対応する Ingress に含まれる。`internal`・`infra` はどの Ingress にも無い。3 つの allow-list と `/docs-admin`・予約の `/oauth2` は Ingress の名前を区別して互いに素で、Prefix `/` を持たない。3 つの rule の host は同じ空でない値。本体の Service を backend にする Ingress は auth-url を持つものだけ。例外・除外リストを持たない」。
  - **Hard Invariant の提案 (番号は昇格の時に空いている番号を振る。ADR-0056 D15 と同じ扱い。I18 は ADR-0039 D9 と ADR-0058 がすでに提案している)**: 「audience `public` の route は公開の mode の mux にだけある。その mode の package の import の閉包のうち module の中の package は D1 の allowlist に限り、filesystem を開かず、読む env は `LISTEN_ADDR` と D3 の 2 つだけ。閉包は D1 の禁止の標準・第三者の package を含まない。その Pod は volume・secret・SA の token を持たず、本体の Service・NetworkPolicy・PDB・ServiceMonitor の selector に選ばれない」。
  - 昇格の条件: V1〜V3・V7〜V9・V12 (b) が緑であること。
- **D11. 開発と E2E の経路。**
  - e2e の harness の proxy は、`publicface.IngressPaths` の表 (D6 の写し) で path を振り分け、公開の mode の子 (`*PublicFace`) と本体の子 (`*Scoreboard`) に転送する。
  - `Upstream` の閉集合は `*Scoreboard`・`*Site`・`*PublicFace` の 3 つにする (ADR-0031 D1 (b) を限定して広げる。method は unexported のまま。ADR-0031 V8 は変わらない)。
  - 公開の子の env の allowlist は D3 の 2 つと `LISTEN_ADDR` だけ (ADR-0031 D1 (b) と同じ規律)。
  - compose は `scoreboard-public` の service を足して別の port に出すだけで、path の振り分けを持たない (写しを作らない)。compose は UI の確認の経路ではない (ADR-0031 D1 (a))。
- **D12. 実装の段 (各段の merge の時点で、表の V が緑。I14・I15 の文と検査を新しい文に切り替えるのは S5 だけ)。**

  | 段 | 範囲 | 規模の見込み | Class / R1 | 前提 | merge の時点で緑の V (と件数) |
  |---|---|---|---|---|---|
  | S0 | 本 ADR と README の索引 | ~450 行 / 2 file (docs。400 行を超える理由を PR の本文に 1 行書く) | Class-2 / 推奨 | — | — |
  | S1 | audience `public`、specparity の規則、spec の enum | ~150 / 5 | Class-2 / 必須 | S0 | V3 (c)。本体 33・公開 0 |
  | S2 | 運営の allow-list (この時点では `/` Exact・`/api/state`・`/api/admin/`)、I15 の検査器を Ingress と audience の表で動く形に直す (この段では参加者・運営の 2 行。今の I15 に検査を足すだけで、文は変えない)、互いに素の検査、host の `fail`、既定値の描画の case、`/oauth2` の予約 | ~390 / 8 | Class-2 / 必須 | S1 | V7 の (a)〜(c) のうち 2 行の分。Ingress は既定値で 1、journeyHost を渡して 2 |
  | S3 | `/admin`・`/login` (本体の `GET /` は dashboard の別名として S6b まで残す) | ~350 / 9 | Class-2 / 必須 | S2 | V4・V5。本体 35・公開 0・spec 35 |
  | S4a | 静的資産の registry を `internal/scoreboard/assets` へ移す (振る舞いは不変) | ~250 / 8 | Class-1 / 不要 | S3 | 既存の static の test |
  | S4b-1 | `publicface` (route 0 本)、mode の振り分け (`serve-public` と未知の引数の拒否)、mux を作る package が 1 binary に 2 つあることへの構造の検査の改修 (V3 (g)) | ~380 / 10 | Class-2 / 必須 | S4a | V3 (a)(b)(d)(g)。本体 35・公開 0・spec 35 |
  | S4b-2 | chart の Deployment・Service・NetworkPolicy (Ingress は無い)、probe、label | ~330 / 7 | Class-2 / 必須 | S4b-1 | V3 (e)、V9 |
  | S4c | harness の振り分けと `*PublicFace`、compose の service | ~220 / 6 | Class-1 / 推奨 | S4b-2 | V7 (d) |
  | S5a | portal と運営の dashboard の stylesheet の link に SRI (registry が sha384 を計算する) | ~110 / 5 | Class-2 / 必須 (template と CSP) | S4a | V15 |
  | S5 | `/static/` を公開の mode と公開の Ingress へ移す。**I14・I15 の文と検査を新しい文に切り替える**。ADR-0034 V12 の拡張。`httpx.go` のコメント (Consequences)。conventions の I1・I8・I14・I15・Participant path・Identity 表の行 | ~370 / 13 | Class-2 / 必須 | S4c・S5a | V3 (f) (公開の mux が空でないことの assert をここで足す)、V6 の公開の mode の 4 行 (404 と `no-store`)、V7 全部、V8。本体 34・公開 1・spec 35。journeyHost を渡して Ingress 3 |
  | S6a | 日程 (公開の mode だけ、fail-soft)、chart の値、conventions の「chart の値と env」の行 | ~150 / 5 | Class-2 / 不要 | S5 | V11 |
  | S6b | 公開の page `GET /` (template・CSP・wrapper・limiter)、公開の Ingress に `/` Exact、本体の `GET /` を削除、運営の allow-list から `/` を削除、spec | ~400 / 12 | Class-2 / 必須 | S6a | V1・V2・V6・V10 (本体 33・公開 2・spec 35) |
  | P1 (platform) | rego (公開の Ingress の規則、本体を backend にする Ingress は auth-url 必須)、`preflight-identity.sh` (V12 (b) の EndpointSlice)、`verify-auth.sh` (V13)、helmfile の日程の値 | ~360 / 8 | Class-2 / 必須 | S6b・release の tag・V14 の記録 | V12、V13 |
  | P2 (platform) | 文書 (`CLAUDE.md` を含むので merge は CEO)。H4・H8 の棚卸し | ~150 / 6 | Class-1 / 不要 | P1 | — |

  - 両リポ同時 PR: S2 の起票と同時に P1 を draft で開き、S2〜S6b と相互リンクする。
  - merge の順: app (S0〜S6b) → release の tag → P1・P2 → prod の pin。
  - 逆順の場合:
    - app の pin が先: rego が auth-url の無い未分類の Ingress を deny し、課金の前で止まる。
    - platform が先: verify の新しい検査が FAIL する (害なし)。
  - 中間の app の main は deploy しない。
  - chart と image の SHA のずれは fail-closed で、既存の gate (app の clone の HEAD = `appImageTag`) が止める。
    - 古い chart + 新しい image: 本体に `/static/` が無く、portal の資産が 404。
    - 新しい chart + 古い image: 古い image は `serve-public` を知らずに本体の起動を試み、volume も secret も無いので起動に失敗し、`/` と `/static/` が 503 になる。明示の拒否ではない (未知の引数の拒否は新しい image から)。止めるのは appImageTag の gate。
  - rollback は chart と image を同時に戻す。

## Consequences

- 諦めたこと:
  - 運営の bookmark の `/`。
  - appHost 経由の `/metrics` など (H4)。
  - 公開の page の CSP の報告。
  - 動的な内容 (S4)。
  - host-split の構成 (段 2 まで)。
  - ADR-0013 の運営の catch-all、ADR-0021 C3、ADR-0028 D4 の置き場。
- 増えたもの:
  - Pod 1 つ。
  - package 2 つ (publicface・assets)。
  - harness の 3 つ目の upstream。
  - POST だけの path への GET が 405 になる (D5)。
- **rollout の窓**: 本体 (Recreate) と公開の Pod (RollingUpdate) は切り替わる時刻が違う。資産の CSS が変わる release では、古い portal の HTML が新しい公開の Pod に古い hash の名前を要求して 404 になる窓 (数秒〜数十秒) がある。再読み込みで直る。公開の page 自身は `no-cache` なので、古い HTML は残らない。
- 守ること:
  - D6 の表と host の規則。
  - D7 の Pod の形と label・selector の表。
  - D8 の分割と specparity の規則。
  - D1 の package の境界 (module の中の allowlist・禁止の import・`os` の識別子の allowlist) と、S5a の SRI。
  - D10 の文。
- `httpx.HasProxyIdentityHeader` の前提 (C7) は D7 の規則の上で成り立つ。S5 で、そのコメントに「この前提は ADR-0059 D7・V8・V9 に依存する」と書く。
- 段 2 (運営の host): D6 の `fail` を外し、`/login` の運営の Location の形と originguard の 2 つのリストを段 2 の ADR で決める。
- 段 3: `/t/<seat>/` は、互いに素の検査の 4 つ目の集合になる。
- runbook (platform):
  - 運営の URL を `/admin` にする。
  - `verify-auth.sh:373-383` を書き換える。
  - Single-origin の行。
  - `prod-deploy.md` の `/static/` の 302 の注記。
  - H4・H8 の棚卸し。

## Signposts

S1・S2 の観測の出所は ingress-nginx の status 別の要求数 (Ingress `scoreboard-public` の行。metrics が有効ならその counter、無ければ controller の access log。H8)。公開の Pod は `/metrics` を持たない。

- S1. 公開の `/` への要求が event 中に持続的に 10 req/s を超える、または ingress-nginx の p99 が上がる (H7) → Cloudflare の rate limit を足す。
- S2. 1 回の event で Ingress `scoreboard-public` の 429 が非 0 になり、正規の参加者から「開けない」報告が出る (H5) → 閾値を上げるか、edge の rate limit に移す。
- S3. 「ロスターにいない」403 の問い合わせが 1 回の event で 3 件以上 → 説明の page を出す (別の ADR)。
- S4. CEO が、stand-up していない期間の告知や動的な内容を求める → 新しい ADR (O3 か、script・nonce・`no-store` の page)。

## Verification

app の項はすべて `make test` (required の `test`) で確かめる。helm を使う項は Dockerfile.test の helm で動く。「ADR-0034 V12」は ADR-0034 の項で、本 ADR の V12 (platform) とは別。どの検査も、違反を植えた入力で赤になる case を test として持つ。

- V1. 公開の mode `GET /`:
  - header なしで 200。CSP が D9 の定数と完全一致。`Cache-Control: no-cache` と `ETag` があり、同じ `If-None-Match` に 304 を返す。`X-Frame-Options`・`X-Robots-Tag` が D9 のとおり。
  - 偽造した admin の `X-Auth-Request-Email`・seat の header・cookie を付けても body が同一。
  - 流量を超えた 429 に `Cache-Control: no-store`。
- V2. 公開の page の内容:
  - 次を含まない: 全課題の card の `title` と課題 id、全 Story の `story.yaml`・`narrative.yaml` の文字列の値、`FALCO{`、全 `hints[]` の 10 rune の n-gram (`internal/hintleak` の検査器)、`/admin`・`/api/`・`/docs-admin`・`/portal`。
  - `<script`・`<style`・`style=`・`<form`・`<iframe` が無い。`href` の集合 = {`/login`} ∪ 資産の URL。日程を入れても同じ。
  - 植えた case: card の title を 1 つ入れた page が赤になる。
- V3. 公開の mode の構造 (植えた case つき):
  - (a) import の閉包 (`go list -deps`。`e2e_boundary_test.go` と同じ型):
    - publicface の閉包のうち module の中の package の集合が、D1 の allowlist の部分集合であること。
    - D1 の禁止の標準・第三者の package を含まないこと。
    - 植えた case: `internal/catalog` を import した fixture、`internal/board` を import した fixture (自分で DB を開く package)、`database/sql` を import した fixture。どれも赤。
  - (b) filesystem と env (閉包のうち module の中の全 package の source の AST):
    - `os` の識別子が `Getenv`・`LookupEnv`・`Exit`・`Args`・`Stdout`・`Stderr` の外に無い。
    - `net/http` の `Dir`・`FS`・`ServeFile`・`FileServer`、`io/fs` の Open 系、`os/exec` を使わない。
    - `os.Getenv`・`os.LookupEnv` を直接呼ぶのは `serverutil` だけ。
    - `serverutil.Env`・`EnvInt` の呼び出しの key の literal の集合が {`LISTEN_ADDR`, `PUBLIC_EVENT_STARTS_AT`, `PUBLIC_EVENT_ENDS_AT`}。key が literal でない呼び出しは赤。
    - 植えた case: `os.ReadFile`・`os.OpenFile`・`http.Dir` を足した fixture、別の key で `serverutil.Env` を呼ぶ fixture。どれも赤。
  - (c) specparity: `public` の route の規則が、植えた表 (`public` で authz `admin` など) で赤。
  - (d) 入口: `cmd/scoreboard/main.go` の mode の振り分けは 1 つの関数で、表の test が固定する。
    - 引数なし → 本体。
    - `edition …` → edition。
    - `serve-public` (後ろに引数なし) → 公開の mode。
    - それ以外 (未知の第 1 引数、`serve-public` の後ろの引数) → stderr に理由を出して exit 2。
    - `serve-public` の分岐は `publicface` の呼び出しだけをして終わる。
    - 植えた case: 分岐の前に別の初期化を置いた fixture、未知の第 1 引数で本体の起動に進む実装。どちらも赤。
  - (e) chart の描画:
    - 公開の Deployment の env の key の集合 = {`LISTEN_ADDR`, `PUBLIC_EVENT_STARTS_AT`, `PUBLIC_EVENT_ENDS_AT`}。volume・`envFrom`・secret の参照なし、`automountServiceAccountToken: false`、`args: ["serve-public"]`。
    - pod の `runAsNonRoot`・`runAsUser: 65532`・`seccompProfile: RuntimeDefault`。container の `readOnlyRootFilesystem: true`・`allowPrivilegeEscalation: false`・`capabilities.drop` ⊇ {`ALL`}。
    - readiness・liveness が `tcpSocket`。
    - 植えた case: env に `FLAGS_FILE` を足す、volume を足す、`automountServiceAccountToken: true`、`readOnlyRootFilesystem: false`、probe を `/healthz` にする。どれも赤。
  - (f) S5 から: 公開の mode の mux = audience `public` の route で、空でない。本体の mux に `public` は無い。2 つの和 = spec。
  - (g) mux を作る package が 1 binary に 2 つあることへの構造の検査 (S4b-1 から):
    - `muxOwningDir` (`internal/apispec/mux_ownership_test.go:166-195`) は、binary の閉包で最初に見つけた 1 package しか返さない。これを、閉包の中の全部の mux を作る package を返す形に変える。
    - `TestParityTestsExistForEverySpec` (`internal/apispec/parity_coverage_test.go:127-150`) は、その全部の package に `requiredParityTestFuncs` を要求する。植えた case: mux を作る package を 2 つ持ち、片方に parity test が無い fixture が赤。
    - `TestAPISpec_V1_RouteSetMatchesSpec` (`internal/scoreboard/apispec_parity_test.go`) は、本体の route と spec の `public` 以外の operation を比べる。publicface の V1 は `public` の operation と比べる。両者の和 = spec、共通部分 = 空を別の test が確かめる。植えた case: publicface の route を本体にも登録した fixture が赤。
    - `TestApispecNewMuxSingleCallPerMuxOwningPackage` は package ごとの検査なので、そのまま (`internal/apispec/newmux_singlecall_test.go:102,215`)。
    - `TestSpecExistsForEveryMuxOwningBinary` (`mux_ownership_test.go:248`) は、1 binary = 1 spec のまま (D8)。
- V4. `/login`:
  - 参加者 → `302 /portal`、admin → `302 /admin`、header なし → `302 /portal`。
  - `?rd=https://evil.example`・`?next=//evil.example`・`Host: evil.example`・`X-Forwarded-Host` を付けても Location が不変。Location の集合が {`/portal`, `/admin`} の部分集合で、body に要求の値が出ない。
- V5. `/admin`: admin → 200。参加者と header なし → 403。`isAdmin` を配線しない (nil の) handler でも 403 (S3 から。植えた case)。本体の mux に `GET /` が無い (S6b から)。
- V6. 404 と 405:
  - 公開の mode で `/nope`・`/static`・`/static/`・`/static/a/b` が 404 で `Cache-Control: no-store`。
  - 本体で `/`・`/admin/`・`/adminx`・`/login/` が 404。
  - 本体で `GET /api/admin/reset` が 405 で、`Allow` に POST がある。
  - `TestStaticAssets_ShapesOutsideTheAssetRoute` を公開の mode に移して残す。
- V7. Ingress (I15 の新しい文):
  - (a) `helm template` (scoreboard と docs) で次を確かめる。3 つの Ingress と 3 つの audience の双方向の一致。`internal`・`infra` が無い。Ingress の名前を区別して互いに素。`/oauth2` で始まる path と Prefix `/` が無い。
  - (b) host:
    - 既定値の描画では運営の Ingress だけが描かれ、`fail` しない。
    - `journeyHost` = `host` の描画では、3 つの全 rule の host が同じ空でない値で、host の無い rule が無い。
    - `journeyHost` ≠ `host` (両方空でない) の描画は `fail`。`host` が空の描画は、`journeyHost` が空でも空でなくても `fail`。
  - (c) 変異の test で赤になること: 公開に `/api/state` を足す、参加者から `/login` を落とす、運営に Prefix `/` を戻す、公開の `/` を Prefix にする、`/static/` を公開と参加者の両方に置く、`/login` を参加者と運営の両方に置く、公開の rule の host を空にする。
  - (d) 写し: `publicface.IngressPaths` (path と pathType) が、`ingress-public.yaml` の描画と完全一致する。harness の振り分けの関数が、表の各 path と表の外の path (`/portal`・`/api/state`・`/staticx`) を表どおりに振り分ける。植えた case: 表に `/portal` を足すと赤。
- V8. ADR-0034 V12 の拡張 (`internal/apispec/ingressparity/authurl_test.go`):
  - 参加者 → `/check-participant`、運営 → `/check-admin`、どちらも backend は `scoreboard`。
  - 公開は annotation を 1 つも持たず、全 path の backend が `scoreboard-public`。
  - journeyHost を渡した描画で scoreboard の chart の Ingress は 3 つ。
  - 変異: 公開の backend を `scoreboard` にする、参加者の backend を `scoreboard-public` にする、公開に auth-url を足す、運営の auth-url を消す。どれも赤。
- V9. selector の集合 (`internal/apispec/ingressparity/netpol.go` を拡張する):
  - `helm template` の出力で、各 Service・NetworkPolicy・PDB の selector が選ぶ Deployment (Pod の template の label で照合) の集合と、ServiceMonitor が選ぶ Service の集合を計算し、D7 の表と**完全一致**することを確かめる (「選ぶ」と「選ばない」の両方)。`matchExpressions` があれば赤。
  - 公開の NetworkPolicy の ingress は ingress-nginx の ns だけで、egress の規則が無い。
  - 変異: 公開の Pod に `app.kubernetes.io/name: scoreboard` を付ける、公開の Service の selector を本体の label にする、`scoreboard-allow` の podSelector を `{}` にする、ServiceMonitor の selector を外す。どれも赤。
- V10. spec parity (S6b の後): 本体 33、公開 2、spec 35、origin-guard 15、forward 2、auth-policy 5。`x-ctf-audience` の enum に `public`。途中の段の件数は D12 の表。
- V11. 日程 (表の test):
  - 表示: 同じ offset で同じ日、同じ offset で日をまたぐ、offset が +09:00 以外、開始と終了の offset が違う (現地の日付が同じでも両方を完全な形)。
  - 不正 (片方だけ、offset なし、秒が 0 でない、開始 = 終了、開始 > 終了、文法外) は、起動したまま日程の行が無く、ERROR の log が 1 回出て、log に値が無い。
- V12. platform:
  - (a) rego (conftest と selftest): `scoreboard/scoreboard-public` は `auth-*` を含む annotation を持たず、path は {`/` Exact, `/static/` Prefix} だけで、全 backend が `scoreboard-public` のときだけ通る。backend が `scoreboard` の Ingress に auth-url が無ければ deny。それ以外の auth-url の無い Ingress は今どおり deny。植えた case つき。
  - (b) `preflight-identity.sh` (cluster の実物):
    - Ingress について (a) と同じ規則を確かめる。
    - Service `scoreboard` と `scoreboard-public` の EndpointSlice の `targetRef` の Pod の集合が互いに素で、どちらも空でない。前者は Deployment `scoreboard` の ReplicaSet が持つ Pod だけ、後者は Deployment `scoreboard-public` の Pod だけ。
    - selftest で、偽の kubectl の出力 (重なり・空・別の owner) が FAIL になることを固定する。
- V13. platform `verify-auth.sh` (colima で通し、次の stand-up でも通す):
  - 未認証:
    - `GET /` → 200 で CSP あり。body に `FALCO{` が無い。日程の行が env の描画と一致する (env が空なら行が無い)。`cf-cache-status` を記録する。
    - body が指す資産の URL がすべて 200 (rollout の直後にも実行する)。
    - `/login` → `rd` が `/login` の sign-in への 302。
    - `/portal` → sign-in。
  - 参加者の session: `/login` → `302 /portal`、`/admin` → 403。
  - admin の session: `/login` → `302 /admin`、`/admin` → 200。
  - 内部の経路の negative (appHost 経由。正規化の変種を含む): `POST /falco/events`、`POST /internal/exfil/x`、`/static/..%2f..%2ffalco/events`、`/static/%2e%2e/internal/exfil/x`、`/static/../api/state`、`/metrics`、`/nope` がすべて 4xx。前後で `scoreboard_falco_events_received_total` と exfil の記録が増えない。
  - `/login?rd=https://evil.example` の Location に `evil` が無い。
- V14. colima の PoC (P1 の merge の前の条件。記録は platform に commit する):
  - (a) ingress-nginx が描いた設定に `location = /` (auth_request なし、upstream は `scoreboard-public`) があり、app の host に本体を指す Prefix `/` の location が無い (H1)。
  - (b) 公開の `/` と `/static/` に 60 秒間 200 req/s の負荷を掛けながら、falcosidekick の経路で 100 件の event を送る。100 件すべてが ingest に記録され、本体の Pod の CPU の増分と ingest の遅延を記録する (H7)。
- V15. SRI (S5a から): 本体が描く portal と運営の dashboard の HTML の `<link rel="stylesheet">` は、すべて `integrity="sha384-…"` を持ち、その値が registry の埋め込みの bytes の sha384 と一致する。植えた case: integrity の無い link を足した template、bytes と合わない値。どちらも赤。

## CEO への問い

回答はこの ADR の Advice に記録する。既定の案は、回答が無い間の設計の前提。2026-12-14 に 4 問とも既定の案のとおり回答された (Advice)。

- **Q1. 公開の期間。** この公開の page は、イベントの基盤を立ち上げている間 (stand-up 中) だけ見えれば足りますか。基盤を止めている期間の告知のためにも見える必要がありますか。後者なら、基盤の外に置く別の設計 (別の ADR) が要ります。**既定の案**: stand-up 中だけ。
- **Q2. page に載せるイベントの情報。** 載せるのは開始と終了の日時の 2 つだけでよいですか。自由に書ける文の欄は作らない予定です。**既定の案**: 開始と終了の日時だけ。
- **Q3. 運営の画面の URL。** 運営の dashboard を `https://app.ctf-event.dev/admin` に移してよいですか。公開の page のログインから入ると自動でそこへ送られます。bookmark が 1 つ変わります。別の host (`admin.ctf-event.dev`) に分けるかは別の判断です。**既定の案**: はい。
- **Q4. 検索エンジン。** 公開の page を検索に載せない設定 (`noindex`) にしてよいですか。**既定の案**: 載せない。

## Advice

- architect (2026-12-11、非拘束): 段 1 (a) を提案した。CEO 決定 2026-12-14 で置き換わり、`/admin` と定数の Location を引き継いだ。
- CoS (2026-12-14): `/login` を `/oauth2/start?rd=<定数>` にする案が示された。不採用 (O2 の (a))。
- review-5x 1 回目 (対象 49a5218d、差し戻し) の反映 (rev1):

  | 指摘 | 対応 |
  |---|---|
  | R1 HIGH: `/check-public` が header の無い経路を本体に作る | 別の Deployment に分けた (O2・D7) |
  | R1 MED: H2 が検証できない | H2 を取り下げ、V13 に negative を足した |
  | R1 MED / R4 HIGH / R2 MED: H と Q の定義が無い | Hypotheses と「CEO への問い」の節を足した |
  | R2 MED: ADR-0028 D4 の理由 | 理由を守る形にした (D7)。V14 (b) |
  | R2 MED: 日程の誤りで採点が止まる | 公開の Pod にだけ渡し、fail-soft にした |
  | R2 MED: 中間の状態 | auth-policy への依存を無くし、D12 に書いた |
  | R4 MED / R3 LOW: I18 の衝突 | 番号を固定しない (D10) |
  | LOW 群 | D3・D6・D9・V1・V6・V7 |

- review-5x 2 回目 (対象 5e20f3c2、差し戻し) の反映 (rev2):

  | 指摘 | 対応 |
  |---|---|
  | R1 HIGH: 隔離が label と selector に依存し、検査が無い | D7 に label・selector の規則と選ぶ集合の表。V9 で完全一致と変異 4 つ |
  | R1 MED: cluster の実物の endpoint | V12 (b) で EndpointSlice の互いに素・owner・空でないことを確かめ、selftest を付けた |
  | R2 MED / R4 MED: probe と観測 | tcpSocket に決めた (D7・V3 (e))。S1・S2 の出所は ingress-nginx (H8) |
  | R2 MED: 「持たない」が過大 | 主張を「env・volume・secret・DB を持たず、fs を開かない」に狭め、image の中身・残余・緩和を D7 に書いた。提案の文も同じ範囲。V3 (b) |
  | R4 MED / R1 LOW: host と既定値 | D6 の描く条件・rule の host・`fail` の条件。C21 に host-split の取り下げ。V7 (b) |
  | R4 MED: 写しと ADR-0031 | 正典は chart、Go の表は写しで V7 (d)。harness はそれを読み、compose は振り分けない (D11)。関連に ADR-0031 |
  | R4 MED: 段の表 | D12。I14・I15 の切り替えは S5 だけ |
  | R4 MED / R1 LOW: package と securityContext | D1 の publicface・assets と import の閉包 (V3 (a))。共通の helper と V3 (e) |
  | R2 LOW: offset の違う日程 | D3・V11 |
  | R2 LOW: `max-age` と hash 名 | `no-cache` と `ETag` (D9・V1)、rollout の窓 (Consequences)、V13 の資産の確認 |
  | R2 LOW: 405 | D5・V6 |
  | R3 LOW: README と各 ADR の整合 | Accepted にする PR で、0013・0021・0028 の本文と README を同時に更新する (今は対応なし) |

- review-5x 3 回目 (対象 4ceba522、merge 推奨。R1 = APPROVE with comments) の反映 (rev3):

  | 指摘 | 対応 |
  |---|---|
  | R1 MED: private の prod の設定の値を公開している | C7 を条件の形にした。prod の値は private に記録する |
  | R1 MED: 同じ origin の内容 (TCB) が残余に無い | D7 の残余と受け入れる理由、SRI (S5a・V15)、O2 のリスク |
  | R2 MED / R4 MED: 閉包の検査が denylist | D1 を module の中の allowlist と禁止の標準・第三者に変え、`os` の識別子を allowlist にした。V3 (a)(b) の植えた case に `internal/board`・`database/sql`・`os.OpenFile`・`http.Dir` を足した |
  | R2 MED: mux 1 つ前提の構造の検査 | V3 (g)。D12 の S4b を S4b-1・S4b-2 に分け、S5a を足し、S5 を再見積もりした |
  | R4 MED: ADR-0005 Decision 3 | C21・D8・README の 0005 の行 |
  | R1 LOW: 提案の env の数 | D10 (`LISTEN_ADDR` と D3 の 2 つ) |
  | R2 LOW: 未知の引数 | D1・V3 (d)・D12 の中間の状態 |
  | R2 LOW: liveness | D7 の probe (process の死しか見ない、検出の出所) |
  | R2 LOW: host が空 | D6・V7 (b) |
  | R2 LOW: S5 の V6 | D12 の S5 |
  | R2 LOW: `isAdmin` が nil | D5・V5 |
  | R4 LOW: README の V の番号 | README の 0059 の行 (V3 → V9) |
  | R3 LOW: 402 行 | 直さない (docs の PR。本文に 1 行書く。S0 の行に注記) |

- security-engineer: R1 (review-5x 3 回目、対象 4ceba522) = APPROVE with comments。条件 = R1 の MED 2 件 (C7 の prod の値、同じ origin の内容の残余) の反映。rev3 で反映した (置換は Advice の rev3 の表)。
- CEO (2026-12-14): Q1〜Q4 とも既定の案のとおり。
  - Q1 = 公開の page は stand-up 中だけ見えれば足りる。
  - Q2 = 載せる event の情報は開始と終了の日時の 2 つだけ (自由文の欄は作らない)。
  - Q3 = 運営の dashboard は `/admin` に移す (別の host に分けるかは別の判断)。
  - Q4 = 検索に載せない (`noindex`)。

## 追補 1 (2026-12-19。architect の文案、承認 = CTO (記録は private)): 段の表の実績 (S2a・S2b・S4a・S4a-2・P1a・P1b)、S4b-1 を 3 本に分ける、D1 の allowlist に `internal/apispec` を足す、V3 (b)・V3 (g) の判定の定義、env の key の集合の段階、旧い path の読み替え

本文は書き換えない。以下は本文の D1・D12・V3 (b)(g) を補う。本文と食い違えば以下が優先する。行番号の版は app の main `73a59f39a74d55cbbf461046d156626d195fb98c` (S4a-2 = #816 の squash の merge)。本文 Context の版 (`ad10670`) の行番号は、その版の位置として読む ((6))。

**(1) 段の表と実際の違い (事実の記録)**
- S2 は 2 本に分かれて main に入った。
  - S2a (#809) = host の `fail` の規則と、values.yaml の host-split の注記の取り下げ (V7 (b))。
  - S2b (#812) = 運営の allow-list と、app の host の Ingress の集合の検査 (V7 (a)(c) のうち参加者・運営の 2 行の分。変異 23 本)。
  - I15 の文と既存の I15 の test は変えていない (切り替えは本文のとおり S5)。
- S4a (#815) は本文の見込み (~250 行 / 8 file、Class-1、R1 不要) と違った。
  - `go:embed` は package の dir の外 (親の dir) を読めない。そのため registry の code に加えて、資産の bytes 23 file も `internal/scoreboard/view/{static,vendor}/**` から `internal/scoreboard/assets/{static,vendor}/**` へ動いた。規模は、移動だけの commit (23 file、内容の変更 0) と、22 file・399 行。
  - 移動で 2 つの置き場が変わった。1 つは `internal/sourcehygiene` の binary の置き場の閉集合 (`testdata/binary-paths.tsv`・`binary_paths_test.go`) の `.woff2` の prefix (ADR-0051)。もう 1 つは SVG の sanitizer の置き場 (workspace の review の下限の表で T3)。
  - このため S4a は Class-2・R1 必須として扱い、workspace の review の下限の表を先に直した。閉集合の行の数・拡張子・広さは変えていない。
  - 振る舞いは変わっていない。`/static/` の 16 資産の配信名・status・header・body の sha256、304、404、index と portal の描画の出力が、移動の前後で一致した (#815 の記録)。
- S4a-2 (#816) は新しい段で、S4a の review の持ち越しを片付ける。振る舞いは変えない。
  - 葉の package の安全の pin (論理名・`Build` の reject・sanitizer の reject) を `assets` の test へ移す (移動だけの commit)。
  - `assets.Static` を accessor `Static()` にする (`internal/scoreboard/assets/staticassets.go:405-407`)。
  - `embeddedSources` を非公開にする (`:360-376`)。
  - `Build` が bytes を複製する。`Names()` は nil の registry を error にする。
- platform の P1 を P1a と P1b に分ける。
  - P1a = rego (公開の Ingress の規則と、本体を backend にする Ingress は auth-url 必須) と、helmfile の日程の値の口 (V12 (a))。
  - P1b = `preflight-identity.sh` (V12 (b)) と `verify-auth.sh` (V13)。
  - どちらも本文の P1 の前提 (S6b・release の tag・V14 の記録) を引き継ぐ。P1a → P1b の順で続けて merge する。prod の pin は P1b の後。

**(2) D1 の allowlist に `internal/apispec` を足す (6 → 7)**
- 決定: publicface の import の閉包のうち、module の中の package の allowlist を、本文 D1 の 6 つに `internal/apispec` を足した 7 つにする。
  - 照合は import path の完全一致にする。`internal/apispec/specparity` と `internal/apispec/ingressparity` は入らない。どちらも `gopkg.in/yaml.v3` を import し、後者は `os/exec` も import する (`internal/apispec/ingressparity/helm.go:9,13`)。
- 理由:
  - mux への登録は `apispec.NewMux` (`internal/apispec/route.go:366`) だけが行う。ほかの `Handle`・`HandleFunc` の参照は、`TestNoDirectMuxRegistrationOutsideTable` (`internal/apispec/staticreg_test.go:113`) が赤にする。
  - つまり route の表を持つ mux は apispec を通らないと作れない。publicface が I14 の機構 (route の表と spec の parity) に乗るには apispec が要る。
  - apispec の非 test の code は `net/http` だけを import する (`route.go:62`、`TestInternalApispecIsStdlibOnly` = `internal/apispec/dependency_boundary_test.go:311`)。状態・env・filesystem を持たない。
- 境界が弱まらない根拠:
  - 「標準 library だけを import する」ことは安全の根拠にならない (`os/exec` も標準 library)。
  - 保証の出所は、apispec が閉包の一員として V3 (a)(b) の走査 ((4) の形) を受けること。
  - 代わりに、apispec の非 test の変更は今後 V3 (b) を通る。これは望む結合である。
- D10 の Hard Invariant の提案の文は「D1 の allowlist」を指すので、文は変えずに 7 つと読む。昇格の条件は変えない。

**(3) V3 (g) の「mux を作る package」の定義**
- 定義: mux を持つ binary (今の `cmdOwnsServeMux` で判定。`internal/apispec/mux_ownership_test.go:196`) の import の閉包のうち、module の中の package で、非 test の file が `apispec.NewMux` を参照するもの。
  - 参照の判定は import の別名を解決して行う (`internal/apispec/newmux_singlecall_test.go:76-92` の `importLocalNames`)。
  - `internal/apispec` 自身は自分の `NewMux` を修飾なしで呼ぶので、この集合に入らない。名前で除外するのではなく、定義によって外れる。
  - `declaresServeMux` (`mux_ownership_test.go:132`) で閉包の全部を拾う案は採らない。apispec 自身 (`route.go:367`) を拾ってしまい、除外の表が要るから。
- 定義が抜け道にならないための規則 (どれも植えた case を持つ):
  - (g-1) module の非 test の file は `internal/apispec` を dot import しない。dot import は selector を隠すから。
  - (g-2) `apispec.NewMux` の参照は、左辺が 2 つで `_` を含まない代入の右辺の呼び出しだけにする。値としての参照、`return` の中、引数の中は赤にする。wrapper を通すと、mux を作る package が呼び手から見えなくなるから。今の 3 か所はこの形をしている (`internal/scoreboard/server.go:409`、`internal/collector/collector.go:237`、`internal/authpolicy/server.go:133`)。
  - (g-3) 1 package の参照は 1 つ (今の単一呼び出しの規則)。
- `TestApispecNewMuxSingleCallPerMuxOwningPackage` (`newmux_singlecall_test.go:215`) の変更:
  - 対象から `declaresServeMux` の述語を外し、mux を持つ binary の閉包のうち、module の中の全 package を走査する。参照が 0 の package では何もしない。
  - publicface に `*http.ServeMux` の field を持たせて対象に入れる案は採らない。field を消す refactor で、黙って対象から外れる (fail-open) から。
- `TestParityTestsExistForEverySpec` (`internal/apispec/parity_coverage_test.go:127`) の変更:
  - binary ごとに、mux を作る package の全部に `requiredParityTestFuncs` (`:73-78`) を要求する。
  - binary ごとの集合を完全一致で pin し、空なら赤にする。
  - pin の値: scoreboard は S4b-1c の前が {`internal/scoreboard`}、S4b-1c から {`internal/scoreboard`, `internal/scoreboard/publicface`}。collector と auth-policy は 1 つずつ。
- 変えないもの: `cmdOwnsServeMux` と `TestSpecExistsForEveryMuxOwningBinary` (`mux_ownership_test.go:248`) は、`declaresServeMux` のまま (D8: 1 binary = 1 spec)。
- 本文 V3 (g) は「`muxOwningDir` を全部の mux を作る package を返す形に変える」と書いた。これは「上の定義の集合を返す別の関数を足す (名前は実装の時に決める)」と読む。
  - `muxOwningDir` と `cmdOwnsServeMux` は今の判定のまま残す。新しい関数に向けるのは `TestParityTestsExistForEverySpec` (集合と pin) と `TestApispecNewMuxSingleCallPerMuxOwningPackage` の 2 つだけ。後者は閉包の全 package を走査する。参照が 1 つ以上ある package の集合が、新しい関数の集合と一致する。
  - `apispec.NewMux` を呼ばずに `http.NewServeMux()` を直接作る package は、新しい集合に入らず、赤にもしない。その mux は route を 1 本も持てない (`Handle`・`HandleFunc` の selector は、`http.Handle` の DefaultServeMux を含めて、route.go の外では `TestNoDirectMuxRegistrationOutsideTable` (`internal/apispec/staticreg_test.go:113`) が赤にする)。その binary には、今の `TestSpecExistsForEveryMuxOwningBinary` が引き続き spec を要求する。

**(4) V3 (b) の filesystem の判定の範囲**
- 前提: assets は `embed.FS` の method `ReadFile` を使う (`staticassets.go:351`)。AST には型の情報が無い。そのため値の method の名前 (`Open`・`ReadFile`) だけでは、`embed.FS` と OS の filesystem を区別できない。
- 決定: io/fs の package 関数 (`ReadFile`・`ReadDir`・`Stat`・`Sub`・`Glob`・`WalkDir`) と dot import を禁止し、値の method は判定しない。ただし、次の (b-1)〜(b-5) とあわせてだけ採る。
- 考え方: 値が OS の filesystem (path で開く file と unix socket を含む) に届くには、その値を作る入口を通る必要がある。入口の例は、`os.Open`・`os.DirFS`・`os.NewFile`・`http.Dir`・`syscall.Open`・`net.Dial("unix", …)`・`net.FileConn`、path を取る TLS の起動、template の `ParseFiles`。
  - 閉包の module の code が使える入口を (b-1)〜(b-5) で閉じる。そうすれば method を判定しなくても、OS の filesystem に届く値は閉包の module の code に現れない。
  - 閉じないもの (標準 library・第三者の package の内部が自分で読むもの) は、下の「残余」に列挙する。本文 D1 の「中身は主張の外」の具体である。
  - (b-1) 閉包のうち module の中の package の直接の import を、test が持つ閉じた表 (標準 library と第三者の 2 つ) に限る。
    - 表の初期値は、S4b-1a の時点の 7 package の直接の import の和。
    - 表に行を足すには security-engineer の R1 が要る。
    - 表に入れてはならないもの (植えた case にする):
      - `os/exec`・`io/ioutil`・`path/filepath`・`os/user`・`plugin`
      - `unsafe` (`//go:linkname` の前提でもある)・`C`
      - `net/http/pprof`・`net/http/cgi`・`database/sql`
      - `crypto/tls`・`crypto/x509` (path で鍵と証明書を開く)
      - `archive/*`・`debug/*`・`go/*` (path で file を開く関数を持つ)
      - `log/syslog` (unix socket)・`mime/multipart` (一時 file を書く)
      - `runtime/pprof`・`runtime/trace`・`testing/*`・`golang.org/x/sys/*`
    - 本文 D1 の閉包全体の禁止 (`go list -deps`) は残す。
  - (b-2) `os` と同じく、`syscall` と `net` も識別子の allowlist にする。
    - `syscall` が許すのは `SIGINT`・`SIGTERM` だけ (`internal/serverutil/serverutil.go:93`)。
    - `net` の初期値は、S4b-1a の時点で閉包が使う識別子 (今は `SplitHostPort`・`ParseIP`。`internal/scoreboard/httpx/httpx.go:23`、`internal/scoreboard/ratelimit/ratelimit.go:217,226`)。
    - `net` の allowlist に入れてはならないもの: `Dial`・`DialTimeout`・`Listen`・`ListenPacket`・`*Unix*`・`*TCP`・`*UDP`・`*IP` の Dial・Listen 系、`FileConn`・`FileListener`・`FilePacketConn`、`Dialer`・`ListenConfig`、`Resolve*Addr`・`UnixAddr`。
    - これで unix socket は閉じる。listen は `serverutil` の `(*http.Server).ListenAndServe` (`serverutil.go:101`、"tcp") だけになる。
  - (b-3) 次の名前の selector は、receiver を問わず赤にする。
    - template が path で読む入口: `ParseFiles`・`ParseGlob` (`ParseFS` は許す)。
    - path で証明書を開く入口: `ListenAndServeTLS`・`ServeTLS` (`http.` の関数と `(*http.Server)` の method の両方)。
    - multipart で一時 file を書く入口: `ParseMultipartForm`・`FormFile`・`FormValue`・`PostFormValue`・`MultipartReader`・`ReadForm`。本文 D9 の「要求の body を読まない」とも合う。
    - zoneinfo を読む入口: `LoadLocation`。D3 の日程は offset の固定で描くので要らない。
    - 本文の `net/http` の禁止の列に `ServeFileFS`・`FileServerFS`・`NewFileTransport`・`NewFileTransportFS` を足す。
  - (b-4) 閉包のどの package も dot import をしない。import の別名は解決してから判定する。
  - (b-5) 閉包の module の中の package の dir は、`.go` 以外の source を持たない (`.s`・`.c`・`.h`・`.cc`・`.syso`)。assembly の関数は AST の検査を通らずに syscall を出せるから。
- 表と検査の置き場:
  - 閉じた表は `internal/apispec/publicface_boundary_tables_test.go` 1 file に置く。中身は、D1 の module の allowlist (7 つ)、(b-1) の標準 library と第三者の import の表、(b-2) の `os`・`syscall`・`net` の識別子の allowlist、(b-3) の禁止の selector 名、(5) の env の key の集合。
  - 検査は `internal/apispec/publicface_boundary_test.go` に置く。既存の `e2e_boundary_test.go`・`dependency_boundary_test.go` と同じ package で、同じ作法 (`go list -deps` と AST、植えた case を同じ file に置く) にする。
  - 表を別の file にするのは、表の行の追加が 1 file の diff として見えるようにするため。
  - 2 file とも workspace の review の下限の表 (FLOOR_RULES) の T3 に載せる ((9))。
- 判定するのは非 test の file だけ。
- 植えた case:
  - 赤:
    - `syscall.Open`、`path/filepath` の import、`template.ParseFiles`、`io/ioutil` の import
    - `fs.ReadFile(x, …)`、io/fs の dot import、別名 (`fsx "io/fs"`) を通した `fsx.ReadDir`
    - `srv.ListenAndServeTLS("a", "b")`、`http.ServeTLS(l, h, "a", "b")`
    - `net.Dial("unix", "/x")`、`net.FileConn(f)`、`crypto/tls` の import
    - `r.FormValue("x")`、`time.LoadLocation("Asia/Tokyo")`
    - package の dir に置いた `.s` の file
  - 緑: `embed.FS` の値の `ReadFile`。
- 境界が弱まらない根拠:
  - 本文の列挙には `syscall`・`path/filepath`・`io/ioutil`・template の `ParseFiles` が無かった。(b-1)〜(b-5) は本文より狭い。
  - 本文 D1 の「標準と第三者の package の中身は主張の外」は変えない。
- `embed` を使える package を限る案は採らない。go:embed が読むのは build の時点の公開 repo の bytes で、守る境界 (実行時の filesystem・DB・secret) の外にあるから。
- 残余 (閉じない。標準 library・第三者の package の内部が読むもの):
  - `mime` は拡張子の表を引く最初の時に system の mime の file を読む。
  - `time` は起動の時に `TZ` と `/etc/localtime` を読む。
  - runtime は `GODEBUG`・`GOMAXPROCS` などの env を読む。
  - `net` の resolver は名前を引く時に `/etc/resolv.conf`・`/etc/hosts` を読む。公開の mode は名前を引かない。
  - `crypto/rand` は乱数の source を開く。
  - 第三者の `prometheus` の process collector は、収集される時に `/proc/self` を読む。公開の mode は `/metrics` を持たないので収集されない。
  - `os.Stdout`・`os.Stderr` の値の method は判定しない。触れるのは fd 1・2 だけ。
  - どれも読むのは image の公開の bytes か、Pod が持つ値だけ。Pod は volume・secret を持たず、env は 3 つだけ (V3 (e)) なので、秘密に届く経路は無い。標準 library の内部の挙動は Go の文書に基づく読みで、この版の source では確かめていない (仮説)。
  - network への送信は filesystem の主張の外で、egress の全拒否 (本文 D7・V9) が止める。

**(5) env の key の集合の段階 (V3 (b))**
- S4b-1a から S6a の前まで: key の literal の集合が {`LISTEN_ADDR`, `PUBLIC_EVENT_STARTS_AT`, `PUBLIC_EVENT_ENDS_AT`} の部分集合で、`LISTEN_ADDR` を含むこと。literal でない key は赤 (本文のまま)。
- S6a から: 3 つと一致すること。S6a の PR が判定を切り替える。
- 植えた case:
  - (i) `LISTEN_ADDR` を欠く fixture は S4b-1a から赤。
  - (ii) key が literal でない `serverutil.Env(k, …)` は S4b-1a から赤。
  - (iii) {`LISTEN_ADDR`} だけの fixture は S6a の前は緑で、S6a から赤。
  - S6a の PR の受け入れ条件は、(iii) が赤に変わったことを実出力で示すこと。
- 境界が弱まらない根拠:
  - 守るべき性質は上限 (3 つの外の key を読まない) で、部分集合の判定はこの上限を S4b-1a から保つ。
  - 一致の判定が足すのは、使っていない key との drift の検出だけ。
  - V3 (e) は本文のまま S4b-2 から効く。

**(6) 旧い path の読み替え (S4a の移動)**
- 方針: 読み替えはこの項の 1 か所で宣言し、他の ADR には追補を足さない。各 ADR の file:line は、その ADR を書いた版の事実として読む。
- ADR-0059 の C18 と D7 の `internal/scoreboard/view/staticassets.go:…` は本文の版の位置。今の位置は `internal/scoreboard/assets/staticassets.go` で、registry と accessor が `:394-407`、拡張子の表が `:85-91`、依存 (avatar・httpx) が `:18-19`。
- ADR-0028 と ADR-0051 の path の記述は、その版の事実として読む。今の置き場は `internal/scoreboard/assets/{static,vendor}/**`。ADR-0051 の閉集合の行の数・拡張子・広さは変わっていない。ADR-0028 の Verification が名前で指す test (`TestStaticAssets_RegistryPin`・`TestStaticAssets_HashProperties`・`TestBuildAssetRegistry_Rejects`・`TestSanitizeSVG_Rejects`) は、S4a-2 から `internal/scoreboard/assets/registry_test.go` と `svgsanitize_test.go` に在る (名前は変えていない)。
- ADR-0031 D4 の「ブラウザ確認」の発動条件の `internal/scoreboard/view/static/**` は、`internal/scoreboard/assets/**` (`*_test.go` を除く) と読む。
  - `vendor/**` も含める理由: portal は `vendor/` の CSS とフォントを読む。`staticassets.go` は Content-Type・cache・S5a の SRI を決める。
  - 前の発動条件に `vendor/**` が無かった理由は、記録が無い (仮説: 見落とし)。広げる向きの読み替えなので、確認が減ることは無い。
  - S6b からは `internal/scoreboard/publicface/**` の template も発動条件に入れる。CSP `style-src 'self'` の下で資産が読めない失敗は、ブラウザでしか見えないから。
  - ADR-0031 は Proposed なので、次の改訂 (または H2 の PR) が新しい path を直接書く。それまではこの項が正。
- 規範として効いている写しは直す。対象は `.claude/rules/falco-ctf-app-conventions.md` の binary の置き場の 2 か所 (`.woff2` = `internal/scoreboard/view/vendor/fonts/` → `internal/scoreboard/assets/vendor/fonts/`)。期限は S4b-1a の merge の前。`.claude/rules` は CEO だけが変えられるので、CEO の手の PR で直す。追跡は #807。

**(7) 残余 (受け入れる)**
- 公開の mode でも、binary の全 package の初期化 (package 変数と `func init`) は `main()` より前に走る。D1 の閉包の主張と V3 (d) は、これを覆わない。
- 今の版で非 test の `func init` は `internal/scoreboard/avatar/avatar.go:85` の 1 つだけ。1 行の package 変数の初期化で `os.`・`serverutil.`・`sql.Open`・`exec.` を呼ぶものは無い (grep)。複数行の初期化と、初期化が呼ぶ関数の中は見ていない (仮説)。
- 受け入れる理由: 公開の Pod は volume・secret・`envFrom`・SA の token を持たず、env は 3 つだけ (V3 (e)、本文 D7)。初期化の code が何を読もうとしても、Pod の中に読める秘密と DB は無い。

**(8) 段の表 (本文 D12 の変わる行の置き換え)**

| 段 | 範囲 | 規模 | Class / R1 | 前提 | merge の時点で緑の V (と件数) |
|---|---|---|---|---|---|
| S2a (#809) | host の `fail` の規則、host-split の注記の取り下げ、`LoadIngressEntries` が journeyHost と同じ値を host に渡す | 実績 86 行 / 5 file | Class-2 / 必須 | S1 | V7 (b)。Ingress は既定値で 1、journeyHost = host で 2 |
| S2b (#812) | 運営の allow-list (`/` Exact・`/api/state` Exact・`/api/admin/` Prefix)、Ingress × audience の表 (2 行)、互いに素、Prefix `/` なし、`make deploy-local` の journeyHost | 実績 386 / 9 | Class-2 / 必須 | S2a | V7 (a)(c) の 2 行の分 (変異 23 本)。I15 の文は不変 |
| S4a (#815) | registry と資産の bytes を `assets` へ移し、sourcehygiene の閉集合の prefix を合わせる | 実績: 移動の commit (23 file) + 399 / 22 | Class-2 / 必須 (workspace の review の下限の表が先) | S3 | 既存の static の test。16 資産と描画が移動の前後で一致 |
| S4a-2 (#816) | pin を `assets` の test へ移す (移動の commit)、`Static()`、`embeddedSources` の非公開、bytes の複製、`Names()` の nil を error に | 実績: 移動の commit + 173 / 10 | Class-2 / 必須 | S4a | 既存の static の test と移した pin。本体 35・公開 0・spec 35 |
| S4b-1a | `publicface` (route 0 本、`NewMux` 1 回、`requiredParityTestFuncs` 4 本)、V3 (a)(b) を (2)(4)(5) の形で | ~370 / 7 | Class-2 / 必須 | S4a-2・workspace の下限の表の対の PR ((9)) | V3 (a)(b) (起点 = publicface)。binary からは到達しない。本体 35・公開 0・spec 35 |
| S4b-1b | V3 (g) の改修 ((3)) | ~170 / 4 | Class-2 / 必須 | S4a-2 | V3 (g) の植えた case。pin = scoreboard 1・collector 1・auth-policy 1 |
| S4b-1c | `serve-public` の振り分け、未知の引数の拒否 (exit 2)、edition の main の検査の書き換え、scoreboard の pin を 2 に | ~200 / 5 | Class-2 / 必須 | S4b-1a・S4b-1b | V3 (d)、V3 (g) の実 tree (scoreboard = {`internal/scoreboard`, `internal/scoreboard/publicface`})。本体 35・公開 0・spec 35 |
| S4b-2 | 本文のまま | ~330 / 7 | Class-2 / 必須 | S4b-1c | V3 (e)、V9 |
| S5a | 本文のまま | ~110 / 5 | Class-2 / 必須 | S4a-2 | V15 |
| S6a | 本文の範囲 + V3 (b) の env の判定を一致に | ~160 / 5 | Class-2 / 不要 | S5 | V11、V3 (b) の env の一致 ((5) の植えた case (iii) が赤に変わる) |
| P1a (platform) | rego (公開の Ingress、本体を backend にする Ingress は auth-url 必須)、helmfile の日程の値の口 | 実績 255 / 4 (draft) | Class-2 / 必須 | S6b・release の tag・V14 の記録 | V12 (a) |
| P1b (platform) | `preflight-identity.sh` (EndpointSlice と selftest)、`verify-auth.sh` | ~340 / 4 | Class-2 / 必須 | P1a | V12 (b)、V13 |
| P2 (platform) | 本文のまま | ~150 / 6 | Class-1 / 不要 | P1b | — |

- S4b-1a と S4b-1b は互いに依存しない。合わせて 400 行以内なら 1 本にしてよい。
- S4b-1a が 400 行を超えるなら、表の file と検査の file を先に入れ、publicface の skeleton を後にする 2 本に分けてよい。表の file が先に main に入る順は変えない。
- 本文 V3 (g) の 3 つ目の項目 (V1 を本体と公開に分ける、和 = spec・共通部分 = 空の test、植えた case「publicface の route を本体にも登録した fixture が赤」) は S4b-1c が持つ。S4b-1b の範囲の外。
- binary から publicface に到達させる PR (S4b-1c) は、V3 (a)(b)(g) が main に入った後の最後の PR にする。検査を先に入れ、到達は後にする。
- 本文の「S2〜S6b と P1 の相互リンク」は、P1a・P1b の各 PR に読み替える。merge の順は、app (S0〜S6b) → release の tag → P1a → P1b・P2 → prod の pin。

**(9) 承認・review・Verification**
- (2) は D10 の提案の中身を変えるので、architect の合意 (yes) と CTO の承認が要る。
- (3)〜(5) は本文より広げない。それでも公開の mode の境界の検査の定義を変えるので、security-engineer の R1 を受ける。
- V3 (b)(g) は (3)〜(5) の形で読む。新しい V の番号は作らない。
- S4b-1a の merge の前に、workspace の対の PR が要る。その PR は `internal/apispec/publicface_boundary_tables_test.go` と `internal/apispec/publicface_boundary_test.go` を、review の下限の表 (FLOOR_RULES) の T3 に `pending` で先に足す。S4a と同じ順 (S4a は下限の表の PR を先に merge した)。S4b-1a の merge の後に `pending` を外す。
- workspace の `REFACTORING.md` の P30 (段の表・前提・段ごとの V) を (8) に合わせる対の PR を、本追補の merge と同じ作業の中で出す。

**Signposts (本追補)**
- (b-1) の表への追加の要求が S6b までに 3 件を超える → `go/types` で型を判定する検査に移す。
- test 専用の依存として `golang.org/x/tools/go/packages` を入れる判断が、別の理由で出る → V3 (b) の値の method を型で判定する。
- cmd/scoreboard の閉包に、初期化で filesystem・env・DB に触れる package が現れる → 呼び出しグラフを使う V3 (h) を足す。

## 追補 2 (2026-12-19。architect の文案、承認 = CTO (記録は private)): S4b-1・S4b-2 の実績、S4c の path の表を葉の package に置く、追補 1 (3) の読み替えと訂正、S4b-2 で決めた点の追認、公開の Pod の cluster での確認 (V16)、conventions の直しの時期

本文と追補 1 は書き換えない。以下は D6・D11・D12・V7 (d)・V13・V14 と追補 1 (3)(8) を補う。食い違えば以下が優先する。行番号の版は app の main `1623809733a17d122993fe524b7c651a4bb4d43c` (S4b-2 の 3 本目 = #827 の squash の merge)。

**(1) 段の実績 (事実の記録)**
- S4b-1b (#818、385 行 / 4 file): V3 (g) の改修。
  - `muxBuildingPackages` を足した (`internal/apispec/mux_ownership_test.go:241`)。
  - binary ごとの pin を足した (`internal/apispec/parity_coverage_test.go:119`)。
- S4b-1a は 2 本。
  - #819 (652 行 / 2 file): 表と境界の検査。
  - #821 (221 行 / 3 file): `publicface` の骨組み (route 0 本)。
  - #819 は 1 PR 400 行の上限を超えた。理由は PR の本文にある (test の file だけ、判定の関数を 2 file に閉じる、植えた case を分けない)。
- S4b-1c は 3 本。
  - #822 (120 行): route の表の分割の検査。
  - #823 (389 行): main の形を `modeOf` に変えた。
  - #824 (411 行): 到達。上限を 11 行超えた理由は PR の本文にある。
  - 到達させる PR を最後に置く順 (追補 1 (8)) は守った。
- S4b-2 は 3 本。
  - #825 (369 行): 公開の Deployment と V3 (e)。
  - #826 (372 行): Service・NetworkPolicy と V9。
  - #827 (119 行): V3 (e) を閉じた allowlist にした。
- workspace の review の下限の表: sanitizer の移動先と、境界の検査の 2 file を T3 にした。どちらも `pending` で先に足し、app の merge の後に外した。

**(2) 追補 1 (3) の読み替え: 新しい関数に向ける test は 3 つ**
- 実装 (#822) は、3 つ目の `TestEveryServeHTTPLabelsTheMethodThroughTheOneFold` も `muxBuildingPackages` に向けた (`internal/apispec/request_label_boundary_test.go:177-186`)。
- 理由: 公開の package が binary に入ると、`muxOwningDir` が返す「最初に見つかった 1 つ」は走査の順で決まる。そのため、method の label の検査が 2 つの package のうち 1 つしか見なくなる。
- 今後の規則:
  - `muxOwningDir` は bool の答え (`cmdOwnsServeMux` = `mux_ownership_test.go:197`。直接の呼び手は `parity_coverage_test.go:178`) にだけ使う。
  - 「mux を作る package はどれか」を知りたい新しい呼び手は `muxBuildingPackages` を使う。

**(3) 追補 1 (3) の (g-2) の理由の訂正**
- 追補 1 は「wrapper を通すと mux を作る package が見えなくなるから (g-2) で止める」と書いた。訂正する。
- (g-2) (`internal/apispec/newmux_singlecall_test.go:144`) が止めるのは、たとえば次の形 (ほかに `var a, b = apispec.NewMux(…)` の宣言の形と、`_` で受ける形も止まる)。
  - `return apispec.NewMux(…)` の形の 1 行の wrapper。
  - 値・引数としての参照。
- 一度代入してから返す wrapper (`m, r := apispec.NewMux(x); return m, r`) は (g-2) を通る。
- 新しい package に置いた wrapper を止めているのは、binary ごとの集合の完全一致の pin (`parity_coverage_test.go:119`)。wrapper の package が集合に現れるので赤になる。
- 残余 (仮説。未検証の読み): すでに pin にある package の中に wrapper を置き、自分の mux と 1 つの参照を共有する形は、pin でも (g-3) でも止まらない。追補 1 の前からある残余で、本追補は広げも狭めもしない。

**(4) S4c の path の表の置き場 (D6・D11・V7 (d) の読み替え)**
- 実装の時に、表を `publicface.IngressPaths` に置く形は 2 つの検査とぶつかった。
  - import の循環: `internal/apispec/e2e_boundary_test.go:33,392` が `internal/e2e/harness` を import している。harness → publicface → apispec で循環になる。
  - `cmd/scoreboard/mode_test.go:154` (`TestOnlyMainReachesThePublicMode`。V3 (d)): `cmd/`・`internal/` の非 test の file のうち、publicface を import してよいのは `cmd/scoreboard/main.go` だけ。
- 決定: 表は葉の package `internal/scoreboard/publicface/ingresspaths` に置く。
  - 本文の `publicface.IngressPaths` は、この葉の表と読む。
  - harness・`internal/e2e`・ingressparity の test がこれを読む。publicface 自身は読まない。
  - D1 の allowlist (7 つ) と D10 の提案の文は変えない。葉は公開の mode の閉包の外にある。publicface が葉を import すると V3 (a) が赤になる。それを許すには ADR が要る。
- 不採用:
  - apispec の test から harness を外し、V3 (d) の走査から `internal/e2e/` を外す案: 検査を緩める。循環を解いても V3 (d) とのぶつかりは残る。
  - S5 に送る案: 「検査を先に、到達を後に」(追補 1 (8)) が崩れる。
- 葉の形 (検査で固定する):
  - 非 test の file の import は {`path`, `strings`} の部分集合。
  - 持ってよいもの: 表 1 つ (path と pathType の literal) と、振り分けの純関数 1 つ。
  - 持たないもの: `func init`、関数を呼ぶ package 変数、method。
- 振り分けの関数は Kubernetes の pathType の意味で判定する。
  - Exact は文字列の一致。
  - Prefix は要素の単位で判定し、末尾の `/` を無視する。
  - 判定は harness の拒否と同じく `path.Clean` の後の path に対して行う。
- 正典と写しの向き:
  - 正典は `charts/scoreboard/templates/ingress-public.yaml` (D6 のまま)。葉の表を chart から生成もしないし、chart を表から生成もしない。
  - V7 (d) は ingressparity の test に置く。中身は次の 2 つ。
    - (d-1) 写し: 描画の (path, pathType) の集合と葉の表が完全一致すること。
    - (d-2) 差分: 次の path について、葉の関数の答えと、ingressparity の `prefixMatches` (`internal/apispec/ingressparity/apphost.go:55`) と Exact の判定 (`Overlaps`、`:62`) を描画に当てた答えが一致すること。対象 = 表の各行、`/static`・`/static/`・`/staticx`・`/static/a/b`・`/`・`/portal`・`/api/state`・`/login`・`/admin`・`/static/../api/state`。
      - 両方の側に同じ入力を渡す: `path.Clean` の後の path。dot-segment の解決は ingress-nginx の正規化を写したもので、これは仮説 (V13 の負の case `/static/../api/state` と V14 (a) が確かめる)。`path.Clean` は末尾の `/` を落とすが、公開の表 (`/` Exact・`/static/` Prefix) では答えが変わらない (Prefix は末尾の `/` を無視し、`/` は Clean しても `/`)。
      - あわせて、葉の関数が生の path と `path.Clean` の後の path に同じ答えを返すことも求める (harness は関数に生の path を渡す。Clean した入力だけを比べると、Clean しない実装を区別できない)。
      - (d-2) 自身の植えた case: 文字列の prefix で判定する偽の関数 (`/staticx` を公開と答える) と、Clean しない偽の関数 (`/static/../api/state` を公開と答える) が赤になること。
      - S4c-1 の時点では実際の表が空なので、(d-2) は植えた表 {`/` Exact, `/static/` Prefix} に対しても走らせる (空の表で空虚に緑にならないように)。
  - 葉の形の検査も同じ file に置く。植えた case: 表に `/portal` を足す、`os` を import する、`func init` を足す。どれも赤。
  - S5 の前は公開の Ingress が無いので、(d-1) は「両方が空」で緑。S5 が非空の assert を足す (V3 (f) と同じ扱い)。
- 3 つの表の一致は鎖で固定し、表と mux を直接比べる test は作らない。
  - chart ↔ spec の audience `public`: V7 (a) (S5)。
  - spec の `public` ↔ 公開の mux: V3 (f)、publicface の V1。
  - chart ↔ 葉の表: V7 (d)。
- 締める検査: `publicfaceImporters` (`cmd/scoreboard/mode_test.go:131-136`) は、`internal/scoreboard/publicface/` の下を prefix で除いている。これを publicface の dir の完全一致に締める (緩めではない。下の dir の file が publicface を import すれば赤になる)。
- 本番との違い (受け入れる):
  - 本番の公開の Ingress は auth を持たないので、ingress-nginx は client が送った `X-Auth-Request-*` を公開の Pod へそのまま通す。
  - harness は、公開の子へ転送する要求から `X-Auth-Request-` で始まる header を全部消し、identity も注入しない。
  - 理由: 注入した identity は capability (ADR-0031 D1 (b)) であり、本番は公開の Pod に検証済みの identity を渡さない。
  - 「公開の body は identity の header に依らない」は harness では確かめない。V1 (unit) と、追加する V13 (h) で確かめる。
  - harness の test: 公開の子が受けた要求に identity の header が無いこと。植えた case = 注入する実装が赤。
  - host・origin・fetch-site・内部の path の拒否 (`internal/e2e/harness/proxy.go:226`) は、振り分けより前に両方の子に効く。ADR-0031 V8 は変わらない。
- 本文 D12 の S4c (Class-1・R1 推奨) は、S4c-1 と S4c-2 に分ける ((9))。

**(5) V3 (d) の実装 (#823・#824) と振る舞いの変化**
- mode の振り分けは `modeOf` (`cmd/scoreboard/main.go:445`) の 1 か所だけで、main の最初の switch (`:37`) が呼ぶ。
- **振る舞いの変化**: 未知の第 1 引数と `serve-public` の後ろの引数は、stderr に理由を出して exit 2 で止まる。今までは黙って本体を起動していた。chart の本体の Deployment は args を持たない。
- V3 (d) の検査 (`cmd/scoreboard/mode_test.go`):
  - `modeOf` の表と、植えた偽の実装 5 本。
  - `publicface` を import する非 test の file は main.go だけ。
  - package main に `func init` も、関数を呼ぶ package 変数も無い。
  - 実際の binary を build して確かめる。exit 2、公開の mode が全部の path に 404、SIGTERM で exit 0、DB の dir に何も書かない。
- 本体の V1 の比較相手は「audience が `public` 以外」に狭めた。`TestAPISpec_ModeSplit_UnionIsTheSpec` が、和 = spec・共通部分 = 空 で補う (#822。`internal/scoreboard/apispec_parity_test.go:243,286`)。

**(6) S4b-2 で本文が決めていなかった点 (追認)**
- 公開の Deployment は**常に描く**。有効にする値は持たない。
  - 理由: 描画の形が 1 つなので、V3 (e)・V9・V12 (b) が values の組み合わせで飛ばされる経路が無い。
  - 公開の Ingress は `journeyHost` があるときだけ描くので、「Ingress があって backend が無い」状態はできない。
  - 誰も届かない Pod が環境によって 1 つ残る (requests 10m・32Mi)。これは受け入れる。
  - 有効にする値を後から足すのは、本 ADR の変更とする。
- ServiceAccount は `default`。token は mount しない (`deployment-public.yaml:33`)。`serviceAccountName` は V3 (e) の閉じた allowlist の外なので、足せば赤 (`internal/apispec/ingressparity/publicpod.go:41-61`)。
- `enableServiceLinks: false` (`:35`)。D7 の「env は 3 つだけ」を実行時にも近づける。
  - 残余 (仮説): kubelet はこの値に依らず `KUBERNETES_SERVICE_*` を足し、image は `PATH` を持つ。module の code はそれを読まない (V3 (b))。V16 で記録する。
- resources (`charts/scoreboard/values.yaml:291-293`): requests 10m・32Mi、limits 100m・64Mi。cluster では未検証で、V16・V14 (b) で確かめる。
  - 追補 1 (7) により、全 package の初期化 (k8s client を含む) が公開の mode でも走る。64Mi はそれを含めて足りるかが問い。
  - `GOMEMLIMIT` は env の閉集合の外なので使わない。直すときは limits を上げる。
- nodeSelector と tolerations は本体と共有する (`deployment-public.yaml:38-46`)。公開の Pod の CPU は limits で頭打ちになる。本体への影響は V14 (b) で測る。
- 日程の 2 つの値は S4b-2 で chart に入った (`deployment-public.yaml:60-63`)。binary が読むのは S6a から。S6a の範囲からは chart の値が外れる。
- 公開の NetworkPolicy は `policyTypes: [Ingress, Egress]` で、egress の規則を持たない。DNS も含めて送信は無い。公開の mode は名前を引かないので、これでよい。
- V3 (e) は、Pod の spec・container・port の key の閉じた allowlist と、2 つの securityContext の完全一致にした (#827)。key を足すのは ingressparity の変更。
- V9 の表 (`internal/apispec/ingressparity/netpol.go:236-246`) には、本文 D7 の表に加えて、Deployment 自身の selector の 2 行がある。追認する。
- 直す点: chart の公開の 3 file と、V3 (d) の検査の file の review の下限が、本体の同じ役割の file より低い。workspace の review の下限の表の対の PR で T3 にする。
  - 公開の 3 file = `deployment-public.yaml`・`networkpolicy-public.yaml`・`service-public.yaml`。本体の `deployment.yaml`・`networkpolicy.yaml` は T3。
  - V3 (d) の検査の file = `cmd/scoreboard/mode_test.go`。
  - 葉の package は T2 のままでよい。本番の binary に入らず、その門は ingressparity にあるから。
  - `internal/scoreboard/publicface/` の直下 (葉の `ingresspaths` を除く) は、S5 (配信を始める段) から T3 にすることを勧める (非拘束)。
  - 葉が本番の binary に入らないことは、S4c-1 が機械で固定する (葉の import path を test 専用の依存の一覧に足すか、同じ性質を確かめる検査を置く)。Signpost の 1 つ目 (publicface が実行時に表を要る) が起きたら、この固定を外すことになる。

**(7) V16 (新): 公開の Pod の cluster での確認 (colima。S5 の merge の前。記録は S5 の PR の本文)**
- S5 から、公開の Pod が app の origin の `/static/` を配る。その前に、本番と同じ chart の描画で次を確かめる。
  - (a) Ready になる。10 分の後に restartCount 0。
  - (b) process の UID が 65532、root fs が read-only。
    - 方法の候補: `kubectl debug --target` の ephemeral container から `/proc/<pid>/status` と `mountinfo` を読む。namespace の Pod Security の下で動くかは仮説。
  - (c) probe が tcpSocket で、Ready が port の open に従う。
  - (d) NetworkPolicy:
    - ingress-nginx の namespace 以外の Pod からの接続が届かない。
    - ingress-nginx の namespace からは HTTP の応答が来る (S5 の前は 404)。
    - 公開の Pod の netns から DNS と `scoreboard:80` に届かない。
    - colima の CNI が NetworkPolicy を実施しないときは「判定不能」と記録し、次の stand-up の V13 に移す。
  - (e) idle の working set を記録する。
- V14 (b) に足す: 負荷の間の公開の Pod の peak の memory、CPU の throttle、restart・OOMKilled の数。
- 本番の cluster では V12 (b)・V13 が次の stand-up で確かめる。

**(8) V13 の末尾に足す項 (本追補では (h) と呼ぶ。P1b)**
- 未認証の `GET /` に偽造した admin の `X-Auth-Request-Email` を付けても、body の sha256 が付けないときと同じであること。

**(9) 段の表 (本文 D12・追補 1 (8) の変わる行の置き換え)**

| 段 | 範囲 | 規模 | Class / R1 | 前提 | merge の時点で緑の V (と件数) |
|---|---|---|---|---|---|
| S4b-1a (#819・#821) | 境界の検査と閉じた表、publicface の骨組み (route 0 本) | 実績 652 / 2 + 221 / 3 | Class-2 / 必須 | S4a-2・workspace の下限の表・conventions (#820) | V3 (a)(b)。本体 35・公開 0・spec 35 |
| S4b-1b (#818) | V3 (g) の改修 | 実績 385 / 4 | Class-2 / 必須 | S4a-2 | V3 (g) の植えた case。pin 各 1 |
| S4b-1c (#822・#823・#824) | V1 の分割と和・共通部分、`modeOf` と exit 2、到達と V3 (d)、pin 2 | 実績 120 / 2 + 389 / 4 + 411 / 6 | Class-2 / 必須 | S4b-1a・S4b-1b | V3 (d)、V3 (g) の実 tree。本体 35・公開 0・spec 35 |
| S4b-2 (#825・#826・#827) | Deployment と V3 (e)、Service・NetworkPolicy と V9、V3 (e) の閉じた allowlist | 実績 369 / 4 + 372 / 5 + 119 / 2 | Class-2 / 必須 | S4b-1c | V3 (e)、V9 |
| S4c-1 | 葉の package (表 = 空、振り分けの関数)、V7 (d-1)(d-2) と葉の形の検査 (ingressparity)、`publicfaceImporters` の締め | ~250 / 5 | Class-2 / 必須 | S4b-2 | V7 (d) (表は空 = 公開の Ingress が無いことと一致) |
| S4c-2 | harness の `*PublicFace` (子の起動、env は `LISTEN_ADDR` と D3 の 2 つ)、proxy の振り分け、公開の子への identity の header の削除、compose の service | ~260 / 6 | Class-2 / 推奨 | S4c-1 | ADR-0031 V8、(4) の harness の test、`make e2e` |
| V16 (colima) | (7) | — | — | S4b-2 | 記録 = S5 の PR の本文 |
| S5 | 本文 + V7 (d) の非空の assert、表 = {`/static/` Prefix}。conventions の行は S5 と対の PR | ~380 / 13 | Class-2 / 必須 | S4c-2・S5a・V16 の記録・(6) の下限の表の対の PR | 本文のまま |
| S6a | 日程を binary が読む (fail-soft)、V3 (b) の env の判定を一致に。chart の値は S4b-2 で済み | ~120 / 4 | Class-2 / 不要 | S5 | V11、追補 1 (5) の (iii) が赤に変わる |
| S6b | 本文のまま。表 = {`/` Exact, `/static/` Prefix} | ~400 / 12 | Class-2 / 必須 | S6a | 本文のまま |
| P1b (platform) | 追補 1 + V13 (h) | ~360 / 4 | Class-2 / 必須 | P1a | V12 (b)、V13 |

- S4c-1 は I8 の門の package (ingressparity) を変えるので、R1 は必須とする。
- S4c-2 は本番に載らないが、注入した identity の行き先を変えるので、R1 を勧める。

**(10) conventions (`.claude/rules/falco-ctf-app-conventions.md`) の直し**
- UID の一覧への `scoreboard-public` の行、SecurityContext が必須の対象、I1・I8・I14・I15・Participant path・Identity 表の行は、S5 と対の PR 1 本で直す。chart の値と env・Prod 値の供給の行は、S6a と対の PR で直す。どちらも CEO の手の PR。
- どちらも、対の段の merge の直後に merge する。直す前は、今の文が main の実装を正しく記述している。

**(11) 承認・review・Verification**
- (4) と (6) の追認は、本文 D6・D7・D11 の読みを変える。そのため architect の合意 (yes, if = (4) の条件) と CTO の承認が要る。
- V16 は記録による確認で、機械の検査ではない。Hard Invariant には昇格させない。
- 新しい V の番号は V16 だけ。V7 (d) と V13 (h) は既存の V の中身として読む。

**Signposts (本追補)**
- publicface が実行時に path の表を要るようになる (link の描画・404 の判定など) → 表を publicface に戻す設計を再検討する (循環と V3 (d) を解く別の案)。
- 葉の表と chart を同時に直す PR が 1 回の event の準備の中で 3 本を超える → 片方からもう片方を生成する。
- V16 (e)・V14 (b) で公開の Pod の peak の memory が limits の 75% を超える、または event 中に OOMKilled・restart が出る → limits を上げる (values の変更)。
- 同じ path を harness と ingress-nginx が違う Ingress に振り分けた事例が V14 (a)・V13 で見つかる → (d-2) の対象の path を足し、葉の関数を直す。

## 追補 3 (2026-12-21。architect の文案、承認 = CTO (記録は private)): S5・S6a の実績、V2 の判定の定義、公開の page が読む資産、文面の置き場と決め手、V15・D9・追補 2 (6) の訂正、V16 の記録、review の下限の追認と順序の逸脱、S6b の段、conventions の直しの時期

本文と追補 1・2 は書き換えない。以下は D2・D3・D7・D9・D12・V2・V15 と追補 2 (6)(7)(9)(10) を補う。食い違えば以下が優先する。行番号の版は app の main `9499f2f951c99a2611bb06cbadfe2a89208c5c5c` (S6a = #838 の squash の merge、2026-12-21 04:53 JST。起草の時の `58e0653bd18cd2b37dd6d97c97ea2e142524fc2d` (main `2cb00ce872a082b31b06896e5a6c2ee69e3b7279` = S5-3 #837 の squash の merge + S6a の 2 commit) と同じ tree)。行番号は目安で、正典は code。

**(1) S5 の実績 (事実の記録)**
- S5a #834 (379 行 / 8 file、merge 2026-12-20 05:31 JST): V15。
- S5 は 3 本に分かれた。
  - S5-1 #835 (334 / 13、12-20 06:22): 検査を先に入れ、振り分けは変えない。
    - V8 の backend の検査。
    - 公開の mode の no-store の wrapper (V6 の公開の行)。
    - view の test と harness を葉の表で振り分ける。
    - ADR-0028 の I15 の test を、移動の前後のどちらでも成り立つ形にする。
  - S5-2 #836 (350 / 15、12-21 03:52): 到達。
    - `/static/` を公開の mode と公開の Ingress (`ingress-public.yaml`) へ移し、参加者の Ingress から外す。
    - spec の audience を変える。
    - I14・I15 の検査を D8・D10 の形にする。
    - 1 本にした理由: portal の CSS が 404 になる版の main を作らないため。
  - S5-3 #837 (220 / 7、12-21 04:02): review の直し。
- 3 本になった理由: 「検査を先に、到達を後に」(追補 1 (8)) を S5 にも当て、stack の review で採用した直しを到達の後に置いた。本文の見込み (~380 / 13) に対し、合計 904 行。
- 件数:
  - `ExpectedCount["scoreboard"]` 2 → 3 (#836。`internal/apispec/ingressparity/ingressauth.go:74-75`)。
  - 本体 34 (`internal/scoreboard/apispec_parity_test.go:230,237`)、公開 1 (`internal/scoreboard/publicface/apispec_parity_test.go:26`)、spec 35。
- #837 が足した、本文に無い検査 2 つを追認する。
  - app のどの Ingress にも `spec.defaultBackend` と path の無い rule を許さない (`ingressauth.go:240-244`)。D6 の「catch-all を置かない」を Ingress の全部の形に広げる。
  - 本体と公開の Deployment の image が一致すること (`ingressparity/publicpod.go:188`)。D12 の「chart と image の SHA のずれ」を、2 つの Deployment の間でも閉じる。

**(2) S6a の実績と D3 の読み**
- #838 (merge 2026-12-21 04:53 JST): 443 行 (+383 / −60) / 7 file、2 commit。見込み (追補 2 (9): ~120 / 4) と、1 PR 400 行の上限を超えた。
  - 行の過半は test。V11 の表 (`schedule_test.go`。描画 9・不正 26) と、実際の binary に不正な日程を渡す test (`cmd/scoreboard/mode_test.go`)。
  - 2 本目の commit は review の直し。offset `+09:60` を受け入れ、`UTC+10:00` と描いていた。分けると、不具合のある commit だけが main に入る。理由は PR の本文にある。
- 受け入れる文法 (`internal/scoreboard/publicface/schedule.go:68-104`):
  - `YYYY-MM-DDTHH:MM:00` の後に `Z` か `±hh:mm`。形は byte ごとに照合し、その後 `time.Parse` が暦と時刻を確かめる。
  - offset は時 00-23・分 00-59。`-00:00` は拒む。小数の秒は拒む。`T` と `Z` は大文字だけ。
  - 開始 < 終了を瞬間で比べる (`:55`)。
- D3 より狭い点 (追認する):
  - RFC 3339 5.6 の NOTE が許す小文字の `t`・`z` を拒む。RFC 3339 が許す小数の秒も拒む。
  - `-00:00` を拒むのは、D3 の「offset 付き」の読み (RFC 3339 4.3 では「offset 不明」)。
  - 時 00-23・分 00-59 は RFC 3339 の文法そのもので、狭めていない。
- 文法の正典は code (`instantShape`・`parseInstant` と V11 の表の test)。
  - `charts/scoreboard/values.yaml:282-293` の comment は写しで、機械の検査は無い。
  - 文法を変える PR は、同じ PR で comment も直す。
  - platform の日程の値の口 (P1a) の文書は、この comment を指す。
- `Schedule` は描画済みの 2 つの文字列 (`schedule.go:15`)。
  - 同じ offset で同じ日のときは、End が `HH:MM` だけになる (`:62-63`)。
  - 2 つをつなぐ区切りとラベルは S6b の template が持つ ((9))。
  - `Z` は `(UTC+00:00)` と描く (`:125-131`)。
- 不正のときの ERROR の log は、D3 の文言に、固定の理由の文字列 1 つ (`reason`) を足す。値は含まない (`:22-26,34`)。
- V3 (b) の env の判定は一致に切り替わった (`publicFaceRequiredEnvKeys` を外した)。追補 1 (5) の (iii) が赤に変わったことの記録は #838 の本文。

**(3) 訂正: D7 と V15 の SRI の bytes**
- 本文は「registry が埋め込みの bytes から計算する sha384」と書いた。正しくは「配る bytes の sha384」。
  - 配る bytes = `url(asset:…)` を解決した後の body。served name と ETag の元と同じ slice (`internal/scoreboard/assets/staticassets.go:205-217`、`Integrity` は `:284-296`)。
- `fonts.css` は、埋め込みの source と配る bytes が違う。source の hash では、browser が stylesheet を拒む。
- V15 の test は、配った body の sha384 と比べている (`internal/scoreboard/view/sri_test.go:19-20,59`)。実装が正しく、本文の語が誤りだった。

**(4) 訂正: D9 の no-store の範囲**
- 本文は「404 と 429 に wrapper が `no-store`」と書いた。
- 実装 (`publicface.go:64-79`) は、`WriteHeader` に渡る status が 200・304 以外のときに全部付ける。
  - 対象: mux の 404・405・redirect、route の 404、429、500。
  - 200 と 304 には付けず、handler の `Cache-Control` が残る (#837 が 304 の test を足した)。
- 本文より広いので、この形を正とする。V1 の 429 と V6 は、この wrapper の上で確かめる。
- `WriteHeader` を呼ばずに `Write` した応答は暗黙の 200 で、wrapper を通らない。200 には付けないので、結果は同じ。

**(5) 訂正: 追補 2 (6) の env の残余**
- 追補 2 は残余を「kubelet の `KUBERNETES_SERVICE_*` と image の `PATH`」と書いた。
- V16 の実測では次のとおり。
  - chart の 3 つ。
  - kubelet の `KUBERNETES_*` 8 つ。
  - image の `PATH` と `SSL_CERT_FILE`。
  - Service の env (`SCOREBOARD_*`) は無い (`enableServiceLinks: false`)。
- `SSL_CERT_FILE` は base image の設定から来る (仮説。`scoreboard/Dockerfile:21` より後に `ENV` が無い。image の config は見ていない)。
- module の code はどれも読まない (V3 (b))。
- 追補 1 (4) の残余の列に、次の 1 行を足す。
  - 標準 library の `crypto/x509` (net/http の閉包) は、system の root を読むときにこの env を読む。公開の mode は TLS の client を作らない (仮説。Go の文書に基づく)。

**(6) V16 の記録と memory の Signpost**
- 記録は #836 の本文にある。
  - 2026-12-20 23:43〜23:55 JST、colima (k3s)。NetworkPolicy を実施するのは k3s の kube-router で、本番の CNI とは別の実装。
  - image は #835 の main から build (route 0 本)。
  - (a)〜(e)・env・CPU を全部確かめた。判定不能の項目は無い。
- 所見 (memory):
  - idle の cgroup: `memory.current` 7.5MiB、`memory.peak` 8.2MiB (limits 64Mi の 13%)。
  - process の RSS 33MiB のうち 26MiB は binary の file の page。同じ node の本体の Pod と共有され、この Pod の cgroup には計上されていない。
  - 別の node に載ると計上されうる。合わせて ~34MiB で、limits の 52%。
- 追補 2 の Signpost (limits の 75%) との関係:
  - 52% は 75% の内。ただし、負荷を掛ける前に半分を使う形がありうる。
  - 赤の条件は 1 つ。cgroup の `memory.peak` が limits の 75% を超えたら、Signpost に当たる (`kubectl top` の working set ではない)。
  - `memory.stat` の anon と file の内訳は、原因の切り分けのための記録で、判定には使わない。
  - clean な file の page は回収されうる。OOM の直接の原因は anon (仮説。kernel の文書に基づく読みで、確かめていない)。
  - V14 (b) は、公開の Pod を本体と別の node に置いた形でも測る。node が 1 つで置けなければ「判定不能」と書く。
- 本番の CNI での (d) は、次の stand-up の V13 で確かめ直す (追補 2 (7) のまま)。

**(7) V2 の判定の定義**
- 守るもの (D2): 公開の page は、課題と Story の内容を載せない。
  - page は起動時の設定の純関数 (D1)。閉包は catalog も stories も読めない (V3 (a)(b))。
  - したがって V2 が捕まえるのは実行時の流入ではない。template と publicface の source に、人が書き写した文を捕まえる。
  - 課題の数・順位・参加者は、V3 (a) の構造で出せない。
- 2 つの見方 (view) で照合する。どちらも `hintleak.Normalize` (空白の rune を除く) の後で照合する。
  - (v-b) bytes: 応答の body の全体。tag・属性名・comment・class を含む。
  - (v-t) text: `golang.org/x/net/html` の tokenizer で読む。entity を解いた text token を文書の順に連結した 1 つの列と、entity を解いた属性の値 1 つずつ。
- 照合の規則 (どれも両方の view に当てる):
  - (r-1) 値の全体の部分文字列 (長さの下限なし): 全課題の card の `title`、課題 id、全 Story の story.yaml の top-level の `title`。
  - (r-2) 10 rune の窓 (`hintleak.GramSet`、n = `hintleak.GramRunes`): 全 `hints[]` の text と、全 Story の story.yaml・narrative.yaml の文字列の scalar の値。
    - mapping の key は除く。yaml の node を走査し、schema の key の表を持たない。
    - 値の窓が 1 つでも page の列に在れば赤。
  - (r-3) literal: `falco{` を大小を区別せずに照合する。`/admin`・`/api/`・`/docs-admin`・`/portal` を照合する。
- 構造の規則 (tokenizer で判定する):
  - element の名前 (大小を区別しない) に script・style・form・iframe・object・embed・base・frame が無い。
  - 属性 `style` と、`on` で始まる属性が無い。comment の token が無い。
  - entity を解いた `href` の値の集合 = {`/login`} ∪ (8) の 3 つの URL。`src` 属性は無い。
  - body と entity を解いた列に `sourcehygiene.Hidden` の rune が無い。zero-width の文字で語を割る形を止める。
  - 本文 V2 の bytes の literal (`<script` など) は残す。
- 短い値の扱い:
  - (r-2) は、空白を除いて 10 rune 未満の値を照合しない。
  - 下限は ADR-0026 D5 の n とする (`internal/hintleak/hintleak.go:48-51`)。2 つ目の下限は作らない。
  - 実測の短い値は、どれも窓を持たない。
    - act の kind の enum: `main`・`extra`・`prologue` (`internal/catalog/storydef.go:54-58`)。
    - act の id: `tutorial`・`examples`・`triage`・`egress`・`reenact`・`killchain`。
    - narrative の値: `inherit` (`:61`)。
    - 短い act の title: 「調査」「調査 A」「事案の再現」など。
  - (r-1) の 3 つは例外で、長さに依らず照合する。名前そのものが内容を指す値だから。
- 採らない案:
  - A-1 (見える文字列で値全体を照合):
    - 属性の値の `theme-color` (`the` を含む) と `class="main"` が赤のまま残る。
    - 属性名・comment・値の一部の写しを見ない。
  - A-2 (id・enum の key を除く):
    - key を分類する表が要り、key が足されると表が drift する。実例: `scope.StoryTextItems` (`internal/hintleak/scope/scope.go:331-353`) は `outcomes` を持たない。
    - 短い文の値 (「調査」) による誤検知は残る。
- 本文 V2 より狭める点 (R1 が確かめる):
  - (a) Story の値のうち、空白を除いて 10 rune 未満のものは照合しない。例外は top-level の `title`。本文は「全部の値」と書いた。
  - (b) mapping の key は照合しない。narrative.yaml の key と weights の key は課題 id なので (r-1) が見る。formats の key は照合しない。
  - (c) NFKC の正規化をしない。全角・半角の置き換えと言い換えは、(9) の文面の review が見る (ADR-0026 V8 と同じ分担)。
- 本文より広げる点:
  - 値の全体の一致を、10 rune の窓の照合にした。
  - entity と tag で割った形を捕まえる。
  - 属性名・comment・class を見る。
  - Hidden の rune を拒む。tag の名前の大小を区別しない。
- 置き場:
  - 判定の関数は、`internal/scoreboard/publicface/` の test file (package publicface) の純関数にする。
    - 入力 = page の bytes と corpus。出力 = 規則の名前と出所を持つ違反の列。
    - corpus を読む関数は別に置く。名前は実装の時に決める。
  - test の file の import (catalog・hintleak・sourcehygiene・x/net/html・yaml) は、V3 (a)・V3 (b) の判定の外にある。
  - x/net はすでに直接の依存 (`go.mod:11`、`internal/homefragments/render.go`)。
  - corpus:
    - `challenges/*/card.yaml` の全部の `title` と課題 id。
    - 全課題の journey の hints。catalog の既存の loader で読み、2 つ目の parser は作らない。
    - `stories/*/story.yaml` と、在る `narrative.yaml` の全部。`story.gen.yaml` は生成物なので含めない。
  - 空でないことを assert する。
    - story.yaml の数が glob の数と同じで、1 以上。
    - title・id・hint・Story の窓が、それぞれ 1 以上。
- 植えた case の最小の集合 (組み立てた bytes を純関数に渡す):
  - 赤:
    - (i) card の title を本文に置く。
    - (ii) 同じ title を `<span>` で 2 つに割る。
    - (iii) title の 1 字を数値の文字参照にする。
    - (iv) Story の summary の途中の 10 rune を置く。
    - (v) 10 rune 以上の Story の値を属性名にする。
    - (vi) 課題 id を `class` の値に置く。
    - (vii) hint の 10 rune を `content=` の値に置く。
    - (viii) comment を置く (中身を問わない)。
    - (ix) title に U+200B を挟む。
    - (x) `href="&#47;admin"` と `falco{` を置く。
    - (xi) `<SCRIPT>` を置く。
  - 緑:
    - (xii) 短い Story の値を tag・属性・本文に置いた page (`<main>`・`theme-color`・`class="main"`・英語の文)。
    - (xiii) Story の値の 9 rune の部分を置く。
    - (xiv) 実際の page を、日程 4 通り (なし・同じ日・日をまたぐ・offset が違う) で描いたもの。
  - (xii)(xiii) は、狭める読みを test として固定する。下限を変えると差分に出る。
- 植えた case の網羅 (上の最小の集合に足す。S6b-1 の受け入れの条件):
  - 判定の純関数が返しうる違反の規則の名前の全集合を、test の中に列挙する。
  - 植えた case の全体がその全部を 1 回以上出すことを assert する。規則を足して case を足し忘れると赤になる。
  - 規則ごとの case の下限:
    - (r-1): Story の top-level の `title` の case を含む。
    - (r-2): story.yaml 由来の値と narrative.yaml 由来の値を、別々の case にする。
    - (r-3): 4 つの path の literal (`/admin`・`/api/`・`/docs-admin`・`/portal`) を全部置く。
    - 構造の規則: 規則ごとに 1 つ。禁止の element・`style` 属性・`on*` 属性・`src` 属性・集合の外の `href`。
- S6b-1 の PR で決めること (設計の持ち越し。決めた内容を PR の本文に書き、R1 が確かめる):
  - corpus の範囲: card.yaml の `summary` と journey.yaml の `tagline`・`briefing`・`steps[].detail` を (r-2) の窓の照合に足すか、範囲の外と明記して文面の review ((9)) に委ねるか。
  - 構造の規則の形: element と属性の allowlist にするか。少なくとも、URL を持つ属性の全部と `meta http-equiv=refresh` を、link の集合の判定に含めるか。
  - (r-2) の窓のうち、散文でない値 (id・file 名など) による誤検知: 実際の corpus と文面の下書きに対する赤の一覧を、S6b-1・S6b-2 の PR の本文に貼る。

**(8) 公開の page が読む資産**
- CoS の仮の決定を、次の条件で追認する。
  - link は registry の既存の stylesheet 3 つだけ。順は portal と同じ (`fonts.css`・`cybercore.min.css`・`tokens.css`。`internal/scoreboard/view/templates/portal/portal.tmpl:19,40,54`)。
  - 新しい資産、CSS の class の定義、資産の bytes の変更は、S6b に入れない。registry の pin は変わらない。
  - 各 link に `integrity` ((3) の値) を付ける。V15 は「binary が描く全部の HTML の stylesheet の link」と読む。
    - 公開の Pod は `/static/` も自分で配るので、この Pod の乗っ取りに対しては効かない。
    - 付ける理由は 2 つ。HTML ごとの例外の無い 1 つの規則にすること。URL を key にする中継の cache (H3) が別の bytes を返したときに、browser が読み込まないこと。
  - template に渡すのは、起動時に作った (href, integrity) の文字列の組だけ。registry の値も FuncMap も渡さない。D1 の「入力は起動時の設定だけ」を、template の data の形でも保つ。
  - D9 の CSP は変えない (`img-src 'self'`、`data:` なし)。
    - cybercore は `data:` の画像を、`.cyber-select` と `.cyber-noise::before` の rule でだけ使う (`assets/vendor/cybercore/cybercore.min.css`)。
    - portal は `img-src 'self' data:` でそれを許している (`view/csp.go:94-97,188`)。
    - 公開の page は、この 2 つの class と select の要素を使わない。
    - 破った場合は、e2e の共有の判定が CSP の違反として赤にする (`internal/e2e/browser.go:106-117,287-293`。scenario は (11) の S6b-3)。
- 採らない案:
  - 公開の page 専用の CSS の資産: registry は 2 つの mode に共通。公開の page だけの class が portal と同じ名前空間に入り、registry の pin・SRI・資産の review が増える。後から足すのは additive で戻せる。足す場合は本 ADR の追補にする。
  - CSP に `data:` を足す案: 装飾のために方針を広げる理由が無い。

**(9) 文面の置き場・決め手・検査**
- 置き場: `internal/scoreboard/publicface/` の go:embed の html/template 1 file の、固定の文。
  - 対象: title・見出し・概要・リンクの文言・日程の行のラベルと区切り・`lang`。
  - Go の文字列の定数・env・chart の値・ConfigMap に文を置かない。
  - template の action が読むのは、(8) の link の組と `Schedule` (`Shown`・`Start`・`End`) だけ。
- Q2 (自由文の欄を作らない) との関係:
  - 文面は release ごとに固定で、event ごとには変えられない。変える経路は、app の PR → release → pin。
  - event ごとの文の欄を作るのは、本 ADR の変更とする (D2・D3・V3 (b) の env の集合に触れる)。
- 決め手: 文面の中身は CEO が決める (公開・案内)。
  - engineer は下書きしてよい。
  - 文面を入れる PR と変える PR は、CEO が承認した日付を本文に書く。承認の前には merge しない。
- Class と review:
  - Class-2。review-5x は T3 ((10))。security-engineer の R1 は必須。
  - R1 は、D2 の境界 (言い換えによる漏れ) を文面で読む。V2 は逐語しか捕まえない。
- 検査:
  - V2 ((7))・V1・e2e の CSP ((8))。
  - 文の良し悪しは検査しない。文面の案は本追補に書かない。

**(10) review の下限 (追補 2 (6) の追認と順序の逸脱)**
- 事実:
  - 追補 2 (6) の 4 file は、ws#208 が T3 にした (merge 2026-12-20 23:41 JST)。
  - `ingress-public.yaml` と、`publicface/` の直下の `.go` (`ingresspaths/` を除く) を T3 にする ws#209 は、起草の時点で open。
- 追認する:
  - `ingress-public.yaml` を T3 にする (CoS の判断)。
    - app の Ingress のうち、auth-url を持たない唯一のもの。path を 1 つ足すと、匿名で届く route が増える。
    - ほかの Ingress (T2、`^charts/[^/]+/templates/ingress[^/]*\.yaml$`) は、auth-url が残りを守る。
  - `publicface/` を T3 にする (追補 2 (6) の勧めを拘束にする)。
    - ただし対象は、`.go` に限らず `ingresspaths/` を除く全部の file とする。
    - S6b の template は `.go` でないので、ws#209 の形では T2 に落ちる。
    - template の path は、S6b-2 の前に `pending` で足す。
- `*-public.yaml` の族 (review の LOW): 採る。
  - `^charts/scoreboard/templates/[^/]*-public\.yaml$` を T3 の 1 規則にし、完全一致の 4 規則 (`deployment-public.yaml`・`service-public.yaml`・`networkpolicy-public.yaml`・`ingress-public.yaml`) をまとめる。
  - `cmd/scoreboard/mode_test.go` の規則は、完全一致のまま残す (族に入れない)。
  - file 名の規約に頼る弱さを閉じるため、app 側に ingressparity の test を足す。段は S6b-1 (test だけの PR)。中身は、「描画した object の name が `scoreboard-public` で始まる ⇔ `# Source:` の file 名が `-public.yaml` で終わる」こと。
  - test が入る前でも、族の規則は完全一致の上位集合なので、下限は下がらない。
- 順序の逸脱 (記録):
  - 追補 2 (9) は、S5 の前提に「(6) の下限の表の対の PR」を置いた。
  - #835 (merge 12-20 06:22 JST) は ws#208 より前に merge した。#835 は、ws#208 の対象の `cmd/scoreboard/mode_test.go` と、ws#209 の対象の `publicface.go` を変えた。
  - #836 (12-21 03:52)・#837 (12-21 04:02) は、ws#208 の後で、ws#209 の前に merge した。
  - review は 3 本とも、CoS が Tier を手で T3 に指定し、R1 を含む 5 観点で行った (記録は private)。Tier が下がった review は無い。
  - ws#209 の本文の「前提は ws#208」という記述は、#835 には当たらない。本項で訂正する。
  - 以後の規則 (適用範囲は、本 ADR の段 (S6b 以後)):
    - 下限の規則を前提に持つ段では、規則の PR (`pending` でよい) を、段の最初の PR より前に merge する。
    - 段の PR の本文に、規則の PR の番号と merge の時刻を書く。

**(11) S6b の段 (追補 2 (9) の S6b の行の置き換え)**

| 段 | 範囲 | 規模 | Class / R1 | 前提 | merge の時点で緑の V (と件数) |
|---|---|---|---|---|---|
| S5a (#834) | 本文のまま | 実績 379 / 8 | Class-2 / 必須 | S4a-2 | V15 |
| S5 (#835・#836・#837) | 本文・追補 2 (9) と (1) の検査 2 つ | 実績 334 / 13 + 350 / 15 + 220 / 7 | Class-2 / 必須 | S4c-2・S5a・V16・ws#208 (順序は (10)) | 本文のまま。本体 34・公開 1・spec 35。Ingress 3 |
| S6a (#838) | 追補 2 (9) のまま | 実績 443 / 7 | Class-2 / 不要 (#838 は R1 を受けた) | S5 | V11、V3 (b) の一致 |
| S6b-1 | V2 の判定 ((7))と、ingressparity の file 名の test ((10))。test だけ | ~300 / 2 | Class-2 / 必須 | S6a・(10) の規則 | V2 の植えた case |
| S6b-2 | page の描画 (template・起動時に 1 回・handler・CSP と header・ETag と 304・limiter `public_page`)、`html/template` の行、実際の page で V1・V2。route は足さない | ~350 / 6 | Class-2 / 必須 | S6b-1・CEO の文面の承認・(10) の template の規則 | V1・V2 (handler を直接呼ぶ)。本体 34・公開 1・spec 35 |
| S6b-3 | 到達 (下の項) | ~350 / 15 | Class-2 / 必須 | S6b-2 | V1・V2・V5・V6・V7・V10、e2e。本体 33・公開 2・spec 35 |

- 前の 2 本は、合わせて 400 行以内なら 1 本にしてよい。
- S6b-3 は 1 本にする。範囲は次のとおり。
  - 公開の route に `GET /` を足し、spec の `/` を public にし、本体の `GET /` を消す。
  - 運営の Ingress から `/` Exact (`charts/scoreboard/templates/ingress.yaml:55-56`) を消し、公開の Ingress に足す。
  - 葉の表と件数。
  - 1 本にする理由: 2 つの Ingress に同時に `/` が在ると、V7 (a) の互いに素が赤になる。spec の `/` が片方の mux にだけ在ると、V3 (f) が赤になる。
  - 15 file を超えるなら、理由を PR の本文に書く。
- `html/template` の行 (追補 1 (4) (b-1)、R1 の対象):
  - 使う関数は `ParseFS` だけ。
  - S4b-1a の後に表へ足した行は、S5a の 2 行 (`internal/apispec/publicface_boundary_tables_test.go:30-32`) と合わせて 3 件になる。追補 1 の Signpost (3 件を超える) の閾値ちょうど。次の追加の要求で、go/types の検査に移る。
  - `html/template` の閉包が D1 の閉包全体の禁止に触れないことは、未確認。S6b-2 の PR が `go list -deps` の差分を本文に貼る。
- 本体の `GET /` を外すときに動く test (grep の見込みで、網羅ではない。実際の一覧は S6b-3 の PR が示す):
  - `internal/scoreboard/apispec_parity_test.go:230,237` (34 → 33)。
  - `internal/scoreboard/publicface/apispec_parity_test.go:26` (1 → 2)。
  - `internal/scoreboard/view/sri_test.go:138`、`view/static_assets_test.go:217,337`、`internal/scoreboard/login_admin_test.go:114`。
  - `view/csp_test.go:193,202` (handler を直接呼ぶ)。
  - `internal/scoreboard/ingress_apphost_test.go`、`internal/apispec/ingressparity/publicpaths_test.go`。
  - `view.go:218,229,326` の分岐と comment。
- ブラウザ確認 (ADR-0031 D4。追補 1 (6) で発動条件に入れた):
  - 要る。S6b-3 で行う。
  - 経路は `make e2e`。未認証の `/` の scenario を足し、共有の判定 (CSP・console・例外) が 0 件であることを確かめる。
  - ADR-0031 D1 (5) の段階 P が揃うまで、Claude は `e2e-serve` の browser を操作しない。
  - 記録は、S6b-3 の PR の本文の「ブラウザ確認」の節。

**(12) conventions の直しの時期 (追補 2 (10) の時期を置き換える)**
- 事実:
  - S5 の対の PR (CEO の手) はまだ無い。
  - `.claude/rules/falco-ctf-app-conventions.md:428` は、`/static/` を参加者の Ingress に置く文のままで、#836 の後の main と食い違っている。
  - 追補 2 (10) の「直す前は、今の文が main の実装を正しく記述している」は、S5 の後は成り立たない。
- 決定: S5・S6a・S6b の分を 1 本の CEO の PR にまとめ、S6b-3 の merge の直後に merge する。
- 理由:
  - S5 が直す行 (Participant path・I14・I15・Identity 表) は、S6b がもう一度直す。各段の直後に直すと、同じ行の CEO の merge が 2 回になり、間の文はすぐに古くなる。
  - 食い違っている間の正しさは、S5 で新しい文に切り替えた検査 (V3 (f)・V7・V8) が保つ。
- それまでの正典: conventions の該当の行 (追補 2 (10) が挙げた行) よりも、本 ADR の D6〜D10 と追補 1〜3 が優先する。
  - conventions の PR が入るまで、`internal/scoreboard/**`・`internal/apispec/**`・`charts/scoreboard/**` に触れる全部の委譲文と review の依頼に、次の 1 行を入れる。S6b の委譲文だけではない。
  - 「conventions の I14・I15・Participant path・Identity 表の行より、ADR-0059 の D6〜D10 と追補 1〜3 が優先する」
- 期限:
  - S6b を含む release の tag を切る前。
  - S6b-3 が 2026-12-28 04:53 JST (S6a の merge から 7 日) までに merge されなければ、S5・S6a の分だけを先に出す。

**(13) 承認・review・Verification**
- 承認:
  - (7)〜(12) は、本文の V2・D9・V15 と追補 2 (6)(10) の読みを変える。architect の合意 (yes, if: (7) が S6b-2 の前に main に在り、(10) の template の規則が S6b-2 の前に merge されている) と、CTO の承認が要る。
  - (7) は V2 を一部狭める。security-engineer の R1 が S6b-1 で確かめる。
  - (9) の文面の承認は CEO。(10) の規則の PR の merge は CEO の手。
- Verification:
  - 新しい V の番号は作らない。(7) は V2 として、(8) は V2・V15 として読む。
  - 記録だけで確かめる項 (V16、(9) の承認) は、Hard Invariant に昇格させない。

**Signposts (本追補)**
- V2 の赤の原因が、文面ではなく markup または資産の URL (bytes の view) だった事例が 1 件出る → bytes の view を、tag 名・属性名・comment に限る。
- 公開の page の文面で、言い換えによる漏れが R1 か公開の後に 1 件見つかる → NFKC の正規化を足すか、短い title の照合を足す。
- 10 rune 未満で内容を名指す Story の値を、R1 が漏れと判定する → (r-1) に act の `title` を足す (誤検知の代償を払う)。
- 3 つの stylesheet で描けない layout が要る、または e2e の `/` で CSP の違反が出る → 公開の page 専用の資産を足す追補を書く (D9 は変えない)。

## 追補 4 (2026-12-21。architect の文案、承認 = CTO (記録は private)): 公開の page の icon

本文と追補 1〜3 は書き換えない。以下は D7 と追補 3 の (7)(8) を補う。食い違えば以下が優先する。

- 公開の page は `<link rel="icon">` を 1 つ持ち、href は registry の `avatars/falcon.svg` の URL にする。
  - 理由: icon の宣言が無いと、browser は `/favicon.ico` を要求して 404 になり、e2e の共有の判定がそれを console の error として赤にする (`internal/scoreboard/view/templates/portal/portal.tmpl:7-11`、`internal/e2e/browser.go:287-288`)。
  - portal の `href="data:,"` は、D9 の `img-src 'self'` の下では使えない。
- 追補 3 (7) の href の規則を次のように読む。
  - `href` の集合 = {`/login`} ∪ (8) の stylesheet 3 つの URL ∪ {icon の URL}。
  - `<link>` の `rel` は `stylesheet` と `icon` だけで、`icon` は 1 つ。
  - `rel` と `href` は組で照合する: `stylesheet` は stylesheet 3 つの URL だけ、`icon` は icon の URL だけ。
- 追補 3 (8) の資産の列に、上の icon を足す。
  - icon には integrity を付けない (SRI は icon に効かない)。D7 の「SRI が覆わないもの」に icon を足す。
  - 新しい資産・D9 の CSP・route・Ingress の path は変えない。
- icon に使う glyph は、(9) の文面と同じく CEO の承認に含める。既定は `falcon`。
  - この glyph は avatar 用の白一色 (背景は透明) で、明るい配色の tab では見えにくい。この追補が保証するのは「`/favicon.ico` の要求が出ない」ことで、「icon が見える」ことではない。見え方は S6b-3 の「ブラウザ確認」で明るい配色と暗い配色の両方を目で確かめ、CEO に見せる。
- 実装と検査の段:
  - `rel` の規則と icon の link は S6b-2 で入れる (V2 の判定の `v2check_test.go`・`v2corpus_test.go` を変える)。S6b-3 (到達) より前に main に在ること。
  - 植える case の下限: icon が 2 つ、icon が無い、`rel` が `stylesheet`・`icon` 以外、icon の href が上の URL でない (`/favicon.ico`・外の origin・`data:`)。どれも判定が赤になること。
  - browser での確認 (`/favicon.ico` の要求が無い、CSP の違反が無い) は S6b-3 の e2e で行う。
- 採らない案:
  - `/favicon.ico` の route: D6・D8 と platform の V12 (a) の契約が変わる。
  - e2e の判定に例外を置く: 全部の scenario の検出力が下がる。
  - CSP に `data:` を足す: (8) のとおり。
- Signpost: SVG の icon を読まない browser の利用者から、表示の問題の報告が出る → 公開の資産に raster の icon を足す追補を書く。
- Signpost: S6b-3 の確認で、明るい配色の tab の icon が見えないことを CEO が不可とする → 色つきの専用の icon を公開の資産に足す追補を書く。

## 追補 5 (2026-12-26。architect の文案、承認 = CTO (記録は private)): 公開の page 専用の stylesheet `publicface.css` を足し、公開の page から cybercore を外す

本文と追補 1〜4 は書き換えない。以下は D2・D7・D9 と追補 3 (7)(8)(10)(12)・追補 4 を補う。食い違えば以下が優先する。行番号の版は app の main `68b50c29e73c4fa4301d8cd015d1164db12dbefc` で、行番号は目安、正典は code。design-engineer の local の commit `87a4640b` (push しない。(5)) について書く所は「local の commit の観察 (公開しない)」と明記して、main の事実と分ける。この commit の `page.html` は main と違い、その行番号は main では引けない。

**(1) 背景 (事実の記録)**
- 追補 3 (8) は、公開の page が読む stylesheet を既存の 3 つに固定した。新しい資産・class の定義・資産の bytes の変更は S6b に入れなかった (本 ADR の 1004-1005 行目)。同じ追補の Signpost は「3 つの stylesheet で描けない layout が要る → 公開の page 専用の資産を足す追補を書く (D9 は変えない)」(1128 行目)。
- main の公開の page (`internal/scoreboard/publicface/page.html:10-17`) は `class` 属性を 1 つも持たない。cybercore から受けているのは element の規則だけ (下の「cybercore は element にも規則を持つ」の項)。
- local の commit の観察 (公開しない): design-engineer は、cybercore の既存の class だけで余白と階層を付けた (local の commit `87a4640b` の `page.html`。`cyber-modal`・`cyber-modal--open`・`cyber-modal__dialog`・`__header`・`__body`・`__footer`・`cyber-flex` ほか)。残った点は 3 つ。
  - 「ログイン」の link が、browser の既定の色と下線のまま。cybercore に、class の無い `<a>` を飾る規則は無い (commit の本文)。`page_test.go:92` は `<h1>Falco CTF</h1>` と `<a href="/login">ログイン</a>` を byte で照合している。
  - 幅 360px で h1 が 2 行に折れる。360×568 では、panel の body が中で scroll する (CoS の報告)。
  - modal の class (`position: fixed` の overlay と `backdrop-filter`) を page の枠に流用している。
- portal は cybercore の component の class を 1 つも使わない。`internal/scoreboard/view/templates/` の中で `cyber-` で始まる class (component の class) が現れるのは、`portal/portal.tmpl:26` の comment の 1 か所だけ (ほかの `:28,35,37,43,52` は `--cyber-*` の custom property への言及)。同じ comment (`:25-35`) は「cybercore の layer を外すのは残作業」と書いている。つまり main では、cybercore の component の class を使う page は無い。local の commit の形 (上の項) は、公開の page を component の class の唯一の利用者にするものだった。
- cybercore は element にも規則を持つ。たとえば `html{…color-scheme:dark…}` (`@layer reset`)、`body{…overflow-x:hidden…color:var(--color-text-primary);background-color:var(--color-bg-primary)}` と `h1,…{…text-transform:uppercase}`・`h1{font-size:var(--text-5xl)}` (`@layer base`) (`internal/scoreboard/assets/vendor/cybercore/cybercore.min.css`)。公開の page の配色が暗い 1 種類で、h1 が大きいのは、これらから来る (仮説。browser の computed style では確かめていない)。
- cybercore の規則は全部 `@layer` の中に在る。file の先頭が `@layer reset, base, theme, components, utilities;` で、続く block はすべて `@layer <名前>{…}` (grep で block の境界を確かめた。CSS の parser では確かめていない)。layer の外に書く宣言は、source の順と詳細度に関係なく、layer の中の通常の宣言に勝つ。
- tokens.css の section 5 (`--ui-*`) は、役割で名付けた token で、portal の CSS はこれだけを読む (`internal/scoreboard/assets/static/tokens.css:48-51`)。
  - 明るい配色の値は section 5 にだけ在る。それを定めるのは `prefers-color-scheme: light` の block と `data-theme="light"` の block の 2 つ (`:57-66,346-406`)。
  - 文字と面の組の contrast の規則は `:252-264`。
  - tokens.css は `:root` の custom property だけを定め、element の規則を持たない (`:69-406`)。
- CEO の決定 (2026-12-26): 専用の stylesheet を足す (案 B)。追補 3 の Signpost が発火した。

**(2) 決定: 資産**
- 公開の page 専用の stylesheet を 1 つ足す。
  - file は `internal/scoreboard/assets/static/publicface.css`、論理名は `publicface.css`。配る URL は `/static/publicface.<16 hex>.css` で、名前は registry が bytes から決める (`internal/scoreboard/assets/staticassets.go:205-226`)。
  - 置き場を assets の dir にする理由: registry は `assets` の go:embed が埋め込んだ bytes から、process 全体で 1 つ作られる (`staticassets.go:343-442`)。go:embed は package の dir の外を読めない (追補 1 (1))。
  - registry への登録:
    - `staticassets.go:343-350` の形で、`//go:embed static/publicface.css` と bytes の var を足す。
    - `embeddedSources` (`staticassets.go:399-411`) の `tokens.css` の後に 1 行を足す。
    - 論理名の pin (`internal/scoreboard/assets/registry_test.go:39-57`) に 1 行を足す。
    - 拡張子の表 (`staticAssetTypes`) と dir の表 (`staticAssetDirs`) は変えない。
  - integrity: `.css` なので、registry が配る bytes の sha384 を作る (`staticassets.go:213-217`、追補 3 (3))。公開の page の link はこの値を持つ。
  - 配り手は、公開の mode の `GET /static/{asset}` (`internal/scoreboard/publicface/publicface.go:86-98`)。
    - route・spec の operation・Ingress の path・CSP は変えない。spec の `/static/{asset}` は 1 operation で、資産を足しても operation は増えない (`docs/openapi-scoreboard.yaml:402-406`)。
    - spec の description にある資産の例に、1 句を足す。prose だけの変更で、`make gen` の生成物は変わらない見込み。gen-diff-check で確かめる。
  - platform の変更は要らない。
    - rego の path の集合は変わらない (V12 (a))。
    - V13 の「body が指す資産の URL がすべて 200」は、新しい URL も含めて確かめる。
- 公開の page が読む stylesheet は `fonts.css` → `tokens.css` → `publicface.css` の 3 つで、順もこのとおり。**`cybercore.min.css` を公開の page から外す。**
  - 外す理由:
    - cybercore の規則は layer の中に在る ((1)) ので、`publicface.css` (layer を持たない。(m-3)) と順で競合することは無い。問題は、`publicface.css` が書かない property を cybercore から受け継ぐこと。受け継ぐのは、h1 の `text-transform: uppercase` と大きさ、body の `overflow-x: hidden` と `--color-*` の文字と背景、html の `color-scheme: dark` ほかの reset。公開の page の見え方が、`publicface.css` に書いていない vendored の版の規則に結合し、版を上げると黙って変わる。
    - 受け継いだ規則を打ち消すには、(m-6) が表に入れない property を書くことになる。たとえば body の `overflow-x: hidden` があると、body の computed の `overflow-y` も `auto` になる (仮説。CSS Overflow の「片方の軸が `visible` でなければ、もう片方の `visible` は `auto` に計算される」による。browser では確かめていない)。そのままでは (8) の「computed の `overflow-y` が `auto`・`scroll` の要素が無い」と両立しない。打ち消すには `overflow-x` を書く必要があるが、(m-6) はそれを禁じる。
    - portal は component の class を使っていないので、外しても portal と見た目の体系は分かれない。体系を担うのは section 5 の token。
  - 順の理由: tokens.css は element の規則を持たないので、`publicface.css` との間に cascade の競合は無い。順は portal と同じく「fonts → tokens → page の規則」に揃え、V2 が固定する ((6))。
  - 追補 3 (8) の前提「cybercore は `data:` の画像を `.cyber-select`・`.cyber-noise::before` だけで使い、公開の page はそれを使わない」は不要になる。D9 の CSP は変えない。
- portal と運営の dashboard は `publicface.css` を読まない。既存の 3 つの bytes は変えない。これを守るのは V17 (c) と、段の記録 ((7) の末尾)。

**(3) 決定: `publicface.css` の中身の境界**

機械で守る規則 (V17 (b))。判定は配る bytes に対して行う。comment を除いてから字句で判定し、CSS の parser は入れない。
- (m-0) 字句の正規化 (下の規則すべての前提。S7-2 の植えた case で固定する):
  - 大文字と小文字を畳まない。at-rule・関数・property・pseudo-class・element の名前、`@media` の特徴の名前、値の keyword は、表の綴り (小文字) と byte で一致するものだけを許す。ほかの綴り (`@MEDIA`・`URL(`・`Position` など) は表の外として拒む。理由: CSS は名前の大小を区別しない。禁止の列挙 (`url` など) を字面で照合すると `URL(` が通る。許す表と byte で照合すれば、どの綴りも表の外として拒まれる。
  - 波括弧の入れ子は `@media (…) { selector { 宣言 } }` の深さ 2 まで。selector の block の中に block を持たない (CSS Nesting を拒む)。`@media` の中に `@media` を持たない。
  - comment は `/*` から次の `*/` までを除く。閉じない comment は拒む。
- (m-1) 大きさ: 配る bytes が 8192 byte 以下。
- (m-2) 使わない文字と記号:
  - `\`: CSS の escape。`\63 ontent` のような綴りで、下の判定をすり抜けさせない。
  - `"` と `'`: 文字列。`content` で page に文を足す経路と、font 名の literal を閉じる。
  - `#`: 色の literal と id の selector。
  - `[`: 属性の selector。
  - `!`: 位置によらず全部 (`!important`・`! important`・`!IMPORTANT` を含む)。(m-2) が文字列を禁じるので、正当な CSS で `!` が現れるのは優先度の指定だけ。
- (m-3) at-rule は `@media` だけ。`@import`・`@font-face`・`@namespace`・`@counter-style`・`@property`・`@layer`・`@supports`・`@keyframes` ほか、残りは全部拒む。
  - `@media` の条件に使える特徴は `min-width`・`max-width`・`min-height`・`max-height`・`prefers-reduced-motion` だけ。
  - `prefers-color-scheme` は持たない。配色は tokens.css が持つ。
- (m-4) 関数は `var`・`calc`・`min`・`max`・`clamp` だけ。`url`・`image-set`・`attr`・`counter`・`rgb`・`hsl`・`color-mix` ほかは全部拒む。
- (m-5) token:
  - `var()` の引数は `--ui-` で始まる (section 5 の役割の token だけ)。
  - custom property を宣言しない (`--` で始まる property を持たない)。token を定めるのは tokens.css だけ。
- (m-6) property は閉じた表の中だけ。
  - 表は `internal/scoreboard/publicface/` の下の test の file (T3) に置く。初期値は、S7-3 の実装が使う property の和。
  - 表に入れてはならない property: `content`・`quotes`・`counter-*`・`position`・`overflow`・`overflow-x`・`overflow-y`・`backdrop-filter`・`filter`・`visibility`・`opacity`・`clip`・`clip-path`・`transform`・`z-index`・`background-image`・`list-style-image`・`pointer-events`・`text-indent`・`mix-blend-mode`・`-webkit-text-fill-color`。
  - `display` の値は `block`・`flex`・`inline-block`・`inline-flex`・`grid` だけ (`none` を拒む)。
  - `transparent` の値は `background-color`・`border-color`・`border-*-color` の宣言だけに許す。`color` ほか、文字の色を決める property では拒む。
  - 表の初期値には `color-scheme` が入る ((3) の配色の帰結)。
- (m-7) selector:
  - 複合の selector に使えるのは、V2 の element の allowlist (`internal/scoreboard/publicface/v2check_test.go:80-81`) の型、`pf-` で始まる class、`*` だけ。
  - 結合子は子孫と `>` だけ。
  - pseudo-class は `:hover`・`:focus-visible`・`:active` だけ。
  - pseudo-element・id・属性の selector を持たない。
- (m-8) class の集合: `publicface.css` が selector に持つ class の集合を C とする。公開の page を日程の 4 通り (`pageSchedules`、`page_test.go:32-37`) で描き、それぞれの `class` 属性の値 (空白で分けた token) の集合を P1〜P4 とする。C は P1〜P4 の和集合と完全一致する。その帰結として、各描画の集合は C の部分集合になる。
  - 日程の行は、日程ありの描画にだけ在る (`page.html:14` の `{{if .Schedule.Shown}}`)。1 つの描画だけを入力にすると、日程なしでは日程の行の class が「CSS にだけ在る」と偽の赤になり、日程ありだけでは逆の差を見逃す。だから和集合で判定する。
  - `pf-` の外の class (たとえば `cyber-modal`) が page に在れば赤。
  - CSS にだけ在る class (4 通りのどの描画にも無い class) も赤。
- (m-9) 文の照合: V2 の (r-1)(r-2)(r-3) と hidden-rune の規則を、`publicface.css` の配る bytes (comment を含む) にも当てる。CSS も匿名で配る公開の bytes で、comment も読まれうるから。

review で守る規則 (機械では閉じない。R1 と CEO の目で守る):
- 色の名前の keyword (`red` など) を使わない。色に使えるのは `var(--ui-*)`・`transparent` (背景と枠だけ。(m-6) が機械で守る)・`currentcolor` だけ。
- 文字と背景の組は、tokens.css の section 5 が contrast を定めた組だけを使う (`tokens.css:252-264`)。たとえば login の link は、`--ui-accent` の上に `--ui-on-accent`。
- page の文を見えなくしない (文字と背景を同じ色にする、font-size を 0 にする、画面の外へ出す、など)。
  - 機械が閉じるもの: (m-6) の `display: none`・`visibility`・`opacity`・`position`・`text-indent`・`mix-blend-mode`・`-webkit-text-fill-color` と、文字の色の `transparent`。(8) の e2e の、rect の幅と高さが 0 でなく viewport の横の中に在ること、文字の色が有効な背景色と同じでないこと。
  - 閉じないもの: 小さすぎる `font-size`・`line-height`・`letter-spacing`、同じではないが近い色 (contrast の不足)。e2e は補わない。R1 と CEO の目 (screenshot) で守る。
- 寸法の literal (`rem`・`vw`・`ch` など) は使ってよい。ただし、同じ役割の token (`--ui-space-*`・`--ui-fs-*`・`--ui-radius-*`・`--ui-tap-min`) があれば、そちらを使う。

配色の帰結:
- (m-5) により、公開の page は section 5 の token だけを読む。その結果、tokens.css の明るい配色の block に従い、OS の設定 (`prefers-color-scheme`) が明るいときは明るい配色になる。
- 本追補は明るい配色を新しく設計しない。値は portal と同じ。
- `publicface.css` は `html { color-scheme: var(--ui-color-scheme); }` を持つ (portal の `internal/scoreboard/view/templates/portal/css.tmpl:20` と同じ型)。cybercore の `html{color-scheme:dark}` が無くなるので、これが無いと、UA が描く部分 (scrollbar など) が配色に従わない。`--ui-color-scheme` は section 5 の token (`tokens.css:265` が `dark`、`:350` の明るい配色の block が `light`) なので (m-5) を満たす。`html` は V2 の element の allowlist に在る (`v2check_test.go:80`) ので (m-7) を満たす。
- 公開の page は `data-theme` の属性を持たない (V2 の属性の allowlist の外: `v2check_test.go:83`。この節の最後の項の、CEO が不可とした場合を除く)。利用者が配色を切り替える手段は無い。
- 見え方は (8) の screenshot (暗い配色と明るい配色の両方) で確かめる。
- 明るい配色を出すかは、CEO が (8) の screenshot で決める (2026-12-26 の時点で未承認)。不可なら、S7-3 の中で Signpost の 1 つ目の形 (V2 の属性の allowlist に `data-theme` を足し、page に `data-theme="dark"` を置く) を実施する。そのための別の追補は書かない。その場合、(8) の e2e は、配色の 2 つのどちらを emulate しても暗い配色を期待する。

**(4) 決定: template の側**
- 枠は `pf-` で始まる専用の class にし、cybercore の modal の class の流用をやめる。
  - `position: fixed` の overlay も `backdrop-filter` も使わない ((m-6) が閉じる)。
  - scroll するのは document で、要素の中の scroll は作らない。
- `<h1>` と `<a>` には class を付けない。親の class からの子孫の selector で飾る (たとえば「枠の header の中の h1」「行動の行の中の a」)。
  - 理由: V2 が link を `/login` の 1 本に閉じている (`v2check_test.go:105-106,207-211`)。そのため、子孫の selector が指す `<a>` は構造として 1 つだけ。h1 も 1 つ。
  - `page_test.go:92` の byte の照合 (`<h1>Falco CTF</h1>` と `<a href="/login">ログイン</a>`) は変えずに残す。この照合は、文面の固定と「link は href だけを持つ」形の固定を兼ねる。
- 文面 (title・h1・概要・日程の行のラベルと区切り・link の文言) は変えない。CEO が 2026-12-22 に承認した文面のまま (`page_test.go:24-28`)。
- element と属性の allowlist は V2 のまま (`v2check_test.go:80-83`) で、足さない。

**(5) design-engineer の local の commit の扱い**
- `87a4640b` を実装の土台にせず、main から作り直す。
  - 理由: この commit の変更は `page.html` の 11 行の追加と 3 行の削除で、足した class はすべて cybercore のもの。(4) で全部が置き換わる。
- 引き継ぐもの:
  - commit の本文に書かれた観察 (link の既定の見た目、h1 の折れ、modal の流用) は、S7-3 の受け入れの条件にする ((8))。
  - h1 を header に、概要と日程を body に、link を footer に置く階層は、要素の構造として引き継いでよい。
- この commit は push しない (CoS)。

**(6) V2 と CSP**
- V2 の link の集合を次のように読み替える (追補 4 の式のうち、stylesheet の 3 つを入れ替える)。
  - `href` の集合 = {`/login`} ∪ {`fonts.css`・`tokens.css`・`publicface.css` の URL} ∪ {icon の URL}。
  - `rel-href-pair` (`v2check_test.go:186-187`) は、stylesheet の href をこの 3 つの URL に限る。
- V2 の判定が受け取る stylesheet の URL の列は、test が `page.go` の表と独立に registry から作っている (`v2corpus_test.go:146-167`。今は `:155` が 3 つの論理名を自分で持つ)。
  - この独立は保つ。
  - `page.go:30` と `v2corpus_test.go:155` は、同じ PR で直す。
- V2 に規則 `stylesheet-order` を足す。stylesheet の link の URL を文書の順に並べた列が、上の 3 つの順と一致すること。
- CSP は D9 の定数のまま (`page.go:26`。V1 は `page_test.go:191` で逐語に照合する)。
  - `style-src 'self'` が `publicface.css` を許す。
  - (m-4) により CSS は何も取得しないので、`img-src`・`font-src` に新しい要求は生まれない。
- 植えた case の最小の集合 (V2 の網羅の検査 `v2corpus_test.go:315-319` は、新しい規則にも case を要求する):
  - 赤:
    - (a) `cybercore.min.css` の link を足した page (`link-outside-set`・`rel-href-pair`)。
    - (b) `publicface.css` の link が無い page (`link-missing`)。
    - (c) `fonts.css` と `tokens.css` の順を入れ替えた page (`stylesheet-order`)。
    - (d) `publicface.css` の link を `tokens.css` の前に置いた page (`stylesheet-order`)。
  - 緑: 実際の page を、日程の 4 通りで描いたもの (追補 3 (7) の (xiv)。`page_test.go:77-106`)。

**(7) V17 (新): 公開の page 専用の stylesheet**

どの項も `make test` で確かめ、植えた case を持つ。
- (a) registry: 論理名の pin に `publicface.css` が在る (`internal/scoreboard/assets/registry_test.go`)。配る名前は `<stem>.<16 hex>.css` の形。
- (b) 中身: (3) の (m-1)〜(m-9) を、registry が配る bytes に当てる。
  - 判定の関数は純関数にする。入力は CSS の bytes・page の bytes の列 (日程の 4 通りの描画。(m-8))・corpus、出力は規則の名前を持つ違反の列 (V2 と同じ型。追補 3 (7))。
  - 返しうる規則の名前の全集合を test の中に列挙する。植えた case の全体が、各規則を 1 回以上出すことを assert する。
  - 植えた case の下限 (赤):
    - `\63 ontent: x`、`content: "x"`、`color: #fff`、`url(x)`、`@import`、`@font-face`、`@media (prefers-color-scheme: light)`、`rgb(0 0 0)`、`var(--falco)`、`--x: 1` の宣言
    - `position: fixed`、`overflow-y: auto`、`backdrop-filter`、`display: none`、`!important`、`! important`、`color: transparent`、`text-indent: -100vw`
    - `@MEDIA (min-width: 1px)`、`URL(x)`、入れ子の rule (`.pf-a { .pf-b { color: currentcolor } }`)、閉じない comment
    - `#id` の selector、`[href]` の selector、`::before`、`cyber-modal` の class の selector
    - page にだけ在る class、CSS にだけ在る class、日程の行だけが使う class を CSS から消したもの (日程ありの描画が出す。日程なしの描画だけでは出ない)
    - 8193 byte の bytes
    - comment の中の card の title、comment の中の `/portal`、comment の中の U+200B
  - 緑: 実際の `publicface.css` と、実際の page の日程の 4 通りの描画。
- (c) 範囲:
  - 公開の page の stylesheet の列は (2) の 3 つで、順もそのとおり (V2 の `stylesheet-order`)。
  - `internal/scoreboard/view/templates/` の下の全 file は、文字列 `publicface.css` と、`pf-` で始まる class を持たない。file は disk を walk して集める (`internal/scoreboard/view/sri_test.go:80-104` と同じ型)。
  - 描画した `/admin` と `/portal` の stylesheet の link の論理名の集合は、`publicface.css` を含まない (否定の membership)。今の集合を完全一致では固定しない。
    - 守る不変条件は「`publicface.css` が portal と dashboard に現れない」だけ。portal と dashboard の stylesheet を変える PR (たとえば `portal.tmpl:25-35` の cybercore の除去) は、この検査を直さずに通る。
    - 抽出した link の集合が空なら赤 (0 件を「含まない」と読まない)。今の検査は件数の下限だけを見ている (`internal/scoreboard/view/static_assets_test.go:331-336`)。
  - 植えた case: view の template に `publicface.css` の link を足す、`class="pf-x"` を足す。どちらも赤。描画の側の判定には、`publicface.css` の link を持つ HTML と、stylesheet の link を 1 つも持たない HTML を渡し、どちらも赤。
- (d) 判定の置き場:
  - (b) と、(c) のうち公開の page の側: `internal/scoreboard/publicface/` の test の file (T3)。
  - (c) のうち view の側: `internal/scoreboard/view/` の test の file。
  - test の file の import は、V3 (a)(b) の判定の外にある (追補 3 (7))。
- 既存の 3 つの bytes が変わらないことは、検査で恒久には固定しない (portal の正当な変更を止めてしまうから)。代わりに S7-3 の PR の本文に、変更の前後で次の 2 つが一致したことを貼る (S4a の記録と同じ型。追補 1 (1))。
  - 既存の 16 資産の配る名前。
  - `/admin` と `/portal` の描画の sha256。

**(8) e2e とブラウザ確認**

機械で確かめること (`make e2e`。公開の page の scenario `internal/e2e/public_test.go` を広げる):
- stylesheet の link が 3 つ在り、URL の stem の順が `fonts`・`tokens`・`publicface`。
  - 3 つとも `integrity` が `sha384-` で始まる。
  - 3 つとも適用されている (`sheet.cssRules.length >= 1`。今の `public_test.go:27-32` と同じ型)。
- `publicface.css` が効いている: `a` の `text-decoration-line` が `none` で、`a` の高さが `--ui-tap-min` 以上。
- viewport 3 つ (1280×800、360×800、360×568) と配色 2 つ (`prefers-color-scheme` の `dark`・`light`) の 6 通りのそれぞれで、次を確かめる。
  - 横の overflow が無い (`documentElement.scrollWidth <= innerWidth`)。
  - h1 が 1 行。判定: h1 の中身の Range (`document.createRange()` に `selectNodeContents(h1)`) の `getClientRects()` から幅が 0 の矩形を除き、`top` を px に丸めた値の種類が 1 つ。要素の `getClientRects()` は、block の要素では行の数によらず矩形が 1 つなので使わない (CSSOM View の読み。仮説で、S7-1 の selftest が実の browser で確かめる)。
    - この行の数の判定は S7-1 の harness の helper にする。S7-1 の selftest に植えた case を入れる: 幅 360 で 2 行に折れる長い h1 の fixture で赤、短い h1 で緑。
  - computed の `overflow-y` が `auto`・`scroll` の要素が無い (要素の中の scroll が無い。document の scroll はよい)。
  - h1・概要・日程の行・link のそれぞれが、幅と高さがともに 0 でない rect を持ち、横方向で viewport の中に在る。
  - 同じ 4 つの要素のそれぞれで、computed の `color` の alpha が 0 でなく、有効な背景色と同じでない。有効な背景色は、その要素から祖先へ辿って最初に alpha が 0 でない computed の `background-color`。祖先のどれも背景を持たなければ赤 (`publicface.css` は `body` か枠に `--ui-*` の背景を書く。cybercore の body の背景が無くなるため)。
  - `documentElement` の computed の `color-scheme` が、emulate した配色と一致する ((3) の配色の帰結。CEO が明るい配色を不可とした場合は、どちらを emulate しても `dark`)。
- 日程は、日程なしと、日程の行が最も長い形の 2 通りで確かめる。
  - 最も長い形は、両端が `drawFull` の形で、月と日が 2 桁のもの。両端の offset か日付が違うと、終わりも日付つきで描く (`schedule.go:62-65`)。`drawFull` は月と日を 0 で埋めない (`schedule.go:131`)。たとえば開始 `2027-12-28T10:00:00+09:00`・終了 `2027-12-28T03:00:00Z`。`pageSchedules` (`page_test.go:32-37`) の値は月と日が 1 桁で、最も長い形ではない。
  - 今の harness は公開の子を日程を空にして起動する (`internal/e2e/harness/publicface.go:62`)。
  - 子の env の allowlist (`PublicFaceEnv`、`:17`) の中で日程を渡す口を、harness に足す。
- CSP の違反・console の error・他の origin への要求が 0 (共有の判定 `AssertClean`。今の `public_test.go:56-61` と同じ型)。
- selector は element と `link[rel]` で掴み、`pf-` の class では掴まない (ADR-0031 の「class 名と位置では掴まない」: `docs/adr/0031-browser-e2e-harness.md:147-149`)。

ADR-0031 の viewport の規則を、限定して広げる:
- ADR-0031 は viewport を 1280×800 に固定し、media はシナリオごとに指定するとしている (`0031:144`。実装は `internal/e2e/browser.go:195,204-207`)。
- 本追補は、公開の page の scenario に限って、viewport を 360×800・360×568 に変えることと、`prefers-color-scheme` を指定することを認める。ほかの scenario は 1280×800 のまま。
- ADR-0031 は Proposed なので、次の改訂 (または H2 の PR) がこの例外を直接書く。それまでは本項が正 (追補 1 (6) と同じ扱い)。

人が見ること (ADR-0031 D4 のブラウザ確認。追補 1 (6) の発動条件には `internal/scoreboard/assets/**` と publicface の template が入っている):
- screenshot は 12 枚 (viewport 3 × 日程 2 × 配色 2)。
  - e2e の scenario が `E2E_DIAG_DIR` (`browser.go:643-665`) の下に書く。
  - 段階 P が揃うまで、Claude は `e2e-serve` の browser を操作しない (追補 3 (11))。そのため、`make e2e` の headless の出力を使う。
- CoS は、各画像を確かめてから PR に添付する (ADR-0031 の画像の規律: `0031:86-87`)。公開の page は flags も名前も含まない。
- CEO が見て決める点:
  - 階層 (見出し・概要・日程・link)。
  - link が button に見えること。
  - 幅 360 で h1 が 1 行に収まること。
  - 360×568 で中の scroll が無いこと。
  - 明るい配色を出すか (不可なら、(3) の配色の帰結の最後の項のとおり、S7-3 の中で `data-theme="dark"` を置く)。出すなら、その見え方と、明るい配色の tab での icon (追補 4)。
- 記録は S7-3 の PR の本文の「ブラウザ確認」の節に書き、CEO の承認の日付を書く。承認の前には merge しない (追補 3 (9) の文面の承認と同じ扱い)。

**(9) review の Tier と R1**
- `internal/scoreboard/publicface/**` (`ingresspaths/` を除く) は T3 (ws#209、merge 2026-12-21)。V17 の公開の側の test はここに入る。
- `internal/scoreboard/assets/static/publicface.css` は、今の review の下限の表では、`^internal/scoreboard/` の規則で T2 に落ちる (workspace の origin/main `3ae1fe8` の `.claude/workflows/review-5x.js:269`。ws#209 の後の表の実文は未確認)。
- 決定: `publicface.css` を T3 にする。
  - 理由: この file は、公開の page の template と同じ面 (何が見え、何が隠れるか) を決める。template を T3 にした理由 (追補 3 (10)) がそのまま当たる。中身の検査 (V17 (b)) は字句だけで、色の keyword や文を隠す組み合わせは review で守る ((3))。
  - 形: 完全一致の 1 規則 `^internal/scoreboard/assets/static/publicface\.css$`。dir の規則にはしない。`assets/static/` の残りは portal の資産で、T2 のまま。
  - 順:
    - workspace の対の PR が、規則を `pending` で先に足す。
    - その PR を、S7 の段の最初の PR より前に merge する (追補 3 (10) の規則)。
    - S7-3 の merge の後に、`pending` を外す PR を出す。
    - FLOOR_RULES の PR の merge は CEO の手 (追補 3 (13))。
  - 規則が merge されるまでは、`publicface.css` を含む PR の Tier を CoS が手で T3 に指定する (追補 3 (10) の記録と同じ型)。
- R1:
  - S7-2 と S7-3 は必須。公開の page の面であり、registry の pin は security review の対象 (`internal/scoreboard/assets/registry_test.go:35-38`)、さらに CSP の下で読む資産だから。
  - S7-1 は不要 (harness の emulation だけ)。

**(10) 段と PR**

| 段 | 範囲 | 規模の見込み | Class / R1 | 前提 | merge の時点で緑の V |
|---|---|---|---|---|---|
| S7-0 (docs) | 本追補 | ~300 / 1 | Class-2 / 推奨 | — | — |
| WS-a (workspace) | FLOOR_RULES に `publicface.css` の T3 を `pending` で足す | ~5 / 1 | Class-2 (merge は CEO) | S7-0 | — |
| S7-1 | harness: scenario の途中で viewport と `prefers-color-scheme` を変える method、screenshot を `E2E_DIAG_DIR` に書く helper、公開の子に日程を渡す口、要素の文の行の数を数える helper ((8)。植えた case は折れる h1) (selftest つき)。scenario は変えない | ~150 / 4 | Class-1 / 不要 | WS-a | ADR-0031 V8、既存の e2e |
| S7-2 | 検査を先に入れる: V17 (b) の判定の純関数と植えた case (実際の file にはまだ当てない)、V17 (c) の view の側 (`publicface.css` を含まない)、V2 の `stylesheet-order` (今の順 = `fonts`・`cybercore`・`tokens`) と植えた case ((6) の (c)) | ~330 / 5 | Class-2 / 必須 | WS-a | V2、V17 (b) の植えた case、V17 (c) の view の側 |
| S7-3 | 到達: `publicface.css`、registry (go:embed と `embeddedSources`) と pin、`page.go` の表と `page.html` (`pf-` の class)、V2 の集合と順の切り替え (`v2corpus_test.go:155` を含む) と (6) の植えた case (a)(b)(d)、V17 (b) を実際の file に当てる、(m-8) の class の一致、spec の description、e2e の scenario ((8)) | ~380 / 11 | Class-2 / 必須 | S7-1・S7-2・CEO の screenshot の承認 | V1・V2・V15・V17、`make e2e` |
| WS-b (workspace) | `pending` を外す | ~3 / 1 | Class-2 (merge は CEO) | S7-3 | — |

- 途中の main を赤にしない順:
  - S7-2 の検査は、今の page と今の portal を記述する (順は今の値。view の側は `publicface.css` を含まないことだけを見る)。到達の前に検査が main に在る形にする (追補 1 (8) の「検査を先に、到達を後に」)。
  - S7-3 は 1 本にする。資産の追加・page の切り替え・V2 の集合と順の切り替えを分けると、V2 の `link-missing` か `stylesheet-order`、または (m-8) が、途中の main で赤になる。15 file を超えたら、理由を PR の本文に書く。
  - S7-3 が 400 行を超える見込みなら、(8) の e2e の scenario (機械の検査と screenshot) を S7-4 に分け、S7-3 の上に積む (stacked の深さ 1)。CEO は S7-4 の branch で作った screenshot を見て承認し、承認の後に S7-3 → S7-4 の順に続けて merge する。S7-3 だけが main に在る間も、今の `public_test.go` の検査 (stylesheet の link が 3 つ・integrity・`cssRules`) は緑のまま。e2e の scenario を S7-1 に入れる案は採らない (`publicface.css` の無い main で赤になる)。
  - S7-1 と S7-2 は互いに依存しない。
- REFACTORING.md の P30 の段の表に S7 の行を足す workspace の対の PR を、本追補の merge と同じ作業の中で出す (追補 1 (9) と同じ)。
- release と pin: S7-3 を含む release の tag を切った後に、prod の pin を上げる。platform の変更は無い ((2))。

**(11) conventions への影響**
- CoS の 2026-12-26 の conventions の文案のうち C9 の行は、公開の page が指す stylesheet の数と名前を書いている。この句は S7-3 で古くなる。
- 決定: conventions には資産の数と名前を書かず、ADR-0059 の資産の追補と code を指す形にする。逐語の置き換えは、CEO の手の PR で入れる。
- C9 の根拠の列 (conventions の外) には、本追補を足す。

**(12) 採らない案**
- cybercore を残し、stylesheet を 4 つにする案: (2) の理由で採らない。公開の page の見え方が、`publicface.css` に書いていない cybercore の element の規則 (layer の中の reset と base) に結合し続ける。それを打ち消すには、(m-6) が表に入れない property (`overflow-x` ほか) を書くことになる。
- `publicface.css` を `publicface` package の dir に置く案: go:embed は package の dir の外を読めず、registry は `assets` が作る (追補 1 (1))。
- 公開の mode が別の registry を持つ案: ADR-0028 の「1 route」の前提が崩れ、registry の pin が 2 つになる。
- 論理名に `publicface/` の dir を作る案 (`staticAssetDirs` に行を足す): dir に置ける拡張子は 1 つで、追補 4 の Signpost が見込む資産 (raster の icon、色つきの svg) はどれも `.css` ではない。dir にする利点が無いうえに、registry の形の pin と spec の文が変わる。
- `<h1>` と `<a>` に class を付ける案: (4) の理由で採らない。
- modal の class の流用を続ける案: (1)・(4) の理由で採らない。
- 公開の page の配色を暗い 1 種類に固定する案 (section 1 の token を読む、または `data-theme="dark"` を置く): 公開の page に 2 つ目の token の名前空間を持ち込むか、V2 の属性の allowlist を広げることになる。portal と同じ役割の token を読めば、両方の配色が tokens.css の 1 か所で決まる。これを既定にはしない。CEO が明るい配色を不可とした場合の `data-theme="dark"` の形は、(3) の配色の帰結の最後の項に書いた。
- inline の style や nonce を使う案: D2 と D9 が禁じている。

**(13) 承認・review・Verification**
- 本追補は、追補 3 (8) の決定 (資産の集合) と、追補 4 の href の式を変える。そのため、architect の合意 (yes, if: S7-2 が S7-3 より前に main に在り、WS-a が S7 の最初の PR より前に merge されている) と CTO の承認が要る。
- CTO の承認の対象: (2) の cybercore を外す決定、(3) の配色の帰結 (CEO が明るい配色を不可とした場合に、S7-3 の中で `data-theme="dark"` を置く形を含む)、(8) の ADR-0031 の限定の拡張。見た目と、明るい配色を出すかどうかは、CEO が screenshot で決める ((8))。
- 変わらないもの: 契約 (image tag・challenges path・webhook・cookie・flags・`ALLOWED_ORIGINS`・`FRAME_ANCESTORS`)、Hard Invariant、Ingress の path、route、CSP、image の数 (I5)。
- Verification:
  - V17 は機械の検査 (`make test`)。
  - (8) の screenshot と CEO の承認は記録による確認で、Hard Invariant には昇格させない。
  - V2 と V15 は、本追補の形で読む。

**Signposts (本追補)**
- S7-3 の merge の後に、CEO が明るい配色を不可とする (公開の page は暗い 1 種類でよい。merge の前なら、(3) の配色の帰結の最後の項のとおり S7-3 の中で行う) → 追補で、V2 の属性の allowlist に `data-theme` を足し、page に `data-theme="dark"` を置く。tokens.css の `:root:not([data-theme="dark"])` の形がそのまま効く。
- portal が cybercore を外す (`portal.tmpl:25-35` の残作業)、または cybercore の版を上げる → 公開の page には影響しない。V17 (c) の view の側は `publicface.css` を含まないことだけを見るので、その PR は ADR-0059 の検査を直さずに通る。portal と公開の page が同じ base (reset と body の型) を 2 か所に持つことになったら、共有の base の stylesheet を足す追補を検討する。
- (m-6) の property の表への追加の要求が 1 回の event の準備の中で 3 件を超える、または `publicface.css` が 7 KiB を超える → まず公開の page の内容が増えていないか (D2・Q2) を確かめる。増えていなければ、字句の判定を CSS の parser に置き換える。
- R1 か公開の後に、CSS で page の文を隠す・読めなくする事例が 1 件出る → e2e の可視の検査 ((8)) を、文字と背景の contrast の計算まで広げる。
- 公開の page に 2 つ目の専用の資産 (追補 4 の Signpost の icon) が要る → `staticAssetDirs` に公開の page の dir を足し、FLOOR_RULES を dir の規則にする追補を書く。

## 追補 6 (2026-12-26。architect の文案、承認 = CTO (記録は private)): V17 (b) の値の判定を正典にする、負の数を拒む、色の組と outline の範囲、植えた case の表を実装の表から分ける、表の初期値と閉じた集合の完全一致、S7-3 を 3 段に分ける

本文と追補 1〜5 は書き換えない。以下は追補 5 の (3)(7)(10) を補う。食い違えば以下が優先する。行番号の版は S7-2b の branch の commit `78b7ec301532573c7c71e410a781281d7c08883b` (未 merge。S7-2a = `a371dd79475ddcb9ec87d01832c0b9a5f1f9b933` の上)。行番号は目安で、正典は code。追補 5 が引いた V2 の element と属性の allowlist (`v2check_test.go:80-83`) は、S7-2a の後は `:83-86` に在る。

**(1) 背景 (事実の記録)**
- S7-2b の判定 (`internal/scoreboard/publicface/v17check_test.go`) は、追補 5 (3) より厳しい点を 4 つ持つ。
  - 値の keyword と単位を、閉じた表 `v17Keywords`・`v17Units` (`:71-73`) と byte で照合する。表の外は `css-value` (`:39,396-399`)。追補 5 (3) は、色の名前の keyword を「review で守る」に置いていた。
  - comment の外に在る、印字できる ASCII でない byte と、UTF-8 でない bytes を `css-lex` で拒む (`:29,169-170,196-197`)。
  - `@media` の条件に使える語を `and`・`reduce`・`no-preference` に閉じる (`:55`)。追補 5 (m-3) が列挙したのは特徴の名前だけ。
  - `css-structure` は、入れ子に加えて、対にならない `{` `}` `(` `)` と rule の外の宣言も拒む (`:28,203-262`)。selector の list の `,` は許す (`:343`)。
- 値の中の符号は常に通る。数の字句は先頭の `-`・`+` を含み (`:123`)、値の中の記号も `-` を許す (`:390`)。そのため負の margin が判定を通る。追補 5 (8) の e2e は、rect が横方向で viewport の中に在るかだけを見る (本 ADR 1336 行目)。上へ追い出した文は捕まえない。
- `TestV17_TheTables` (`v17cases_test.go:136-150`) は表の下限を見る。禁止の表 `v17Banned` そのものと、ADR が列挙した集合は固定していない。そのため、禁止の表から 1 行を消して property の表へ移す変更が、この test を通る。
- V17 (c) の view の側は、配る名前を `publicface(\.[0-9a-f]{16})?\.css` で探す (`internal/scoreboard/view/publicface_scope_test.go:19`)。16 は registry の `assetHashLen` (`internal/scoreboard/assets/staticassets.go:69,206`) の写し。
- tokens.css の section 5 の長さの token は、どれも正の値 (`tokens.css:316-343`)。section 5 には、文字の contrast を定めない面の token も在る (`--ui-scrim`・`--ui-hover`・`--ui-*-subtle`、`:300-307`)。植えた case の土台 `v17Base` は、tokens.css が宣言しない `--ui-fg`・`--ui-fg-muted` を読んでいる (`v17cases_test.go:23,26`)。
- `--ui-on-accent` は、tokens.css の文字の contrast の規則 (`tokens.css:255-257`) が挙げる token に入らない。この token の contrast を定めるのは、`--ui-accent` の上の 1 組だけ (`docs/portal-ui-design.md:217`)。値は、暗い配色で `--ui-bg` と同じ (`tokens.css:266,277`)、明るい配色で `--ui-surface-1` と同じ (`:353,361`・`:384,392`)。
- S7-2b の色の判定は宣言ごとに表を引き、同じ rule の中の組を見ない。値の keyword は property によらず通る (`v17check_test.go:396`) ので、`background-color: currentcolor` も通る。`transparent` を許す property は、表ではなく名前の接頭辞と接尾辞で決める (`:382`)。
- 植えた case と実の file は、同じ package の表で判定される (`v17check_test.go:61-73,373,396-397`)。
- 字句の器は、`-` の後に名前の文字が続く字句を ident として読む (`v17check_test.go:132`)。`-infinity` は数ではなく ident になる。
- 段の実績:
  - S7-0 = #851。
  - S7-1 = +619 行 (道具の selftest と fixture を含む。見込みは ~150)。
  - S7-2 は 2 本に分けた。S7-2a = 3 file +144/−18、S7-2b = 2 file +587。見込みは合わせて ~330。

**(2) 決定: 値の判定 (`css-value`) を機械の規則にする**
- 追補 5 (3) の「review で守る規則」の 1 項目め (色の名前の keyword) を、機械の側へ移す。
- 値の中の ident は、次の 3 つのどれかだけを許す。
  - `var(` の直後の `--ui-` の名前。
  - `transparent`。(m-6) の property だけで使える。
  - keyword の表の行。
- 数の単位は、単位の表の行か、単位なしだけを許す。ほかは `css-value`。
- 表は `internal/scoreboard/publicface/` の下の test の file (T3) に置く。行を足すことは、T3 の review を受ける変更になる。
- `TestV17_TheTables` が守る下限。S7-2b が守るものを追認し、4 つを足す。下限の検査は表を引数に取り、実装の表と、植えた case の fixture の表 ((5)) の両方に当てる。植えた case: keyword の表に `-infinity` を足した表、property の表に `background` を足した表は、どちらも赤。
  - property の表: `v17Banned` の行、`counter-` で始まる名前、`--` で始まる名前、大文字を持たない。`color-scheme` を持つ。
  - display の値: `none` を持たない。
  - keyword と単位の表: `transparent` と大文字を持たない。
  - (足す) keyword の表は、CSS Color 4 の named color と system color の名前を持たない (`currentcolor` は除く)。名前の一覧は test が持つ。
  - (足す) どの表も、同じ行を 2 回持たない。
  - (足す) keyword の表は、`calc` の定数 (`infinity`・`-infinity`・`nan`・`e`・`pi`) と、`-` で始まる名前を持たない。理由: 字句の器は `-infinity` を ident として読む ((1)) ので、(3) の符号の規則が届かない。表に入ると、`calc()` の中で負の値を作れる。
  - (足す) property の表は、`all`・`background`・`box-shadow` と、`-` で始まる名前を持たない。理由: (4) の組の規則を迂回して、文の下の色を変えられる。`all` は宣言を戻す。`background` は `background-color` の略記。内側の `box-shadow` は背景の上・文の下に塗られる (CSS Backgrounds の読み。browser では確かめていない)。

**(3) 決定: 符号を持つ数を全面で拒む**
- 値と `@media` の条件の中で、`-` か `+` で始まる数の字句は全部拒む。
  - `-0` も拒む。値は評価せず、byte の規則にする。符号の無い `0` はよい。
  - 値の中に使える 1 byte の記号から `-` を外す。残るのは `,` `/` `*` `+` `(` `)` だけで、`calc` の減算も使えない。
- 帰結: 字句の数はどれも 0 以上になる。keyword の表は `calc` の定数と `-` で始まる名前を持たない ((2)) ので、`-infinity` も値に現れない。`calc`・`min`・`max`・`clamp` は、加算・乗算・除算・最小・最大・挟み込みしか持たないので、0 以上の数から負の値を作れない。`var()` の値の符号は (1) の事実に依る (Signpost の 1 つ目)。
- 理由: 負の margin は、文を document の始まりより上や左へ追い出す。(m-6) が `text-indent` を禁じたのと同じ理由になる。上へ追い出した文は、scroll でも戻らない。property ごとに許すと、どの property が負を受けるかを判定が知る必要が生まれる。
- centered の layout は負の値を要らない。`margin-inline: auto`、flex の `justify-content`・`align-items`、`max-width`、`box-sizing: border-box` と padding で書ける。`calc(100% - …)` の形も、padding と `box-sizing` で書き直す。
- 規則の名前は、値の中なら `css-value`、条件の中なら `css-media`。規則の名前の集合は増やさない。
- 植えた case:
  - 赤: `margin-block: -100vh`、`margin: -.5rem`、`margin: -0`、`margin: +1px`、`margin: 0 - 1px`、`margin: calc(0px - 100vh)`、`margin: calc(var(--ui-space-4) * -20)`、`margin: min(-100vh, 0px)`、`margin: clamp(-100vh, 0px, 0px)`、`outline-offset: -2px`、`@media (min-width: -1px)`、`margin: calc(1px * -infinity)` (keyword の表の外で `css-value`)。
  - 緑: `margin: 0 auto`、`calc(var(--ui-space-2) * 2)`、`calc(1rem + 2px)`。

**(4) 決定: 色の組と outline の範囲**
- `var()` の名前は、宣言された `--ui-` の名前の集合の中だけ。外の名前は `css-var`。判定は純関数のまま保ち、この集合を引数に取る。実の file には tokens.css の配る bytes が宣言する名前を、植えた case には fixture の集合を渡す ((5))。
- `color` の値は、文字の表の `var()` 1 つだけ。表は {`--ui-text`・`--ui-text-2`・`--ui-text-3`・`--ui-accent`・`--ui-on-accent`}。keyword (`currentcolor` を含む) もほかの字句も持たない。外は `css-var`。
- `background-color` の値は、面の表の `var()` 1 つだけ。表は {`--ui-bg`・`--ui-bg-elev`・`--ui-surface-1`・`--ui-surface-2`・`--ui-accent`}。keyword (`currentcolor` を含む) も `transparent` も持たない。外は `css-var` (`transparent` は `css-transparent`)。
- 組の規則。規則の名前を 1 つ足す (`css-color-pair`。`v17RuleNames` に載せ、植えた case が出す)。
  - selector の rule が `color` を宣言するなら、同じ rule が `background-color` も宣言する。逆も同じ。同じ rule の中で、どちらも 2 回は宣言しない。
  - 組 (`color` の token, `background-color` の token) は、組の表の中だけ。組の表 = {`--ui-text`・`--ui-text-2`・`--ui-text-3`・`--ui-accent`} × {`--ui-bg`・`--ui-bg-elev`・`--ui-surface-1`・`--ui-surface-2`} の 16 組 ∪ {(`--ui-on-accent`, `--ui-accent`)} の 1 組。
  - 組の根拠: 16 組は `tokens.css:255-257` が、1 組は `docs/portal-ui-design.md:217` が、4.5:1 以上と定める。ほかの組は contrast が定まらない。`--ui-on-accent` を accent でない 4 面に重ねる組と、文字の 4 token を `--ui-accent` の面に重ねる組がそれに当たる。`--ui-on-accent` は、2 つの配色のどちらでも面の 1 つと同じ値になる ((1))。
- 理由: 組を rule の単位で縛ると、cascade の後も組が崩れない (CSS Cascade の読み。browser では確かめていない)。
  - `color` を宣言する rule の集合と `background-color` を宣言する rule の集合が同じになる。そのため、ある要素で `color` に勝つ rule は `background-color` にも勝つ。優先度を変える `!important`・`@layer`・inline の style は、それぞれ (m-2)・(m-3)・D9 と V2 の属性の allowlist (`v2check_test.go:86`) が閉じている。
  - 色の rule が当たらない要素は、親の `color` を継ぐ。背景も持たないので、親の面の上に描かれる。親の組がそのまま効く。
  - 宣言ごとの表だけでは、別々の rule の `color` と `background-color` が同じ要素で組になり、組の表の外の組が通る。本追補の前の文の穴はこれだった。
- 機械で閉じない色。追補 5 (3) の review の項のうち文字と背景の組は、これだけに読み替える。
  - UA の stylesheet の色: V2 の element の allowlist (`v2check_test.go:83-84`) のうち、UA が色を与えるのは `a` (link の色) だけ (HTML の Rendering の節の読み。仮説)。その `a` に当たる組の rule が `publicface.css` に無ければ、UA の link の色が面の上に出る。(8) の e2e の同色の検査、screenshot、R1 で守る。
  - V2 の element の allowlist に、UA が色か背景を与える element を足す変更は、この項を直す追補を伴う。組の規則の外の色が増えるため。
  - 組の表の中の組の値: 4.5:1 を保つのは、tokens.css と `docs/portal-ui-design.md` の表。V17 はこれを見ない。
- border の色は組の規則の外とする。border は border の領域に塗られ、内容の領域に重ならない。値に使えるのは、`transparent` (下の表の property だけ)・keyword の表・宣言された名前の `var()`。
- (m-6) の `transparent` を許す property を表にする。今は名前の接頭辞と接尾辞で決めている ((1))。
  - 表 = {`border-color`・`border-top-color`・`border-right-color`・`border-bottom-color`・`border-left-color`・`border-block-color`・`border-inline-color`・`border-block-start-color`・`border-block-end-color`・`border-inline-start-color`・`border-inline-end-color`}。
  - 追補 5 (3) の (m-6) が許した `background-color` を外す。理由: 組の規則の下では、`background-color: transparent` は組を作れず、使い道は別の rule の面を消すことだけになる。
- 名前が `outline` で始まる property:
  - `:focus-visible` を持つ rule の中だけで使える。selector の list の中のどの selector も `:focus-visible` を持つ必要がある。外は `css-property`。
  - 値の中の数の字句は `0`・`1px`・`2px`・`3px`・`4px` だけで、byte で照合する。値の中の `var()` は `--ui-focus` だけで、ほかの関数は持たない。外は `css-value` か `css-var`。
  - 理由: outline は layout の場所を取らず、ほかの要素の上に描かれる。(8) の可視の検査は focus の状態を作らず、上に重なった描画も見ない。太さに上限が無いと、focus の間に周りの文を覆える。
- 植えた case:
  - 赤 (`css-color-pair`): `color: var(--ui-on-accent)` と `background-color: var(--ui-bg)` を持つ rule、`background-color: var(--ui-accent)` と `color: var(--ui-text)` を持つ rule、`color: var(--ui-text)` だけの rule、`background-color: var(--ui-accent)` だけの rule、同じ rule の中の 2 つ目の `background-color`。
  - 赤 (`css-var`): `var(--ui-none)`、`color: var(--ui-scrim)`、`color: currentcolor`、`background-color: var(--ui-text)`、`background-color: currentcolor`、`:focus-visible` だけの rule の中の `outline: 2px solid var(--ui-bg)`。
  - 赤 (`css-transparent`): `background-color: transparent`。
  - 赤 (`css-property`): `.pf-frame` の rule の中の outline、`:hover` と `:focus-visible` の list の中の outline。
  - 赤 (`css-value`): `:focus-visible` だけの rule の中の `outline: 5px solid var(--ui-focus)`。
  - 緑: `color: var(--ui-on-accent)` と `background-color: var(--ui-accent)` を持つ rule、`color: var(--ui-text-2)` と `background-color: var(--ui-surface-1)` を持つ rule、`:focus-visible` だけの rule の中の `outline: 2px solid var(--ui-focus)` と `outline-offset: 2px`、`border-color: transparent`。
- `v17Base` を書き直す。fixture の名前の集合の中の名前だけを使い、組の規則を満たす形にする。

**(5) 決定: 表の種類と初期値**
- ADR が列挙する集合。これは上限で、使わない行が在ってよい。
  - 関数 (m-4)。
  - `@media` の特徴 (m-3) と語 ((1) の 3 つを正典にする)。
  - 擬似 class (m-7)。
  - display の値 (m-6)。
  - 禁止の property (m-6)。
  - `transparent` を許す property ((4) が表にしたもの。(m-6) から `background-color` を外す)。
  - 値の中の 1 byte の記号 ((3)) と、selector の中の `*` `>` `,`。
  - (4) の文字・面・組の表と、outline の数の字句と `var()` の名前。
  - 大きさの上限 8192。
- 実装が決める表: property (m-6)・keyword・単位の 3 つ。初期値は、S7-3b の `publicface.css` が使う集合にする。
- 使わない行は赤にする。実装が決める表の各行は、実の配る bytes の字句の中で、決まった位置に 1 回以上現れなければならない。
  - 位置は、宣言の property の名前、値の ident、数の単位の 3 つ。
  - 部分文字列では数えない (`em` は `rem` の中に在る)。comment の中の語も数えない。
- keyword と単位にも同じ規則を当てる。理由: 使わない行は、使う者の居ない許可になる。後の変更が、表を直さずにその行を使える。行の増減が CSS の変更と同じ diff に出れば、T3 の review が各行の理由を見られる。
- 判定は純関数にする (表と bytes → 使わない行の列)。植えた case: 使わない行を持つ表は赤、`rem` だけを使う bytes では `em` の行が赤。
- 実の file に当てるのは、registry が `publicface.css` を持つときだけ。
- 植えた case の表を、実装の表から分ける。
  - 判定 (`v17Check`) は、実装が決める 3 つの表と、宣言された名前の集合 ((4)) を引数に取る。ADR が列挙する集合は引数にせず、package の値のままにする ((6) が固定する)。
  - 植えた case (`v17Base` と全部の case) は、cases の file が持つ固定の fixture の表と名前の集合で判定する。実の file だけを、実装の表と tokens.css の名前で判定する。
  - 理由: 実装の表は S7-3b で使う集合に揃い、その後も `publicface.css` に合わせて行が減る。同じ表で植えた case を判定すると、実の file が使わなくなった行に依る緑の case が赤になる。そうなると、植えた case を直すか、使わない行を残すかしかない。使わない行を残すと、使用の規則とぶつかる。
  - fixture の表も (2) の下限を守る。使用の規則 (この節) は fixture の表に当てない。

**(6) 決定: 閉じた集合の完全一致**
- (5) の「ADR が列挙する集合」を、判定とは別の test の file に literal で書き直す。各集合には本 ADR の節を書く。
- 判定の表と集合として比べる。順は問わない。重複は赤。差がどちらの向きでも赤。
- 理由: 下限の検査だけでは、上限が緩んでも捕まえない。禁止の表のように、行が減ることが緩みになる表もある ((1))。

**(7) 追認: file が無い間と、空の集合**
- registry の登録と `pageStylesheets` が食い違えば赤 (`v17cases_test.go:164-165`)。S7-3b は、この 2 つを同じ変更で行う。
- 両方が無い間は、次の 2 つを確かめる (`:166-171`)。
  - 日程の 4 通りの描画が、class を 1 つも持たない。
  - 描画の数が `pageSchedules` の数に等しい。
- class の集合 C が空か、描画が 0 枚なら `class-empty` (`v17check_test.go:265-267`)。0 件を一致と読まない。

**(8) 追認と決定: V17 (c) の範囲**
- 追認:
  - template の source は、class 属性に限らず、`pf-` の token をどこに持っても赤 (`publicface_scope_test.go:20,27-29`)。
  - 描画した document は、全体のどこにも publicface の名前を持たない。stylesheet の link が 0 なら赤 (`:35-43`)。
- 決定: hash の長さの写し (`{16}`) をやめる。
  - source の側は、hash の長さを問わない形で照合する。
  - 描画の側は、次の 2 つの和で照合する。どちらかに当たれば赤。
    - (i) hash の長さを問わない名前の形 (source の側と同じ式)。常に当てる。
    - (ii) registry が `publicface.css` を持つときは、加えて `assets.Static().URL` の配る path を、大小を畳んで照合する。
    - (ii) だけにすると、registry の登録の前 (S7-3b の前) に描画の側の検査が無くなる。(i) だけにすると、registry が名前の形を変えたときに配る path を見失う。
  - 理由: hash の長さは registry が決める (`staticassets.go:69`)。写しを持つと、registry の変更で黙って穴になる。
- 植えた case: 長さの違う hash を持つ配る名前 (source の側と、描画の側の (i) で赤)、registry の配る path (描画の側の (ii) で赤)。

**(9) 不正な UTF-8**
- `css-lex` を (m-0) の規則として正典にする。comment の中は ASCII の外の文字を許し、その文は (m-9) が見る。
- 植えた case を足す: 不正な UTF-8 を comment の中に置いたものと外に置いたもの。どちらも `css-lex`。今の植えた case は、正しい UTF-8 の文字だけを持つ (`v17cases_test.go:85`)。

**(10) 段の表の読み替え**

| 段 | 範囲 | 規模 | Class / R1 | 前提 | merge の時点で緑の V |
|---|---|---|---|---|---|
| S7-1 | 追補 5 (10) のとおり | +619 / 実績 | Class-1 / 不要 | WS-a | ADR-0031 V8 |
| S7-2a | V2 の `stylesheet-order` (今の順)、`v2TextRules` の切り出し、V17 (c) の view の側 | +144 −18 / 3 (実績) | Class-2 / 必須 | WS-a | V2、V17 (c) |
| S7-2b | V17 (b) の判定と植えた case | +587 / 2 (実績) | Class-2 / 必須 | S7-2a | V17 (b) の植えた case |
| S7-0b (docs) | 本追補 | ~200 / 1 | Class-2 / 推奨 | — | — |
| S7-3a1 | 判定を締める (値): 判定が表と名前の集合を引数に取る形と、植えた case の fixture の表 ((5))、(2) の下限の 4 つ、(3)、(4)、(9) | ~330 / 2 | Class-2 / 必須 | S7-2b・S7-0b | V17 (b) の植えた case |
| S7-3a2 | 判定を締める (集合): (5) の使用の純関数と植えた case、(6) の literal の集合の file、(8) の source の側と描画の側の (i) | ~170 / 4 | Class-2 / 必須 | S7-3a1 | V17 (b) の植えた case、V17 (c) |
| S7-3b | 到達: 追補 5 (10) の S7-3 から e2e の scenario を除いたもの。実装の表を使う集合に揃える (植えた case の fixture の表は変えない)、(5) を実の file に当てる、(8) の描画の側の (ii) | ~300 / 11 | Class-2 / 必須 | S7-1・S7-3a2・CEO の screenshot の承認 | V1・V2・V15・V17 |
| S7-4 | 追補 5 (8) の e2e の scenario と screenshot。S7-3b の上に積む (深さ 1) | ~250 / 2 | Tier の表のとおり / 推奨 | S7-3b | `make e2e` |

- S7-2b は 400 行を超えた。超えたことを追認する。理由: 判定と植えた case を分けると、判定だけの PR が「故意の違反で赤になる」を示せない。
- S7-3 を初めから 3 段 (S7-3a・S7-3b・S7-4) に分け、S7-3a は 2 本 (S7-3a1・S7-3a2) にする。追補 5 (10) は「400 行を超える見込みなら分ける」としていた。S7-1 と S7-2 の規模が見込みの 2〜4 倍だったので、分けることを既定にする。
  - 判定を締める変更は、実の file が無くても main を赤にしない。そのため到達より先に置く (追補 1 (8) の「検査を先に」)。
  - 到達の PR は分けられないので、小さく保つ。
- CEO は、S7-4 の branch で作った screenshot を見て承認する。承認の後に、S7-3b → S7-4 の順で続けて merge する。
- S7-3a の見込みは合わせて ~500 行 / 4 file 以上 (判定の file・植えた case の file・(6) の literal の集合の file・view の `publicface_scope_test.go`) で、400 を超える。そのため 2 本に分ける。
  - 分け方の基準: S7-3a1 は、1 つの宣言と 1 つの rule の中を見る値の規則。S7-3a2 は、表と配る bytes の全体を見る集合の規則。
  - S7-3a1 を先にする。S7-3a2 の (6) は、S7-3a1 が作る表 ((4) の `transparent` の表) を比べる。
  - 着手のときにどちらかが 400 を超える見込みなら、判定と植えた case は同じ PR に保ったまま、(4) を 1 本に分ける (S7-2b の追認と同じ理由)。
- workspace の REFACTORING.md の「S7-3」は、「S7-3a (S7-3a1・S7-3a2)・S7-3b・S7-4」と読む。
  - P1a と release の tag は S7-4 の後。
  - WS-b (`pending` を外す) は、`publicface.css` が入る S7-3b の後。
  - `make e2e` は S7-4 の V。
  - workspace の対の docs の PR (P30 の段の表の S7 の行、依存の行、段ごとの V の表、完了の定義) を、本追補の merge と同じ作業の中で出す (追補 5 (10) の対の PR と同じ扱い)。

**(11) 承認と Verification**
- 本追補は V17 を締め、段の表を読み替える。契約・Hard Invariant・route・CSP・image の数 (I5) は変えない。
- CTO の承認の対象: (3) の全面の禁止、(4) の色の組の規則 (追補 5 (3) の (m-6) が `background-color` に許した `transparent` を外すこと、outline の太さの上限を含む)、(10) の段の分け方。
- Verification: (2)〜(9) は `make test` (V17 (b)(c)) で確かめる。(10) は記録による確認で、Hard Invariant には昇格させない。

**Signposts (本追補)**
- tokens.css の section 5 に、負の値か、0 以上を保証しない長さの token が足される → (3) の帰結が崩れる。`var()` が指す token の値の符号を見る検査を足す。
- 公開の page に、負の値でしか書けない layout が要る → まず D2・Q2 (公開の page の内容が増えていないか) を確かめる。そのうえで、全面の禁止を property 単位の許可に変える追補を書く。
- 組の表の中の組か、UA が与える `a` の色で、contrast の不足が R1 か CEO の目で 1 件見つかる → 追補 5 の Signpost のとおり、(8) の e2e を contrast の計算まで広げる (4 つの要素 × 6 通りで、文字と有効な背景色が 4.5:1 以上)。
- 実装の表の行を増減する PR が、1 回の event の準備の中で 3 本を超える → 追補 5 の Signpost (字句の判定を CSS の parser に置き換える) と合わせて検討する。

## 追補 7 (2026-12-26。architect の文案、承認 = CTO (記録は private)): outline* の値の ident を閉じた表にする、`var(` の後の空白を読み飛ばす

本文と追補 1〜6 は書き換えない。以下は追補 6 の (2)(4)(5)(6) を補う。食い違えば以下が優先する。行番号の版は S7-3a1 が入った main の commit `39290b6c1a33fd6df7983d8bc4d1e1d6d924ef78` (#857) の `v17check_test.go`。行番号は目安で、正典は code。

**(1) 背景 (事実の記録)**
- 追補 6 (4) の outline* の値の判定は、数の字句 (`:81,589`)・関数 (`:591`)・`var()` の名前 (`:593`) を閉じる。ident は keyword の表 (`:97,601`) を引くだけで、outline のための制限を持たない。
- そのため、keyword の表に line-width の keyword (`thin`・`medium`・`thick`) が入ると、(4) の太さの上限が keyword の側で外れる。今の表に在る `auto` と `inherit` も、太さを数の字句の外で決める (CSS UI と CSS Cascade の読み。仮説)。
- 判定のうち 3 箇所は `var(` の後の空白を読み飛ばす。`var()` の名前の検査 (`:317`)、`v17OneVar` (`:484-495`)、値の ident の規則 (`:584-586,600`) である。outline の名前の検査 (`:593`) だけが空白の字句を名前として読み、`css-var` を出す。`var(--ui-focus )` は通る。

**(2) 決定: outline* の値の ident を閉じた表にする**
- 名前が `outline` で始まる property の値の ident は、`var(` の後の名前を除き、outline の keyword の表の行だけを許す。表 = {`solid`}。keyword の表にも在ることを、今のとおり求める。外は `css-value`。`transparent` は追補 6 (4) のとおり `css-transparent`。
- この表は追補 6 (5) の「ADR が列挙する集合」に入り、(6) の literal の file で完全一致を見る。行を足すには本 ADR の追補が要る。
- 追補 6 (2) の keyword の表の下限は変えない。
- 理由: 数の字句・関数・`var()` の名前はすでに閉じており、開いていたのは ident だけだった。否定の列挙では `auto`・`inherit` が残る。下限に足す案は、border と `font-size` の `medium` も止める。しかし border は layout の場所を取り、文に重ならない (追補 6 (4) の outline の理由の裏)。上限は、危険の在る outline の値の規則に置く。
- 太さを書かない値 (`outline: solid var(--ui-focus)`) は initial の `medium` になる。`medium` は 3px と定められている (CSS Backgrounds の読み。browser では確かめていない)。

**(3) 決定: `var(` の後の空白を読み飛ばす**
- 追補 6 (2)(4) の「`var(` の直後」は、空白の字句を除いた次の字句と読む。outline の `var()` の名前の検査も、空白でない字句にだけ当てる。
- 理由: (1) の 3 箇所と揃える。空白は名前を変えない。拒む規則にすると、空白を 1 字句に畳む字句の器 (`:215`) の中で、空白を見る唯一の規則になる。

**(4) 植えた case (S7-3a2 で足す)**
- fixture の keyword の表に `thin`・`medium`・`thick` を足す。追補 6 (2) の下限は守ったままにする。
- 赤 (`css-value`、`:focus-visible` だけの rule): `outline: thick solid var(--ui-focus)`、`outline: thin solid var(--ui-focus)`、`outline-width: medium`、`outline-style: auto`、`outline-width: inherit`、`outline-color: currentcolor`。
- 赤 (`css-var`、同): `outline: 2px solid var( --ui-bg)`、`outline: 2px solid var( )`。
- 緑: `.pf-frame` の rule の中の `border-width: thick`。`:focus-visible` だけの rule の中の `outline: 2px solid var( --ui-focus)`。`color: var( --ui-text); background-color: var( --ui-bg)` を持つ rule。

**(5) 段と承認**
- (2)〜(4) は S7-3a2 に含める (見込み +~30 行、file は増えない)。S7-3a1 は元の範囲のまま #857 で merge した。
- CTO の承認の対象: (2)。追補 6 (11) が承認の対象にした outline の太さの上限を変えるため。契約・Hard Invariant・route・CSP・image の数 (I5) は変えない。
- Verification: `make test` (V17 (b) の植えた case と、追補 6 (6) の完全一致)。

**Signposts (本追補)**
- 公開の page の design が `solid` 以外の outline の style を要る → 表に行を足す追補を書き、その語が太さを数の字句の外で決めないことを示す。
- `medium` が 4px を超える UA が見つかる → 太さを書かない outline* の値を拒む。

## 追補 8 (2026-12-27。architect の文案、承認 = CTO (記録は private)): V14 の記録の反映 — ADR-0059 をまたぐ in-place の更新は移行の script を先に通す (P1c)、H7 は外れとして edge の rate limit を公開の前の条件にする、V13 の `rd` の項の読みと未認証の期待値、V13 の検査の追加と P1b の分割、V14 (c)

本文と追補 1〜7 は書き換えない。以下は D12・H7・S1・V13・V14 と追補 1 (8)・追補 2 (8)(9) を補う。食い違えば以下が優先する。
- app の行番号の版は、release の tag `v2026.12.27` = `01e9883870d9b6980e927d202672c15a09e163b9`。
- platform の行番号の版は、P1b の branch の commit `ec9fa0bde1b695ff7c92a21be36f3d2da29ee17e`。
- V14 の記録の本体は platform の `docs/verification-adr0059-v14-2026-12-27.md` で、platform の main `a2b8818ddd8b2c7c3416fa03d078e43d0d1e19bb` (platform#397 の squash の merge) に在る。
- 本追補は、測定の数値と prod の設定の値を写さない。

**(1) 背景 (事実の記録)**
- V14 (a) は合。H1 は ingress-nginx 1.15.1 で成り立った。V14 (b) の 100 件は 2 回とも全部 ingest に記録され、本体の Pod の CPU は増えなかった。
- 本 ADR より前の chart で動いている scoreboard の release を、tag の chart へ 1 回の sync で上げると、ingress-nginx の admission webhook が拒否した。
  - 検査は host と path の文字列の重なりを見て、pathType を見ない (記録の読み)。
  - 旧い参加者の Ingress の `/static/` と、旧い運営の Ingress の Prefix `/` が、公開の Ingress の `/static/` と Exact `/` にぶつかる。
  - atomic で前の版に戻り、壊れなかった。
- 逆向き (tag の chart から本 ADR より前の chart への戻し) も、同じ形でぶつかると読む (仮説)。
- tag の chart の 3 つの Ingress は互いに素で (V7 (a))、path の文字列も重ならない。新規の install では衝突しないと読む (仮説。(5) の V14 (c) が確かめる)。
- H7 は、表の「確かめる項」の量 (ingress-nginx に与える負荷) で外れた。
  - auth の経路を含む合計では、公開の flood の方が小さかった。
  - 公開の flood は、auth の経路と本体の負荷を増やさなかった。
  - 測定は local・node 1 台・client の IP 1 つ。
- 本文 V13 の「`/login?rd=https://evil.example` の Location に `evil` が無い」(以下「`rd` の項」) は、session の要求では合だった。未認証の要求では、sign-in への Location の `rd` が元の URI を encode して持つので、字面では外れる。
- P1b の `verify-auth.sh` は V13 (h) を持たない。「前後で ingest と exfil の記録が増えない」は、未検証の表示のまま (`scripts/verify-auth.sh:753`)。

**(2) 決定: 本 ADR をまたぐ in-place の更新は、移行の script を先に通す (P1c)**
- 対象: 動いている cluster で、scoreboard の release の chart が本 ADR の前後をまたぐ sync。
  - 上げ (pin の変更・stand-up の途中からの再開) と、戻し (platform `docs/operations.md` §8.6) の両方。
  - destroy の後の新規の install は対象の外 ((5))。
- platform に移行の script を 1 つ置く。以下の性質は、どれも selftest の植えた case で固定する。
- **向きの判定**: sync する chart の描画 (`helmfile … -l name=scoreboard template` の出力) を見る。
  - Ingress `scoreboard/scoreboard-public` が在れば「上げ」、無ければ「戻し」。
  - この名前は、V8・V12 と platform の rego (`policy/key-guards.rego:276`) がすでに固定している識別子で、chart の file 名には依らない。
- **形 (Ingress ごと。表 1)**:
  - 判定は、path の集合 (path と pathType)・auth-url の annotation の値・全部の backend の Service で行う。
  - どの Ingress も、helm の release `scoreboard` の管理であること (label `app.kubernetes.io/managed-by: Helm`、annotation `meta.helm.sh/release-name: scoreboard`)。
  - 表に無い形は「未知」。

  | Ingress | 形 | path の集合 | auth-url | backend |
  |---|---|---|---|---|
  | 運営 `scoreboard/scoreboard` | 前 | {`/` Prefix} だけ | `/check-admin` | 全部 `scoreboard` |
  | 〃 | 移行済み | {`/admin` Exact} だけ | `/check-admin` | 全部 `scoreboard` |
  | 〃 | 後 | {`/admin` Exact, `/api/state` Exact, `/api/admin/` Prefix} だけ | `/check-admin` | 全部 `scoreboard` |
  | 参加者 `scoreboard/scoreboard-journey` | 前 | `/static/` Prefix を持ち、`/login` を持たない | `/check-participant` | 全部 `scoreboard` |
  | 〃 | 移行済み | `/static/` も `/login` も持たない | `/check-participant` | 全部 `scoreboard` |
  | 〃 | 後 | `/login` Exact を持ち、`/static/` を持たない | `/check-participant` | 全部 `scoreboard` |
  | 公開 `scoreboard/scoreboard-public` | 無い | — | — | — |
  | 〃 | 後 | {`/` Exact, `/static/` Prefix} だけ。annotation は 0 個 | なし | 全部 `scoreboard-public` |

  - 参加者の Ingress の「前」と「移行済み」は、path の集合の全体を固定しない。本 ADR より前の tag の間で、参加者の path は増えている (例: `/api/story`)。fixture は、実際の tag の chart の描画から作る。

- **状態と rc (表 2)**:
  - rc の意味: 0 = sync へ進んでよい、1 = 移行が要る (`--apply` で進む)、2 = 未知か前提の不成立 (何もしない)。
  - `--check` は読むだけ。
  - `--apply` は rc 1 の状態でだけ書き込む。書き込んだ後は、`--check` と同じ判定をやり直して rc を返す。
  - 状態の欄は、運営 / 参加者 / 公開 の順。

  上げ (描画に公開の Ingress が在る):

  | 状態 | 運営 / 参加者 / 公開 | `--check` | `--apply` |
  |---|---|---|---|
  | 移行の前 | 前 / 前 / 無い | 1 (2 つの操作を表示) | 2 つを行う → 0 |
  | 片方だけ移行済み | 移行済み / 前、または 前 / 移行済み。公開は無い | 1 (残りを表示) | 残りだけを行う → 0 |
  | 移行済みで sync の前 | 移行済み / 移行済み / 無い | 0 | 書き込まない → 0 |
  | 戻しの apply の後で sync の前 | 後 / 後 / 無い | 0 | 書き込まない → 0 |
  | sync の後 | 後 / 後 / 後 | 0 | 書き込まない → 0 |
  | 未知 | 上のどれでもない | 2 | 書き込まない → 2 |

  戻し (描画に公開の Ingress が無い):

  | 状態 | 運営 / 参加者 / 公開 | `--check` | `--apply` |
  |---|---|---|---|
  | 移行の前 | 後 / 後 / 後 | 1 | 公開の Ingress を消す → 0 |
  | 移行済みで sync の前 | 後 / 後 / 無い | 0 | 書き込まない → 0 |
  | 上げの apply の後で sync の前 (片方だけを含む) | 各々が 前 か 移行済み で、両方とも「前」ではない。公開は無い | 0 | 書き込まない → 0 |
  | sync の後 | 前 / 前 / 無い | 0 | 書き込まない → 0 |
  | 未知 | 上のどれでもない | 2 | 書き込まない → 2 |

  - **冪等**: `--apply` は、今の形から残りの操作だけを決める。何回実行しても結果は同じ。
  - **apply の後で sync していない形からの回復**: どちらの向きの chart で sync しても通る (表 2 で rc 0)。
    - 上げの apply の後に前の chart で sync すると、`/` Prefix と `/static/` が戻る。公開の Ingress は無いので重ならない。
    - 戻しの apply の後に後の chart で sync すると、公開の Ingress が作られる。運営と参加者はすでに「後」なので重ならない。
    - sync していない間は、公開の Ingress が無い。運営と参加者の Ingress はどちらも auth-url の後ろにある。そのため、未認証の要求が本体に届く path は無い。
  - **中間の chart の形は未知とし、rc 2 にする**。中間の形とは、S2b〜S5-2 の main の chart の形 (例: 運営が `/` Exact を持つ、参加者が `/login` と `/static/` の両方を持つ、公開が `/static/` だけを持つ)。
    - 理由 1: release の tag は v2026.12.11 の次が v2026.12.27 で、中間の chart を持つ tag は無い。prod は tag だけを deploy する (ADR-WS-0004)。中間の app の main は deploy しない (D12、260 行目)。
    - 理由 2: そのため中間の形は local の cluster にしか在りえず、そこでは新規の install で直す。表に行を足すと、守る形の集合が広がる。
  - **未知の形からの自動の回復は持たない**。sync と atomic の戻しが両方失敗した場合も含む。runbook は、止まって CEO に報告することを指す。

- **操作 (Ingress ごとに 1 つ。ほかの操作を持たない)**:
  - 運営: `/` Prefix を `/admin` Exact に置き換える。除かずに置き換えるのは、rule の path を 0 にしないため (仮説: path の無い rule は API の検証で拒まれる)。
  - 参加者: `/static/` を除く。
  - 公開: Ingress を消す。
  - patch の precondition: JSON patch の `test` で、置き換える要素・除く要素と `metadata.resourceVersion` が、判定のときに見た値のままであることを確かめてから行う。
  - 消すときの precondition: API の DeleteOptions の preconditions に、判定のときに見た uid と resourceVersion を入れる。
  - どちらも、食い違えば何もせず rc 2。

- **不変条件 (fail-closed の根拠)**:
  - 各操作の後に Ingress が受ける path の集合は、前の集合の部分集合になる。`/admin` Exact は `/` Prefix に含まれる。除く操作と消す操作では自明。
  - auth-url の annotation と backend は変えない。
  - script は書き込む前に、計画した後の形がこの条件と表 1 の形を満たすかを確かめる。満たさない計画では書き込まない。
  - 表 1 の判定により、前の形で本体の Service を backend にする path は、すべて auth-url の後ろにある。狭める操作はこれを崩さない。そのため、表 2 のどの状態でも、未認証の要求を本体に届ける Ingress は無い。
  - 外れた path は、default backend の 404 になる。
    - 上げの窓では、`/`・`/static/`・`/api/state`・`/api/admin/` が 404 になり、portal は無スタイルになる。
    - 戻しの窓では、`/`・`/static/` が 404 になる。
  - sync が失敗すれば、helm の atomic が前の revision の形に戻す。前の形も、本体に届く path はすべて auth-url の後ろにある。
  - 上げで atomic が戻すと、移行した Ingress も前の形に戻る (helm の 3-way の merge の読み。仮説)。その場合 `--check` は rc 1 を返すので、`--apply` からやり直す。

- **`--apply` と sync の間の競争**: 待つ段は置かない。
  - sync が controller の cache への反映に負けても、admission の拒否と atomic の戻しで fail-closed に止まり、やり直せば通る (Signpost の 2 つ目)。
  - runbook は、`--apply` の後に `--check` をやり直し、rc 0 を見てから sync する形にする。script は sync と別の step なので、反映の時間を置ける。

- **runbook**: 次の sync の前に `--check` を置く。
  - pin を上げる手順 (`docs/prod-deploy.md:364-370`)。
  - §8.6 の rollback (`docs/operations.md:2349-2350`)。
  - stand-up の再開で、既存の release に sync する step。ここは検出だけで、apply しない。

- 本文 D12 の「rollback は chart と image を同時に戻す」(264 行目) は、「本 ADR をまたぐ戻しは、移行の script の戻しを先に通す」を加えて読む。

- **採らない案**:
  - chart の側で扱う案 (Ingress の順・名前、helm の hook):
    - admission は controller の cache と照らすので、更新の反映との競争が残る (記録の読み)。更新と作成は 1 回の sync の中に在るので、間に時間を置けない。
    - hook の Ingress は release の管理の外に在り、戻しの時に残る。
    - 1 つの Ingress にまとめる案は、auth-url が Ingress ごとの annotation なので成り立たない (C6)。
  - 中間の版を挟む案: release の tag と全 image (I5) が要る。D12 の「中間の app の main は deploy しない」(260 行目) とぶつかる。
  - 手で JSON patch を当てる案: 形の確認も selftest も無い。

**(3) 決定: H7 は外れとして扱い、edge の rate limit を公開の前の条件にする**
- H7 の文は変えず、表の「崩れたときの影響」の行を実行する。
  - 理由 1: 測る量を、結果を見た後に変えない。
  - 理由 2: ingress-nginx は全部の host が通る 1 つの経路で、そこへの負荷はそれだけで意味がある。
  - auth の経路を含む合計は、D7 の隔離が効いた記録として残す。H7 の判定には使わない。
- 条件: app の host の `/` と `/static/` を対象に含む Cloudflare の rate limit の rule が、本 ADR の公開の page を含む pin の最初の stand-up の前に有効であること。
  - 置き場は、platform の `docs/prod-deploy.md` Step 6 のエッジルール (`:573-575`)。閾値と動作は platform の文書に書き、本 ADR には写さない。
  - 閾値は H5 を考えて決める。rule の窓あたりで、「1 回の page の読み込みの要求数 × 1 つの出口 IP の背後の参加者の数」を下回らない。
  - 設定は CEO の dashboard の操作 (`docs/prod-deploy.md:596`)。結果は CEO から受け取り、stand-up の記録に残す。
- 採らない案:
  - 公開の Ingress に `limit-rps` などの annotation を足す案: D6 (annotation を受けない)・V8 (368 行目)・platform の rego (`policy/key-guards.rego:471-479`) とぶつかる。負荷は ingress-nginx に届いた後に落ちるので、測った資源を守らない。
  - 公開の mode の `/static/` に limiter を足す案: ingress-nginx の負荷は変わらない。
- S1 は、edge の rule が在る上で、閾値を見直す信号として読む。

**(4) 決定: V13 の項の読みと追加**
- 項は名前で呼ぶ。記号を振るのは追補 2 (8) の (h) だけ。
- **`rd` の項 (session)**: 参加者と admin の session に当てる。
  - 期待値: Location が、参加者では `/portal`、admin では `/admin` に一致すること。
  - 参加者の分は P1b の script に在る (`scripts/verify-auth.sh:733-734`)。admin の分は P1b-2 で足す。
- **`rd` の項 (未認証)** (足す): `/login?rd=https://evil.example&next=//evil.example` を送る。期待値は 302 で、次を満たす。
  - Location の scheme と host が app の host で、path が `/oauth2/start`。
  - Location の query の `rd` の値を、percent-encoding だけを 1 回解いたものを `rd` と呼ぶ。`rd` は絶対 URL で、scheme と host が app の host、path が `/login`。
  - 相対の `rd` は赤。platform の auth-signin は、絶対の形で `rd` を作るため (`helmfile/releases/scoreboard/values-prod.yaml.gotmpl:22`)。
  - `evil` は、`rd` の query の中にだけ在ってよい。
  - 植えた case (どれも赤): Location の host が別、`rd` の host が別、`rd` が `//evil.example`・`/\evil.example`・`%2F%2Fevil.example` (1 回解くと `//` になる)。
- **内部の経路の negative**: identity ごとに、次の表で固定する。
  - path は `--path-as-is` で、そのまま送る。
  - default backend に落ちる要求は、どの identity でも 404。V13 の本文の「4xx」より狭い。auth-url を持つ Ingress の 403 か 302 が出たら、その path がどこかの allow-list に入ったことになる。
  - admin の列は、admin の資格情報が在るときだけ送る。無ければ未検証と表示する。

  | 要求 | 未認証 | 参加者の session | admin の session |
  |---|---|---|---|
  | `POST /falco/events` | 404 | 404 | 404 |
  | `POST /internal/exfil/x` | 404 | 404 | 404 |
  | `GET /static/..%2f..%2ffalco/events` | 4xx | 4xx | 4xx |
  | `GET /static/%2e%2e/internal/exfil/x` | 404 | 404 | 404 |
  | `GET /static/../api/state` | 302 (app の host の `/oauth2/start` へ) | 403 | 送らない |
  | `GET /metrics` | 404 | 404 | 404 |
  | `GET /nope` | 404 | 404 | 404 |

  - `GET /static/..%2f..%2ffalco/events` を 4xx にする理由: ingress-nginx が振り分けの前に拒む (記録では 400)。この status は identity に依らず、振り分けを示さないので、値を固定しない。
  - `GET /static/../api/state` を admin から外す理由:
    - ingress-nginx は dot-segment を解いて、`/api/state` に振る (V14 の記録)。
    - 振った先は運営の Ingress の `/api/state` Exact (`charts/scoreboard/templates/ingress.yaml:62-63`) で、admin の session では正当に 200 になる。negative ではない。
- **「前後で ingest と exfil の記録が増えない」**: 「本体の handler に届いていない」と読む。
  - cluster の中から本体の `/metrics` を前後で読み、次の値が変わらないこと。
    - `scoreboard_ingest_falco_events_received_total` の outcome `forbidden`・`unsupported_media_type`・`decode_error`。
    - `scoreboard_ingest_falco_events_secret_mismatch_total`。
    - `scoreboard_http_request_duration_seconds_count` の route `POST /internal/exfil/{cid}` の status `403`・`415`。
  - 比べ方: label の組ごとに比べ、現れていない series は 0 とみなす。
  - negative の POST は `Content-Type: text/plain` で送る。どの経路で handler に届いても、上の値のどれかが動く形にするため。
  - 参加者を受け入れる前に実行する。正規の collector の forward が `415` を動かしうるため (仮説)。
  - 赤にする場合: 読めないとき、またはどちらかの scrape に `scoreboard_http_request_duration_seconds_count` の family が 1 つも無いとき (scrape の健全性)。
  - cluster に触れない実行では、未検証と表示する。
  - exfil の DB の行は読まない。handler に届かなければ、行は書かれない。
- **(h)** (追補 2 (8)) を次のとおりにする。
  - 次の 3 つを送る: 未認証の `GET /`、偽造した `X-Auth-Request-*` (admin の値) を付けた `GET /`、参加者の session の cookie と偽造した header を付けた `GET /`。
  - 期待値: 3 つとも 200 で、body が空でなく、sha256 が一致すること。
  - 植えた case: body が違う、どれかが 200 でない、body が空。

**(5) V14 (c) (新): 新規の install と移行の script (colima。P1c の merge の前。記録は P1c の PR の本文)**
- (a) 既存と別の colima の profile に、tag の chart を含む一式を新規に install し、admission の拒否が無いこと。
- (b) 移行の script の戻しと上げを 1 回ずつ通す。順は `--check` → `--apply` → `--check` → sync。各窓で未認証の `/`・`/static/<asset>`・`/api/state`・`/portal` を送り、2xx が無いこと。
- (c) 各 sync の後に、P1b の `preflight-identity.sh` が PASSED になること。

**(6) 段の表 (追補 1 (8)・追補 2 (9) の P 行の置き換え)**

| 段 | 範囲 | 規模の見込み | Class / R1 | 前提 | merge の時点で緑の V |
|---|---|---|---|---|---|
| P1a | 追補 1 のまま | 実績 255 / 4 | Class-2 / 必須 | S6b・tag・V14 の記録 | V12 (a) |
| P1b | 追補 1 + (4) の (h)。`rd` の項 (参加者の session) は既存 | ~375 / 4 | Class-2 / 必須 | P1a | V12 (b)、V13 (h) |
| P1b-2 | (4) の `rd` の項 (未認証・admin の session)、内部の経路の negative の表、前後の記録の比較 | ~200 / 2 | Class-2 / 必須 | P1b (同じ file) | V13 全部 |
| P1c | (2) の script と selftest、runbook の 3 か所、(3) の Step 6 の文 | ~380 / 5 | Class-2 / 必須 | P1b (V14 (c) の (c) が P1b の preflight を使う) | 下の P1c の V、V14 (c) |
| P2 | 本文のまま | ~150 / 6 | Class-1 / 不要 | P1b-2・P1c | — |

- **P1c の merge の時点で緑の V**:
  - (2) の表 2 の全部の行 (上げ 6・戻し 5) を植えた case にし、各 case の rc と書き込みの列 (書き込まない・残りだけ) を固定する。
  - 加えて、次の case も rc 2 で書き込まないことを固定する: 広げる計画、判定の後に Ingress が変わったときの patch と消す操作、helm の管理でない Ingress、S2b〜S5-2 の中間の形。
- P1c が 400 行を超える見込みなら、2 本に分ける。P1c-1 = script と selftest。P1c-2 = runbook と Step 6 の文。P1c-2 は P1c-1 の後。
- merge の順: app → release の tag → P1a → P1b → P1b-2 と P1c (並行してよい。file は重ならない) → P2 → prod の pin。
- prod の pin の前に、次の 3 つを足す: V14 (c) の記録、(3) の edge の rule が有効になった記録、P1b-2 と P1c の merge。

**(7) 承認・review・Verification**
- 変えないもの: 契約・Hard Invariant・route・CSP・Ingress の path・image の数 (I5)。
- architect の合意 = yes, if: (2) の表 2 の全部の行と不変条件を selftest が固定し、(3) の記録が prod の pin の前に在ること。
- CTO の承認の対象: (2)(3)(4)(6)。
- security-engineer の R1: P1b・P1b-2・P1c は必須。P1c の R1 は、(3) の閾値と対象の文を含む。
- CEO: (3) の dashboard の操作と、H5 の危険の受け入れ。
- Verification:
  - (2)(4) は、platform の selftest と、stand-up の `verify-auth.sh` で確かめる。
  - (3) と V14 (c) は記録による確認で、Hard Invariant に昇格させない。

**Signposts (本追補)**
- 全部の rollback の対象と次の event の pin が本 ADR の tag 以後になる → P1c の script と runbook の 3 か所を消す。
- `--check` が rc 0 になった後の sync が、admission に止められる事例が 1 件出る → nginx の設定への反映を待つ段を足す。
- 新規の install が admission に止められる → 新規の install も (2) の対象にし、stand-up で `--check` を必須にする。
- 中間の chart の形が、local でない cluster で見つかる → 表 2 に行を足す追補を書く。
- 正規の参加者が edge の 429 を報告する、または公開の Ingress の要求数 (H8) が閾値に張り付く → 閾値と対象を見直す。複数の IP からの測定で H7 が成り立てば、閾値を緩める材料にする (rule は外さない)。

## 追補 9 (2026-12-27。architect の文案、承認 = CTO (記録は private)): sign-in の host の閉じた集合、公開の Ingress の「annotation 0 個」の読み、P1 の段の実績と P1c の分割、edge の rate limit の数え方と記録、ADR-0028 V8 の確認 (b) の置き換え、V14 (c) の結果、V13 が読む metric を契約表に載せる (S8)

本文と追補 1〜8 は書き換えない。以下は V8・V12・V13・V14 と、追補 8 の (1)(3)(4)(5)(6)(7) を補う。食い違えば以下が優先する。追補 8 の文の読みを変える点は、項ごとに「読み替え」と書く。
- app の行番号の版: origin/main `b4941de1e718636eed57021fe9914dc9d1b64621` (追補 8 の merge)。release の tag `v2026.12.27` の 1 つ後の commit で、tag との差は docs だけ (本 ADR の文と CHANGELOG の 1 項)。code の差は無い。
- platform の行番号の版: origin/main `40ec087aa49048fb8a1a1245011fda3ca3fad066` (P1b-2 = platform#401 の squash の merge)。
- edge の rule の文案には、security-engineer の査定がある (2026-12-27、PASS with conditions)。査定は private に記録した。本追補は、その条件を規則の形でだけ写す。
- 本追補は、閾値・rule の式・host 名・origin の情報・測定の数値・prod の設定の値を写さない。値は platform の runbook と private の記録が持つ。

**(1) 決定: sign-in の host は閉じた集合の 1 つ**
- 対象: 本文 V13 の「未認証の `/portal` (と `/admin`) は sign-in へ」、追補 8 (4) の `rd` の項 (未認証)、内部の経路の表の 302。
- Location の host は、閉じた集合 {app の host, `auth.<dnsSuffix>`} のどちらか 1 つ。
  - scheme は https。http でよいのは local (`*.nip.io`) だけ。
- どちらの host かは、環境の `authSignin` (platform の scoreboard の values) から stand-up の script が導く (`scripts/lib/signin-host.sh`)。
  - 2 つの形のどちらにも当たらなければ、導けない。そのときは `verify-auth.sh` を走らせず、stand-up を赤にする。推測で埋めない。
- `verify-auth.sh` は、集合の外の値を受けない (exit 2)。既定値は app の host。
  - stand-up の script を通らない手動の経路では、既定値で走る。`authSignin` が別の host を指していれば赤になり、緑にはならない。
- `rd` の期待値は変えない。percent-encoding を 1 回だけ解いた `rd` が絶対 URL であること。その scheme と host は app の host、path は `/login`。
  - sign-in の host が `auth.<dnsSuffix>` の環境でも、`rd` の host は app の host のまま。sign-in の host を `rd` には許さない。
- 理由: sign-in の host を自由にすると、別の host への redirect でも緑になる。集合を閉じ、どちらの host かを描画と同じ file から導けば、検査と helmfile の描画が食い違わない。食い違いの検出は platform の selftest が担う (実装とは別の読み方で照らす)。
- 読み替え (追補 8 (4)):
  - `rd` の項 (未認証) の「Location の scheme と host が app の host で」を、「Location の scheme が sign-in の scheme で、host が sign-in の host で」と読む。
  - 同じ項の植えた case の「Location の host が別」を、「Location の host が sign-in の host と違う」と読む。
  - 内部の経路の表の「302 (app の host の `/oauth2/start` へ)」を、「302 (sign-in の host の `/oauth2/start` へ)」と読む。
  - 次の文は変えない: `rd` の判定、相対の `rd` は赤、`evil` が在ってよい位置。

**(2) 決定: 公開の Ingress の「annotation 0 個」の読み**
- 追補 8 (2) の表 1 の公開の Ingress の「annotation は 0 個」と、本文 V12 の platform の検査は、live の object に当てるとき「`meta.helm.sh/*` 以外の annotation が 0 個」と読む (許す集合の形)。
  - `meta.helm.sh/*` は、helm が live の object に付ける。描画 (`helm template`) には出ず、release が管理している印であって、ingress-nginx の動作を変えない。
  - V12 (a) の「`auth-` を含む annotation を持たない」は、この読みに含まれる。
  - 拒む集合の形 (特定の prefix だけを拒む) にはしない。拒む集合では、知らない prefix の annotation が黙って通る (fail-open)。
- 今の platform の rego と preflight は、拒む集合の形 (`nginx.ingress.kubernetes.io/*` と、`auth-` を含む key) で、この読みより緩い。
  - 許す集合への締め直しと植えた case は、platform の後の段 (P1b-3) で入れる。植えた case: `meta.helm.sh/*` だけなら緑、他の prefix を 1 つ足すと赤。
  - それまでの間の読み: 今の実装が保証するのは、公開の Ingress に ingress-nginx の annotation と `auth-` を含む annotation が無いことだけで、他の prefix の annotation が無いことは保証しない。
- 描画を読む app の V8 は、今のまま「annotation を 1 つも持たない」で検査する。描画には helm の annotation が無いので、2 つの読みは食い違わない。
- 移行の script (追補 8 (2) の表 1 の判定) は、これより狭い。`meta.helm.sh/*` の中でも helm の release の 2 つの annotation しか許さず、その外は全部「未知」(rc 2) にする。
  - 狭い側は書き込まずに止まるので、そのままでよい。広げない。
- 理由: live の object には、helm が必ず annotation を付ける。字面どおりの「0 個」を live に当てると、正しく install した公開の Ingress が常に赤になる。守りたいのは、ingress-nginx の振る舞い (auth・rewrite・snippet・流量) を公開の Ingress に足さないこと (D6)。

**(3) 段の表 (追補 8 (6) の P 行の置き換え。実績で)**

| 段 | 範囲 | 規模 | Class / R1 | 前提 | merge の時点で緑の V | 状態 |
|---|---|---|---|---|---|---|
| P1a | 追補 1 のまま。加えて R1 の持ち越し (公開の Service の selector と type の rego の規則) | +576 −6 / 4 (実績) | Class-2 / 必須 | S6b・tag・V14 の記録 | V12 (a) | main (platform#396) |
| P1b | 追補 1 + 追補 8 (4) の (h)。`rd` の項 (参加者の session) は既存 | +390 −18 / 4 (実績) | Class-2 / 必須 | P1a | V12 (b)、V13 (h) | main (platform#399) |
| P1b-2 | 追補 8 (4) の `rd` の項 (未認証・admin の session)、identity ごとの内部の経路の negative の表、metrics の前後比較、本追補 (1) の sign-in の host | +354 −23 / 5 (実績) | Class-2 / 必須 | P1b | V13 の selftest (植えた case) と、local の colima での [V13] の実行。V14 (c) の profile での通しは未実施。cluster での metrics の前後比較は、下の「参加者の入場の前の条件」 | main (platform#401) |
| P1c-1 | 追補 8 (2) の移行の script と selftest | +521 / 4 (実績) | Class-2 / 必須 | P1b | 追補 8 (6) の P1c の V、V14 (c) | main (platform#400) |
| P1c-2 | 追補 8 (2) の runbook の 3 か所、Step 6 の edge の rule の文 ((4))、ADR-0028 V8 の確認の置き換え ((5)。3 つの文書)、stand-up が `PUBLIC_EVENT_*` を env の file の値から渡すことと、その parity の test | ~350 / 7 | Class-2 / 必須 | P1c-1・P1b-2 | 下の P1c-2 の V | — |
| P2 | 本文のまま | ~150 / 6 | Class-1 / 不要 | P1b-2・P1c-1・P1c-2 | — | — |
| S8 (app) | (7) | ~200 / 5 | Class-2 / 必須 | P1b-3 と同時 (両リポ同時 PR・相互リンク) | `internal/contractmetrics` の test、(7) の発生源との照合 | — |
| P1b-3 (platform) | (7) の platform の対 (pin の app が S8 を含むとき、宣言した子が無い = 判定不能)、(2) の許す集合への締め直し (rego と preflight) | ~150 / 4 | Class-2 / 必須 | S8 と同時 (両リポ同時 PR・相互リンク) | 植えた case: S8 以後の pin で宣言した子が無ければ判定不能、S8 より前の pin では今の読み、公開の Ingress に `meta.helm.sh/*` だけなら緑、他の prefix を 1 つ足すと赤 | — |

- 追補 6 (10) の段の表には次の行を足す (段の表に無いまま main に入った段の追認)。

  | 段 | 範囲 | 規模 | Class / R1 | 前提 | merge の時点で緑の V |
  |---|---|---|---|---|---|
  | S7-3a3 | 追補 6 (5) の使用の規則を、判定と同じ読み方から取る。test の file だけで、S7-3a2 の review の follow-up (app#859) | +157 −72 / 2 (実績) | Class-2 / 必須 | S7-3a2 | V17 (b) の植えた case |

- **P1c-2 の merge の時点で緑の V**:
  - stand-up の selftest が、stand-up の渡す `PUBLIC_EVENT_*` と env の file の値を、実装とは別の読み方で照らす (sign-in の host の照合と同じ型)。食い違いを植えた case は赤。
  - (5) の 3 つの文書が同じ確認の項を持つこと。これは文書の確認で、機械の検査は無い。
- P1c-2 が 400 行を超える見込みなら、2 本に分ける。1 本は文書 (runbook・Step 6・(5))、もう 1 本は stand-up の script と test。
- merge の順: P1a・P1b・P1b-2・P1c-1 (済み) → P1c-2 → P2 → prod の pin。S8 と P1b-3 ((7)) は、この列から独立している。
- **prod の pin の前提** (読み替え: 追補 8 (6) の末尾):
  - V14 (c) の記録 (済み)。
  - (4) の記録 (a)。追補 8 の「(3) の edge の rule が有効になった記録」は、記録 (a) と読む。
  - P1b-2 (済み)・P1c-1 (済み)・P1c-2 の merge。
- **参加者の入場の前の条件** (pin の前提ではない。pin の後でないと測れないため):
  - (4) の記録 (b)。
  - (5) の置き換えた確認。
  - 本番の cluster での V13 の実行。cluster に触れる実行 (`KUBE_CTX` あり) で、metrics の前後比較を含む。
    - 前後比較が「未検証」と表示された実行は、合格に数えない。
    - 参加者を受け入れる前に実行する (追補 8 (4))。

**(4) 決定: edge の rate limit の数え方・形・記録 (追補 8 (3) を補う)**
- **閾値の下限 (H5)**: rule の窓あたりの閾値は、「N × P × 余裕」を下回らない。
  - N は rule ごとに数える。参加者 1 人の到着でその rule の式に当たる、異なる URL の数の上限とする。cache hit も数える (plan によっては除けない)。
    - 公開の page の rule: 公開の page → login → portal の到着で数える。`/static/` は portal も読むので、portal の stylesheet・font・avatar も含める。
      - app の tag の template と asset の registry から数える。tag を上げたら数え直す。
    - 認証の経路の rule: 1 回の login で式に当たる要求の数。
      - IdP の分は未確認。stand-up のときに 1 回の login を数え、記録 (a) に書く。仮に置いた値を超えたら数え直す。
  - P の定義:
    - 公開の page の rule: 1 つの出口 IP の後ろにいる利用者の上限の、仮の値。参加者でない閲覧者も含める。値は CEO が受け入れる (H5)。
    - 認証の経路の rule と、plan の制約で 1 本にまとめる rule: その event の seat の数。
  - 読み替え: 追補 8 (3) の「1 回の page の読み込みの要求数」を上の N と読み、「1 つの出口 IP の背後の参加者の数」を上の P と読む。
- **閾値の上限**: 1 つの IP が閾値の直下で持続できる流量は、V14 で測った範囲の内側に収める。
  - 範囲の外に出る値は、その流量を colima で測ってから入れる。測らずに入れない。
  - 理由: 下限だけを決めると、閾値を上げるほど、1 つの IP に許す流量が測っていない範囲に入る。rule の窓が短い plan ほど、この影響が大きい。
- 使った値 (N・P・余裕・seat の数) は記録 (a) に書く。
- **rule の形**:
  - 公開の page の rule: app の host の `/` と `/static/` を対象にする (追補 8 (3) のまま)。
  - 認証の経路の rule: login の経路 (sign-in の host を含む) と IdP の host を対象にする。
  - rule の対象の範囲 (何を含み、何を含まないか) は、platform の Step 6 と private の記録が持つ。
    - 範囲の外に残る risk は private に記録した。受け入れるのは CEO。観測は access log で行う (H8)。
  - host を式に書けない plan では、rule が app の host の外 (seat の host・IdP) の同じ path にも当たる。
  - rule の枠が 1 本しかない plan では、2 つの rule を 1 本にまとめる。そのときの P は seat の数。
  - plan を選ぶのは CEO。
  - 動作は、どの rule も Block にする。challenge の動作は、subresource (stylesheet・font) と cross-origin の iframe に応えられないため (platform の Step 6 の seat の host の規則)。
  - 閾値の値・式・host 名は、platform の Step 6 と private の記録に置く。
- **記録**: 追補 8 (3) の「結果は CEO から受け取り、stand-up の記録に残す」を、次の 2 つに分ける。
  - (a) 設定の記録。prod の pin の前の条件。
    - 項目は platform の runbook が持つ。少なくとも次を含む: rule が Deploy 済み (下書きでない) であること、式・閾値・期間・動作・Duration が runbook の値と同じであること、使った seat の数。
    - pin を上げる当日に、CEO が画面で (a) と同じであることを確かめる。
  - (b) 外からの確認。参加者の入場の前の条件。
    - CEO が Claude の外で行う。参加者と共有しない回線を使う。
    - 合格の条件は 4 つ。
      - 正規の取得が 200。
      - 閾値を超える送信で 429 が出る。
      - その 429 が、edge の event の記録の上で、その rule・試験に使った IP・Block の動作に帰属する。
      - 待った後の取得が 200。
    - 応答の header だけでは帰属を示せない。同じ header は origin の応答にも付く。
    - 429 が出ないとき、接続の失敗が多いときは、検査不能 = 不合格とする。
    - 赤なら参加者を入れない (ADR-0028 V8 と同じ扱い)。手順の逐語は platform が持つ。
  - app (公開) の PR と本 ADR には、「記録あり (日付)」だけを書く。
- **origin の保護**:
  - platform の Step 6 の origin の節の文を P1c-2 で直す。残る risk と受け入れの条件は private に記録した。
  - 追加の対策は別の ADR で扱う。その ADR は、公開の Ingress の annotation 0 (D6・(2)) との両立も扱う。
  - origin の address を、公開の repo にも公開の PR にも書かない。
- **API での機械の検査: not yet**。揃えば可になるものは次の 2 つ。
  - (i) CEO が、DNS の token とは別の token を発行する。1 つの zone の読み取りだけで、期限と client IP の制限を付ける。cluster・repo・CI には置かない。
  - (ii) P1c の外の段で、rule を読んで private の期待値と照らす script と selftest を作る。token が無いときは FAIL にする (skip にしない)。
  - 今の DNS の token には権限を足さない。
  - それまでは、記録 (a)(b) と当日の画面の確認で受ける。

**(5) 決定: ADR-0028 V8 の確認 (b) の置き換え**
- 事実:
  - 本 ADR の後は、未認証の `/static/<asset>` の 1 回目が、公開の Ingress から 200 になる (D6)。
  - platform の V8 の確認 (b) と、同じ確認を持つ G5 の 3 (ADR-0028 V7 の gate) は、「未認証の 1 回目が 200 以外」を合格の条件にしている。そのため、本 ADR を含む pin では必ず赤になる。
  - 常に赤の gate は、入場を止めるか、gate を無視する運用を生む。
- 置き換え (何を確かめるか。手順の逐語は platform が持つ):
  - (a') 存在しない asset (拡張子つき) を未認証で取ると、404 で `no-store` が付き、2 回目も edge の cache に当たらない。404 は公開の Pod が返すので、cookie は要らない。
  - (b') 認証つきの応答 (portal の page と、API の自分の読み) が edge の cache に載らない。cache の状態の header の値が、「cache していない」を示す閉じた集合のどれかであること。
    - 続けて同じ URL を未認証で取ると、sign-in への 302 になる。200 は不合格。
  - (c') 認証つきの URL に拡張子を足した URL で、認証つきの応答が cache に載らない。200 で、かつ 2 回目が cache に当たれば不合格。
  - (d') 記録だけにする項目 (合否に使わない): 公開の asset を未認証で 2 回取ったときの cache の状態。(4) の記録 (b) の前提の確認に使う。
  - どの項目でも、cache の状態の header が無いとき・接続が失敗したときは、検査不能 = 不合格とする。
- 変えないもの: ADR-0028 V8 の Cache Rule の要件 (`/static/` の 200 以外を cache しない)。
  - (a') が実機でこの要件を兼ねるのは、404 についてだけ。
  - 404 の外の 200 以外の status は、公開の Pod の wrapper が 200 と 304 の外の応答に `no-store` を付けること (D9) に頼り、実機では確かめない。
  - 3 つの文書の確認の項が同じであることは、文書の確認で受ける (機械の検査は無い)。
- 置き場: platform の 3 つの文書 (Step 6 の V8 の確認、verification-gates の G5、P13-RUNBOOK の入場の前の項)。P1c-2 で 3 つを同時に直す。security の確認を書き換えるので、R1 は必須。
- 使い分け:
  - pin の chart に公開の Ingress が在れば (本 ADR 以後)、置き換えた後の確認を使う。
  - 無ければ (本 ADR より前への戻し)、今の確認を使う。
  - 公開の Ingress の有無は、移行の script の向きの判定と同じ識別子 (`scoreboard/scoreboard-public`) で見る。
  - rollback の対象が全部本 ADR 以後になったら、今の確認を消す (追補 8 の Signpost の 1 つ目と同じ時点)。
- ADR-0028 に注記を 1 つ足す。2026-12-14 の追記と同じ型で、Decision と Verification の本文は編集しない。本追補と同じ PR に入れる。

**(6) V14 (c) の結果と「各窓」の読み**
- (a)(b)(c) とも合。local の colima の、既存とは別の profile で 1 回通した。記録は private (P1c-1 の PR の本文)。
- 読み替え: 追補 8 (5) (b) の「各窓で … 2xx が無い」の「窓」は、`--apply` の後から sync の前までと読む。
  - tag の chart の定常状態で `/` と `/static/<asset>` が 200 になるのは、公開の page の設計どおり (D6・D7)。
  - どの窓でも、未認証の要求が本体に届いたことは 0 回。外れた path は default backend の 404 になった (追補 8 (2) の不変条件と一致する)。
- 追補 8 (1) の仮説「新規の install では admission が拒まない」は、この 1 回で成り立った。Signpost「新規の install が admission に止められる」には当たらない。
- 削除と patch の precondition は、実際の API server で効いた。使い捨ての object に同じ API の経路で当て、値が食い違う要求は拒まれた。Ingress そのものに対する negative は当てていない (selftest の範囲)。
- (c) は、3 回の sync の後とも最終的に PASSED。
  - 1 回目は、手順の逸脱 (roster の値を渡さない sync) で 1 度 FAILED になった。preflight が示す正規の手当ての後に PASSED になった。preflight が欠けを正しく捕まえた、とも読める。
- 未実施: その profile での `verify-auth.sh` (P1b-2 の metrics の比較を含む)、atomic の戻しの経路、`--apply` と sync の競争の再現。V13 は、本文どおり次の stand-up で通す。
- 仮説のまま残るもの: 追補 8 (2) の「上げで atomic が戻すと、移行した Ingress も前の形に戻る」。

**(7) 決定: V13 の前後比較が読む metric を契約表に載せる (S8)**
- 事実:
  - P1b-2 の `verify-auth.sh` は、本体の `/metrics` を前後で読み、次の series を比べる (追補 8 (4))。
    - `scoreboard_ingest_falco_events_received_total` の outcome `forbidden`・`unsupported_media_type`・`decode_error`。
    - `scoreboard_ingest_falco_events_secret_mismatch_total` の全部の series。
    - `scoreboard_http_request_duration_seconds` の `_count` の、route `POST /internal/exfil/{cid}`・status `403`・`415`。
  - scrape の健全性は、`scoreboard_http_request_duration_seconds_count` が在るかどうかで見る。
  - そのため、これらの名前と label の値は、platform の security の gate (V13) が依存する app の面になった。今の契約表には無い。
  - 3 つの family とも、起動の直後には子が無い (事前生成していない)。そのため platform は、ingest の family が無いことを「まだ event が無い」と注記して 0 と読む。この読みでは、app が名前を変えても比較は 0 → 0 になり、緑になる (fail-open)。
  - 本文 V13 の `scoreboard_falco_events_received_total` は、exposed の名前ではない (subsystem の `ingest_` が抜けている)。追補 8 (4) の名前が正しい。
- 決定: app の conventions の「Cross-repo 契約」の表に 1 行を足す。
  - 書き方は ADR-0040 D3 の形にする: `scoreboard_ingest_falco_events_received_total{outcome}`・`scoreboard_ingest_falco_events_secret_mismatch_total{mode}`・`scoreboard_http_request_duration_seconds{method, route, status}`。
  - platform が読む label の値 (`forbidden`・`unsupported_media_type`・`decode_error`・`POST /internal/exfil/{cid}`・`403`・`415`) は、行の中で code span にする。
  - family の名前・label の名前・これらの値を変える PR は、両リポ同時に出す。
- ADR-0040 D1 (契約の family は起動の直後から在る) を満たすため、S8 で次を事前生成する。
  - counter の 2 つ: 宣言した値の子を 0 で作る。outcome は上の 3 つ、mode は `warn` と `enforce`。置き場は ADR-0040 D2 に従う。
  - histogram の 1 つ: ADR-0040 の kind は counter と info だけなので、S8 で ADR-0040 に限定の拡張を足す。
    - 拡張の内容: kind = histogram。宣言した子 (route `POST /internal/exfil/{cid}`・method `POST`・status `403` と `415`) が在り、観測の数が 0。
    - 規則の正は ADR-0040 の bullet に置く (info の拡張と同じ型)。本追補は最初の使い手として、そこを指すだけにする。
- 採らない案:
  - `{}` の形を使わずに名前を文で書く案: 機械の検査に乗らない。名前が変わっても、比較は黙って 0 → 0 のままになる。
  - 専用の新しい counter を作る案: platform が読む名前が変わり、同じ事象の数え方が 2 つになる。
- platform の対 (P1b-3):
  - pin の app が S8 を含むときは、宣言した子が無ければ判定不能 (赤) にする。S8 より前の pin では、今の読みのまま。
  - pin の判定は、`scripts/lib/scoreboard-metrics.sh` の型 (動いている image が、下限の ref を含むか) を使う。
  - 両リポ同時に PR を出し、本文で相互にリンクする。
- S8 の範囲:
  - 契約表の 1 行。
  - `internal/contractmetrics` の所有の表の 3 行と、histogram の kind。
  - 事前生成。
  - 宣言した label の値が、発生源と同じであることを機械で照らす手段。どちらにするかは software-engineer が決める。
    - (a) outcome と mode の値を共有の定数にし、handler の加算と事前生成が同じ定数を使う形にする。route の値は、登録された route の集合 (apispec / specparity) の要素であることを test で確かめる。
    - (b) `internal/contractmetrics` の test が、契約の行に code span で書いた値の集合と事前生成した子が同じであり、かつその値が発生源の定数と route の集合に含まれることを照らす。
    - 理由: 照らさないと、handler の側の値が改名されたとき、古い子が 0 のまま残る。platform の前後比較は 0 → 0 で緑になり、(7) が閉じようとした fail-open が値の層に残る。
  - ADR-0040 の限定の拡張の bullet (文案は architect)。
  - Class-2 (クロスリポ契約)。R1 は必須 (ingest の metric であり、security の gate が読む面のため)。
- S8 は prod の pin の前提にしない。
  - 理由: pin は不変の tag を指す。`v2026.12.27` の source の名前と label の値は上と同じであることを確かめた。契約が守るのは、次の tag 以降の改名。
- architect の判定 (契約の新設): yes, if — S8 が、事前生成・`internal/contractmetrics` の test・宣言した値と発生源の照合を同じ PR に入れ、P1b-3 と同時に出ること。

**(8) 承認・review・Verification**
- 変えないもの: Hard Invariant (増やさない)・route・CSP・Ingress の path・image の数 (I5)。
- 変えるもの: クロスリポの契約表に 1 行を足す ((7)。実装は S8)。
- CTO の承認の対象: (1)(2)(3)(4)(5)(7)。
- security-engineer の R1:
  - P1c-2 は必須。(4) の Step 6 の文と (5) の置き換えを含む。
  - S8 と P1b-3 も必須。
- CEO が受け持つもの:
  - plan の選択。
  - P の仮の値の受け入れ (H5)。
  - (4) の残る risk の受け入れ (private に記録)。
  - 記録 (a)(b) の操作。
  - 読み取りの token をいつ発行するか。
- Verification:
  - V13 (補い): 本文 V13 に、追補 8 (4) と本追補 (1) を加えたものを検査する。
    - cluster に触れる実行 (`KUBE_CTX` あり) では、metrics の前後比較まで行う。本番の cluster でのこの実行は、(3) の「参加者の入場の前の条件」の 1 つ。
    - platform の selftest (`scripts/test-verify-auth-v14.sh`・`scripts/test-flags-gates.sh`) が、植えた case で次を固定する: sign-in の host の閉じた集合、scheme、描画との照合。
  - V14 (補い): (a)(b)(c) とも済み。V14 (c) で残った `verify-auth.sh` の通しは、次の stand-up の V13 の実行が受ける。
  - (2) は、描画の側を app の V8 (既存) で確かめる。live の側は、P1b-3 の後に platform の rego と preflight の selftest (許す集合の植えた case) で確かめる。P1b-3 までは、(2) の「それまでの間の読み」に書いた範囲だけを保証する。
  - (4)(5) は記録による確認とし、Hard Invariant に昇格させない。
  - (7) は、S8 の後に `internal/contractmetrics` の test (`make test` = required check) が確かめる。

**Signposts (本追補)**
- edge の rule:
  1. 正規の参加者から edge の 429 の報告が 1 件でも来る → 閾値を上げる。
  2. seat の数が記録 (a) の値を超える → 認証の経路の rule (と、1 本にまとめた rule) の閾値を数え直す。
  3. stand-up のときの確認で、rule が記録 (a) と違う (下書き・値の変更・消えている) ことが 1 回でも見つかる → API での機械の検査を、not yet から必須に上げる。
  4. 多数の IP からの flood で、ingress-nginx の CPU が、V14 の公開の flood の相で測った値の 2 倍を超える → IP 単位の rule の外の対策を ADR にする。
  5. 公開の page と portal が読む `/static/` の asset の数が、記録 (a) の N を超える → 公開の page の rule の閾値を数え直す。asset の registry の名前の集合は app の `TestStaticAssets_RegistryPin` が固定しているので、asset を足す PR はこの test の更新を伴う。その PR を、数え直しのきっかけにする。
- その他:
  - 追補 10 が要るようになった時点と prod の pin の時点のうち、早い方 → 今有効な読み (段の表・V12〜V14 の期待値・sign-in の host・edge の記録の条件) を 1 か所にまとめる。形は、後継の ADR か、本 ADR の現行の読みの節。
  - `authSignin` が (1) の 2 つの形の外になる環境が要るようになる → `signin-host.sh` に形を足す追補を書く (推測では受けない)。
  - S8 を含まない pin に戻す rollback が、S8 の後に起きる → P1b-3 の「S8 より前の pin」の分岐が要るかを見直す。rollback の対象が全部 S8 以後になったら、その分岐を消す。
