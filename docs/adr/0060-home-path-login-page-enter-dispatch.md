# ADR-0060: login の後の参加者の画面は `/home` にする (`/portal` は `/home` への 302 で残す)。`/login` は公開の Pod が配る app の login 画面にする。役割による振り分けは、参加者の門の後ろの `/enter` に移す

- Status: **Proposed** (起草 2026-12-27)。**一部を [ADR-0061](0061-login-screen-is-themed-dex-page-login-stays-gated-dispatch.md) が取り下げ** (2026-12-28。項ごとの扱いは ADR-0061 D12。D3 の login 画面と D4 の `/enter` は効かない)。Accepted になる条件は次の 4 つ。
  - (1) 本 ADR の PR (S0a) が merge されている。
  - (2) CTO (CoS 代行) の承認の記録がある (記録は private)。
  - (3) security-engineer の R1 が、D3・D4・D6・D7・D11・D12・D13 について APPROVE である。
  - (4) 「CEO への問い」Q1・Q2 の回答 (または、既定の案で進めることへの CEO の了承) を Advice に記録した。
  - 各決定は、D15 の段の merge と、その段の V の緑をもって効く。それまでは ADR-0059 の元の文 (本文と追補 1〜9) が有効。
- Date / Deciders: 2026-12-27 (起草) / 次のとおり。
  - CEO: 2026-12-27 の 4 つの回答と Q1・Q2。
  - CTO (CoS 代行): 承認。対象は契約・I14 の文・新しい route・`/portal` の 302。
  - architect: 起草・合意。
  - security-engineer: R1。対象は公開の面・ingress の認証・CSP・edge の rate limit。
- 関連:
  - CEO 決定 2026-12-27 (C1)。
  - ADR-0059 の一部の項を supersede し、一部を拡張・補う。項ごとの扱い (supersede・一部 supersede・拡張・補い・変えない) の正は D10 の表で、ここと README の索引の行は D10 の要約。全部を supersede するのは D4 だけ。ADR-0059 D2 (公開の page に出さないものの一覧) は今も効き、本 ADR はそれを公開の 2 つの page の両方に当てる (拡張)。
  - ADR-0005 (I14)、ADR-0021 / ADR-0022 (I15)、ADR-0028 (`/static/`)、ADR-0031 (e2e の harness)、ADR-0034 (I8)、ADR-0037 (rate limit の宣言)、ADR-0038 (identity の拒否の観測)、ADR-WS-0004 (prod は tag だけを deploy する)、ADR-WS-0017 (tag の文法)。
  - architect の 2026-12-27 の提案 (記録は private)。
  - フェーズ: 未割当。実装の前に、CoS が REFACTORING.md に本 ADR の項を足し、D15 の段の表を完了条件として参照する。

## Context

(file:line の版 = app origin/main `628296f`、release の tag `v2026.12.27` = `01e9883`、platform origin/main `718fc78`)

- **C1. CEO 決定 (2026-12-27)**: architect の提案の 4 つの問いへの回答。
  - (1) 時期は、今度の prod の pin の前。新しい release の tag を作り、`v2026.12.27` は prod に出さない。
  - (2) `/home` を開けるのは参加者と運営の両方 (今の `/portal` と同じ)。運営の login の後の行き先は `/admin` のまま。
  - (3) ログイン画面は app が自前で持つ。`/login` を開くと app の画面が出る。
  - (4) (参考) edge の plan と残る risk の受け入れは決定済み (記録は private)。案内する入口は `/login`。
  - CTO 代行の決定 (同日): `/portal` は消さず、`/home` への 302 として残す。architect の yes, if の条件 1〜7 を採る (条件 3 は D11 で置き換える。Advice)。
- **C2. 今の `/login` (ADR-0059 D4)**:
  - 参加者の Ingress に Exact で置いている (`charts/scoreboard/templates/ingress-journey.yaml:147`)。handler は本体にあり、Location は `/portal` か `/admin` の定数 (`internal/scoreboard/view/view.go:310-319`)。
  - D4 は `/oauth2/start?rd=<定数>` へ直行する案 (O2 (a)) を採らなかった (ADR-0059 92 行目)。理由は 3 つ: 新しい env が要る、login 済みでも IdP を往復する、役割で分ける identity が手に入らない。
- **C3. 公開の mode (`scoreboard serve-public`)**:
  - route は `GET /` と `GET /static/{asset}` の 2 本 (`internal/scoreboard/publicface/publicface.go:72-99`)。
  - page は起動時に 1 回 html/template で描く。描けなければ起動しない (`publicface.go:47-55`)。
  - handler が要求から読むのは `If-None-Match` だけ。header は CSP の定数・XFO・nosniff・noindex・`no-cache`・ETag (`publicface/page.go:26,92-108`)。
  - limiter は client IP ごとの bucket (`page.go:37-39`)。
  - 読む env は `LISTEN_ADDR` と日程の 2 つだけ (ADR-0059 V3 (b))。identity・DB・secret を持たない (D7)。
- **C4. 公開の path の集合**:
  - 正典は `charts/scoreboard/templates/ingress-public.yaml:26,33` で、Go の写しは `internal/scoreboard/publicface/ingresspaths`。
  - platform の rego (`policy/key-guards.rego:280,490-497`) と preflight (`scripts/preflight-identity.sh:283,324`) は、「各 path が {`/` Exact, `/static/` Prefix} に含まれる」(⊆) で検査している。完全一致ではない。
  - 移行の script は、公開の Ingress の「後」を 2 つの集合との完全一致で判定し (`scripts/migrate-scoreboard-ingress.sh:102`)、参加者の Ingress の形を `/login` と `/static/` の有無で判定する (`:109-111`)。
- **C5. sign-in の経路**:
  - 未認証の要求は、auth-signin (rd = `$scheme://$host$escaped_request_uri`。platform `helmfile/releases/scoreboard/values-prod.yaml.gotmpl:22`) を通って oauth2-proxy の `/oauth2/start` に送られる。oauth2-proxy は `skip_provider_button = true` で、そのまま dex へ進む (platform `helmfile/releases/oauth2-proxy/values.yaml.gotmpl:134`)。
  - rd の host は `whitelist_domains` (先頭が `.` の dnsSuffix) が許す (`:133`。oauth2-proxy の文書: 先頭の `.` は subdomain を許す)。
  - dex は承認の画面を飛ばす (`helmfile/releases/dex/values.yaml.gotmpl:13`)。
  - sign-in の host は閉じた集合 (ADR-0059 追補 9 (1)、`scripts/lib/signin-host.sh`)。
  - V13 は、未認証の `/login` の rd の path が `/login` であることを確かめる (`scripts/verify-auth.sh:746-765,831-832`)。
- **C6. prod と tag**:
  - prod の pin は `v2026.12.11` (`ad10670`。platform#392)。
  - `v2026.12.27` は ADR-0059 だけを含む形 (参加者の `/login`、公開の {`/`, `/static/`}) で、C1 により prod に出さない。
  - prod は tag だけを deploy する (ADR-WS-0004)。
- **C7. `/portal` に依存しているもの**:
  - 数えは architect の提案 (記録は private): app の test は 53 file、platform の文書と script は 16 file。
  - portal の画面の切り替えは hash だけで行う (`internal/scoreboard/view/templates/portal/core-router.tmpl:22`)。
  - CSP・originguard・`FRAME_ANCESTORS`・cookie は origin 単位で、path に依存しない。
- **C8. 公開の Pod は app の origin の TCB に入っている** (ADR-0059 D7 の残余。`/` と `/static/` の内容に責任を持つ)。
- **C9. edge の rate limit (ADR-0059 追補 9 (4))**: rule の式は `/login`・`/portal` を path の集合に含む (platform `docs/prod-deploy.md` Step 6)。式・閾値・host は本 ADR に写さない。
- **C10. 公開の page の stylesheet の規則**: V17 (ADR-0059 追補 5 (3)) は `publicface.css` の class の集合を、公開の page の描画の class の集合と完全一致で照らす (m-8)。

## Hypotheses (未検証の前提)

| # | 内容 | 確かめる項 | 崩れたときの影響 |
|---|---|---|---|
| H1 | ingress-nginx は、公開の Exact `/login` を `location = /login` として描く (auth_request なし、upstream は `scoreboard-public`)。参加者の Exact `/enter`・`/home` は auth_request つきの location として描く (ADR-0059 H1 と同じ機構) | V11 (a) | 前者が崩れると、`/login` が 404 になる (可用性)。後者が崩れて本体に門なしで届く形は、描画の段で rego と preflight (本体を backend にする Ingress は auth-url 必須) が止める |
| H2 | v2026.12.11 で動いている cluster に、移行の script の上げを通した後の sync と、新しい tag の新規の install を、admission の webhook が拒まない (3 つの Ingress の path の文字列が重ならないため) | V11 (a)(b) | atomic で前の版に戻る (ADR-0059 追補 8 (2) の不変条件)。pin を止め、script に操作を足す追補を書く |
| H3 | dex で認証した後、oauth2-proxy は rd の `<app の host>/enter` へ戻す。その要求は session の cookie で門を通り、`/enter` の handler に届く | V9 (session の `/enter`、起点を `/enter` にした login の通し) | login の後に sign-in へ回り続ける。今の rd = `/login` と同じ機構で、path だけが変わる |
| H4 | login 済みの browser が `/enter` を開くと、IdP を経ずに 302 になる (auth の subrequest が cookie で通る) | V9 (session の行の Location が `/home`・`/admin` で、`/oauth2/start` を経ない) | login 済みでも IdP を往復する。安全性は変わらない |
| H5 | browser は `/portal#journey` から 302 で `/home` へ移っても fragment を保つ (Location に fragment が無いときは元の fragment を引き継ぐ。RFC 9110 §10.2.2) | V12 (c) | 古い bookmark が `/home` の既定の tab に落ちる。表示だけの影響 |
| H6 | Cloudflare は拡張子の無い `/login` の HTML を既定で cache しない (ADR-0059 H3 と同じ) | V9 で `cf-cache-status` を記録する | 影響なし。`no-cache` と ETag で再検証され、body は identity に依らない (V1) |
| H7 | (採らない案 O2 の理由の一部で、決定は依存しない) oauth2-proxy の `/oauth2/start` は、有効な session があっても provider との往復を始める。公式の文書には書いていない | 確かめない | — |

## Options

**O1 (推奨). `/login` は公開の Pod が配る app の login 画面にする。画面の「ログイン」は `/enter` への GET の link。`/enter` は参加者の門の後ろに置き、役割に応じて定数の path へ 302 する**
- 変更点: 公開の mode に route を 1 本足す。本体の `/login` を `/enter` に移し、`/home` を足し、`/portal` を 302 にする。Ingress の path を 3 つ動かす。
- コスト:
  - 本体の route が +1、公開の route が +1。
  - platform の rego・preflight・verify-auth・移行の script・文書を直す。
  - login 済みの人が `/login` を開くと、1 click 多くなる。
  - image・env・auth-policy の endpoint は増えない (I5 は変わらない)。
- リスク: 公開の Pod が案内する入口を配るので、TCB の残余の影響が増える (D7)。
- 可逆性: 前の tag と platform の revert で戻せる。ADR-0059 をまたぐ戻しは、移行の script を先に通す。
- 効き始める閾値: 参加者が 1 人到着した時点から。

**O2. `/login` は公開の Pod が配り、「ログイン」を `/oauth2/start?rd=/enter` (相対の定数) へ直接つなぐ**
- 変更点: O1 から、`/enter` を通る最初の 302 を省く。
- コスト: 公開の page が、oauth2-proxy の URL の文法 (path と query の名前) に依存する。
- リスク: login 済みの人も IdP を往復する可能性がある (H7)。D2 の「内部の URL を出さない」の境界が曖昧になる。
- 効き始める閾値: O1 と同じ。O1 が `/enter` の門で同じ sign-in を作るので、得るものが無い。

**O3. `/login` は参加者の門の後ろのまま (302) にし、login 画面は別の公開の path (例 `/signin`) に置く**
- 変更点: 本体の `/login` を変えない。
- リスク: 未認証で `/login` を開くと、IdP の画面が出る。CEO の決定 (C1 (3)) を満たさない。
- 今は採らない。

選択肢にしないもの (不変条件に違反する):
- 本体の Pod が `/login` を認証なしで配る案。ADR-0059 D7 (本体の Service を backend にする Ingress は auth-url を持つものだけ) と I8 の前提を崩す。

O1 の中で検討して採らなかったもの:
- (a) 未認証で門の後ろの path を開いた人も app の `/login` へ送る案 (auth-signin を `/login` にする)。
  - deep link の戻り先が失われる。戻り先を保つには `/login` に rd を渡すしかなく、そうすると公開の Pod が query を読み、open redirect の面になる。
  - platform の `authSignin`・`signin-host.sh`・追補 9 (1) の 3 つが同時に変わる。
  - D5 で扱い、Q2 で確かめる。
- (b) login 済みの人を `/login` から自動で進める案 (script・cookie・header で判定する)。
  - 公開の Pod は identity を持たない (D7)。script は D2 と CSP が禁じている。
  - cookie の有無で分けると、公開の Pod が要求を読むようになる (D7 の受け入れの理由 (2) が崩れる)。
- (c) ボタンを `<form method=post>` にする案。状態を変えない遷移なので、CSRF の対象が無い。D2 と CSP の `form-action 'none'` が form を禁じている。
- (d) 振り分けの path の名前の候補。
  - `/login/next` などの `/login` の下の名前: 公開の `/login` と prefix の関係に見え、互いに素であることが読み取りにくい。
  - `/auth/…`: sign-in の host の名前の `auth.` と、annotation の `auth-` の語彙と紛れる。
  - `/start`: `/oauth2/start` と紛れる。
- (e) `/portal` の 302 を公開の Pod に移す案。公開の path が 1 つ増えるが、得るものは rd の path が `/home` になることだけ。
- (f) login 画面に専用の limiter の bucket を持たせる案。公開の Pod が 1 つの IP に許す合計の流量が増える。
- (g) login 画面に新しい資産 (stylesheet) を足す案。registry の名前の集合と edge の N が増える。既存の `publicface.css` に `pf-` の規則を足せば足りる。
- (h) 移行の script が v2026.12.27 の形も扱えるように、`/login` を動かす操作を足す案。prod に出ない形のために、守る形の集合を広げることになる (ADR-0059 追補 8 (2) の理由と同じ)。
- (i) v2026.12.27 を課金の前に止める pin の deny-list。1 つの tag の例外表になる。また、課金の前の gate に sops の復号を伴う描画を足すことになる。pin を変える PR は Class-2 の review を通り、Accepted の ADR の順序の条件で照らされる。

## Decision

**O1 を採る。** 理由を 1 文で言うと、「ADR-0059 D4 が O2 (a) を退けた 3 つの理由 (新しい env・login 済みの IdP の往復・役割で分けられないこと) をすべて避けたまま、公開の Pod の閉じた形 (env 3 つ・identity なし・要求を読まない) を 1 つも広げずに、未認証の `/login` に app の画面を出せるから」。

- **D1. `/home` は、login の後の参加者の画面の正の path にする。**
  - 本体の `GET /home`。handler は今の portal の handler をそのまま使う。
  - 参加者の Ingress に Exact `/home` を足す。`x-ctf-audience: participant`、`x-ctf-authz: none` (今の `/portal` と同じ)。
  - 応答の header の集合は、今の `/portal` と同じ。CSP (nonce は応答ごと)、`frame-ancestors 'none'` と XFO DENY、`Cache-Control: no-store` (`internal/scoreboard/view/csp.go:194,242-256`)。
  - identity の観測 (ADR-0038) の gate の値は `portal` のままにする (契約の行は値の集合を固定していない)。記録は `/home` で行う。
  - 開けるのは参加者と運営の両方 (C1 (2))。
- **D2. `/portal` は `/home` への 302 として残す。**
  - `302`、`Location: /home` (相対の定数。query は写さない)、`Cache-Control: no-store`、body は無し。301 と 308 は使わない (browser に覚えさせず、rollback で戻せるようにするため)。
  - 参加者の Ingress の Exact `/portal` (門の後ろ) に置いたままにする。未認証なら sign-in へ行き (rd = `/portal`)、login の後に `/home` へ移る。
  - 消す時期は Signpost 1。
- **D3. `/login` は、公開の mode が配る app の login 画面にする。**
  - 公開の mode に `GET /login` を足し、公開の Ingress に Exact `/login` を足す。参加者の Ingress と本体の mux から `/login` を外す。
  - 描くもの (固定の文。page は日程を入力に持たない):
    - `<title>` と `<h1>`。event の名前は固定の「Falco CTF」で、event ごとの自由文は持たない (ADR-0059 D2・Q2)。
    - 説明の文 1〜2 つ。
    - 「ログイン」の link `<a href="/enter">`。
    - 概要への link `<a href="/">`。
  - 持たないもの:
    - `<form>`・`<input>`・`<button>`・`<script>`・inline の `<style>`・`style=`・`<iframe>`・外部の資産。
    - **app は password を受けない。資格情報を受けるのは dex の画面だけ。**
  - ADR-0059 D2 の「出さないもの」の一覧 (課題・Story・順位・参加者・flags・ヒント・運営と内部の URL) をこの page にも当てる。
  - link の集合は {`/enter`, `/`} と資産の URL。
  - 資産: `/` と同じ 3 つの stylesheet (順も同じ。ADR-0059 追補 5 (2)) と icon。
    - class は `pf-` で始まるものだけを使う。
    - 新しい見た目が要るときは、`publicface.css` に `pf-` の規則を足す (追補 5 (3) の規則の中で)。新しい資産は足さない。
    - V17 (m-8) の「描画の class の集合」は、公開の mode が描く全部の page の描画の和集合と読む。
  - 応答: ADR-0059 D9 と同じにする。
    - CSP は `/` と同じ定数。XFO DENY、nosniff、`X-Robots-Tag: noindex`。
    - `Cache-Control: no-cache` と `ETag` (その page の bytes の hash) で、一致すれば 304。
    - `no-store` にしない理由: body は identity に依らない (V1)。資産の名前は build ごとに変わるので、再検証だけが要る (ADR-0059 C9)。
    - 404・405・429 は、mux の外側の wrapper が `no-store` を付ける。
  - 要求から読むのは `If-None-Match` だけ。query・cookie・ほかの header は読まない。したがって `?rd=…` は無視され、open redirect は作れない。
  - 流量: `/` と同じ limiter の instance (client IP の bucket、caller の label は `public_page`) を共有する。公開の Pod が 1 つの IP に許す合計は変わらない。宣言の形は ADR-0037 に従う。
  - 描画は起動時に 1 回行う。描けなければ起動しない (`publicface.go:47-55` と同じ)。
  - login 済みの人が `/login` を開いたとき: 画面を出し、「ログイン」から `/enter` へ進んでもらう。公開の Pod は identity を知らない。進んだ先は H4 により IdP を経ずに 302 になる。
  - clickjacking: `frame-ancestors 'none'` と XFO で、埋め込みを拒む。
  - CSRF: link の先 (`/enter`) は状態を変えない遷移。login CSRF は、oauth2-proxy の state と CSRF の cookie が今と同じく防ぐ。
  - 文言と見た目は、CEO の screenshot の承認で決める (S4b の前提)。既定の文案:
    - 見出し「Falco CTF にログイン」
    - 本文「参加者と運営の方は、ここからログインします。ボタンを押すと認証の画面に移ります。ログイン済みの方は、そのまま次の画面へ進みます。」
    - link「ログイン」「イベントの概要へ」
- **D4. 役割による振り分けは `/enter` に置く。**
  - 参加者の Ingress に Exact `/enter` を置く。handler は本体にあり、今の `login` の handler を移す。
  - auth-policy が上書きした header の `isAdmin` が真なら `302 Location: /admin`。それ以外 (header なし、`isAdmin` が nil の場合を含む) は `302 Location: /home`。
  - Location は相対の定数 2 つだけ。query・Host・forwarded の header を読まない。`Cache-Control: no-store`。body は無し。status は 302 だけ。
  - 未認証: 門の 401 から sign-in へ (rd = `/enter`)。ロスターにいない identity: 403。
  - `x-ctf-audience: participant`、`x-ctf-authz: none`、origin-guard なし、collector forward なし、app の rate limit なし (門の subrequest と、edge の login の経路の rule が受ける)。
- **D5. 門の後ろの path を未認証で開いた人の sign-in の行き先は、今のままにする。**
  - 未認証の `/home`・`/portal`・`/admin`・`/enter`・API は、今の auth-signin (oauth2-proxy の `/oauth2/start`、rd = 元の URI) で IdP へ直行する。app の `/login` の画面は挟まない。
  - platform の `authSignin`、`scripts/lib/signin-host.sh` の 2 つの形、ADR-0059 追補 9 (1) の sign-in の host の閉じた集合は変えない。
  - V13 の rd の項は、path を `/login` から `/enter` に読み替えるだけ (V9)。
  - 理由: deep link の戻り先が残る。公開の Pod は rd を受けない (open redirect の面を作らない)。CEO の決定 (C1 (3)) は「`/login` を開いたときの画面」を決めたもの。
  - Q2 で確かめる。変えるなら Signpost 4。
- **D6. Ingress の表 (ADR-0059 D6 の表の path の欄を置き換える。ほかの欄は変えない)。**

  | Ingress (scoreboard ns) | path (pathType) | auth-url | backend の Service | 届く audience |
  |---|---|---|---|---|
  | `scoreboard-public` | `/` Exact、`/static/` Prefix、`/login` Exact | なし (annotation なし) | `scoreboard-public` | `public` |
  | `scoreboard-journey` | 今の集合 − `/login` + `/enter` Exact + `/home` Exact (`/portal` Exact は残す) | `/check-participant` | `scoreboard` | `participant` |
  | `scoreboard` | 変えない (`/admin` Exact、`/api/state` Exact、`/api/admin/` Prefix) | `/check-admin` | `scoreboard` | `operator` |

  - 公開の path の正典は、今のまま `charts/scoreboard/templates/ingress-public.yaml`。Go の写し `ingresspaths.Paths` を同じ PR で直す。e2e の harness はこの表で振り分けるので、`/login` は公開の子に届く。
  - **platform の rego と preflight は、公開の Ingress の path の集合を {`/` Exact, `/static/` Prefix, `/login` Exact} との完全一致で見る。** 欠けも赤にする。今の判定は ⊆。
    - 公開の Ingress が無い場合 (v2026.12.11) は、今のまま合格。
    - 完全一致にする理由は 2 つ。(1) 欠けは、案内する入口か概要が 404 になることを意味する。(2) 欠けの形は v2026.12.27 の形でもあり、これを止める (D11)。
- **D7. 公開の Pod の残余 (ADR-0059 D7 を補う)。**
  - 公開の Pod が責任を持つ内容に、`/login` が加わる。
  - 乗っ取られた公開の Pod は、案内する入口 (`/login`) に、資格情報を集める偽の form を同じ origin で出せる。ADR-0059 D7 の残余 (`/` に script を含む HTML を出せる) と同じ種類だが、利用者が最初に開く URL なので影響が大きい。
  - 受け入れる理由は、ADR-0059 D7 の (1)〜(4) に次の 2 つを足したもの。
    - (5) 正規の流れでは、資格情報は app の origin では一度も入力されず、dex の host の画面だけが受ける。login 画面にはそのことが分かる構造 (入力欄が無い) があり、V2 と V9 が確かめる。
    - (6) 受け口は、前もって描いた bytes を返す GET 3 本だけ。要求の body・query・cookie を読まない (V3 が閉包を固定する)。
  - 受け入れるのは security-engineer (R1)。V3 を外す変更 (公開の mode が要求を読むようになる変更) は、本 ADR を見直す信号とする。
- **D8. API の契約。**
  - spec (`docs/openapi-scoreboard.yaml`) を次のように変える。
    - `/login`: audience を `public` にし、200 の `text/html`・304・404・429 を書く。
    - `/enter` を足す: participant で、302。
    - `/home` を足す: participant で、200 の `text/html`。
    - `/portal`: 302 にする。
  - 件数 (最終): 本体の mux 34、公開の mux 3 (`GET /`・`GET /login`・`GET /static/{asset}`)、spec 37、origin-guard 16、collector forward 2、auth-policy 5。途中の段の件数は D15。
    - 今 (app origin/main `628296f`) の件数は、本体 33・公開 2・spec 35・origin-guard 16・collector forward 2・auth-policy 5。
    - 本 ADR が足す route (`GET /home`・`GET /enter`・公開の `GET /login`) と変える route (`GET /portal`) は、どれも origin-guard と collector forward の外にある。そのため、この 2 つの件数は変わらない。
    - **件数の正は test の定数で、本 ADR の数はその写し。** 食い違えば test が正で、本 ADR の数を直す。本 ADR の数に合わせて定数を書き換えない。
    - 定数の置き場:
      - 本体: `internal/scoreboard/apispec_parity_test.go` の `wantMainRoutes`。
      - 公開: 同じ file の `wantPublicSpecOperations` と、`internal/scoreboard/publicface/apispec_parity_test.go` の `wantPublicRoutes`。
      - origin-guard: `internal/scoreboard/origin_guard_test.go` の `wantOriginGuardedRouteCount`。
      - collector forward: `internal/scoreboard/apispec_parity_test.go` の forward の件数の検査。
      - auth-policy: `internal/authpolicy/apispec_parity_test.go` の route の件数の検査。
- **D9. 不変条件と契約表。**
  - I14: 主張は変えない。括弧の件数と公開の route の列挙を、D8 の件数に直す (S4c)。
  - I15・I8 の前提・I1: 文は変えない。I15 の文は path を列挙していない。`/enter` と `/home` は門の後ろにあり、公開の Ingress の backend は公開の Pod だけのまま。
  - ADR-0059 D10 の Hard Invariant の提案: 文は変えない (env の集合・閉包・selector に変化なし)。
  - 契約表 (`.claude/rules/falco-ctf-app-conventions.md`) の次の 3 行を直す。直す段と、その間の扱いは D15。
    - Participant path の行 (S4c): `/login` を外し、`/enter` (Location は {`/home`, `/admin`}) と `/home` を足す。`/portal` は 302 と書く。
    - Public path の行 (S4c): `/login` を足す。platform の rego と preflight は完全一致で見る、と書く。
    - identity 拒否の観測の行 (ADR-0038。S3 で、振る舞いを変える code と同じ PR):
      - 識別できない呼び手に返す portal の shell を `GET /home` (200 のまま) と書く。
      - `GET /portal` は 302 を返すだけで、記録しないと書く。
      - gate の値 `portal` は変えない。
      - platform の変更は要らない。platform の verify が読むのは `reason="no_identity"` の増分で、path も gate の値も読まないため。metric 名・label 名・`reason` の値・事前生成も変わらない。
  - 新しい Hard Invariant は提案しない。
  - Key Guards (platform) は path を列挙しないので変わらない。
- **D10. ADR-0059 との関係 (項ごと)。この表が正。** 関連の節と README の索引の行は、この表の要約。食い違えばこの表が正。
  - 扱いの語:
    - **supersede**: その項の文は効かず、本 ADR の項が代わる。
    - **一部 supersede**: 挙げた部分だけが代わり、残りは効く。
    - **拡張**: 項の文はそのまま効き、当てる範囲が広がる。
    - **補い**: 項の文はそのまま効き、本 ADR が足す。
    - **変えない**: そのまま効く。

  | ADR-0059 の項 | 扱い | 内容 (本 ADR の項) |
  |---|---|---|
  | D1 (package の境界・閉包) | 変えない | login の page も同じ package と閉包の中に置く (D3) |
  | **D2 (公開の page に出さないもの)** | **拡張** | 禁止の一覧は今も効き、公開の mode が描く 2 つの page の両方に当てる。link の規則だけ page ごと: `/` の page は今のまま {`/login`}、login の page は {`/enter`, `/`} (D3) |
  | D3 (日程) | 変えない | 日程は `/` の page だけに出す |
  | **D4 (`/login`)** | **supersede (全部)** | `/login` は D3、役割の振り分けは D4、Location の `/portal` は `/home` (D1) |
  | D5 (`/admin`、本体の `GET /`) | 変えない | 本体の mux から `GET /login` が無くなる (D3) |
  | D6 (Ingress の表) | 一部 supersede | 代わるのは path の欄だけ (D6)。描く条件・host・auth-url・backend の欄と、互いに素・catch-all なしの規則は効く |
  | D7 (公開の Deployment と隔離) | 補い | 残余に `/login` を足し、受け入れの理由に (5)(6) を足す。「受け口は GET 2 本」は「3 本」と読む (D7) |
  | D8 (API の契約) | 一部 supersede | 代わるのは件数だけ (D8)。audience `public` の規則と mode の分割は効く |
  | D9 (公開の mode の応答) | 拡張 | `/login` にも当てる。limiter は `/` と共有する (D3) |
  | D10 (不変条件) | 一部 supersede | 代わるのは I14 の文の件数だけ (D9)。I1・I8・I15 の文と Hard Invariant の提案は効く |
  | D11 (開発と e2e の経路) | 変えない | 振り分けは `ingresspaths.Paths` が決める |
  | D12 (段) | 一部 supersede | 残りの段を D15 が置き換える。済んだ段の実績と、中間の main を deploy しない規則は効く |
  | V2 | 拡張 | login の page にも当てる (V2′) |
  | V4 | supersede | V4′ |
  | V6 | 一部 supersede | 本体の `/login/` の項を、公開の mode の `/login/` の 404 (V1′) と読む。ほかの項は効く |
  | V7 | 一部 supersede | 変異と写しの項 (V7′) |
  | V12 (a)(b) | 一部 supersede | 公開の path の集合の判定を完全一致にする (V8′)。ほかの規則は効く |
  | V13 | 一部 supersede | `/login`・`/portal` の項を書き直す (V9′)。ほかの項は効く |
  | V14 (c) | supersede | やり直す (V11′) |
  | 追補 8 (2) の表 1 | 一部 supersede | 参加者と公開の「後」、参加者の「移行済み」の形 (D12)。表 2・操作・不変条件は効く |
  | 追補 8 (4)・追補 9 (1) | 一部 supersede | rd の項の path を `/enter` と読む (V9′)。sign-in の host の閉じた集合は効く |
  | 追補 9 (4) | 補い | rule の対象の path の集合と N (D13) |
  | 追補 9 (5) の (b′) | 一部 supersede | `/portal` を `/home` と読む (D13) |

  - 表に無い ADR-0059 の項 (本文と追補 1〜9) は変えない。
  - 本 ADR の supersede は、D15 の段の merge から効く。それまでは ADR-0059 の元の文が有効。
- **D11. `v2026.12.27` を prod に出さないことを、機械で止める。**
  - 止める点は 3 つで、どれも新しい規則を足さず、本 ADR の正しい形を期待した結果として赤になる。
    - (i) preflight-identity が、公開の Ingress の path の完全一致 (D6) で FAIL する。stand-up の step 5 の直後の検査なので、DNS の step より前に止まる。
    - (ii) V13 は `/login` = 200 の page を期待するので、赤になる (V9)。
    - (iii) 移行の script は、v2026.12.27 の形を「未知」(rc 2) にする (D12)。
  - 課金の前には止めない (採らなかった案 (i))。pin の PR の review が最初の門になる。
  - architect の提案の条件 3 (「V13 の期待値を pin の chart の `/home` の有無から導く」) は、この決定で置き換える。12.27 を受けない以上、2 つの形を導く理由が無い。また、導くと 12.27 を緑にしてしまう。
- **D12. 移行の script の形の表を直し、V14 (c) をやり直す。**
  - 直す理由 (事実): 今の script は、公開の「後」を {`/`, `/static/`} との完全一致で判定する (`migrate-scoreboard-ingress.sh:102`)。また、参加者の「後」を「`/login` Exact を持つ」で判定する (`:111`)。新しい tag の描画では、sync の後の公開の Ingress が「未知」、参加者が「移行済み」と読まれ、上げでも戻しでも rc 2 になる。その結果、v2026.12.11 からの上げの完了も、新しい tag からの戻しも止まる。
  - ADR-0059 追補 8 (2) の表 1 を次のように読み替える。
    - 参加者の「後」: `/enter` Exact と `/home` Exact を持ち、`/login` と `/static/` を持たない。
    - 参加者の「移行済み」: `/static/`・`/login`・`/enter` のどれも持たない。`/enter` を持たないことを足し、「後」と区別する。
    - 参加者の「前」: 変えない。
    - 公開の「後」: path の集合が {`/` Exact, `/static/` Prefix, `/login` Exact} と完全一致し、annotation の規則は今のまま。
    - 運営: 変えない。
    - v2026.12.27 の形 (参加者が `/login` Exact を持ち `/static/` を持たない、または公開が {`/`, `/static/`} だけ) は「未知」にする。
  - 表 2 (状態と rc)・操作 (Ingress ごとに 1 つ)・precondition・不変条件は変えない。
    - 理由: v2026.12.11 と新しい tag の間では、操作の後の path の文字列が重ならない (H2)。v2026.12.11 の参加者は `/login` を持たないので、公開の `/login` とぶつからない。
  - V14 (c) をやり直す (V11′)。理由:
    - V14 (c) は v2026.12.27 の chart について、admission の振る舞いを実際の API server で確かめた唯一の記録。新しい tag では、公開の Ingress が `/login` を持ち、参加者が `/enter`・`/home` を持つ。衝突が起きうる object の path が変わる。
    - prod が通る経路 (v2026.12.11 から上げ、v2026.12.11 へ戻す) を、そのまま確かめる。
  - V14 (a) は同じ run で `/login`・`/enter`・`/home` の location を見る。V14 (b) (負荷) はやり直さない。公開の Pod の受け口の種類 (前もって描いた bytes を同じ limiter の後ろで返す) は変わらず、H7 (ADR-0059) は外れとして、edge の rule を前提にしている。
- **D13. edge の rate limit と記録 (ADR-0059 追補 9 (4)(5) を補う)。**
  - 公開の page の rule の対象は、公開の path の集合 (D6 の 3 つ) を含む。login の経路の rule の対象には `/enter` と `/home` を足し、`/portal` は残す。plan の制約で 1 本にまとめる rule にも同じものを足す。
  - N は、`/` → `/login` → `/enter` → sign-in → `/home` の到着で数え直す。資産の数は registry の名前の集合が変わらないので増えないが、document が 1 つ増える。
  - 記録 (a) は pin の前に取り直す。記録 (b) は、参加者の入場の前に、確認の URL に `/login` を含めて行う。
  - (b′) と G2 の認証つきの URL は `/home` にする。
  - 式・閾値・host 名・使った値は、platform の Step 6 と private の記録だけに書く。
- **D14. ADR-0059 の今有効な読みの索引 (追補 9 の Signpost が発火した) は、ADR-0059 の追補 10 として置く。追補 10 は索引と読みの案内で、決定も正典も持たない。**
  - 本 ADR に持たない理由: 今有効な読みは、本 ADR と関係の無い決定 (V17 の CSS、S8 の metric、edge の記録) を含む。本 ADR に持つと、決定の記録と読みの案内が混ざる。また、本 ADR の後の追補が来るたびに、ADR-0059 の読みも本 ADR の中で直すことになる。
  - 別の種類の文書にしない理由: 追補の追記は ADR の規律 (追記だけ、書き換えない) の中にある。読者は ADR-0059 の file だけを開けば済む。
  - 追補 10 の位置づけ: 索引と読みの案内で、決定は新しく持たない。
    - 正典は、出所の項 (ADR-0059 の本文 Dn・追補 k (m)、ADR-0060 Dn) のまま。追補 10 の要約がそれと食い違えば、出所が正。
    - 食い違いを見つけたら追補 10 を直し、出所の項は変えない。
    - 各行に出所を付ける。要約が出所と合うかは、S0b の review が行ごとに照らす (review の checklist の項にする)。
    - 本 ADR が supersede した項は、項の名前と本 ADR の決定の番号だけを書き、中身を写さない (写しを持たない)。
  - 骨子 (1 か所にまとめるもの):
    1. 読み方 (出所が正であること、要約は案内であること)。
    2. 決定 D1〜D12 の今の文の要約と出所。状態は「効いている」「ADR-0060 に移った」「未実装」のどれか。
    3. Hypotheses H1〜H8 の結果 (成立・外れ・未検証)。
    4. V1〜V17 の今の期待値・検査の置き場 (test・script・記録)・状態。
    5. platform の検査の期待値を 1 つの表にする。V12 (path の集合と annotation の読み)、V13 (本文・追補 8 (4)・追補 9 (1)・ADR-0060 V9 を畳んだ項の一覧)、V14 (a)(b)(c) と ADR-0060 の (c′)、sign-in の host の閉じた集合。
    6. 段の表の実績 (S0〜S8、P1a〜P2、P1b-3)。
    7. prod の pin の前提と参加者の入場の前の条件を、1 つの checklist にする (ADR-0059 と ADR-0060 の和)。
    8. 生きている Signpost (発火済みには印を付ける)。
    9. 読み替えの索引 (古い文 → 今の読み)。
    10. 未決の事項。例: v2026.12.11 へ rollback した後の stand-up の step 8 で、V13 が赤になる扱い。
  - 承認は CTO、R1 は必須。理由: security の検査の期待値の索引を含み、索引の誤りが、効いていない期待値を読者に信じさせうるため。Verification は無い (文書) ので、Hard Invariant に昇格させない。
- **D15. 実装の段。** 各段の merge の時点で、表の V が緑であること。`make test` と `make e2e` を含む。

  | 段 | 範囲 | 規模の見込み | Class / R1 | 前提 | merge の時点で緑の V (と件数) |
  |---|---|---|---|---|---|
  | S0a | 本 ADR と README の索引 (0060 の行、0059 の行の supersede の欄) | 433 / 2 (実績。docs。400 行を超える理由 = D の項どうしの整合を 1 つの PR で review するため、を PR の本文に 1 行) | Class-2 / 必須 | — | `check-adr-numbers` |
  | S0b | ADR-0059 追補 10 (D14) と README の 0059 の行 | ~300 / 2 | Class-2 / 必須 | S0a | 文書の確認 |
  | S1 | `/home` と `/enter` の route、参加者の Ingress に Exact 2 つ、spec の operation 2 つ、V4′ と V5′ の `/home` の側 | ~350 / 9 | Class-2 / 必須 | S0a | V4′、V5′ (`/home`)、V6′ (本体 35・公開 2・spec 37)、V7′ (参加者の行) |
  | S2a・S2b・S2c | test の要求先を `/portal` から `/home` へ (test だけ。view・本体と api・e2e の 3 つに分ける。`/portal` を要求してよいのは 302 を確かめる test と、path を名指す表だけ) | ~150 / ≤15 ×3 | Class-1 / 推奨 (path の文字列の置換だけであることを確かめる) | S1 | 既存の test、`make e2e` |
  | S3 | `/portal` を `/home` への 302 にする、identity の観測を `/home` に、conventions の identity 拒否の観測の行 (D9)、`index.html` の link を `/home#story` に、prometheusrule の注記、e2e-serve が出す案内の URL (`internal/e2e/serve/main.go:144`) を `/home` に、spec | ~220 / 10 | Class-2 / 必須 | S2a〜S2c | V5′、V12′ (c)(f) |
  | S4a | 公開の mode に login の page を描く (template・描画・handler。route はまだ無い)、V2′ の login の側、V17 (m-8) を全部の page の和に | ~350 / 8 | Class-2 / 必須 (T3) | S0a (S1〜S3 と並行してよい。file は重ならない) | V2′、V17 |
  | S4b | 到達: 公開の mode に `GET /login`、本体から `GET /login` を外す、公開の Ingress に `/login` Exact、参加者から `/login` を外す、`ingresspaths.Paths`、spec の `/login` を `public` に、件数、V7′ の変異、e2e | ~400 / 15 | Class-2 / 必須 | S3・S4a・CEO の screenshot の承認 | V1′・V2′・V3′・V6′ (本体 34・公開 3・spec 37)・V7′・ADR-0059 V8 (変えずに緑)・V12′ |
  | S4c | conventions の Participant path と Public path の行、I14 の件数の文、auth-policy の spec の散文にある参加者の path の列挙 (`docs/openapi-auth-policy.yaml:284`。description だけで、生成物が変わらないことを gen-diff-check で確かめる)、設計の文書の `/portal` の記載 (`docs/portal-ui-design.md`・`docs/detect-challenge-design.md`。docs-site の生成の元なら、同じ PR で生成し直す)、CHANGELOG の新しい tag の節 | ~120 / 6 | Class-2 / 推奨 | S4b | gen-diff-check |
  | S5 | app の `CLAUDE.md` の `/portal` の記載 (merge は CEO) | ~10 / 1 | Class-1 / 不要 | S4b | — |
  | tag | release の tag (CEO)。`v2026.12.27` とは別の名前 | — | — | S4c (S0b を含めるのが望ましい) | — |
  | PA (platform) | rego と preflight の公開の path の集合を 3 つの完全一致に (`policy/key-guards.rego`・`policy/key-guards_test.rego`・`scripts/preflight-identity.sh`・`scripts/test-preflight-identity.sh`) | ~150 / 4 | Class-2 / 必須 (T3) | S4b (同時に起票し、merge は S4b の後)。ADR-0059 の P1b-3 と同じ file なので直列 | V8′ |
  | PB (platform) | `scripts/verify-auth.sh` の [V13]・login の起点・V14-c と、`scripts/test-verify-auth-v14.sh` | ~300 / 2 | Class-2 / 必須 | S4b (S1 の起票と同時に draft) | V9′ の selftest、local の colima で [V13] を 1 回 (app の main ≥ S4b) |
  | PC (platform) | `scripts/migrate-scoreboard-ingress.sh` の形の表と `scripts/test-migrate-scoreboard-ingress.sh` (fixture は tag と v2026.12.11 の描画) | ~200 / 2 | Class-2 / 必須 | tag・PA (V11′ (c) が新しい preflight を使う) | V10′、V11′ の記録 (PR の本文。private) |
  | PD (platform) | `docs/prod-deploy.md` (Step 6 の式と N、記録 (a) の項目、(b′) と G2 の URL)・`docs/verification-gates-2026-08.md` (G2・G5)・`docs/P13-RUNBOOK.md`・`docs/operations.md`・`docs/participant-network-requirements.md` (案内する入口を `/login` に) | ~200 / 5 | Class-2 / 必須 | PB・PC | V13′ (文書の確認) |
  | PE (platform) | `CLAUDE.md:254` (merge は CEO) | ~10 / 1 | Class-1 / 不要 | PD | — |

  - 直さない platform の file と理由:
    - `scripts/standup.sh`: path を持たない (`:1214` は env だけを渡す)。
    - `scripts/lib/signin-host.sh` と `scripts/test-flags-gates.sh`: D5 で authSignin を変えない。
    - `scripts/lib/public-schedule.sh`: 日程は `/` だけ。
  - 直さない app の記載と理由: ADR の本文 (ADR-0059 ほか) にある `/portal`・`/login` は経緯なので、書き換えない (ADR の規律)。
  - 契約表の行が古い期間:
    - Participant path と Public path の行は、path が変わる S1・S4b から S4c まで古い。中間の app の main は deploy しないので、古さは文書の上だけに留まる。S4c を tag の前提にするので、tag の時点では行と実物が一致する。
    - identity 拒否の観測の行は、振る舞いを変える S3 と同じ PR で直す。古い期間は無い。
  - 両リポ同時 PR: S1 の起票と同時に PB と PD を draft で開き、S1〜S4c と相互にリンクする。S4b と PA は同時に起票する。
  - merge の順: S0a → S1 → S2a〜S2c → S3 → (S4a は並行) → S4b → S4c → tag → PA・PB (S4b の後ならいつでも) → PC → PD → prod の pin。S0b・S5・PE は pin を止めない (S0b は pin の前に入れる)。
  - **prod の pin の前提**:
    - tag。
    - PA〜PD の merge。
    - V11′ の記録 (ADR-0059 の V14 (c) の記録の代わり)。
    - 取り直した記録 (a)。
    - S0b の merge。
    - ADR-0059 の既存の前提のうち、上で置き換えないもの (P1c-2 の merge は済み)。
  - **参加者の入場の前の条件**: 記録 (b) (`/login` を含む)、ADR-0059 追補 9 (5) の確認 (`/home` で)、本番の cluster での V13 (V9′。KUBE_CTX ありで、前後の比較を含む)。
  - 逆順の場合:
    - 新しい tag を pin してから PA を入れる: 古い preflight (⊆) が公開の `/login` を集合の外と見て FAIL する。fail-closed で止まり、害は無い。
    - S4b と PA の間には、どちらの順でも、local だけが赤になる窓がある。
      - S4b → PA の順 (採る): S4b の merge から PA の merge までの間、古い preflight (⊆) は、app の main にある公開の `/login` を集合の外と見る。local の colima で FAIL する。
      - PA → S4b の順: PA の merge から S4b の merge までの間、新しい preflight (完全一致) は、app の main の公開の Ingress ({`/`, `/static/`}) に欠けがあると見る。local で FAIL する。
      - 窓を許す理由:
        - 赤になるのは local の preflight だけ。prod (v2026.12.11 で、公開の Ingress が無い) は、新旧どちらの preflight でも合格のまま。
        - 中間の app の main は deploy しない。
        - S4b と PA は同時に起票し、S4b の merge の直後に PA を merge するので、窓は短い。
      - S4b → PA を採る理由: platform の検査は、それが期待する app の形が main に入ってから入れる (app → platform。ADR-0059 D12 と同じ順)。
      - 採らない案: 古い集合と新しい集合のどちらとの完全一致も通す PA を先に入れる。窓は消えるが、v2026.12.27 の形 ({`/`, `/static/`}) を通すことになり、D11 (i) とぶつかる。
      - 窓の間に local で stand-up を通す必要があれば、PA の branch の preflight を使う。
    - platform を更新しても、prod の pin が v2026.12.11 のままなら、preflight は合格のまま (公開の Ingress が無い)。V13 は今と同じ赤 (公開の `/` が無い) で、回帰は無い。
  - 中間の app の main は deploy しない (ADR-0059 D12 と同じ)。

## Consequences

- 諦めたこと:
  - login 済みの人が `/login` を開くと、1 click 多い (D3)。
  - `/` から入る人は、`/login` の画面を 1 枚多く通る (Q1)。
  - `/portal` の query (`?demo=1`) は 302 で落ちる。
  - IdP を通った後の deep link の fragment は今と同じく残らない (D5 は変えない)。
  - `v2026.12.27` は pin できない (D11)。移行の script は 12.27 の形を扱わない。
- 増えたもの:
  - 本体の route 1 (34)、公開の route 1 (3)、spec の operation 2 (37)。
  - 公開の Pod の残余の影響 (D7)。
  - 2 枚目の公開の page と、その V2′・V17 の対象。
  - path の `/home` と、portal の中の tab の `home` (`#home`) が同じ語になる。
    - hash の無い `/home` で出るのは `home` の tab ではなく、Story の `landing` が決める tab (`story` か `matrix`)。今の `/portal` と同じ。
    - 名前は CEO の決定 (C1) なので変えない。
    - 案内の文書には「`/home` を開くと、最初は Story の画面が出る」と書く (PD)。
    - 既定の tab は V12′ (f) が固定する。
- 守ること:
  - D3 の page の内容と header。
  - D4 の Location の集合。
  - D6 の表と、platform の完全一致。
  - D2 の 302 の形。
- runbook への影響 (PD): 案内する入口は `/login`、参加者の画面は `/home`、運営は `/admin`。edge の rule の式と N、記録 (a) の取り直し、(b′) と G2 の URL。
- rollback: 新しい tag から v2026.12.11 へは、移行の script の戻しを先に通す (操作は変わらない)。v2026.12.11 での step 8 の V13 の扱いは、ADR-0059 からの未決で、追補 10 に載せる。

## Signposts

1. `scoreboard_http_request_duration_seconds_count{route="GET /portal"}` が 1 回の event を通して 0 で、rollback の対象の pin がすべて `/home` を持つ → `/portal` を消す追補を書く (spec・Ingress・V5′・V9′)。
2. 1 回の event で、「ログインの画面が 2 回出る」「ボタンを押しても進まない」という問い合わせが 3 件以上ある → `/` の link を `/enter` に直すか、`/login` の文言を直す (Q1 を見直す)。
3. dex に Google の connector を入れる (ADR-0034 S3) → `/login` に認証の方法の選択を載せるかを決める追補を書く。dex の選択の画面と重なるかどうかと、connector を指定する受け渡しを確かめてから決める。
4. CEO が、未認証で門の後ろの path を開いた人にも app の画面を求める。または「いきなり認証の画面に飛ばされて分からない」という問い合わせが 1 回の event で 3 件以上ある → auth-signin を `/login` にする (D5 の案 β)。platform の `authSignin`、`signin-host.sh` の形、V13 の rd の項を同時に変える。戻り先は役割の既定の画面になる。

## Verification

app の項は `make test` (required の `test`) と `make e2e` で確かめる。どの検査も、違反を植えた入力で赤になる case を test として持つ。番号の `′` は、ADR-0059 の同じ番号の項と区別するため。

- **V1′. 公開の mode `GET /login`**:
  - header なしで 200。CSP が D9 の定数と完全一致。`Cache-Control: no-cache` と `ETag` があり、一致する `If-None-Match` には 304。XFO・nosniff・`X-Robots-Tag` が D9 のとおり。
  - 偽造した admin の `X-Auth-Request-*`・seat の header・cookie・`?rd=https://evil.example` を付けても、body は同一。
  - `/` と同じ bucket を共有する。植えた case: `/` で bucket を使い切った直後の `/login` が 429 で `no-store`。
  - `/login/`・`/loginx`・`/login/x` は 404、`POST /login` は 405。どれも `no-store`。
- **V2′. 公開の page の内容**:
  - login の page に ADR-0059 V2 の判定を当てる。link の集合 = {`/enter`, `/`} ∪ stylesheet ∪ {icon}。`<form`・`<input`・`<button`・`<script`・`<style`・`style=`・`<iframe` が無い。禁止の literal に `/home`・`/portal`・`/admin`・`/api/`・`/docs-admin` を含む。
  - `/` の page の禁止の literal に `/enter` と `/home` を足す (入口は `/login` だけ)。
  - 植えた case (どれも赤): login の page に `<input>`、`/oauth2/start` への link、card の title、`/admin` への link。
- **V3′. 公開の mode の構造**:
  - ADR-0059 V3 (a)(b)(d)(e)(g) を変えずに緑のまま (env の key の集合・閉包・volume なしを含む)。
  - 公開の mux = {`GET /`, `GET /login`, `GET /static/{asset}`} = spec の audience `public` の operation。本体の mux に `GET /login` が無い。
- **V4′. `/enter`**:
  - 参加者 → `302 /home`、admin → `302 /admin`、header なし → `302 /home`、`isAdmin` が nil → `302 /home`。
  - `?rd=https://evil.example`・`?next=//evil.example`・`Host: evil.example`・`X-Forwarded-Host`・`X-Forwarded-Prefix` を付けても Location は不変で、集合は {`/home`, `/admin`} の部分集合。`no-store`、body は空、status は 302。
  - 植えた case (どれも赤): Location を query から作る実装、Location が `/portal`、301 か 307、body に要求の値。
- **V5′. `/home` と `/portal`**:
  - `/home` の応答の header の集合は、S1 の前の `/portal` と完全一致する (CSP は nonce を正規化して比べる)。
  - identity の無い `/home` は、gate `portal` の拒否を 1 回記録する。`/portal` は記録しない。
  - `/portal` と `/portal?demo=1` は、どの identity でも `302`、`Location: /home` と完全一致、`no-store`、body は空。
  - 植えた case (どれも赤): 301、query を写す、`Location: /home?…`。
- **V6′. 件数 (I14)**: 本体 34、公開 3、spec 37、origin-guard 16、forward 2、auth-policy 5。途中の段は D15 の表のとおり。件数の正は D8 に挙げた test の定数で、ここはその写し。
- **V7′. Ingress (I15)**:
  - 3 つの Ingress と 3 つの audience が双方向に一致する。`ingresspaths.Paths` が描画と完全一致する。
  - harness の振り分けは `/login` を公開へ、`/enter`・`/home`・`/portal` を本体へ送る。
  - 変異 (どれも赤): 公開から `/login` を落とす、`/login` を公開と参加者の両方に置く、`/enter` か `/home` を公開に置く、参加者から `/enter` を落とす、`/enter` を Prefix にする。
- **V8′. platform の rego と preflight** (selftest と conftest。preflight は偽の kubectl の出力で確かめる):
  - 公開の Ingress の path の集合が {`/` Exact, `/static/` Prefix, `/login` Exact} と完全一致するときだけ通す。
  - 植えた case:
    - `/login` が無い (v2026.12.27 の形) → 赤。
    - `/enter` を足す → 赤。
    - `/login` を Prefix にする → 赤。
    - 公開の Ingress が無い (v2026.12.11 の形) → 合格。
  - rego と preflight の値の照合 (`test-preflight-identity.sh`) が緑。
- **V9′. platform `verify-auth.sh` の [V13]** (selftest の植えた case と、local の colima の実行。本番の cluster では入場の前に):
  - 未認証:
    - `/login` → 200 で、CSP がある。body に `FALCO{` と `<form` が無く、`/enter` への link がある。body が指す資産はすべて 200。`cf-cache-status` を記録する。
    - (h) を `/login` に拡張する: 3 通り (未認証・偽造の header・参加者の session + 偽造) で 200、空でなく、sha256 が一致する。
    - `/enter` と `/enter?rd=https://evil.example&next=//evil.example` → 追補 8 (4) と追補 9 (1) の rd の項。rd の path は `/enter`。
    - `/home` → sign-in (rd の path は `/home`)。`/portal` → sign-in。
  - 参加者の session: `/enter` → `302 <app>/home` (rd を付けても同じ)、`/portal` → `302 <app>/home`、`/home` → 200、`/admin` → 403。
  - admin の session (資格情報があるとき): `/enter` → `/admin` (rd を付けても同じ)、`/admin` → 200。
  - ロスターにいない identity (local の Dex にいる、ロスターの外の静的ユーザ):
    - 送る条件は verify-auth の [V14-a] (ADR-0034 S2) と同じ。その identity が無い環境では、未検証と表示する。
    - `/enter`・`/home`・`/portal` が 403 になる。
    - 403 の body が app の画面でない。app の画面に固有の固定の文字列 (portal の shell の印、login の page の title。どの文字列にするかは PB が選ぶ) を含まないことで確かめる。
    - 植えた case (どれも赤): その identity の `/home` が 200、`/enter` が 302。
  - 内部の経路の表に行を足す: `GET /login/`・`GET /enter/`・`GET /home/` は、どの identity でも 404。
  - login の起点を `/home` にする (`verify-auth.sh:417,502`)。V14-c の 403 の確認に `/home` を足す。
  - 植えた case (どれも赤):
    - `/login` が 302 (v2026.12.27 の形)。
    - `/enter` の Location が `/portal`。
    - `/portal` の Location が `/home` 以外 (query 付きを含む)。
    - `/enter` が rd に従う。
    - 偽造の header で `/login` の body が変わる。
- **V10′. platform の移行の script** (selftest。fixture は v2026.12.11 と新しい tag の描画から作る):
  - 本 ADR の D12 の形の表で判定する。
  - 上げ: 前 → rc 1 → `--apply` → rc 0。sync の後 → rc 0。
  - 戻し: 後/後/後 → rc 1 → 公開の Ingress を消す → rc 0。
  - v2026.12.27 の形 (参加者と公開のどちらでも)、上げでも戻しでも → rc 2 で、書き込まない。
  - ADR-0059 追補 8 (6) の既存の植えた case は全部残す。
- **V11′. colima の記録 (ADR-0059 V14 (c) のやり直し。PC の merge の前の条件。記録は PC の PR の本文 (private))**:
  - (a) 既存とは別の profile に、新しい tag を新規に install し、admission の拒否が無いこと。ingress-nginx の設定に、`location = /login` (auth_request なし、upstream は `scoreboard-public`) と、auth_request つきの `/enter`・`/home` が在ること (H1)。
  - (b) v2026.12.11 の install から、移行の script で上げと戻しを 1 回ずつ通す。順は `--check` → `--apply` → `--check` → sync。窓 (追補 9 (6) の読み) で未認証の `/`・`/login`・`/static/<asset>`・`/api/state`・`/home`・`/portal` を送り、本体が 2xx を返さないこと (H2)。
  - (c) 各 sync の後に、PA の `preflight-identity.sh` が PASSED。
  - (d) その profile で、V9′ の [V13] を KUBE_CTX ありで 1 回通す。ADR-0059 追補 9 (6) で未実施だった項を兼ねる。
- **V12′. e2e (`make e2e`)**:
  - (a) `/login` に page が出て、「ログイン」から `/enter` を経て、参加者の identity では `location.pathname === '/home'`、admin では `/admin` になる。
  - (b) `/` の link が `/login`。
  - (c) `/portal#journey` → `/home` で、hash は `#journey` のまま、Story の pane が出る (H5。`#journey` は Story の pane の別名。`core-router.tmpl:52`)。
  - (d) 公開の page の view の確認 (ADR-0059 S7-4 の型) に `/login` を足す。
  - (e) console の error と CSP の違反が無い。
  - (f) hash の無い `/home` で出る tab は、S1 の前の hash の無い `/portal` で出る tab と同じ。それは Story の `landing` が決める tab (`story` か `matrix`) で、`home` の tab ではない (`core-router.tmpl:29,52-54,188-193`)。
- **V13′. edge と記録** (記録による確認。Hard Invariant に昇格させない): D13 の rule の対象、N の数え直し、記録 (a) の取り直し (pin の前)、記録 (b) (入場の前)。PD の文書の確認と、CEO の画面の確認で受ける。
- D14 (追補 10) は文書の確認で、機械の検査は無い。

## CEO への問い

回答は本 ADR の Advice に記録する。既定の案は、回答が無い間の設計の前提。

- **Q1. 概要の page の「ログイン」。** 概要の page (`/`) の「ログイン」を押したとき、(a) app のログイン画面 (`/login`) を 1 枚通ってから認証の画面へ進みますか。(b) ログイン画面を飛ばして、すぐ認証の画面へ進みますか。(b) では、ログイン画面を見るのは `/login` を直接開いた人だけになります。**既定の案**: (a)。
- **Q2. bookmark から開いたとき。** ログインしていない人が `/home` などの bookmark を開いたとき、(a) 今と同じく認証の画面へ直接進み、ログインの後はその page に戻りますか。(b) app のログイン画面を出しますか。(b) では、ログインの後は開こうとした page ではなく、参加者は `/home`、運営は `/admin` に着きます。**既定の案**: (a)。
- 確認の段 (問いではない): ログイン画面の文言と見た目は、S4b の前に screenshot で承認をもらう (D3)。

## Advice

- architect (2026-12-27、非拘束): login の後の path を `/home` にする提案。yes, if の条件 1〜7 と、問い Q1〜Q4。記録は private。
- CTO (CoS 代行、2026-12-27): `/portal` を消さずに `/home` への 302 で残す。yes, if の条件 1〜7 を採る。
  - 本 ADR は条件 3 を D11 で置き換える。理由: CEO 決定 1 で `v2026.12.27` を受けないので、2 つの形から期待値を導く理由が無くなった。導けば 12.27 を緑にしてしまう。この置き換えには CTO の承認が要る。
  - 条件 2 の Location の集合は `/enter` に当てる (D4)。
  - 条件 4・5 は D13 に、条件 6 は D15 に、条件 7 は D14 にした。
- CEO (2026-12-27): 時期は pin の前で、新しい tag を作り、`v2026.12.27` は prod に出さない。`/home` は参加者と運営の両方が開ける。ログイン画面は app が持つ。edge の plan と残る risk の受け入れは決定済み (記録は private)、案内する入口は `/login`。
