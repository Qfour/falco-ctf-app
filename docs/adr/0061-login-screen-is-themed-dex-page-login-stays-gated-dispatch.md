# ADR-0061: ログイン画面は、app の見た目にした dex の入力画面 1 枚にする (画面の部品は app の新しい chart `charts/dex-theme`)。`/login` は参加者の門の後ろに置いたまま、`/home` か `/admin` へ 302 する。ADR-0060 の app の login 画面と `/enter` は取り下げる

- Status: **Proposed** (起草 2026-12-28)。Accepted になる条件は次の 4 つ。
  - (1) 本 ADR の PR (段 T0) が merge されている。
  - (2) CTO (CoS 代行) の承認の記録がある (記録は private)。承認の対象は、契約 (D5〜D8・D14)、I14 の文 (D4)、`/enter` の削除 (D3)、ADR-0060 の項の取り下げ (D12)。
  - (3) security-engineer の R1 が、D1・D2・D5〜D9・D11 について APPROVE である。
  - (4) CEO の 2026-12-28 の了承 (C1) を Advice に記録した。これは本文で済んでいる。
  - 各決定が効くのは、D16 の段が merge され、その段の V が緑になった時点から。
    - それまでは main にある形 (ADR-0060 の S1・S2・S3・S4a) がそのまま効く。
    - ADR-0060 の取り下げた項のうち、まだ実装していない段 (S4b・PA・PC) には着手しない。
- Date / Deciders: 2026-12-28 (起草) / 次のとおり。
  - CEO: 2026-12-28 の決定 (C1)。
  - CTO (CoS 代行): 承認。対象は契約・I14 の文・route の削除・ADR-0060 の取り下げ。
  - architect: 起草と合意 (yes, if。条件は D1〜D11 と V に入れた)。
  - security-engineer: R1。対象は dex の画面の template・応答の header・版の固定・edge の rate limit。
- 関連:
  - CEO 決定 2026-12-28 (C1)。architect の 2026-12-27 の提案 (記録は private)。
  - **ADR-0060 の一部を取り下げる。** 項ごとの扱いの正は D12 の表で、ここと README の索引は D12 の要約。
  - ADR-0059: D4 (`/login`) は ADR-0060 が全部を supersede した項で、本 ADR の D2 がそれを引き継ぐ。項ごとの今の扱いは D13。
  - ADR-0013 (dex は別の subdomain のまま。`docs/adr/0013-p19-domain-hybrid-single-origin-consolidation.md:79`)。
  - ADR-0034 (I8。D1 の Google の connector = S3)。
  - ADR-0005 (I14)、ADR-0021 / ADR-0022 (I15)、ADR-0031 (e2e の harness)、ADR-0054 (追跡する symlink の禁止)。
  - ADR-WS-0004 (prod は tag だけを deploy する)。
  - フェーズ: 未割当。実装の前に、CoS が REFACTORING.md に本 ADR の項を足し、D16 の段の表を完了条件として参照する。

## Context

(file:line の版: app は origin/main `756556c`、platform は origin/main `efad5cd`。dex の事実は dex `v2.44.0` と dex の chart `0.24.0` の一次情報から取った。URL は Advice の末尾)

- **C1. CEO 決定 (2026-12-28)**
  - architect の 2026-12-27 の提案の案 (i) を採る。案 (i) は「dex の入力画面を app の見た目と日本語に作り替え、app の中間画面 (ADR-0060 D3) と `/enter` を取り下げる」。
  - 入力画面のアドレスが `dex.<dnsSuffix>` になることを了承した。
  - ログイン ID がメールアドレスの形のままであることも了承した (「推奨の方式で進めてください」)。
  - 要望の原文 (背景):
    - 「https://clickhouse.com/ja のように概要を / で全体公開し、右上のログインを押すと /login 画面へ遷移、ログイン後 /home へ遷移としたい」
    - 「/login が dex を想定していました」「一般的なログイン画面として、入力後に dex へとんでなどしないかと思います」
  - 前日の決定 (2026-12-27) で残るもの:
    - 時期は今度の prod の pin の前。新しい release の tag を作り、`v2026.12.27` は prod に出さない。
    - `/home` は参加者と運営の両方が開ける。
    - ADR-0060 の Q1・Q2 の回答はどちらも (a)。
- **C2. app の main の今**
  - 本体の route には `GET /login`・`GET /enter`・`GET /home`・`GET /portal` がある (`internal/scoreboard/view/view.go:243,254,266,278`)。
    - `/login` の Location は今も `/portal` か `/admin` (`view.go:336-345`)。
    - `/enter` は `/home` か `/admin` (`view.go:364`)。
    - `/portal` は `/home` への 302 (`view.go:356`。S3 = #869)。
  - 参加者の Ingress は Exact の `/login`・`/enter`・`/home`・`/portal` を持つ (`charts/scoreboard/templates/ingress-journey.yaml:151,158,165,172`)。spec の行は `docs/openapi-scoreboard.yaml:325,349,373,421`。
  - 件数の定数:
    - 本体 35 (`internal/scoreboard/apispec_parity_test.go:241`)、公開 2 (`:530`、`internal/scoreboard/publicface/apispec_parity_test.go:27`)。
    - origin-guard 16 (`internal/scoreboard/origin_guard_test.go:110`)。
    - I14 の文の括弧は「本体 33・公開 2・spec 35」のまま古い (`.claude/rules/falco-ctf-app-conventions.md:36`)。ADR-0060 は、ここを S4c で直す予定にしていた。
  - S4a (`2417ef4`、#867) は公開の mode に login の page の描画と handler を足した (10 file、+411/−39)。route にはつないでいない。
    - S4a の 10 file は、その後どの commit も触っていない (`git diff --stat 2417ef4 origin/main` の該当 path が空)。
  - 参加者の login の test は今も `/portal` を期待している (`internal/scoreboard/login_admin_test.go:43`)。
  - platform の main には `/enter` が無い。verify-auth の [V13] は、参加者の session の `/login` → `/portal` を期待している (platform `scripts/verify-auth.sh:837`)。
- **C3. dex の今の設定 (platform)**
  - chart は `dex/dex` の `version: "~0.24.0"` (`helmfile/helmfile.yaml.gotmpl:269-282`)。
    - `~` は patch の更新を許す。今の解決の版は未確認 (H6)。
    - values は image の tag を指定していないので、image は chart の `appVersion` に従う (chart 0.24.0 の `deployment.yaml`: tag が空なら `v` + `appVersion`。`appVersion` は `2.44.0`)。
  - issuer は `https://dex.<dnsSuffix>` (`helmfile/releases/dex/values.yaml.gotmpl:8`)。
  - 承認の画面は飛ばす (`:12-13`)。redirect の URI は app の host の `/oauth2/callback` だけ (`:27-28`)。Ingress の host は `dex.<dnsSuffix>` (`:30-40`)。
  - prod は password DB を使い、人ごとの hash を持つ。email は `<seat>@<EXPECTED_EMAIL_DOMAIN>` の形 (`values-prod.yaml.gotmpl`)。
  - 3 つの values file のどれにも `frontend` も `web.headers` も無い。
  - oauth2-proxy の設定:
    - issuer は dex (`helmfile/releases/oauth2-proxy/values.yaml.gotmpl:98`)。
    - `redirect_url` は app の host (`:103`)。
    - `whitelist_domains` は `.<dnsSuffix>` (`:133`)。
    - `skip_provider_button = true` (`:134`)。
  - app の chart の参照は `{{ .Values.appChartBase }}/<name>` で (`helmfile.yaml.gotmpl:305,339`)、`appChartBase` は app の clone の path (`helmfile/environments/default.yaml.gotmpl:72`)。
- **C4. 今の sign-in の流れ**
  1. 未認証で `/login` を開くと、門の 401 から oauth2-proxy の `/oauth2/start` (rd = `/login`) へ進む。
  2. dex の `/auth` に移る。connector が 1 つなので選択画面を飛ばす (dex `AlwaysShowLoginScreen` の説明。`server/server.go`)。
  3. dex の入力画面 `/auth/local/login?state=…` が出る (`verify-auth.sh:199`)。
  4. 送信の後、dex は app の `/oauth2/callback` へ戻し、そこから rd の `/login` に戻って、役割の 302 になる。
  - verify-auth は、入力の欄の名前 `login`・`password` で送っている (`verify-auth.sh:206-207,468-469`)。
- **C5. dex の画面の部品の仕組み (v2.44.0)**
  - 設定の key:
    - `frontend` の型は `server.WebConfig` (`cmd/dex/config.go`)。
    - `WebConfig` の field は `Dir`・`WebFS`・`LogoURL`・`Issuer`・`Theme`・`Extra`。json の tag は無い (`server/server.go`)。
    - 文書の例が示す key は `frontend.dir`・`frontend.issuer`・`frontend.extra` (dex の templates の文書)。
  - `Dir` を指定すると、dex は埋め込みの部品の代わりに `os.DirFS(Dir)` を使う (`server.go`)。中身として期待されるもの:
    - `templates/`
    - `static/` (`/static` で配る)
    - `themes/<theme>/` (`/theme` で配る)
    - `robots.txt` (起動時に 1 回読む。読めなければ error)
    - theme の既定は `light` (`server/templates.go`)。
  - template:
    - 必須は 7 つ: `approval.html`・`login.html`・`password.html`・`oob.html`・`error.html`・`device.html`・`device_success.html`。1 つでも欠けると `missing template(s)` の error になる (`templates.go`)。
    - `templates/` の directory でない entry は、全部 parse の対象になる。dotfile も除かない (`templates.go` の `loadTemplates`)。
    - engine は `html/template`。関数は `sprig.FuncMap()` に `extra`・`issuer`・`logo`・`url` を足したもの (`templates.go`)。
  - template が受ける data は、どれも無名の struct (`templates.go`)。そのため、無い項目を参照すると、parse ではなく描画の時に error になる。
    - login: `Connectors` (`ID`・`Name`・`URL`・`Type`)・`ReqPath`
    - password: `PostURL`・`BackLink`・`Username`・`UsernamePrompt`・`Invalid`・`ReqPath`
    - approval: `User`・`Client`・`AuthReqID`・`Scopes`・`ReqPath`
    - oob: `Code`・`ReqPath`
    - error: `ErrType`・`ErrMsg`・`ReqPath`
    - device: `PostURL`・`UserCode`・`Invalid`・`ReqPath`
    - device_success: `ClientName`・`ReqPath`
  - 入力の誤りでは、password の画面を 401 で描き直す (`templates.go`)。
  - 描画の helper は Content-Type を設定しない (`templates.go` の `renderTemplate`)。
  - 元の `password.html` の形:
    - `<form method="post" action="{{ .PostURL }}">`、入力の欄は `login` と `password`。
    - `header.html`・`footer.html` を `template` で呼ぶ。
    - inline の script を 1 つ持つ (送信ボタンを無効にする処理)。
  - 翻訳の機構は無い。日本語にするには template を差し替える。
- **C6. dex の応答の header (v2.44.0)**
  - `web.headers` の key は 5 つ: `Content-Security-Policy`・`X-Frame-Options`・`X-Content-Type-Options`・`X-XSS-Protection`・`Strict-Transport-Security` (`cmd/dex/config.go` の `Headers` の json の tag)。
  - dex はこれを `handle`・`handleFunc` で登録した route (`/auth`・`/callback`・`/token`・`/keys`・`/robots.txt`・root ほか) の応答に付ける (`server.go` の `handlerWithHeaders`)。
  - **`/static` と `/theme` (`handlePrefix`) には付けない** (`server.go`)。
  - 既定の値は無い。今の dex の画面は CSP も XFO も持たない (C3)。
- **C7. dex の chart 0.24.0 の口**
  - `volumes`・`volumeMounts` は、chart の volume の後ろに足される (`templates/deployment.yaml`)。
  - `podAnnotations` は pod の template に入る。
  - `image.digest` を設定すると tag より優先する。
  - 設定は Secret `config.yaml` として `/etc/dex` に mount される。
  - `extraVolumes` という key は無い (`values.yaml`)。
- **C8. `/` の page**
  - main の `/` の page は、footer に「ログイン」の link を 1 本だけ持つ (`internal/scoreboard/publicface/page.html:20`)。
  - branch `feat/public-overview-landing` (`74aefc2`) が、page を header・nav・6 つの節の形に変えた。review は済み、CEO の screenshot の承認待ち (D10)。
  - この branch は S4a の上に作ってあり、login の page の class の規則を残している (同 commit の本文)。
- **C9. 写しの制約**
  - app の追跡する木には symlink を置かない (ADR-0054、`scripts/check-no-tracked-links.sh`)。helm の `.Files` は chart の directory の中しか読めない。
  - したがって、app の design token (`internal/scoreboard/assets/static/tokens.css`) を dex の画面で使うには、chart の中に写しを置くことになる。

## Hypotheses (未検証の前提)

| # | 内容 | 確かめる項 | 崩れたときの影響 |
|---|---|---|---|
| H1 | ConfigMap を directory ごと `templates/` に mount すると、kubelet の `..data` (directory を指す symlink) が entry として parse の対象になり、dex は起動しない (C5: directory の判定は symlink を辿らない読みと見込む)。ConfigMap 1 つを `items` (key → 入れ子の path) で `frontend.dir` に mount すると、`..data` は mount の root にだけ置かれ、`templates/` の中は通常の file だけになり、dex は起動する | V7 (a) | 起動しなければ atomic で前の版に戻る (fail-closed)。別の mount の形 (file ごとの `subPath`) を追補で決める |
| H2 | Chrome は form の送信の後の redirect の行き先にも CSP の `form-action` を当てる。dex の POST の後は、dex の `/approval` → app の host の `/oauth2/callback` → rd の host (app の host、または seat の host) と進むので、`form-action` には rd の host の集合が要る | V7 (b) (app の host から始める流れと、seat の host から始める流れ) | 外れの場合、E2 の `form-action` は要るより広いだけ。狭めるかは問い 2。足りない場合は login が目に見えて止まるので、pin の前に分かる |
| H3 | login の後に戻るボタンで入力画面に戻ると、dex は使い終わった `state` に error の画面を出す | V7 (c) | dex が入力画面を描き直すなら害は無い。どちらの場合も、error の画面に「もう一度ログイン」(`/login`) を置く |
| H4 | dex は設定の YAML を `WebConfig` の field に名前で写す。大文字と小文字を区別しない対応と見込む。本 ADR は文書に例のある `frontend.dir`・`frontend.extra` だけを使い、`theme` は設定せずに既定の `light` を使う (C5) | V5 (b)・V7 (d) | 実物の dex が日本語の画面を出さない。verify-auth の印の検査が赤にする |
| H5 | platform の helmfile は描画の時に、app の clone の `charts/dex-theme/Chart.yaml` があるかを判定でき (`isFile` など)、その file を読める (`readFile` と `fromYaml`) | P1 の selftest | 読めなければ、platform が値の写しを持ち、V4 の一致の検査で写しを縛る形に替える (追補) |
| H6 | 今の `~0.24.0` は `0.24.0` に解決している | P1 が `helm search repo dex/dex --versions` の結果を記録する | 別の patch の版なら、theme を当てる版を決め直す (architect に戻す) |

## Options

**O1 (推奨): dex の入力画面を app の見た目と日本語に作り替える。画面の部品は app の chart `charts/dex-theme` (ConfigMap だけ) に置き、platform が dex の namespace に入れて mount する。`/login` は門の後ろの 302 のまま**
- 変更点: dex の `frontend.dir`・`web.headers`・版の固定を platform に足す。app に chart を 1 つ足す。`/enter` と ADR-0060 の login の page を消す。
- コスト:
  - image は増えない (I5 は 8 のまま)。本体の route は 1 減る (`/enter`)。
  - template 9 つと検査 (V1)、dex の版との対応表を持つ。dex の版を上げるたびに template の見直しが要る (D8)。
  - 運用: dex の pod は、theme の中身が変わったときだけ再起動する (D6)。
- リスク:
  - dex の更新で template が古くなる → V1・V4・V5 が止める。
  - template に script や偽の送信先が混ざる → V1 と R1 が止める。
  - アドレス欄の host が app と違う (C1 で了承済み)。
- 可逆性: P1 の revert で、dex は元の英語の画面に戻る。app の chart は残っても読まれない。
- 効き始める閾値: 最初の参加者が login した時点から。

**O2: dex を app の host の path (`/dex`) の下で配る**
- 変更点: issuer・oauth2-proxy・Ingress・edge の rule を変える。I15 の「`/docs-admin`・予約の `/oauth2` と互いに素」に `/dex` を足す (Hard Invariant の変更)。ADR-0013 の「dex は別の subdomain」を見直す。
- リスク: dex の画面が app と同じ origin に入る。dex 側に欠陥があれば、app の origin で script が動き、origin-guard を通る。
- それでも入力画面の URL は `/dex/auth/local/login?state=…` で、`/login` にはならない。
- 得るのはアドレス欄の host だけ。今は採らない (Signpost 1)。

**選択肢にしないもの (不変条件に違反する)**
- app が入力の欄を持ち、password を受ける案 (dex の password grant)。
  - 公開の Pod に置くと、secret を持たせることになり、ADR-0059 D7 に違反する。
  - 本体に置くと、未認証の POST を受けることになり、ADR-0059 D7 (本体の Service を backend にする Ingress は auth-url を持つものだけ) と I8 の前提に違反する。
  - oauth2-proxy には、外で取った token から session を作る口が無い。
  - not yet の条件: identity の層の新しい ADR (I8 の置き換え)、session の発行者の設計、CEO の承認。
- oauth2-proxy の htpasswd の入力欄 (`display_htpasswd_form`)。
  - この経路の session には email が入らないので、auth-policy (I8) が全員を 403 にする。
  - 送信に CSRF の防止も無い。

**O1 の中で検討して採らなかったもの**
- (a) dex の部品を焼いた image を作る案。I5 が 9 になり、platform には image を作る経路が無い。
- (b) 部品を platform に置く案。
  - 資格情報を受ける画面の検査は、required の CI が走る app に置く。
  - app の design token と同じ repo で直せない。
  - platform の Key Guard は「アプリ層の file を当 repo に置かない」と定めている (platform `.claude/rules/falco-ctf-conventions.md` の Key Guards)。
- (c) `templates/` を ConfigMap の directory の mount にする案 (H1 で起動しないと見込む)。file ごとの `subPath` の案は、mount を file の数だけ platform に並べることになる。`items` の 1 mount にし、key → path の表は app の chart が出す (D5)。
- (d) dex の pod の再起動の鍵を app の pin の値にする案。local では pin が `dev` のまま変わらない (`helmfile/environments/default.yaml.gotmpl:74`)。古い画面の screenshot が CEO の承認に出てしまう。中身の hash を鍵にする (D6)。
- (e) design token を symlink で共有する案。ADR-0054 が追跡する symlink を禁じている。写しを置き、byte の一致を V1 (h) が縛る。
- (f) CSP を platform が独自に持つ案。template が要るもの (style・font・img は self、script は無し) を知っているのは app なので、正典は app に置く。platform はそれを読んで値を差し込むだけにする (D7)。
- (g) error の画面に dex の英語の文 (`ErrMsg`) を出す案。日本語の固定の文にし、`ErrMsg` を参照させない (V1 (c))。
- (h) 実際の dex を使わず、写しの struct で template を描き、e2e の Chromium で確かめる案。harness の `Upstream` の閉集合を広げることになる (ADR-0031 D1 (b))。今は colima の実物 (V7) で受ける。Signpost 4 で見直す。
- (i) annotation (D5 (iii)) を検証済みの版の集合にし、V4 を「platform の版 ∈ 集合」にする案。
  - dex の patch の更新を、app の tag を待たずに出せる利点はある。
  - しかし、集合に入れる版ごとに V1 (c)(d) の表と V7 の実物の確認が要るのは同じ。確かめていない版を先に集合へ入れる誘因にもなる。
  - そのため版は 1 つにし、急ぎの更新は Consequences の緊急の経路で受ける。Signpost 6 で見直す。

## Decision

**O1 を採る。** 理由を 1 文で言うと、「CEO の流れ (`/` の『ログイン』→ 入力の欄のある画面 1 枚 → `/home`) を、app が password を受けない形のまま満たし、I5・I8・I15 と公開の Pod の閉じた形を 1 つも広げず、今の dex の画面に無い CSP と XFO を足せるから」。

- **D1. ログインの画面は、dex の入力画面 1 枚にする。** 見た目は app と同じ、文は日本語にする。
  - 資格情報を受けるのは dex の画面だけで、app は password を受けない (ADR-0060 D3 の「持たないもの」の主張をここに移す)。
  - 画面のアドレスは `https://dex.<dnsSuffix>/auth/local/login?state=…` (C1 で了承)。ログイン ID は `<seat>@<EXPECTED_EMAIL_DOMAIN>` の形のメールアドレス (C1 で了承)。dex の password DB の鍵が email であるため (C3)。
  - 見える流れ:
    1. `/` で「ログイン」を押す。
    2. `/login` (門の後ろ) から自動の転送が続き、dex の入力画面が出る。
    3. 送信すると自動の転送で `/home` に着く (運営は `/admin`)。
    - 見える画面は 3 枚、操作は「押す 1 回 + 送信 1 回」。
  - login 済みの人が `/login` を開くと、入力画面を出さずに 302 で進む。
  - 未認証で bookmark の `/home` などを開いた人も、同じ入力画面を通り、login の後に元の page へ戻る (ADR-0060 D5 のまま)。
- **D2. `/login` は、参加者の Ingress の Exact の path で、本体の handler が役割に応じて 302 する。** `/login` の正の文はこの D2 で、ADR-0059 D4 と ADR-0060 D4 の両方に代わる。
  - auth-policy が上書きした header の `isAdmin` が真なら `302 Location: /admin`。それ以外 (header なし、`isAdmin` が nil の場合を含む) は `302 Location: /home`。
  - Location は相対の定数 2 つ {`/home`, `/admin`} だけ。query・Host・forwarded の header を読まない。`Cache-Control: no-store`、body は無し、status は 302 だけ。
  - 未認証の場合は、門の 401 から sign-in へ進む (rd = `/login`)。ロスターにいない identity は 403。
  - `x-ctf-audience: participant`、`x-ctf-authz: none`。origin-guard・collector の forward・app の rate limit は無し。
  - sign-in の host の閉じた集合と rd の項 (ADR-0059 追補 8 (4)・追補 9 (1)) は、元の文 (rd の path = `/login`) のまま効く。
- **D3. `/enter` を消す。** 本体の route、spec の operation、参加者の Ingress の path、test を消す (段 T2)。platform の main は `/enter` を持たないので、platform 側の作業は無い (C2)。
- **D4. 件数 (I14)。** 最終の件数は次のとおり。
  - 本体の mux 34、公開の mux 2 (`GET /`・`GET /static/{asset}`)、spec 36、origin-guard 16、collector の forward 2、auth-policy 5。
  - 件数の正は test の定数 (置き場は ADR-0060 D8 のとおり) で、本 ADR の数はその写し。食い違えば test が正。
  - I14 の文の括弧を、この件数に直す (段 S4c′)。
- **D5. 契約 E1: dex の画面の部品は、app の新しい chart `charts/dex-theme` に置く。**
  - chart が描くのは ConfigMap 1 つ (名前は `dex-theme` で template に固定する) だけ。
    - Namespace・workload・image・Service・Ingress を描かない。
    - 環境の値を持たない (I7)。release の namespace は platform が `dex` にする。
  - ConfigMap の中身 (`frontend.dir` から見た path):
    - `templates/` に 9 つ: C5 の必須の 7 つと `header.html`・`footer.html`。
    - `themes/light/`: CSS・画像・書体。拡張子は {`.css`, `.png`, `.woff2`} の閉じた集合。
      - SVG と HTML は置かない。dex は `/theme` の応答に `web.headers` を付けないので (C6)、利用者が直接開いた SVG の script が dex の origin で動きうるため。
      - `tokens.css` は app の `internal/scoreboard/assets/static/tokens.css` の byte の写し (C9)。
      - 書体を使うかは T3b の screenshot で決める。使う場合は、`internal/scoreboard/assets/vendor/fonts/` の byte の写しを `themes/light/` に置く。その LICENSE は chart の中の ConfigMap の外 (例: `charts/dex-theme/licenses/`。dex が配らない場所) に置き、ConfigMap に入れない。拡張子の閉じた集合は変えない。
    - `robots.txt` (全部を Disallow)。
    - `static/` は置かない。
  - platform が読む面は、chart の `Chart.yaml` の annotations 1 か所だけ。annotation の名前と値の符号化 (表と集合の書き方) は T3b が決める。決めたものは契約表の行と本 ADR の追補に記録し、architect の合意を取る (T3b の merge の条件)。
    - (i) ConfigMap の key → path の表。platform の volume の `items` は、この表から作る。
    - (ii) 中身の sha256。path と bytes を path の順に並べたものの hash で、D6 の再起動の鍵になる。
    - (iii) この theme を検証した dex の chart の版と image の tag (E3)。これは宣言で、deploy する版の正は platform にある (D8)。
    - (iv) E2 の CSP の値。差し込み口は `dnsSuffix` の 1 つだけ。
    - (v) `extra` の key の閉じた集合 {`appTopURL`, `appLoginURL`, `loginHint`}。
    - (vi) theme の契約の版 (整数)。header.html の印の値と同じ。
  - app はこの annotations と ConfigMap の中身の一致を V1 (i) で縛る。
  - 描いた ConfigMap の大きさは、`binaryData` の base64 を含めて 512 KiB 以下にする (Kubernetes の上限 1 MiB に余裕を残すため)。
  - 置き場: `.html`・`.css`・`robots.txt` は `data`、`.png`・`.woff2` は `binaryData` に置く。key → path の表 (i) は両方の key を含む。
- **D6. dex の設定 (platform の段 P1)。**
  - release `dex-theme` (chart は `{{ .Values.appChartBase }}/dex-theme`、namespace は `dex`) を足す。dex の release は `needs` でそれを待つ。
  - dex の values に足すもの。説明のための擬似の形で、key の名前は C5〜C7 と H4 のとおり:
    ```
    config.frontend.dir   = <mount の path>          # path は platform が決める。mountPath と同じ値
    config.frontend.extra = { appTopURL:   https://<appHost>/,
                              appLoginURL: https://<appHost>/login,
                              loginHint:   <例の ID。実在の seat に一致しない、形だけを示す値> }
    config.web.headers    = E2
    volumes      += ConfigMap dex-theme、items = annotation (i) の表
    volumeMounts += <mount の path>、readOnly
    podAnnotations += <再起動の鍵> = annotation (ii)
    image.tag = annotation (iii) の tag、image.digest = sha256:…   (E3)
    ```
  - theme の中身が変わったときだけ、dex の pod を再起動する。dex は template と `robots.txt` を起動時にしか読まないので (C5)、再起動が無いと古い画面のまま残る。
  - **2 通りの読み**: theme の無い側の読みにするのは、次の 2 つのどちらかのとき。
    - app の clone に `charts/dex-theme/Chart.yaml` が無いとき (例: v2026.12.11 への rollback)。
    - platform の緊急の値で theme を外したとき (Consequences の緊急の経路。値の名前は P1 が決め、既定は外さない)。
    - このときは、dex-theme の release・`frontend`・volume を描かない。`web.headers` は最小の組 3 つ (`Content-Security-Policy: frame-ancestors 'none'`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`) だけにする。版の固定 (E3) は残す。それ以外の dex の設定は、本 ADR の前と同じにする。
    - 理由: theme が無くても資格情報は dex だけが受ける形のままで、安全性は今より下がらない。
    - 最小の組は、埋め込みと型の推定だけを止める。script・style・img を制限しないので、元の template (inline の script を持つ `password.html` を含む) の振る舞いは変わらない。E2 の全体を当てないのは、元の画面の inline の script を止めないため。
    - 最小の組の正典は platform に置く。theme が無いと app の annotation を読めないため。値は上の 3 つの定数で、V3 が縛る。
    - P2 の verify-auth は同じ判定を使う。theme がある pin では dex の画面の印を必須にし、無い pin では「未適用」と表示する。緑にはしない。
- **D7. 契約 E2: dex の応答の header。**
  - 値:
    ```
    Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self' https://*.<dnsSuffix>; frame-ancestors 'none'; base-uri 'none'
    X-Frame-Options: DENY
    X-Content-Type-Options: nosniff
    ```
  - `form-action` の host の集合は、oauth2-proxy の `whitelist_domains` (`.<dnsSuffix>`。C3) と同じ集合にする。rd の host の集合と同じ範囲を許すためで、H2 による。
  - `X-XSS-Protection` と `Strict-Transport-Security` は本 ADR では設定しない。
  - `/static` と `/theme` には dex が header を付けない (C6)。そこに置くものを D5 の拡張子の閉じた集合に限ることで受ける。
  - `X-Robots-Tag` と `Referrer-Policy` は dex が設定できない (C6) ので、header.html の `<meta name="robots" content="noindex">` と `<meta name="referrer" content="no-referrer">` で代える (V1 (g))。
  - CSP の値の正典は app (D5 (iv))。platform は `dnsSuffix` を差し込んで、そのまま `web.headers` に置く。
- **D8. 契約 E3: dex の版を固定する。**
  - helmfile の dex の `version:` は完全一致の 1 つ (`0.24.0`。範囲の記号を付けない)。
  - image は `image.tag` (`v2.44.0`) と `image.digest` (`sha256:…`。P1 が registry の値を記録する) を両方持ち、digest で pull する (C7)。
  - **正の置き場**: deploy する dex の版の正は platform の 1 か所 (helmfile の `version:` と、values の `image.tag`・`image.digest`)。
    - app の annotation (D5 (iii)) は「この theme を検証した版」の宣言にとどまる。platform の値を annotation から作らない。
    - V4 は、2 つの一致を検査するだけ。
  - **版を上げる手順** (両リポ同時 PR、R1 必須):
    - (1) dex の repo の 2 つの tag の間で、`web/templates/` と `server/templates.go` の差分を PR の本文に貼る。
    - (2) app の版ごとの表 (V1 (c)(d)) を新しい版の分だけ足し、表に出所の tag と commit を書く。
    - (3) annotations と platform の pin を同時に変える。
    - (4) V7 (a)(b)(d) を、新しい版で取り直す。
- **D9. 画面の文と振る舞い。**
  - 9 つの template はどれも日本語の固定の文を持ち、`<html lang="ja">` にする。
  - 既定の文案。確定は CEO の screenshot の承認で、段 T3b の merge の前:
    - password の画面: 見出し「Falco CTF にログイン」、欄「メールアドレス」「パスワード」、ボタン「ログイン」。
      - placeholder は `extra "loginHint"` (空なら出さない)。
      - 誤りの文「メールアドレスまたはパスワードが違います。」
      - 概要への link「イベントの概要へ」(`appTopURL`)。
      - `BackLink` があるときは「別の方法でログイン」。
    - error の画面: 「ログインを続けられませんでした。もう一度ログインしてください。」と link「もう一度ログイン」(`appLoginURL`)。`ErrMsg` は出さない。
    - login の画面 (connector の選択): 「ログインの方法を選んでください」と、各 connector の link。
    - approval・oob・device・device_success の画面: 今の設定では出ない (承認の画面は飛ばし、device と oob の grant を使わない)。ただし必須なので、元の form の形のまま日本語の短い文を置く。
  - script を持たない。元の `password.html` の「送信ボタンを無効にする」処理は無くなり、二重の送信は dex の state で受ける。
  - 見た目は app の design token と `pf-` と同じ系統の規則で揃える。class の名前の規則は T3b が決める。dex の画面は V17 の対象ではない。
- **D10. 記録 (E4): `/` の page の構造を変えた** (branch `feat/public-overview-landing`、`74aefc2`。段 T4)。
  - 構造:
    - 上部の `<header class="pf-bar">` に、左に `<h1>Falco CTF</h1>`、右に `<nav class="pf-nav">` の中の唯一の link「ログイン」(`/login`) を置く。
    - `<main class="pf-main">` に、冒頭の 1 文 (`pf-lead`)、日程の行 (`{{if .Schedule.Shown}}` のまま)、6 つの節、末尾の案内の文 (`pf-end`。link ではない) を置く。
      - 6 つの節の見出しは、何をするか・身に付くこと・対象となる方・当日の流れ・参加に必要なもの・Falco について。
      - どの節も `<section class="pf-sec">` + `h2` で、本文は `p`・`ul`・`ol`。
    - 文案は CEO が 2026-12-27 に承認した文案 A。
  - 決定として残すのは、次の「守るもの」だけ。構造・class の名前・test の内訳は記録で、T4 の merge の時点の形で確定する (違う形になれば T4 の PR の本文に書き、本 ADR は直さない)。
  - 守るもの (変えない):
    - link の集合は {`/login`} (ADR-0059 V2)。
    - ADR-0059 D2 の「出さないもの」の一覧。
    - CSP と資産の 3 つの stylesheet の順 (ADR-0059 追補 5 (2))。
  - 足したもの (記録。T4 の merge で確定):
    - `publicface.css` の `pf-` の class 7 つ (`pf-site`・`pf-bar`・`pf-nav`・`pf-main`・`pf-lead`・`pf-sec`・`pf-end`)。V17 の実装の表に、`border-top`・`border-bottom`・`flex-wrap`・`justify-content` と、keyword の `wrap`・`space-between` を足した。
    - page の test: 承認した文が全部 1 回ずつあること、見出しが h1 → h2 の順であること、link が 1 本で header の中にあること。
    - e2e: link が h1 と同じ行の右にあることを、全部の view で確かめる。
  - 段 T1 (S4a の revert) の後に rebase し、login の page の class の規則と、V17 の植えた case の login の page の部分を外す。V17 は、使われない規則を赤にするため。
  - `/` の page の禁止の literal の `/enter`・`/home` と markup の `<input`・`<button` (ADR-0060 V2′ のうち `/` の page の部分) は、段 T1 が revert の後に足し直す (入口は `/login` だけ)。
  - 契約表の Public path の行は変えない (path の集合は変わらない)。
  - merge は CEO の screenshot の承認の後。
- **D11. 契約 E5: edge の rate limit。** dex の host の password の POST を、login の経路の rule の対象に含める。式・閾値・host 名・記録は private に記録 (platform#410)。
- **D12. ADR-0060 との関係。この表が正。**

  扱いの語:
  - **取り下げ**: その項の文は効かない。実装済みなら段 T1・T2 で戻す。
  - **一部取り下げ**: 挙げた部分だけが効かない。残りは効く。
  - **維持**: そのまま効く。

  | ADR-0060 の項 | 扱い | 内容 (本 ADR の項) |
  |---|---|---|
  | D1 (`/home`) | 維持 | S1 で実装済み |
  | D2 (`/portal` → 302 `/home`) | 維持 | S3 で実装済み |
  | **D3 (公開の `/login` の画面)** | **取り下げ** | ログインの画面は dex の画面 (D1)。S4a は T1 で revert する |
  | **D4 (`/enter`)** | **取り下げ** | 役割の振り分けは `/login` (D2)。`/enter` は T2 で消す (D3) |
  | D5 (門の後ろの path の sign-in は今のまま) | 一部取り下げ | 本文は維持。「V13 の rd の項の path を `/enter` と読む」だけを取り下げる (rd = `/login` のまま。D2) |
  | D6 (Ingress の表) | 一部取り下げ | 公開の行の `/login` Exact、参加者の行の「− `/login` + `/enter`」、platform の rego と preflight の完全一致を取り下げる。参加者の行の「+ `/home`」と `/portal` を残すことは維持 |
  | **D7 (公開の Pod の残余に `/login`)** | **取り下げ** | 公開の Pod の残余は ADR-0059 D7 のまま |
  | D8 (API の契約) | 一部取り下げ | `/login` を `public` にすることと `/enter` を取り下げる。`/home` と `/portal` の 302 は維持。件数は D4 |
  | D9 (不変条件と契約表) | 一部取り下げ | I14 の件数は D4。Participant path の行は D14。Public path の行は変えない (取り下げ)。identity の拒否の観測の行は維持 (S3 で済み) |
  | D10 (ADR-0059 との関係の表) | 一部取り下げ | 取り下げた項に依る行は、D13 の表で読み替える |
  | **D11 (`v2026.12.27` を機械で止める 3 点)** | **取り下げ** | D15 に代える |
  | **D12 (移行の script の形の表)** | **取り下げ** | 表は変えない (理由は D15)。V14 (c) のやり直しは V7 (f) で維持 |
  | D13 (edge の rate limit) | 一部取り下げ | `/enter` を外す。dex の host を足す (D11。private) |
  | D14 (ADR-0059 追補 10 = 今有効な読みの索引) | 維持 | 段 S0b。索引に本 ADR を含める |
  | D15 (段) | 取り下げ | D16 に代える。済んだ段 (S0a・S1・S2・S3) の実績は維持 |
  | H1 | 一部取り下げ | 公開の `/login` の部分を取り下げる。`/home` の location の部分は V7 (f) |
  | H2・H5 | 維持 | H2 は新しい tag の形で読む |
  | H3・H4・H6・H7 | 取り下げ | `/enter`・公開の `/login`・O2 の理由に依る |
  | V1′〜V4′・V8′・V10′ | 取り下げ | — |
  | V2′ のうち `/` の page の部分 (禁止の literal `/enter`・`/home`、markup `<input`・`<button`) | 維持 | D10 (段 T1 が revert の後に足し直す) |
  | V5′ | 維持 | S3 で済み |
  | V6′ | 一部取り下げ | 件数は D4 と V2 |
  | V7′ | 一部取り下げ | `/home` の部分を維持。`/login` を公開に置く変異と `/enter` の変異を取り下げる |
  | V9′ | 一部取り下げ | V5 に代える |
  | V11′ | 維持 (形を変える) | V7 (f) |
  | V12′ | 一部取り下げ | (a)(d) を取り下げ、(a) は V6 (a) に代える。(b)(c)(e)(f) は維持 |
  | V13′ | 一部取り下げ | D11 (private) |
  | Status の Accepted の条件 (3) | 一部取り下げ | R1 の対象を、D6 の残り (`/home`) と D13 の残りに限って読む。(1) は満たした (#865)。(4) は CEO の 2026-12-27 の回答 (Q1・Q2 とも (a)) で満たす |
  | Q1 | 意味を失う | 中間の画面が無くなったため。回答 (a) は記録として残す |
  | Q2 | 維持 | 回答 (a) (D1) |

  - 表に無い ADR-0060 の項は維持する。
  - ADR-0060 の本文は書き換えない。Status の行に「一部を ADR-0061 が取り下げ (項ごとの扱いは ADR-0061 D12)」と足し、README の索引の行を直す (段 T0)。
- **D13. ADR-0059 の項の今の扱い** (ADR-0060 D10 の表の行のうち、D12 で取り下げた項に依る行の読み替え)

  | ADR-0059 の項 | 今の扱い |
  |---|---|
  | D2 (公開の page に出さないもの) | 元の文のまま。当てるのは `/` の page 1 枚だけ。link の集合は {`/login`} |
  | D4 (`/login`) | 本 ADR の D2 が代わる (Location の `/portal` を `/home` と読む) |
  | D6 (Ingress の表) | 参加者の行の path に `/home` Exact を足して読む。公開の行は元の文 ({`/` Exact, `/static/` Prefix}) |
  | D7 (公開の Pod) | 元の文。補いは無い |
  | D8・D10 の件数 | 本 ADR の D4 |
  | D9 (公開の mode の応答) | 元の文 (`/` と `/static/` だけ) |
  | D12 (段) | 済んだ段の実績と「中間の main を deploy しない」規則は効く。残りの段は本 ADR の D16 |
  | V4 | `/portal` を `/home` と読む (本 ADR の V2 (a)) |
  | V6 | 本体の `/login/` の項は元の文のまま |
  | V7 | 元の文に `/home` を足して読む |
  | V12 (a)(b) | 元の文と実装 (⊆ の判定) のまま |
  | V13 | 本 ADR の V5 (a) で読む |
  | V14 (c) | やり直す (本 ADR の V7 (f)) |
  | 追補 8 (2) の表 1 | 元の文のまま (移行の script は変えない) |
  | 追補 8 (4)・追補 9 (1) | 元の文のまま (rd = `/login`) |
  | 追補 9 (4) | D11 (private) |
  | 追補 9 (5) の (b′) | `/portal` を `/home` と読む (ADR-0060 D13 の読みを維持) |
- **D14. 不変条件と契約表への影響。**
  - Hard Invariants:
    - I14: 主張は変えない。括弧の件数を D4 に直す (S4c′)。
    - I5: 8 のまま (image を足さない)。
    - I7: dex-theme は環境の値を持たない。`extra` の値は platform が dex の設定に渡す。
    - I8: 文も前提も変えない。dex は app の chart の Ingress ではない。app の Ingress の集合と auth-url は変わらない。
    - I15: 文を変えない (参加者の allow-list から `/enter` が抜けるだけで、双方向の検査がそれを見る)。
    - I1〜I4・I6・I9〜I12・I16: 影響なし。
    - **新しい Hard Invariant は提案しない。** 理由: 規則は 1 つの部品に閉じていて、契約表の行と V1 (required の `make test`) で足りる。Signpost 4 で見直す。
  - 契約表 (`.claude/rules/falco-ctf-app-conventions.md`) の変更:
    - **新しい行「dex の画面の部品 (ADR-0061、クロスリポ契約・両リポ同時 PR)」**: E1 (D5)・E2 (D7)・E3 (D8) と、platform の義務。
      - 義務 1: release の namespace は `dex`。
      - 義務 2: `items` は annotation (i) から作る。
      - 義務 3: 再起動の鍵は annotation (ii)。
      - 義務 4: header は annotation (iv) に `dnsSuffix` を差し込んだもの。
      - 義務 5: `extra` の key の集合は annotation (v) と完全一致。
      - 義務 6: 版は annotation (iii) と完全一致。
      - 義務 7: 2 通りの読み (D6)。
      - 義務 8: `loginHint` は、実在の seat に一致しない、形だけを示す値にする (例: `user<番号>@<EXPECTED_EMAIL_DOMAIN>` という文字どおりの形)。ロスターの seat の正規形のどれとも一致しないことを V3 が確かめる。
      - 載せる段は S4c′ で、T3b と同時に起票する。
    - **「Charts」の行** (`:426`): 集合に `dex-theme` を足す。今の行は `collector` が欠けているので、事実の訂正として同じ PR で足す。
    - **「Participant path 集合」の行** (`:429`):
      - `/login` の Location を {`/home`, `/admin`} にする。
      - ADR-0060 の `/home` (Exact) を足す。
      - `/portal` は `/home` への 302 と書く。
      - `/enter` は書かない。
    - 「Public path 集合」の行 (`:430`) は変えない。
    - image tag・challenges path・webhook payload・cookie domain・flags・`ALLOWED_ORIGINS`・`FRAME_ANCESTORS` は変えない。dex の画面は app に POST しないので、origin-guard の集合も変わらない。
  - **platform が app の chart をどう参照するか**: 今の経路 (`{{ .Values.appChartBase }}/<name>`、app の clone の path、chart と image は同じ SHA) を使う。
    - 新しく増えるのは 2 つ。(1) dex の namespace の release が 1 つ増える。(2) 描画の時に `Chart.yaml` の annotations を読むようになる。
    - (2) は app と platform の間の新しい読み手の面なので、**契約の追加にあたる** (architect の合意 + CTO の承認。両リポ同時 PR)。
  - R1 必須の path に足すもの:
    - workspace の `CLAUDE.md` の R1 の一覧に `charts/dex-theme/**` と `internal/dextheme/**` (test・testdata を含む) を足す。統治文書なので CEO が merge する。
    - app の `.claude/rules/dev-flow.md` のゲート表 (`:48` の型の行) にも同じものを足す (S4c′。merge の権限は問い 1)。
    - workspace の review-5x の FLOOR_RULES に、同じ path の Tier の下限 (T3) を足す。workspace の PR (段 WS-1a) で、review の仕組みの変更 (Class-2) になる。**T3a の merge の前に入れる** (dex の画面の検査と部品の PR が、最初から T3 の下限で review されるようにするため)。
    - workspace の `CLAUDE.md` の R1 の一覧は、CEO の merge の別の線 (段 WS-1b) にする。それが入るまでの間は、本 ADR の段の表の R1 の欄で人が当てる。
- **D15. `v2026.12.27` を prod に出さないことの止め方** (ADR-0060 D11 に代わる)
  - 機械で止める点は、verify-auth の [V13] (V5 (a)) だけ。
    - `v2026.12.27` は、参加者の session の `/login` が `/portal` を返し、`/home` が無い。V5 (a) の「`/login` → `/home`」「`/home` = 200」が赤になる。
  - preflight と移行の script は、12.27 の形と新しい tag の形を区別しない。
    - 理由 (事実): 参加者の Ingress は、どちらも `/login` Exact を持ち `/static/` を持たないので、移行の script は「後」と読む (platform `scripts/migrate-scoreboard-ingress.sh:111`)。公開の Ingress はどちらも {`/`, `/static/`} (`:102` の判定)。
    - 区別する規則を足さない。12.27 が prod に出ても、login の後の行き先が `/portal` (ADR-0059 の形で、動く) になるだけで、security の後退は無いため。
  - 最初の門は、pin を変える PR の Class-2 の review。課金の前には止めない (ADR-0060 の採らなかった案 (i) と同じ理由)。
  - そのため、移行の script の形の表は変えない (ADR-0060 D12 と段 PC の取り下げ)。
    - 新しい tag の参加者の Ingress (`/login`・`/home`・`/portal` ほか) は、今の判定でも「後」と読まれる (`:111`)。
    - v2026.12.11 との間で、操作の後の path の文字列は重ならない (ADR-0060 H2)。
- **D16. 実装の段。** 各段の merge の時点で、表の V が緑であること (`make test` と `make e2e` を含む)。規模は見込みで、1 PR は 400 行・15 file 以内。

  | 段 | repo | 範囲 | 規模 | Class / Tier / R1 | 前提 | prod の pin |
  |---|---|---|---|---|---|---|
  | T0 | app | 本 ADR、ADR-0060 の Status の行、README の索引 (0059・0060・0061 の行) | ~600 / 3 (docs。400 行を超える理由 = D の項どうしの整合を 1 つの PR で review するため、を本文に 1 行) | Class-2 / T2 / 必須 | — | 前 |
  | T1 | app | S4a (`2417ef4`) を全部 revert した後、`/` の page の側の V2′ (禁止の literal `/enter`・`/home` の 2 つ、markup `<input`・`<button` の 2 つ、植えた case) を足し直す (app#870) | revert −411 +39 と足し直し / 10 | Class-2 / T3 / 必須 (R1 の確認 = revert の残りがこの集合だけであること) | T0 | 前 |
  | T2 | app | D2・D3・D4: `/enter` の route・spec・参加者の Ingress の path を消す。`/login` の Location を `/home` に。test (`home_enter_test.go`・`login_admin_test.go`・`authz_test.go`・`ingress_apphost_test.go`・`apispec_parity_test.go` の件数 35→34、spec 37→36)。e2e に `/login` の行き先 (参加者 `/home`、admin `/admin`) が無ければ足す | ~250 / 9 | Class-2 / T3 / 必須 | T0 (T1 と file が重ならないので並行してよい) | 前 |
  | T4 | app | D10: branch `feat/public-overview-landing` を T1 の上に rebase し、login の page の class と V17 の case を外す | ~330 / 10 | Class-2 / T3 / 必須 | T1・CEO の screenshot の承認 (`/`) | 前 |
  | T3a | app | V1 の検査の package `internal/dextheme` (test だけ、production の import の禁止は ingressparity と同じ規律)。規則 (a)〜(j)、植えた case の testdata、dex v2.44.0 の data の表と元の form の表 (出所の tag と commit を表の 1 行目に書く)。この段の検査は testdata の良い組と悪い組に当てる | ~380 / 8 | Class-2 / T3 / 必須 | T0・WS-1a | 前 |
  | T3b | app | `charts/dex-theme` (Chart.yaml と annotations、ConfigMap の template、`files/` に template 9 つ・CSS・画像・`robots.txt`)。V1 を実物の `files/` に当て、抽出が 9 つであることを assert する | ~400 / 15 (超えるなら書体と画像を T3c に分ける) | Class-2 / T3 / 必須 | T3a・P1 の branch を使った colima の V7 (a)(b)(c)(e)・CEO の screenshot の承認 (dex の画面) | 前 |
  | S4c′ | app | 契約表 (新しい行、Charts の行、Participant path の行)、I14 の件数、dev-flow.md のゲート表、auth-policy の spec の散文の参加者の path の列挙 (`docs/openapi-auth-policy.yaml:284`。description だけで、生成物が変わらないことを gen-diff-check で確かめる)、設計の文書の `/portal` (`docs/portal-ui-design.md`・`docs/detect-challenge-design.md`。docs-site の生成の元なら同じ PR で生成し直す)、CHANGELOG の新しい tag の節 | ~180 / 9 | Class-2 / T2 / 必須 (契約の行が security の値を含む) | T2・T3b | 前 |
  | S0b | app | ADR-0059 追補 10 (ADR-0060 D14)。索引に本 ADR を含める | ~300 / 2 | Class-2 / T2 / 必須 | T0 | 前 |
  | tag | — | release の tag (CEO)。`v2026.12.27` とは別の名前 | — | — | T1〜T4・S4c′ (S0b も含めるのが望ましい) | 前 |
  | P1 | platform | D6〜D8: dex の chart の版を完全一致に、image の tag と digest、release `dex-theme` と `needs`、`frontend`・`web.headers`・volume・`podAnnotations` を annotations から描く、2 通りの読み。selftest V3・V4 (植えた case つき) | ~300 / 5 | Class-2 / T3 / 必須 | tag (selftest は tag の checkout を `--app-dir` で読む)。H5・H6 の記録 | 前 |
  | P2 | platform | `scripts/verify-auth.sh` の [V13] の読み替え (V5 (a)) と dex の画面の検査 (V5 (b))、`scripts/test-verify-auth-v14.sh` の植えた case | ~300 / 2 | Class-2 / T3 / 必須 | P1 | 前 |
  | P3 | platform | `docs/prod-deploy.md` Step 6 (D11、private)、記録 (a) の項目、G2 の URL を `/home` に。`docs/verification-gates-2026-08.md`・`docs/P13-RUNBOOK.md`・`docs/operations.md`・`docs/participant-network-requirements.md` に、案内する入口 `/login`、入力画面のアドレス `dex.<dnsSuffix>`、ID はメールアドレス、rollback の時の 2 通りの読み (D6) を書く | ~200 / 5 | Class-2 / T2 / 必須 (edge の rule) | P2 | 前 |
  | V7 の記録 | platform | V7 (d)(f) | — | — | P1・P2・tag | 前 |
  | S5 | app | app の `CLAUDE.md` の `/portal` の記載 (merge は CEO) | ~10 / 1 | Class-1 / — / 不要 | T2 | 後でよい |
  | PE | platform | `CLAUDE.md:254` (merge は CEO) | ~10 / 1 | Class-1 / — / 不要 | P3 | 後でよい |
  | WS-1a | workspace | review-5x の FLOOR_RULES に `charts/dex-theme/**`・`internal/dextheme/**` = T3 (D14) | ~10 / 1 | Class-2 / — / 必須 | T0。T3a の merge の前 | 前 |
  | WS-1b | workspace | `CLAUDE.md` の R1 の一覧 (merge は CEO。D14) | ~5 / 1 | Class-1 / — / 不要 | T0 | 後でよい |

  - **prod の pin の前に要るもの**: T0〜T4・T3a・T3b・S4c′・S0b・tag・P1〜P3・WS-1a の merge、V7 の全部の記録、CEO の screenshot の承認 (`/` と dex の画面)、edge の記録 (a) (private)、各段の R1 の APPROVE、本 ADR の Accepted。
  - **pin の後でよいもの**: S5・PE・WS-1b、記録 (b) (参加者の入場の前)、本番の cluster での V5 (KUBE_CTX あり。参加者の入場の前)、ADR-0060 Signpost 1 (`/portal` を消す)。
  - merge の順:
    - app の側: T0 → (T1 と T2 は並行) → T4 (T1 の後) → WS-1a (workspace) → T3a → T3b → S4c′ → S0b → tag。
    - platform の側: tag → P1 → P2 → P3 → V7 (d)(f) → prod の pin。
    - platform の検査は、それが期待する app の形が main と tag に入ってから入れる (app → platform。ADR-0059 D12 と同じ順)。
  - 両リポ同時 PR: T3b と S4c′ を起票するときに P1 を draft で開き、相互にリンクする。P1 の branch は、T3b の merge の前の colima (V7 (a)(b)(c)(e)) に使う。
  - 同じ file を触る PR は 1 本ずつにする。T1 と T4 は `publicface.css`・`v17cases_test.go`・`v17check_test.go` を共有するので、直列にする。
  - 中間の app の main は deploy しない (ADR-0059 D12 と同じ)。
  - 逆順の場合:
    - P1 を tag より前に入れても、prod の pin (v2026.12.11) には `charts/dex-theme` が無いので、2 通りの読み (D6) により theme は描かれず、最小の header だけが足される。元の画面の振る舞いは変わらないので、害は無い。
    - 新しい tag を pin してから P1 を入れる場合、P1 までの間 dex は英語の元の画面のまま。verify-auth の P2 の前の版はそれを見ない。そのため P1〜P3 を pin の前提にした。

## Consequences

- 諦めたこと:
  - 入力画面のアドレス欄の host が app と違う (`dex.<dnsSuffix>`)。
  - ログイン ID がメールアドレスの形のまま。
  - Google の connector を足すと、password で入る人にも選択の画面が 1 枚増える (Signpost 3)。
  - 送信ボタンの二重の押下の防止 (元の inline の script) を失う。
  - dex の版を上げるたびに、template の見直しと版ごとの表の追加が要る (D8)。
  - dex の patch の更新 (CVE の修正を含む) も、app の annotation の更新、新しい app の tag、prod の pin の更新を通る。V4 が一致を求めるため。
    - 通常の経路: (1) app で annotation と版ごとの表を足す PR (R1)、(2) CEO が新しい tag を作る、(3) platform の pin と dex の版を同じ PR で上げる。
    - 緊急の経路: tag を待てない場合 (例: event の当日に、受容の無い Critical が出た場合) に限る。CTO の承認を得て、platform の値で theme を外す (D6 の 2 通りの読みの theme の無い側)。上げた dex の版は、元の英語の画面と最小の header で出す。theme を戻すのは通常の経路で行う。
  - `v2026.12.27` を止める機械の点は V5 (a) だけになった (D15)。
- 増えたもの:
  - app の chart 1 つ (ConfigMap だけ)。test だけの package 1 つ。tokens.css (と書体) の写し。
  - platform の release 1 つ。dex の設定の `frontend`・`web.headers`・volume・`podAnnotations`。
  - 契約表の行 1 つと、R1 必須の path 2 つ。
- 減ったもの:
  - 本体の route 1 (`/enter`)。
  - ADR-0060 の段 S4b・PA・PC。公開の Pod の残余の拡大 (ADR-0060 D7)。公開の page 1 枚。
- 守ること: D2 の Location の集合、E1〜E3 の契約、V1 の規則、D6 の 2 通りの読み。
- 良くなること: dex の画面に CSP・XFO・nosniff が付く (今は無い。C6)。資格情報を受ける画面が、script を持たず、送信先が固定の form 1 つになる。
- runbook への影響 (P3):
  - 案内する入口は `/login`。参加者の画面は `/home`、運営は `/admin`。
  - 入力画面のアドレスは `dex.<dnsSuffix>` で、ID はメールアドレス。
  - theme を変えたら dex の pod は自動で再起動する (D6)。
  - rollback で theme の無い pin に戻すと、dex は元の英語の画面に最小の header を足した形になる (D6)。
  - edge の rule (private)。
- rollback:
  - 新しい tag から v2026.12.11 へ戻すときは、移行の script の戻しを先に通す (操作は ADR-0059 追補 8 のとおりで変わらない)。
  - dex は D6 の 2 通りの読みで、元の英語の画面に最小の header を足した形になる。
  - v2026.12.11 での step 8 の V13 の扱いは、ADR-0059 からの未決のまま (追補 10 に載せる)。

## Signposts

1. 1 回の event で「アドレスが違う」「フィッシングでは」という問い合わせが 3 件以上ある。または CEO が、入力画面を app の host に置くことを求める。→ O2 を、I15 の変更と ADR-0013 の見直しを込みで再検討する。
2. dex の版を上げる必要が出る。たとえば dex の image の scan で、受容の無い High / Critical が出る。または ADR-0034 S3 が、`ContinueOnConnectorFailure` を既定で有効にした v2.45.0 以降を要る (ADR-0034 Advice A6)。→ D8 の手順で、版ごとの表を足して template を見直す (R1)。
3. dex に Google の connector を入れる (ADR-0034 S3)。→ `login.html` の選択の画面の文と順を追補で決める。password の人が 1 枚多く通ることの扱いもそこで決める。
4. V1 が緑なのに、実物の dex で template の描画が 500 になる事例が 1 回でも出る (data の表と実物のずれ)。または V7 で template の不具合が 2 回見つかる。→ 写しの struct で描いた画面を e2e で確かめる形 (採らなかった案 (h)) と、V1 の規則の Hard Invariant への昇格を検討する。
5. 1 回の event で、dex の password の失敗が同じ client から 1 分に 10 件を超える (dex の log で数える)。→ D11 の rule を強める (private)。
6. 1 回の event の準備の間に、dex の patch の更新が 2 回以上要る。または緊急の経路 (theme を外す) を 1 回でも使う。→ 版の集合の案 (O1 の中の (i)) を再検討する。

## Verification

app の項は `make test` (required の `test`) と `make e2e` で確かめる。どの検査も、違反を植えた入力で赤になる case を test として持ち、抽出の結果が空でないことを assert する。

- **V1. dex の画面の部品の静的な検査** (`internal/dextheme`、T3a で規則と植えた case、T3b から実物に当てる)。HTML の字句の読みは `golang.org/x/net/html` を使う (既に module の依存にある。`go.mod:11`)。
  - (a) file の集合:
    - `templates/` は D5 の 9 つと完全一致。`themes/light/` の拡張子は {`.css`, `.png`, `.woff2`}。`robots.txt` がある。それ以外の path は無い。
    - 描いた ConfigMap は 512 KiB 以下。
    - 植えた case: 必須の 1 つを欠く、`.svg` を足す、`templates/` に余分な file を置く。
  - (b) 関数と action:
    - template は、関数を {`url`, `extra`} だけ定義した `html/template` で parse できる。定義の無い関数 (sprig のものを含む) は parse の error になって赤。
    - parse の木を歩き、`call` と `define`・`block` が無いこと、`template` が呼ぶのは `header.html` と `footer.html` だけであることを確かめる。
    - 植えた case: `env` の呼び出し、`define` の上書き。
  - (c) data の項目:
    - 木の上の項目の参照は、template ごとに、annotation の dex の版の data の表 (C5) の部分集合であること。
    - `error.html` は `ErrMsg` を参照しない。`password.html` は `UsernamePrompt` を参照しない (日本語の固定の欄の名前を使う)。
    - 表から作った struct で、各 template を決まった case (`Invalid` の真偽、`Username` の空と非空、`BackLink`、`Connectors` が 0・1・2) で描き、描画の error が無いこと。
    - 植えた case: 表に無い項目、`ErrMsg`。
  - (d) form の形:
    - template ごとに、`<form>` の method と action の式、入力の欄の name と type、hidden の欄の value の式、ボタンの name と value の集合が、版ごとの元の form の表と一致すること。
    - password の場合: method は `post`、action は `{{ .PostURL }}`、欄は `login` と `password` (type は password)。
    - 植えた case: action を literal の URL にする、欄の name を変える、hidden の欄を足す、form を 2 つにする。
  - (e) 禁止:
    - template に置かないもの: `<script`、`on…=` の属性、`style=`、`<style`、`<iframe`、`<object`、`<embed`、`<base`、`<meta http-equiv`、`javascript:`。
    - template と CSS に置かないもの: 絶対の URL の literal (`http:`、`https:`、`//`)。
    - CSS に置かないもの: `@import`、同じ directory の外を指す `url(`。
    - 植えた case: 規則ごとに 1 つ。
  - (f) URL の式の閉じた集合:
    - `href` と `src` の値は、次のどれかだけ。
      - `{{ url .ReqPath "theme/<D5 の file>" }}`
      - `{{ extra "appTopURL" }}` / `{{ extra "appLoginURL" }}`
      - `login.html` の connector の `.URL`
      - `password.html` の `.BackLink`
    - `<link>` は stylesheet と icon だけ。
    - 植えた case: `extra "loginHint"` を href に使う、`url` で D5 の外の file を指す。
  - (g) 必須の要素:
    - 描いた各 page が `<!DOCTYPE html>` で始まる。dex は Content-Type を設定せず (C5)、`nosniff` の下では net/http の推定が `text/html` になる形が要るため。
    - header.html に `<html lang="ja"`、`<meta name="robots" content="noindex">`、`<meta name="referrer" content="no-referrer">`、theme の印 (値は annotation (vi)) がある。
    - 各 page が空でない日本語の見出しを持つ。
  - (h) 写しの一致: `themes/light/tokens.css` の bytes が `internal/scoreboard/assets/static/tokens.css` と一致する。書体を写すなら、`themes/light/` の書体の file と、chart の中の ConfigMap の外の LICENSE が、どちらも vendor の file と byte で一致する。また、LICENSE が ConfigMap の key に無い。植えた case: 1 byte の違い。
  - (i) annotations:
    - CSP は D7 の定数と完全一致する。
    - key → path の表は、`helm template charts/dex-theme` の ConfigMap の `data` ∪ `binaryData` の key と両方向に一致する。`data` と `binaryData` に同じ key は無い。拡張子と置き場の対応 (text は `data`、`.png`・`.woff2` は `binaryData`) が守られている。
    - sha256 は再計算した値と一致する。
    - `extra` の key の集合は、{`appTopURL`, `appLoginURL`, `loginHint`} と完全一致し、template が使う key の集合の上位集合である。
    - helm が無ければ fail する (V12 と同じ型)。
  - (j) 版の表: annotation の dex の版について、data の表と form の表の両方がある。表の 1 行目に出所 (`dexidp/dex <tag> <commit>`) がある。植えた case: 表の無い版。
- **V2. app の route** (`make test`):
  - (a) `/login`: 参加者 → `302 /home`、admin → `302 /admin`、header なし → `302 /home`、`isAdmin` が nil → `302 /home`。
    - `?rd=https://evil.example`・`?next=//evil.example`・`Host: evil.example`・`X-Forwarded-Host` を付けても Location は変わらず、集合は {`/home`, `/admin`} の部分集合。`no-store`、body は空。
    - 植えた case: Location が `/portal`、query から作る、301。
  - (b) 本体の mux・spec・参加者の Ingress に `/enter` が無い (I14・I15 の双方向の検査)。件数は D4。
- **V3. platform の dex の描画** (P1 の selftest。手元で `helmfile template` の出力に当てる):
  - theme がある場合:
    - `frontend.dir` が volumeMount の path と一致する。
    - `web.headers` の CSP は annotation (iv) に `dnsSuffix` を差し込んだ値と完全一致し、差し込み口が残っていない。XFO は `DENY`、nosniff がある。
    - `items` は annotation (i) と完全一致。`podAnnotations` の鍵は annotation (ii) と一致。
    - `extra` の key の集合は annotation (v) と完全一致。`loginHint` はロスターの seat の正規形のどれとも一致しない。`appTopURL` = `https://<appHost>/`、`appLoginURL` = `https://<appHost>/login`。
    - dex の release は `needs` で dex-theme を待つ。
  - theme が無い場合 (Chart.yaml が無いとき、または緊急の値で外したとき):
    - `frontend`・theme の volume・dex-theme の release が無い。
    - `web.headers` は、D6 の最小の組 3 つと完全一致する。
    - それ以外は、本 ADR の前の描画と、版の固定の差を除いて同じ。
  - 植えた case: CSP の 1 語の違い、`items` の 1 行の欠け、theme が無いのに E2 の CSP が残る、theme が無いのに最小の組の 1 つが欠ける。
- **V4. dex の版の一致** (P1 の selftest。APP_PIN または tag の checkout を `--app-dir` で読む):
  - helmfile の dex の `version:` が範囲の記号を持たない 1 つの版で、annotation (iii) と一致する。
  - `image.tag` が annotation と一致し、`image.digest` が `sha256:[0-9a-f]{64}`。
  - 植えた case: `~0.24.0`、tag の不一致、digest の空。
  - 緊急の値で theme を外した描画では、app の annotation との一致は見ない。範囲の記号が無いことと、digest の形だけを見る。
- **V5. verify-auth** (P2。selftest の植えた case、local の colima での実行、本番の cluster では参加者の入場の前):
  - (a) [V13] の読み替え:
    - 未認証の `/login` → sign-in (rd の path = `/login`)。`/home` と `/portal` → sign-in。
    - 参加者の session: `/login` → `302 <app>/home` (rd を付けても同じ)、`/home` → 200、`/portal` → `302 <app>/home`、`/admin` → 403。
    - admin の session (資格情報があるとき): `/login` → `/admin`。
    - ロスターにいない identity (local の静的ユーザ。条件は [V14-a] と同じ): `/login`・`/home`・`/portal` が 403。
    - 内部の経路の表に `GET /home/` → どの identity でも 404 を足す。
    - 植えた case: `/login` の Location が `/portal` (v2026.12.27 の形)、`/home` が 404。
  - (b) dex の画面 (theme がある pin のとき。判定は D6 と同じ):
    - 入力画面が 200 で、CSP・XFO・nosniff が V3 の値と一致し、theme の印と `lang="ja"` があり、欄の name が `login` と `password`。
    - 誤った資格情報で 401 になり、日本語の誤りの文の印がある。
    - theme が無い pin では「未適用」と表示し、緑にしない。
- **V6. e2e** (`make e2e`):
  - (a) `/login` を参加者の identity で開くと `location.pathname === '/home'`、admin では `/admin`。
  - (b) `/` の link は header の中の `/login` 1 本 (T4)。
  - (c) `/portal#journey` → `/home` で、hash が残る (ADR-0060 V12′ (c) のまま)。
  - (d) `/` の page の view の確認 (ADR-0059 S7-4 の型) は T4 の新しい構造で通る。
- **V7. colima の記録** (機械の検査ではない。Hard Invariant に昇格させない。記録は platform の PR の本文 (private))。
  - (a) dex が `items` の mount で起動し、ログに template の error が無い (H1)。参考として、directory の mount で起動しないことも 1 回記録する。
  - (b) Chrome で、`/` → 「ログイン」→ dex の日本語の画面 → 誤った password (401、日本語) → 正しい password → `/home` を通す。admin は `/admin` に着く。
    - seat の host を最初に開いた流れも、login の後に seat の host に着く (H2)。
    - dex の画面で console の error と CSP の違反が無い。
  - (c) login の後に戻るボタンを押すと、日本語の error の画面と「もう一度ログイン」が出て、それで login し直せる (H3)。
  - (d) P2 の verify-auth が完走する。
  - (e) screenshot: password の画面 (通常と誤り)・error の画面・`/` の page を、3 つの幅で撮る。CEO の承認に使う。
  - (f) ADR-0059 V14 (c) のやり直し:
    - 別の profile に新しい tag を新規に install し、admission の拒否が無い。ingress-nginx の設定に、auth_request つきの `location = /home` がある。
    - v2026.12.11 の install から、移行の script で上げと戻しを 1 回ずつ通す。各 sync の後に `preflight-identity.sh` が PASSED。
- **V8. 承認と記録** (記録による確認): CEO の screenshot の承認 (`/` と dex の画面) を Advice に足す。edge の記録 (a)・(b) は private。

## 未決 (CEO / CTO への問い)

1. **CTO**: app の `.claude/rules/dev-flow.md` のゲート表に R1 必須の path を足す変更を、S4c′ (CoS が merge) に含めるか。それとも統治文書の扱いで CEO の merge にするか。既定の案: S4c′ に含め、`.claude/` の下の merge の権限が CEO にあるなら、S4c′ から外して CEO に渡す。
2. **CTO (security-engineer の判定を受けて)**: V7 (b) で H2 が外れ (Chrome が redirect の行き先に `form-action` を当てない) と分かったとき、E2 の `form-action` を `'self'` だけに狭めるか。既定の案: seat の host から始めた流れも通ることを確かめたうえで、`'self'` に狭める追補を書く。

## Advice

- architect (2026-12-27、非拘束): ログイン画面の 3 つの案と、追加で調べた案 1 つの比較。推奨は (i)。yes, if の条件 1〜7 を出した。記録は private。本 ADR が条件をどこで受けたか:
  - 条件 1 (版の固定) → D8・V4。
  - 条件 2 (template の検査) → V1。
  - 条件 3 (`web.headers`) → D7・V3。
  - 条件 4 (H-a) → H2・V7 (b)。
  - 条件 5 (edge) → D11。
  - 条件 6 (R1 の一覧) → D14・WS-1a・WS-1b。
  - 条件 7 (screenshot) → D9・D16・V8。
- architect (2026-12-28、起草時の追加の調査): 2026-12-27 の提案の後に、一次情報から次の点を足した。
  - dex は `/static` と `/theme` に `web.headers` を付けない (C6)。そのため、拡張子の閉じた集合にし、SVG を禁じた。
  - 関数は sprig の全部が使える (C5)。そのため、関数の集合を {`url`, `extra`} に閉じた。12-27 の提案の「`issuer`・`logo`・`url`・`extra` だけ」という記述は誤りで、ここで訂正する。
  - data は無名の struct で、描画の時に error になる (C5)。そのため、写しの struct で描く検査を足した。
  - ConfigMap の directory の mount の危険 (H1)。そのため、`items` で mount する。
  - Content-Type の推定 (V1 (g))。
- CEO (2026-12-27): ADR-0060 の Q1・Q2 はどちらも (a)。
- CEO (2026-12-28): architect の提案の案 (i) を採る。入力画面のアドレスが `dex.<dnsSuffix>` になること、ログイン ID がメールアドレスの形のままであることを了承する (「推奨の方式で進めてください」)。
- review (2026-12-27、`/` の page の branch): MED「`/` の page の構造を変えたことを ADR に記録する」→ D10 で受けた。
- security-engineer (2026-12-28、差分の再査定、APPROVE with comments): 条件 3 つ (緊急の経路を閉じた形にする・image の digest の一致・`loginHint` の判定)。段 P1・T3b・S4c′ の merge の条件で、追補 1 (1)〜(3) で受けた。査定は private。
- CTO 代行 (2026-12-28): V6 (a) の admin の側のために e2e の harness の受ける範囲を広げない (追補 1 (4))。緊急の経路の期限の承認者は CTO 代行 (追補 1 (1))。
- architect (2026-12-28、T3b の annotation の符号化の合意、yes, if): 条件は追補 2 (11) の 1〜4。favicon の 404 の読み (追補 2 (5)) と V7 (a) の比べ方 (追補 2 (6)) を決めた。helmfile の関数の事実は v0.169.0 の source で確かめた (追補 2 (12)、URL は追補 2 の冒頭)。
- platform-engineer (2026-12-28、V7 の段階 1 と切り替えの順の実測、local の colima): 次の 3 つを記録した。記録は private。
  - password を送った後に承認の画面が出ること。
  - 在る側から無い側への切り替えで、dex-theme が dex より先に消えること。
  - H1・H3・H5・H6 と追補 2 (6) の結果。
- CoS (CTO 代行、2026-12-28): 次の 4 つを決めた。記録は private。
  - C1 の要望を「入力の後は別の画面を挟まずに `/home` に着く」と読み、承認の画面を出さない方向にした (追補 3 (2))。
  - 緊急の値の期限切れは、描画の時点で `fail` にする (追補 3 (6))。
  - dex の chart は 0.24.0 に固定する (追補 3 (9))。
  - review の指摘を P1 に反映した (`7b38421`)。
- architect (2026-12-28、追補 3、yes, if): 条件は追補 3 (13)、URL は追補 3 の冒頭。
  - 承認の画面の原因を、一次情報 (dex v2.44.0、oauth2-proxy v7.15.2) で確かめ、`approval_prompt = "auto"` (A1) を推した。
  - P1 の名前は契約に載せず、振る舞いだけを義務 7・10・11 に載せると判定した。
  - 緊急の値の期限に上限 (描画の日 + 14 日) を足した。
  - 無い側への切り替えでは dex-theme を消さない (K1)。
  - `PRE_REF` は main から辿れる commit だけを指す、と決めた。
- security-engineer (2026-12-28、追補 3 の設計の評価、APPROVE with comments): 「後退は無い」の評価に同意し、追補 1・2 との食い違いは無いとした。MED 2 つと LOW 4 つを出し、追補 3 (3)・(4)・(10)・(14) で受けた。
  - MED 2 つ: 承認を戻す手段は `skipApprovalScreen: false` だけであること、client が public でないこと。
  - LOW 4 つ: oauth2-proxy の args と env の検査、前提 (iv) と stand-up の記録、`helmfile build` の出力の filter、Signpost 13 の差分の対象。
  - 査定は private。
- security-engineer (2026-12-28、P1 の K1 (追補 3 (7))、APPROVE with comments): 前回の MED は閉じた。査定は private。
- security-engineer: P2 の実装の R1 の判定は、P2 の R1 の後に足す。査定は private。
- 一次情報 (2026-12-28 参照):
  - dex `v2.44.0`:
    - `cmd/dex/config.go` (`Web.Headers`・`Frontend`): https://raw.githubusercontent.com/dexidp/dex/v2.44.0/cmd/dex/config.go
    - `server/server.go` (`WebConfig`・`handlerWithHeaders`・`handlePrefix`・`AlwaysShowLoginScreen`): https://raw.githubusercontent.com/dexidp/dex/v2.44.0/server/server.go
    - `server/templates.go` (必須の template・FuncMap・data・401・`loadTemplates`・theme の既定・`robots.txt`): https://raw.githubusercontent.com/dexidp/dex/v2.44.0/server/templates.go
    - `web/templates/password.html`: https://raw.githubusercontent.com/dexidp/dex/v2.44.0/web/templates/password.html
  - dex の chart `0.24.0`:
    - `Chart.yaml` (`appVersion: "2.44.0"`): https://raw.githubusercontent.com/dexidp/helm-charts/dex-0.24.0/charts/dex/Chart.yaml
    - `values.yaml`: https://raw.githubusercontent.com/dexidp/helm-charts/dex-0.24.0/charts/dex/values.yaml
    - `templates/deployment.yaml`: https://raw.githubusercontent.com/dexidp/helm-charts/dex-0.24.0/charts/dex/templates/deployment.yaml
  - dex の文書「templates」(`frontend.dir`・`frontend.issuer`・`frontend.extra`): https://dexidp.io/docs/guides/templates/
  - 未確認の点:
    - `theme`・`logoURL` の設定の key の綴り。本 ADR は使わない (H4)。
    - approval・device の元の form の形。T3a が版の表に写すときに確かめる。
    - helmfile の `isFile`・`readFile`・`fromYaml`: 関数の存在と、相対の path を basePath に join することは v0.169.0 の source で確かめた (追補 2 (12))。使う helmfile の版、values の template の中の basePath、実物の描画は P1 が確かめる (H5)。
    - `~0.24.0` の今の解決の版 (H6)。

## 追補 1 (2026-12-28。architect の文案、承認 = CTO (記録は private)): 緊急の経路 (theme を外す値) の閉じた条件・手続き・機械の判定、dex の image の digest の一致、`loginHint` を契約の定数で閉じる、V6 (a) の admin の側、段 T0〜T2 の実績、WS-1a の `pending:` と WS-1b の期限、terminal の iframe の中の dex の画面、V1 (a) の先頭の bytes

本文は書き換えない。以下は D5 (iii)・D6・D8・D14 (義務 6〜8)・D16・Consequences・V1 (a)(i)・V2・V3・V4・V5・V6・V7 を補う。食い違えば以下が優先する。本文の文の読みを変える点は、項ごとに「読み替え」と書く。
- app の行番号の版: origin/main `09dd3a437154343d70e597e6c231912bd40a9c61` (段 T2 = #872 の merge)。
- platform の行番号の版: origin/main `efad5cd` (本文と同じ)。
- (1)〜(3) は、security-engineer の差分の再査定 (2026-12-28、APPROVE with comments) の条件 3 つ。段 P1・T3b・S4c′ の merge の条件になる。査定は private に記録した。本追補は条件を規則の形でだけ写す。
- 本追補は、rate limit の値・origin の情報・本番の値 (domain・seat の集合・digest の実の値) を写さない。
- 契約表の新しい行 (本文 D14) は S4c′ が書く。義務 6・7・8 は本追補の形で書く。
  - 義務 6 = (2) (版と digest の一致)。
  - 義務 7 = (1) (2 通りの読み、緊急の値の閉じた条件と期限の日付の field)。
  - 義務 8 = (3) (`loginHint` の定数)。

**(1) 決定: 緊急の経路 (theme を外す値) を閉じた形にする**
- 対象: 本文 D6 の「platform の緊急の値で theme を外したとき」、Consequences の「緊急の経路」、V3 と V4 の theme の無い側。
- 発動の条件。次の 3 つを全部満たすときだけ発動する。
  - (i) platform が deploy する dex の image に、受容の無い Critical がある。判定は release の scan と同じ規則で行う。
  - (ii) その修正を含む dex の版 (chart と image) が、app の annotation (iii) の版と違う。annotation の版のままでは直せない。
  - (iii) 通常の経路 (app の annotation の PR → CEO の新しい tag → platform の pin) の完了の見込みの日が、「修正が要る最初の日」より後になる。
    - 「修正が要る最初の日」は、切り替えの後に dex が最初に参加者の login を受ける日とする。次の event の参加者の入場の日で、event の進行中なら切り替えの当日。
  - 1 つでも欠ければ、通常の経路だけを使う。High・機能の不具合・見た目の不具合では発動しない (機能の不具合は pin の rollback で受ける)。
- 手続き:
  - (a) 値を切り替える platform の PR は Class-2 で、R1 は必須。急ぐ場合も省かない。
    - PR の本文には次を書く。(i)〜(iii) の根拠 (scan の結果の識別子・修正を含む版・通常の経路の見込みの日)、(2) の registry の照会の出力、期限、追跡の issue。
  - (b) CTO の決定は、決定ブロックとして、対象の PR の head の SHA つきで private に記録する。
  - (c) 期限は、次の 2 つのうち早い方とする。期限は CTO 代行 (CoS) が決定ブロックの中で承認する。
    - 通常の経路の完了の見込みの日。この日付は PR の本文と決定ブロックに書く ((a) の「通常の経路の見込みの日」と同じ値)。
    - 切り替えから 14 日。
    - 時間の基準: (iii) の「修正が要る最初の日」と (c) の見込みの日は、別の時点で、どちらも UTC の日付 (`YYYY-MM-DD`) で書く。
      - (iii) は「切り替えが要るか」を決め、(c) は「いつ戻すか」を決める。
      - 期限は見込みの日か 14 日のどちらかで必ず来る。そのため、event の合間に切り替えても、期限が構造的に守れない形にはならない。
    - 例: 12 月 1 日に Critical が見つかり、次の event の入場が 12 月 5 日、通常の経路の見込みの日が 12 月 9 日だとする。
      - 9 日は 5 日より後なので、(iii) を満たす。
      - 期限は 12 月 9 日になる (14 日後の 12 月 15 日より早い)。
      - 12 月 5 日の event は、theme を外した描画で迎える。
  - (d) 延長は、緊急の値の期限の日付を変える platform の PR で行う。PR は Class-2 で R1 は必須、新しい決定ブロックが要る。(i)〜(iii) を改めて確かめ、延長は 1 回につき 14 日まで。期限を過ぎて theme が戻っていなければ、次の stand-up の前に CEO に報告する。
  - (e) 切り替えた時点で、platform に追跡の issue を開く。issue には、期限・戻す段 (通常の経路の 3 段)・決定ブロックの所在を書く。
    - issue を閉じる条件: theme を戻した描画で、V3 (theme がある側) と V4 (本追補 (2) を含む) が緑になったとき。
  - (f) 期間中の verify-auth の run が出す「未適用」(本文 V5 (b)) は、run ごとに、その stand-up の event の記録 (platform。private) に残す。
- 機械の判定 (V3・V4 の読み替え):
  - V4 で annotation との一致を省くかどうかは、緊急の値ではなく、**描画の結果**で決める。
    - 手順は次のとおり。
      1. 先に V3 で、theme の描画の有無を判定する。
      2. dex-theme の release・`frontend`・theme の volume が 3 つとも無ければ、「無い側」とする。
      3. 3 つとも在れば、「在る側」とする。
      4. 一部だけ在るときは赤にする。
    - 「無い側」と判定した描画に限って、annotation との一致を省く。その場合も、範囲の記号が無いことと、digest の形を見る。
  - 読み替え: 本文 V4 の「緊急の値で theme を外した描画では、…」を、「V3 が theme の無い側と判定した描画では、…」と読む。
  - 緊急の値は、期限の日付の field を必ず持つ。形は UTC の `YYYY-MM-DD` で、field の名前は P1 が決める。
  - P1 の selftest (V3・V4) は、次の 3 つを赤にする。
    - 緊急の値が on なのに field が無い。
    - 日付の形が違う (`YYYY-MM-DD` の外、または実在しない日)。
    - 描画の日 (UTC) が期限の日付より後 (期限の当日は有効で、翌日から赤)。
  - selftest は描画の日を引数で受け、植えた case は固定の日で走らせる。
  - 植えた case (どれも V3・V4 の selftest に置く):
    - 緊急の値が on なのに theme が描かれ、dex の版が annotation と違う → 赤 (値の有無で一致の検査を飛ばしていないこと)。
    - 緊急の値が無く、app の clone に `charts/dex-theme/Chart.yaml` が在る → theme が描かれる (既定では外さない)。
    - theme の描画の一部だけが在る → 赤。
    - 緊急の値が on で、期限の日付の field が無い → 赤。
    - 期限の日付が `2026-13-01` (実在しない日)、または `2026/12/01` (形の外) → 赤。
    - 期限の日付が描画の日より前 (期限切れ) → 赤。期限の日付が描画の日と同じ日 → 緑。
- 理由: 値を見て検査を飛ばす形にすると、theme を描いたまま版の一致だけを外す描画が緑になる。描画の結果で判定すれば、飛ばしてよいのは「theme が描かれていない」と確かめた描画だけになる。

**(2) 決定: dex の image の digest を annotation と完全一致させる**
- 事実: dex の chart 0.24.0 の `templates/deployment.yaml` は、`image.digest` が空でなければ `repository@digest` で pull し、tag を使わない (本文 C7。URL は本文の Advice)。
  - そのため、tag だけを比べると、digest が別の image を指していても緑になる。
- 決定:
  - annotation (iii) に、theme を検証した image の digest (`sha256:` + 16 進 64 桁) を含める。符号化は本文 D5 の規則どおり T3b が決める。
  - app の側の検査 (V1 (i) に足す): annotation (iii) に tag と digest の両方が在り、digest が `sha256:[0-9a-f]{64}` の形である。
    - 植えた case: digest が無い、16 進が 63 桁、大文字の 16 進 → どれも赤。
  - theme のある描画では、V4 は次の 2 つを見る。
    - `image.digest` が annotation の digest と完全一致する。
    - tag の一致も残す。tag は人が読む印で、pull の正は digest。
  - 植えた case: digest の 1 文字違い → 赤。tag は一致し digest だけが違う → 赤。
  - theme の無い描画では、annotation とは比べない。
    - 対象は、緊急の値を使う PR に限らない。theme の無い描画を生む platform の PR の全部 (rollback で theme の無い pin に戻す PR を含む) に、次の照会と R1 の確認を当てる。
    - 代わりに、PR の本文に、registry に tag → digest を照会した command と出力を貼る。R1 は、その出力と values の `image.digest` が一致することを確かめる。
  - V7 (a) の記録に、稼働中の dex の pod の imageID の digest が values の `image.digest` と一致することを足す。
- 本文 D8 との関係: 「platform の値を annotation から作らない」は変えない。
  - platform は digest を自分の values に持ち、V4 はそれを annotation と比べるだけ。
  - annotation から values を作ると、検査が自分自身と比べることになり、何も確かめない。

**(3) 決定: `loginHint` は契約表が定める定数で閉じる**
- 読み替え: 本文 D14 の義務 8 と V3 の「ロスターの seat の正規形のどれとも一致しない」を、次の閉じた形と読む。緑にしてよい値は、次の 3 つを全部満たす 1 つの形だけ。
  - `@` をちょうど 1 つ持つ。
  - `@` より前 (local-part) が、契約表の「dex の画面の部品」の行が定める定数 `user<番号>` と、byte で完全一致する。
    - 定数は 8 文字: ASCII の `u`・`s`・`e`・`r`・`<`、漢字の `番`・`号`、ASCII の `>`。
  - `@` より後ろが、platform の `EXPECTED_EMAIL_DOMAIN` の値 (環境の値) と、byte で完全一致する。
  - それ以外は全部赤。前後の空白、大文字と小文字の違い、Unicode の正規化の違いを許さない (正規化してから比べることはしない)。
- 理由: 前の版の「seat の文法に一致しなければ緑」では、緑の集合が開いている (seat の形でない任意の文字列が通る)。画面に出る値なので、緑の集合を 1 つに閉じる。
- 定数が seat になれないことは、app の test で 1 回確かめる (T3a)。
  - `internal/dextheme` の test が定数の literal を持ち、`identity.ValidSeat` (`internal/identity/seat.go:52` の `SeatPattern`) に一致しないことを確かめる。
  - `<`・`>` と ASCII の外の文字を含むので一致しないことは、architect が pattern と照らして確かめた。
  - 文法の外の名前は seat になれない (`seat.go:12-17`)。そのため、どの event の seat とも一致しない。
- 定数の正は契約表の行 (S4c′)。
  - T3a の test と platform の selftest は、同じ literal を持つ。
  - literal を変える PR は両リポ同時にする。行と 2 つの literal が同じことは R1 が照らす。
- platform の判定 (V3) は上の 3 つを確かめる。
  - selftest はロスターも seat の文法も読まない。定数との完全一致なので要らない。
  - 前の版の「`seat-cases.tsv` の 1 行目を読む」は取り下げる。
- 植えた case:
  - `user<番号>@<EXPECTED_EMAIL_DOMAIN の値>` → 緑。
  - `user01@…` → 赤。
  - `User<番号>@…` → 赤。
  - `first.last@…` → 赤。
  - `@…` (local-part が空) → 赤。
  - `user<番号>@<EXPECTED_EMAIL_DOMAIN の値>` の末尾に空白を 1 つ足した値 → 赤。
  - `user１２@…` (全角の数字) → 赤。
  - `@` の無い値、`@` が 2 つの値 → 赤。
  - `@` より後ろが `EXPECTED_EMAIL_DOMAIN` の値と違う → 赤。

**(4) 決定: V6 (a) の admin の側は e2e で受けない**
- 事実: e2e の harness の child は、admin の allowlist を env に持てない。`internal/e2e/harness/child.go:45-49` の `childEnvForbidden` が `ADMIN_EMAILS` を含み、`CheckChildEnv` (`:117-125`) がそれを拒む (ADR-0031 D1 (b))。そのため、e2e では admin の identity を作れない。
- 決定 (CTO 代行、2026-12-28): harness の受ける範囲を広げない。
- 読み替え:
  - 本文 V6 (a) から「admin では `/admin`」を外す。V6 (a) は参加者の側 (`location.pathname === '/home'`) だけ。
  - 本文 D16 の T2 の行の「e2e に `/login` の行き先 (参加者 `/home`、admin `/admin`)」を、「e2e に `/login` の行き先 (参加者 `/home`)」と読む。
- admin の `/login` → `/admin` を受ける検査は、次の 3 つ。
  - `make test` の V2 (a): `TestADR0061_V2_Login` (`internal/scoreboard/login_admin_test.go:73`) と、植えた実装を赤にする判別の検査 `TestADR0061_V2_PlantedLoginsAreCaught` (`:85`)。
  - platform の V5 (a) (admin の session。資格情報があるとき)。
  - colima の V7 (b) (admin は `/admin` に着く)。

**(5) 段の実績 (T0・T1・T2) と小さな訂正**
- main に入った段:
  - T0 = #871 (`f5d22a7`)。
  - T1 = #870 (`0665d3c`)。S4a を全部 revert した後、`/` の page の側の V2′ を足し直した (本文 D16 の T1 の行のとおり)。
  - T2 = #872 (`09dd3a4`)。
- T2 の実績:
  - Ingress の側で「`/enter` が無い」ことは、I15 の双方向の検査では見えない。route に届かない Exact の path は advisory として扱われるため (T2 の PR の記録による)。
  - そのため、明示の検査 `fixedExactViolations` (`internal/scoreboard/ingress_apphost_test.go:173`) と `TestADR0061_V2_LoginAndHomeAreParticipantExactAndEnterIsGone` (`:202`) を足した。
  - route と spec の側は、`TestADR0061_V2_EnterIsGone` (`internal/scoreboard/home_enter_test.go:64`) と `TestADR0061_V2_PlantedEntersAreCaught` (`:82`)。
  - 件数は、本体 34 (`internal/scoreboard/apispec_parity_test.go:243`)、公開 2 (`:533`)、spec 36。本文 D4 と一致する。
  - 読み替え: 本文 V2 (b) の「(I14・I15 の双方向の検査)」を、「(route と spec は I14 の双方向の検査、Ingress は `fixedExactViolations` の明示の検査)」と読む。
- T2 の merge から P2 の merge までの間、platform の verify-auth の [V13] は、この app の main と後の tag に対して赤になる。
  - 理由: 参加者の session の `/login` は `/home` を返すが、今の [V13] は `/portal` を期待している (platform `scripts/verify-auth.sh:837`)。
  - これは期待どおり。P2 を prod の pin の前提にしているので (本文 D16)、pin の前に緑に戻る。
  - その間に local で stand-up を通す必要があれば、P2 の branch の verify-auth を使う。

**(6) WS-1a の `pending:` と WS-1b の期限**
- WS-1a: FLOOR_RULES に足す 2 つの path (`charts/dex-theme/**`・`internal/dextheme/**`) は、まだ app の main に無い。そのため `pending:` つきで入れる (まだ無い path の規則であることの印)。
- 段 WS-1a′ を 2 つに分けて足す (workspace)。どちらも規模 ~3 / 1、Class-2 / — / 必須で、prod の pin の前。
  - WS-1a′-1: `internal/dextheme/**` の `pending:` を外す。前提は T3a で、T3a の merge の直後に入れる。
  - WS-1a′-2: `charts/dex-theme/**` の `pending:` を外す。前提は T3b で、T3b の merge の直後に入れる。
- 読み替え: 本文 D16 の「prod の pin の前に要るもの」に WS-1a′-1 と WS-1a′-2 を足して読む。merge の順は「… → WS-1a → T3a → WS-1a′-1 → T3b → WS-1a′-2 → S4c′ → …」と読む。
- WS-1b の期限: prod の pin の後で、最初に `charts/dex-theme/**` か `internal/dextheme/**` を変える PR を起票する前まで。それまでは、本文の段の表の R1 の欄で人が当てる。

**(7) theme の無い読みと E2 による、terminal の iframe の中の dex の画面**
- 事実:
  - portal の Terminal の pane は、seat の host を iframe で開く。
  - seat の host の Ingress は auth-signin を持つ (`charts/ctf-user/templates/ingress.yaml:33`)。そのため、session が切れていると、iframe の中の遷移が sign-in を経て dex の画面に向かう。
  - dex の応答の `frame-ancestors 'none'` と XFO `DENY` (E2、theme の無い側の最小の組の両方) により、browser は iframe の中に dex の画面を描かず、拒否の表示を出す。
  - portal の CSP の `frame-src` は、`https://*.<PORTAL_TTYD_SUFFIX>` だけを許す (`internal/scoreboard/view/csp.go:180-182`。suffix が未設定なら `'none'`)。
    - dex の host (`dex.<dnsSuffix>`) と sign-in の host がこの形に含まれるかは、deploy の値の関係で決まり、app の code からは言えない。
    - 含まれない環境では、portal の CSP も遷移を拒む。含まれる環境では、dex 側の header だけが拒む。どちらかは、V7 (b) の 1 手 (console の拒否の理由) で確かめる。
    - どちらの場合も、本 ADR の後は dex 側の header で拒否される。
- 評価: security では改善。資格情報の入力欄が、他の page の iframe の中に出なくなる。
- 諦めたこと (本文 Consequences の「諦めたこと」に足して読む): session が切れた後、Terminal の pane の中からは login し直せない。portal を top-level で開き直す。
- 読み替え:
  - 本文 D6 の「元の template (…) の振る舞いは変わらない」と、本文 D16 の「元の画面の振る舞いは変わらないので、害は無い」は、「top-level で開いた画面の中の振る舞いは変わらない」と読む。
  - ただし、dex の画面を iframe に入れる流れ (session が切れた後の Terminal の pane) は拒否の表示になる。
  - 本文 Consequences の「良くなること」に、この点を足して読む。
- runbook (P3) に書く: Terminal の pane が拒否の表示になったら、portal (`/home`) を開き直す。top-level で login を通った後は、Terminal の pane が使える。
- V7 (b) に 1 手を足す: session の cookie を消した状態で Terminal の pane を開き、次の 3 点を記録する。
  - iframe が拒否の表示になる。
  - console に出た拒否の理由 (どの header か)。
  - `/home` を開き直して login を通った後に、Terminal の pane が使える。

**(8) 決定: V1 (a) に、`themes/light/` の file の先頭の bytes の検査を足す**
- 理由:
  - dex は `/theme` の応答に `web.headers` を付けない (本文 C6)。nosniff の無い応答は、拡張子と中身が食い違うと、browser の推定に委ねられる。
  - 拡張子の閉じた集合 (本文 D5) は名前しか見ない。先頭の bytes で中身の種類を確かめれば、名前と中身の食い違いを止められる。
- 規則:
  - `.png` は PNG の signature (`89 50 4E 47 0D 0A 1A 0A`) で始まる。
  - `.woff2` は `wOF2` で始まる。
  - `.css` は妥当な UTF-8 で、空白を除いた先頭が `<` でない。
- 植えた case:
  - HTML の bytes を `.png` の名前で置く → 赤。
  - PNG の bytes を `.woff2` の名前で置く → 赤。
  - `<` で始まる `.css` → 赤。
- 置き場: T3a の規則 (a) に足す。T3b から実物に当てる。

## 追補 2 (2026-12-28。architect の合意 (yes, if。条件は (11))、承認 = CTO (記録は private)): Chart.yaml の annotation の名前と値の符号化 (D5 の T3b の決定)、content の sha256 の入力、theme の印と契約の版、chart は values を受けない、favicon の 404 の読み、image の index の digest と V7 (a) の比べ方、tokens.css の写しの更新の規則、ingressparity と `.dockerignore`、T3a・T3b の規模の実績、D9 の文の違い、platform の P1 の読み方の手順

本文と追補 1 は書き換えない。以下は本文の D5 (i)〜(vi)・D6・D9・D14 (義務)・D16・V1 (g)(i)・V3・V7 (a)(b)・H5 と、追補 1 (2) を補う。食い違えば以下が優先する。本文や追補 1 の文の読みを変える点は、項ごとに「読み替え」と書く。
- app の行番号の版:
  - T3b の file は branch `feat/adr-0061-t3b-dex-theme-chart` の `59418f8d9288fe9bd9902d185beb2df4e5a2d88e`。merge base は origin/main `1e4a0aa8088df3744ab98729a93e2d16dbe95245` で、T3b の merge で main に入る。
  - それ以外の app の file は origin/main `1e4a0aa8088df3744ab98729a93e2d16dbe95245`。
- platform の行番号の版: origin/main `b8ffa839bf21bd61a753971cd853247a370f17f1`。
- 一次情報 (2026-12-28 参照):
  - helmfile v0.169.0 の `pkg/tmpl/context_funcs.go`: https://raw.githubusercontent.com/helmfile/helmfile/v0.169.0/pkg/tmpl/context_funcs.go
  - 同じ file の main: https://raw.githubusercontent.com/helmfile/helmfile/main/pkg/tmpl/context_funcs.go
  - helmfile の文書「Template Functions」: https://helmfile.readthedocs.io/en/latest/templating_funcs/
  - dex の chart 0.24.0 の `templates/deployment.yaml` (URL は本文の Advice)。
- 本追補は本番の値 (domain・seat の集合・資格情報) を写さない。image の digest は公開の image の値なので、そのまま書く。
- 契約表の新しい行 (本文 D14) は S4c′ が書き、(13) の内容を載せる。

**(1) 決定: annotation は 1 つにし、値は JSON の object 1 つにする**
- 名前は `falco-ctf.dev/dex-theme` (`charts/dex-theme/Chart.yaml:30`)。Chart.yaml の annotation はこれ 1 つだけにする。別の annotation があれば、接頭辞が同じかどうかに関係なく赤。
- 値は JSON の object 1 つ。member と本文 D5 の対応は次の表で、member は全部必須。

  | D5 | member | 型と形 | 読み手 |
  |---|---|---|---|
  | (vi) | `contract` | JSON の整数で 1 以上。符号・小数・指数・先頭の 0 を付けない | header.html の印 (3)、platform の手順 (12) の 6 |
  | (i) | `items` | object。key は ConfigMap の key、値は `frontend.dir` から見た path。どちらも文字列 | platform の volume の `items` |
  | (ii) | `sha256` | 小文字の 16 進 64 桁 ((2) の入力) | 再起動の鍵 |
  | (iii) | `dex` | object {`chart`, `imageTag`, `imageDigest`}。`imageDigest` は `sha256:` + 小文字の 16 進 64 桁で、OCI の image index の digest ((6)) | V4 |
  | (iv) | `csp` | 文字列。差し込み口 `<dnsSuffix>` をちょうど 1 つ持つ | platform の `web.headers` |
  | (v) | `extraKeys` | 文字列の配列。byte の順で厳密に昇順 (重複なし) | platform の `frontend.extra` |

- 読み替え: 本文 V1 (i) の「annotations」は、この 1 つの annotation の member と読む。
- 理由:
  - (a) helm の Chart.yaml の annotation の値は文字列だけなので、表や集合は文字列の中に符号化するしかない。
  - (b) helmfile v0.169.0 の `fromYaml` は `map[string]any` に unmarshal する。そのため、最上位が配列の値は読めない。main の `fromYaml` は `any` に unmarshal する。最上位を object にすれば、どちらの版でも読める。
  - (c) JSON は文字列を全部引用符で囲む。そのため、YAML の暗黙の型 (例: 引用符の無い `1.10` は数になる) が member の値に効かない。
  - (d) 読む面が 1 か所になり、厳密な parse を 1 つ書けば済む。
- app の parser の規則 (`internal/dextheme/chart_test.go:77-140`)。どれも違反なら赤:
  - 未知の member、member の欠け、`null`、同じ object の中で同じ名前の member が 2 つ (どの深さでも。`:145` の `noDuplicateMembers`)、object の後ろの余分 (`:96-98`)。
  - `contract` が素の整数でない。`extraKeys` が厳密な昇順でない。
  - 加えて、member の名前は大文字と小文字まで完全一致にする (T3b の PR で反映済み。(11) の条件 1)。Go の `encoding/json` は大文字と小文字を区別せずに名前を対応させるので、`"Contract"` が app では通り、platform の `index` では見つからない、というずれが起きうるため。
- ConfigMap の key の作り方 (path の `/` を `__` にする。`templates/configmap.yaml:18-19`) は、app の chart の描画の規則にとどまり、platform との契約ではない。
  - platform は `items` の表をそのまま使い、key から path を作り直さない。
  - 2 つの path が同じ key になる場合は、片方の file が表に載らないので `i-paths` (`check_test.go` の `checkAnnotations`) が赤にする。
- ConfigMap の名前は template の定数 `dex-theme` で、release の名前に依らない。

**(2) 決定: content の sha256 の入力**
- 規則 (`internal/dextheme/check_test.go:298` の `contentSHA256`):
  - 入力の集合は、`charts/dex-theme/files/` の下の通常の file の全部。これは `items` の path の全部、ConfigMap の key の全部と同じ集合で、`i-paths` と `checkRendered` (`real_test.go:116`) が両方向に縛る。
  - 各 file を `<path>` `0x00` `<長さ>` `0x00` `<bytes>` の列にする。
    - path は `files/` から見た相対の path (= `frontend.dir` から見た path) で、区切りは `/`。
    - 長さは bytes の数を 10 進で書いたもの。符号と先頭の 0 は付けない。
  - path の byte の順に連結し、その SHA-256 を小文字の 16 進 64 桁で書く。
- 理由: path は NUL を含まず、長さが bytes の境を決める。そのため、異なる中身が同じ入力の列になることは無い。
- 含まないもの: annotation のほかの member。
  - `csp`・`extraKeys`・版が変わると dex の設定 (Secret) が変わり、dex の chart の `checksum/config` が pod を回す ((12) の 9)。
  - `contract` が変わるときは header.html も変わるので、sha256 も変わる。
- platform は sha256 を計算し直さない。一致は app の V1 (i) が縛る。合意。

**(3) 決定: theme の印と契約の版**
- 印: header.html の `<meta name="falco-ctf-dex-theme" content="<contract>">` (`files/templates/header.html:8`。今は `content="1"`)。7 つの page の全部が header.html を呼ぶので、どの page にも出る。V1 (g) は、parse した印の値が `contract` と一致することを確かめる (`tmpl_test.go:560-561`)。
- byte の形の固定 ((11) の条件 3): P2 の verify-auth は shell で HTML を parse しないので、印は上の byte の並びそのもの (属性の順は `name`・`content`、引用符は `"`) にする。V1 (g) に、header.html がこの byte の並びをちょうど 1 回だけ含むことの検査を足す。
- `contract` を上げるのは、platform を同時に変えないと読みを誤る変更だけにする (両リポ同時 PR)。対象は次のとおり。
  - annotation の member の意味・符号化・集合の変更。
  - `extraKeys` の集合の変更。
  - platform が dex に新しく与える設定 (mount の形、dex の設定の key) の変更。
  - verify-auth が見る印や欄の名前の変更。
- `contract` を上げないもの: 文・見た目・CSS・tokens.css の写しの更新 (sha256 だけが変わる。platform の変更は要らない)、`csp` の値の変更 (契約 E2 の変更として本文の同意権に従うが、platform は値を写すだけなので読みは変わらない)、dex の版の更新 (本文 D8 の手順と V4 が受ける)。
- P2 の印の検査: 印の値が、platform が対応する `contract` の集合 (今は {1}。(12) の 6) に入ることを見る。

**(4) 決定: chart は値を 1 つも受けない。platform の義務を 1 つ足す**
- 事実: `templates/configmap.yaml:12-14` は、`.Values` が空でなければ描画を `fail` する。`real_test.go:229` は `--set loginHint=x` で描画が fail することを確かめる。
- 合意。契約表の行に義務 9 を足す: 「release `dex-theme` に `values:`・`set:`・`setString:` を書かない。書くと描画が fail し、atomic で前の版に戻る」。
  - chart 自身が fail するので、V3 の selftest に植えた case は要らない。
- 義務 2 の読み: volume は ConfigMap の名前 `dex-theme` を指す ((1))。

**(5) 決定: 書体と画像を置かない形で受ける。favicon の 404 は V7 (b) で 1 つだけ許す。T3c は条件つきで、pin の前には要らない**
- 事実:
  - T3b は書体も画像も置かず、system の書体の並びを使う (`files/themes/light/tokens.css:313-315` の `--ui-font-*`。web の書体の file は置かない)。そのため、本文 D5 の LICENSE の置き場と V1 (h) の書体の写しの規則は、今は対象が無い。
  - `real_test.go:89` は、`.png`・`.woff2` を置くと赤にする (binary-paths の行と書体の検査が揃うまでの止め)。
  - header.html は `<link rel="icon">` を持たない。そのため browser は dex の host の `/favicon.ico` を取りに行き、dex はそれを配らない (`static/` を置かない。本文 D5)。console に失敗の 1 行が出うる。
  - app の portal は `data:,` の icon でこの要求を止めている (`internal/scoreboard/view/templates/portal/portal.tmpl:7-11`)。`/` の page は `avatars/falcon.svg` を icon にしている (`internal/scoreboard/publicface/page.go:33`)。
- 採らないもの:
  - `data:,` の icon。E2 の `img-src` に `data:` を足すことになり (契約 E2 の変更)、V1 (f) の URL の式の閉じた集合にも literal が 1 つ増える。見た目のために、資格情報を受ける画面の CSP を広げない。
  - SVG の icon。本文 D5 が禁じている。
- 決定: pin の前に favicon を足さない。V7 (b) の「console の error と CSP の違反が無い」を次のように読む (読み替え)。
  - 許すのは、dex の host の `/favicon.ico` への 1 本の要求の失敗だけ。console のその行を、status とともに記録にそのまま貼る。
  - それ以外の error、CSP の違反 (favicon の要求に対するものも含む)、`/theme/` の下の要求の失敗は赤。
- 理由 (規模ではない):
  - (i) 例外は 1 つの host の 1 つの path に閉じていて、判定がぼやけない。
  - (ii) favicon を足すには、`falcon.svg` を PNG に変換した file が要る。それは V1 (h) の byte の一致で縛れない新しい出所の義務になり、それを pin の critical path に置くことになる。得るものは tab の icon だけ。
  - (iii) 戻せる: T3c を後で足せば、この例外を消すだけで済む。
- T3c (条件つき。起こすのは Signpost 9 のとき)。形は今決めておく:
  - `themes/light/` に PNG を 1 つ置く。header.html に `<link rel="icon" href="{{ url .ReqPath "theme/<file>.png" }}">` を足す (V1 (f) の閉じた集合の中)。
  - `internal/sourcehygiene/testdata/binary-paths.tsv` と `appBinaryPaths` (`internal/sourcehygiene/binary_paths_test.go:140`) に行を足す (R1 必須の path)。
  - `real_test.go:89` の止めは、binary-paths の行がある `.png` に限って外す。
  - 出所 (元の file・変換の command・sha256) は、ConfigMap の外 (本文 D5 の LICENSE と同じ扱い) に置く。
  - T3c が入ったら、上の favicon の例外を消す。

**(6) 決定: image の digest は OCI の image index の digest にする。V7 (a) はこう比べる**
- 決定 (CTO 代行、2026-12-28。記録は private):
  - `dex.imageDigest` は、`ghcr.io/dexidp/dex:v2.44.0` の image index (全部の architecture の manifest を束ねたもの) の digest にする。照会は `docker buildx imagetools inspect` で行う (`Chart.yaml:26-28`)。
  - prod (amd64) と local (arm64) が同じ値で pull できるのは、index の digest だけ。架構ごとの manifest の digest を annotation や values に書くと、別の架構の環境で誤った image を引くか、pull に失敗する。
  - repository は annotation に入れない。digest は中身を指し、置き場 (repository) は platform の値で決める。
- V7 (a) の比べ方。追補 1 (2) の「稼働中の dex の pod の imageID の digest が values の `image.digest` と一致する」を、次の 2 つと読む (読み替え)。runtime は、pull に使った index の digest を報告することも、node の架構の manifest の digest を報告することもあるため。
  - (a′) spec: dex の container の `image` が `<platform の repository>@<dex.imageDigest>` と文字どおり一致する。
  - (a″) status: dex の container の `containerStatuses[].imageID` の `@` より後ろが、次の集合のどれかと一致する。
    - {`dex.imageDigest`} ∪ {その index の `manifests[]` のうち、`platform` の os・architecture が node の `status.nodeInfo` の `operatingSystem`・`architecture` と一致する 1 つの digest}
    - attestation の manifest (`platform` が `unknown/unknown`) は集合に入れない。
  - 集合の外なら赤。
  - 記録に貼るもの: node の os と architecture、`imageID`、`docker buildx imagetools inspect --raw <repository>@<dex.imageDigest>` の出力 (index の media type、`manifests[]` の digest と platform)。
- T3b の PR の本文に貼るもの ((11) の条件 4): `docker buildx imagetools inspect ghcr.io/dexidp/dex:v2.44.0` の出力。R1 は次の 3 つを確かめる。
  - 先頭の `Digest:` が annotation の値と一致する。
  - media type が index (`application/vnd.oci.image.index.v1+json`、または `application/vnd.docker.distribution.manifest.list.v2+json`) である。
  - `linux/amd64` と `linux/arm64` の manifest がある。

**(7) 決定: theme の directory の名前、色、class、tokens.css の写しの更新**
- `themes/light/` の `light` は dex の theme の既定の名前 (本文 C5・H4) で、本 ADR は `theme` を設定しない。名前は dex の key で、色を表さない。
- 色は OS の設定に従う。既定は暗で、明は tokens.css の写しの `@media (prefers-color-scheme: light)` (`files/themes/light/tokens.css:348`) が決める。dex の画面は script を持たない (本文 D9) ので、portal にある明暗の切り替えのボタンは無い。
- class の接頭辞は `dx-` にした (本文 D9 の「class の名前の規則は T3b が決める」の決定)。`/` の page の `pf-` とは重ならない。合意。
- tokens.css の写しの規則。S4c′ が app の `.claude/rules/dev-flow.md` に足す 1 行:
  - 「app の `internal/scoreboard/assets/static/tokens.css` を変える PR は、写しの `charts/dex-theme/files/themes/light/tokens.css` と、`charts/dex-theme/Chart.yaml` の annotation の `sha256` を同じ PR で更新する。V1 (h)(i) が `make test` で赤にする。この PR は `charts/dex-theme/**` を触るので、Tier の下限 T3 と R1 が当たる」
- 読み替え: 本文 Consequences の「増えたもの」に、「tokens.css を変える PR の全部に、T3 の下限と R1 が当たる」を足して読む。dex の画面に変更が届くのは次の pin の時で、dex の pod は sha256 の変化で自動で回る (本文 D6)。

**(8) 合意: ingressparity の recipe と `.dockerignore`**
- `internal/apispec/ingressparity/ingressauth.go`: `Recipes` に `{Chart: "dex-theme"}` (args なし) を、`ExpectedCount` に `"dex-theme": 0` を足した。dex-theme に Ingress を足すと、I8 の Ingress の集合の検査が赤にする。合意。
- `.dockerignore` の `!charts/dex-theme/`:
  - context の全部を COPY するのは、test (`Dockerfile.test:46`)・e2e (`Dockerfile.e2e:46`)・tidy (`Dockerfile.tidy:12`) の 3 つだけ。根拠は app の main の Dockerfile の `COPY . ` と `COPY charts` の grep。
  - 本番の image には入らないので、I5 の数も image の中身も変わらない。合意。

**(9) 記録: T3a・T3b の規模の実績と、本文 D16 の見込みの読み替え**
- T3a = #874 (`54d6c39`): 6 file・+1385。見込みは ~380 / 8。
- T3b (未 merge、head `59418f8`): merge base からの差分で 19 file・+1380。見込みは ~400 / 15。
  - うち 406 行は tokens.css の byte の写し。写しは目で review せず、V1 (h) が byte で縛る。
- 見込みとの差の理由:
  - 規則ごとに植えた case を test の code に持つ (本文 V1 の冒頭)。
  - T3b は、chart・`files/`・検査を 1 つの PR で入れないと、merge の時点で V1 が緑にならない (本文 D16 の冒頭の規則)。
  - 本文 D16 の T3b の行にある「超えるなら書体と画像を T3c に分ける」は、書体と画像を置かないので当たらない。(5) の T3c は別の意味 (favicon) で、条件つき。
- 読み替え: 本文 D16 の規模の列は見込みとして残し、実績はこの項に置く。1 PR 400 行・15 file の上限 (ORGANIZATION.md §5) を超えることの扱いは、本追補では決めない (CoS の判断)。PR の本文に上の理由を 1 行書く (T0 と同じ型)。

**(10) 記録: 本文 D9 の文案からの違い**
- error の画面 (`files/templates/error.html:2-4`): 見出し「ログインを続けられませんでした」と本文「もう一度ログインしてください。」に分け、その後に link「もう一度ログイン」(`appLoginURL`) を置いた。意味は本文 D9 の 1 文と同じ。分けたのは、V1 (g) の「空でない日本語の見出し」を満たすため。`ErrMsg` は参照しない (V1 (c) のまま)。
- login の画面 (`files/templates/login.html:4`): connector ごとの link の文を「<connector の Name> でログイン」にした。Name は dex の設定の connector の名前 (platform の値) で、`html/template` が escape する。
- 読み替え: 本文 D9 の既定の文案に、上の 2 点を足して読む。確定は V8 (CEO の screenshot の承認。preview で取る)。文案を変えても `contract` は上げない ((3))。

**(11) T3b の merge の条件 (architect の判定: yes, if)**
- 次の 1〜4 を満たし、本文 D16 の T3b の行の前提を満たせば、(1)〜(4) の符号化に合意する。前提は、P1 の branch を使った colima の V7 (a)(b)(c)(e) (V7 (a) は (6)、V7 (b) は (5) の読み)、CEO の screenshot の承認、R1 の APPROVE。
  - 1. member の名前を大文字と小文字まで完全一致にする (T3b の PR で反映済み)。植えた case: `"Contract"`、`dex` の中の `"imagedigest"`、`"contract"` と `"Contract"` の両方を持つ値。どれも赤。
  - 2. annotation の値の文字を、印字できる ASCII (0x20〜0x7E) と改行に限り、`\` を含めない。植えた case: `\u002e` で書いた path、tab、ASCII の外の文字。どれも赤。
    - 理由: JSON (app の `encoding/json`) と YAML (helmfile の `fromYaml`) で escape の解釈が違いうる箇所を、1 つも残さないため。今の値はこの集合の中にある。
  - 3. (3) の印の byte の形の検査。植えた case: 属性の順を逆にする、引用符を `'` にする、印を 2 つにする。どれも赤。
  - 4. (6) の照会の出力を PR の本文に貼り、R1 が確かめる。

**(12) platform の P1 の読み方の手順 (annotation → dex の values)**
- 置き場:
  - theme の有無の判定は `helmfile/helmfile.yaml.gotmpl` で行い、`isFile` だけを使う。
  - annotation の読みは、dex の release の values の template (`helmfile/releases/dex/values.yaml.gotmpl`、または P1 が足す file) で行う。
  - 理由: helmfile v0.169.0 では、`readFile` は preRender の描画と `skipInsecureTemplateFunctions` のときに空の文字列を返し、`disableInsecureFeatures` のときに error を返す。`isFile` はどちらの場合も置き換えられない (`pkg/tmpl/context_funcs.go` の `createFuncMap`)。state の file で `readFile` を使うと、最初の描画で空を読む。
- 手順:
  1. path を作る。path は `<appChartBase>/dex-theme/Chart.yaml`。`appChartBase` はどの環境でも `../../falco-ctf-app/charts` (`helmfile/environments/default.yaml.gotmpl:72`、`prod.yaml.gotmpl:128`、`vm-prod.yaml.gotmpl:98`)。相対の path は helmfile の basePath に join される (v0.169.0 の `ReadFile`・`IsFile` の `filepath.Join(c.basePath, filename)`)。
  2. 側を決める。緊急の値が on (追補 1 (1)) なら無い側。そうでなく `isFile` が偽なら無い側。それ以外は在る側。無い側では 3 以降を行わず、本文 D6 の最小の組だけを描く。緊急の値の期限の判定 (field の欠け・形・期限切れ) は追補 1 (1) の selftest が行い、selftest は apply の前の必須の gate とする。
  3. `readFile` で読む。結果が空なら `fail` する。空の読みを無い側と読まない。
  4. 1 回目の `fromYaml` で Chart.yaml を map にし、`annotations` を取る。annotation の名前は `.` と `/` を含むので、`get` (path を `.` で分ける) ではなく `index` で取る。`annotations` の key が `falco-ctf.dev/dex-theme` の 1 つだけでなければ `fail`。
  5. 2 回目の `fromYaml` で値を map にする。最上位の key の集合が {`contract`, `csp`, `dex`, `extraKeys`, `items`, `sha256`} と、`dex` の key の集合が {`chart`, `imageDigest`, `imageTag`} と、大文字と小文字まで完全一致しなければ `fail`。
  6. `contract` が整数で、platform が対応する集合 (今は {1}) に入らなければ `fail`。対応しない版を、無い側に落とさない。`fromYaml` の後の数の型の判定は、P1 が selftest で確かめる。
  7. `items` から volume を作る。`configMap.name` は定数 `dex-theme`。`items` は表の各行を `{key: <key>, path: <値>}` にしたもの。key から path を作り直さない ((1))。
  8. 同じ path を `config.frontend.dir` と volumeMount の `mountPath` に置き、`readOnly: true` にする。
  9. `sha256` を `podAnnotations` の再起動の鍵にする (名前は P1 が決める。例: `falco-ctf.dev/dex-theme-sha256`)。値は文字列のまま使い、計算し直さない。
     - `web.headers`・`frontend.extra`・版が変わったときの再起動は、dex の chart の `checksum/config` が受ける。これは chart 0.24.0 の `templates/deployment.yaml` で、`configSecret.create` が真のときに付く。
     - platform の dex の 3 つの values file は `configSecret` を設定していない。chart の既定の値は P1 が chart 0.24.0 の `values.yaml` で確かめる。
  10. `csp` から `config.web.headers.Content-Security-Policy` を作る。
      - 差し込み口 `<dnsSuffix>` がちょうど 1 つあることを確かめる。
      - 置き換える前に、`dnsSuffix` が DNS の名前の形 (小文字の英数字と `-` からなる label を、`.` で 2 つ以上つないだもの) であることを確かめる。環境の値の誤りで CSP の指示が増えないようにするため。
      - 置き換えた後に `<` か `>` が残れば `fail`。
      - `X-Frame-Options: DENY` と `X-Content-Type-Options: nosniff` は本文 D7 の定数で、annotation からは読まない。
  11. `extraKeys` から `config.frontend.extra` を作る。`extraKeys` が、platform が値を与えられる key の集合 {`appLoginURL`, `appTopURL`, `loginHint`} と完全一致しなければ `fail`。値は本文 D6 (`appTopURL`・`appLoginURL`) と追補 1 (3) (`loginHint`) のとおり。
  12. `dex` の member からは values を作らない。helmfile の dex の `version:` と values の `image.tag`・`image.digest` は platform が自分で持ち、V4 がこの member と比べる (本文 D8・追補 1 (2))。
  13. 描画の後に、V3・V4 の selftest を植えた case つきで当てる。この追補で足す植えた case は次のとおりで、どれも描画が `fail` すること。
      - 3: 空の読み。
      - 4: annotation が 2 つ。
      - 5: 未知の member、大文字と小文字の違い。
      - 6: `contract` が 2。
      - 10: 差し込み口が 0 個・2 個、`dnsSuffix` に `;` か空白がある。
      - 11: `extraKeys` に知らない key がある。
- namespace: 今は dex の release が `createNamespace: true` で namespace `dex` を作る (`helmfile/helmfile.yaml.gotmpl:273`)。dex-theme は `needs` で dex より先に入るので、dex-theme の release が namespace をどう用意するかは P1 が決める。
- 無い側に移ったとき、前に入れた dex-theme の release を消すかどうかも P1 が決める。残っても mount されず、V3 の「描画に無い」は満たす。
- 本文 H5 の読み替え:
  - 確かめたこと: 関数 (`readFile`・`isFile`・`fromYaml`) の存在と、相対の path を basePath に join することは、helmfile v0.169.0 の source で確かめた。
  - 残り: (i) platform が使う helmfile の版。platform の `scripts/check-dex-values-render.sh:30` の注記は 0.169.0 を挙げるが、pin ではない。(ii) values の template の中で、basePath がどの directory を指すか。(iii) 実物の描画。
  - P1 が `helmfile --version` と selftest の結果を記録する。basePath を誤ると `isFile` が偽になり、無い側に落ちる。追補 1 (1) の植えた case「緊急の値が無く、Chart.yaml が在る → theme が描かれる」がこれを赤にする。

**(13) 契約表の新しい行 (S4c′) に載せるもの**
- E1 の符号化: annotation の名前、(1) の member の表、(2) の sha256 の入力、(3) の印の byte の形と `contract` を上げる条件。
- 義務 1〜8 は、本文 D14 と追補 1 のとおり。
- 義務 9: (4) (release に values を渡さない)。
- 義務 10: (12) の手順 3〜6・10・11 の `fail` (空の読み、annotation の数、key の集合、対応しない `contract`、差し込み口と `dnsSuffix` の形、`extraKeys` の集合)。
- 記録: image の digest は index の digest ((6))。

**(14) Signposts (本文の Signposts に 7〜10 として足して読む)**
7. platform の helmfile が `readFile` を使えない設定になる (`disableInsecureFeatures` など)。または helmfile を上げて `fromYaml` の振る舞いが変わる (v0.169.0 と main では戻りの型が違う)。→ 本文 H5 の代わりの形 (platform が値の写しを持ち、V4 で縛る) を追補で決める。
8. V7 (a) の `imageID` が (6) の集合の外になる。または registry の照会で、tag が指す index の digest が annotation と違う (上流が tag を付け直した)。→ pin を止め、本文 D8 の手順で版を確かめ直す。
9. CEO が screenshot の承認の場で tab の icon を求める。または dex の画面の console を機械で見る検査ができる (本文 Signpost 4 の (h))。→ (5) の形で T3c を起こし、favicon の例外を消す。
10. 1 回の event の準備の間に `contract` を 2 回以上上げる。→ 印の値と annotation の版を分けるかを見直す。

**(15) Verification (本追補の分)**
- app (`make test`):
  - `TestADR0061_T3b_ChartAnnotationParses` と `TestADR0061_T3b_PlantedAnnotationsAreRefused` (`internal/dextheme/chart_test.go`)。(11) の条件 1・2 の植えた case を含む。
  - `TestADR0061_T3b_RealThemeIsClean` (`real_test.go`)。`i-paths`・`i-sha`・`g-mark` と、(11) の条件 3 の byte の形。
  - `TestADR0061_V1i_RenderedConfigMapIsTheTable` (`real_test.go`)。描画の key・置き場・中身、values を渡すと fail すること。
- platform: P1 の V3・V4 の selftest。(12) の 13 の植えた case を含む。
- 機械でないもの (記録): V7 (a) の (6) の比べ方、V7 (b) の (5) の読み、(11) の条件 4 の照会の出力。

## 追補 3 (2026-12-28): 承認の画面を出さない (oauth2-proxy の `approval_prompt` を明示する)、P1 が決めた名前と振る舞いの記録 (緊急の値の期限切れは描画で止める)、無い側への切り替えでは dex-theme を消さない、`PRE_REF` の動かし方、H1・H3・H5・H6 の結果、段 P2 と V5・V7 の読み替え

本文と追補 1・2 は書き換えない。以下は、本文の C3・C4・D1・D6・D8・D9・D14 (義務)・D16・H1〜H3・H5・H6・V3・V5・V7 と、追補 1 (1)・追補 2 (9)(12) を補う。食い違えば以下が優先する。本文や追補 1・2 の文の読みを変える点は、項ごとに「読み替え」と書く。
- 行番号の版:
  - app: 本 ADR の file は、T3b の branch の `92f002f571480791345ce863599dce731d7c1351`。
  - platform の main: `b8ffa839bf21bd61a753971cd853247a370f17f1` (追補 2 と同じ)。oauth2-proxy の values と `scripts/verify-auth.sh` は main の行で書く。
  - platform の P1: branch `feat/adr-0061-p1-dex-theme` の `7b3842113dee73fc92459504fe37dca726ee18b5` (merge base は上の main)。merge の時点の行は、P1 の PR 本文が正。
- 実物の記録 (local の colima、platform-engineer、2026-12-28。記録は private):
  - V7 の段階 1: dex-theme と dex だけを sync した。P1 は `7a2070e`。
  - 切り替えの順の実測: P1 は、`7a2070e` に review の直しを足した作業中の版。
- 一次情報 (2026-12-28 参照。上流の source の行番号は取っていないので、関数の名前で引く):
  - dex `v2.44.0` の `server/oauth2.go` (`parseAuthorizationRequest`): https://raw.githubusercontent.com/dexidp/dex/v2.44.0/server/oauth2.go
  - dex `v2.44.0` の `server/handlers.go` (`finalizeLogin`・`handlePasswordLogin`・`handleApproval`・`sendCodeResponse`): https://raw.githubusercontent.com/dexidp/dex/v2.44.0/server/handlers.go
  - oauth2-proxy `v7.15.2` の `pkg/apis/options/legacy_options.go` (flag `approval-prompt` と既定、`LegacyProvider.convert`): https://raw.githubusercontent.com/oauth2-proxy/oauth2-proxy/v7.15.2/pkg/apis/options/legacy_options.go
  - oauth2-proxy の chart の `Chart.yaml` (10.4.0 と 10.4.3) と、10.4.3 の `values.yaml`:
    - https://raw.githubusercontent.com/oauth2-proxy/manifests/oauth2-proxy-10.4.0/helm/oauth2-proxy/Chart.yaml
    - https://raw.githubusercontent.com/oauth2-proxy/manifests/oauth2-proxy-10.4.3/helm/oauth2-proxy/Chart.yaml
    - https://raw.githubusercontent.com/oauth2-proxy/manifests/oauth2-proxy-10.4.3/helm/oauth2-proxy/values.yaml
- 本追補は、本番の値と、local の host・資格情報を写さない。

**(1) 事実: password を送った後に、承認の画面が 1 枚出る**
- 実物 (V7 の段階 1、curl):
  - 正しい資格情報を送ると、dex は 303 で `/approval?req=…&hmac=…` に進めた。そこで日本語の承認の画面 (approval.html の「アクセスの許可」「許可する」) が出た。
  - 承認を送ると、元の host (seat の host) に着いた。
  - 画面の scope の行は英語だった (`View your email address` など)。scope の説明は、dex が data として渡す (本文 C5 の approval の `Scopes`)。
- 原因 (一次情報):
  - oauth2-proxy v7.15.2:
    - flag `approval-prompt` (設定の file の key は `approval_prompt`) の既定は `force`。field の注記は「Deprecated by OIDC 1.0」。
    - login の URL に付ける parameter は、`LegacyProvider.convert` が次の順で決める。
      - `prompt` が空でなければ、`prompt=<値>`。
      - そうでなく `approval_prompt` が空でなければ、`approval_prompt=<値>`。
      - どちらも空なら、`approval_prompt=force` (注記「match legacy behaviour by default」)。
    - したがって、`approval_prompt` を空の文字列にしても force に戻る。`prompt` を置くと、`approval_prompt` は送られない。
  - platform の oauth2-proxy の values (`helmfile/releases/oauth2-proxy/values.yaml.gotmpl` の `config.configFile`) は、`approval_prompt` も `prompt` も持たない (main の grep で 0 件)。
    - そのため force が付く。
    - V7 の段階 1 で、dex の `/auth` への 302 の Location に force があることを確かめた。
  - dex v2.44.0:
    - `ForceApprovalPrompt` は、要求の `approval_prompt` が文字どおり `force` のときだけ真になる (`server/oauth2.go` の `parseAuthorizationRequest`)。`prompt` は読まない。
    - `finalizeLogin` は、`s.skipApproval && !authReq.ForceApprovalPrompt` のときだけ承認を飛ばす。
      - このとき `handlePasswordLogin` は `sendCodeResponse` を直接呼び、303 で client の redirect の URI に戻す。
      - それ以外のときは、303 で `/approval?req=…&hmac=…` に進める (`server/handlers.go`)。
    - skip は server 全体で 1 つの値 (`oauth2.skipApprovalScreen`) で、client ごとには決められない。
    - `handleApproval` は skip を見ない。承認の画面が描かれるのは、`finalizeLogin` が作った hmac つきの URL でだけ。skip の下では、dex はその URL を作らない。
    - `handleApproval` の POST は、値が `approve` かを見て `sendCodeResponse` に進むだけで、同意を保存しない。
  - 版:
    - platform の oauth2-proxy の chart は `~10.4.0` (範囲の指定。`helmfile/helmfile.yaml.gotmpl` の release `oauth2-proxy`)。
    - chart 10.4.0 の appVersion は `7.15.0`、10.4.3 は `7.15.2`。values は image の tag を指定せず、chart の既定は appVersion に従う (10.4.3 の `values.yaml`)。
    - 今どの版に解決しているかは未確認。source は v7.15.2 で確かめ、7.15.0 は未確認。挙動は、P2 の V5 (c) が実物で見る。
- この挙動は、theme を入れる前からある (元の英語の承認の画面)。platform の verify-auth は、承認の画面を POST で辿っている (`scripts/verify-auth.sh:1-7` の注記、`:203-227`、`:415-426`、`:452-480`)。
- 読み替え:
  - 本文 C4 の 4 と、H2 の流れの `/approval` の段は、P2 の前の事実として次のとおりだった、と読む。「送信の後、dex は `/approval` の承認の画面を出す。その送信の後に、app の `/oauth2/callback` へ戻す」。
  - 本文 D1 の「見える画面は 3 枚、操作は『押す 1 回 + 送信 1 回』」と、D9 の「approval… の画面: 今の設定では出ない」は、**P2 の後の設定**の文と読む。P2 の前は、画面 4 枚・操作 3 回。

**(2) 決定: 承認の画面を出さない。oauth2-proxy に `approval_prompt = "auto"` を明示する**
- 要望の読み: C1 の原文「一般的なログイン画面として、入力後に dex へとんでなどしない」を、「入力の後は、別の画面を挟まずに `/home` (運営は `/admin`) に着く」と読む (CoS = CTO 代行の 2026-12-28 の読み)。承認の画面はこれに反する。
- Options:
  - **A1 (採る)**: oauth2-proxy の `configFile` に `approval_prompt = "auto"` を 1 行置く。`prompt` は置かない。
    - コスト: 設定 1 行と、(4) の検査。image は増えない。
    - リスク: oauth2-proxy を上げたときに、legacy の変換が変わりうる (Signpost 12)。V5 (c) が赤にする。
    - 可逆性: 行を消すと、既定の force と承認の画面に戻る。
    - 効き始める閾値: P2 を deploy した後の最初の login。
  - **A2**: `prompt` に値を置く。oauth2-proxy は `approval_prompt` を送らなくなる。
    - dex v2.44.0 は `prompt` を読まないので、今は効く。
    - しかし dex が OIDC の `prompt` を読むようになると、dex の版の更新だけで振る舞いが黙って変わる。例: `consent` なら承認を強いる。`none` なら入力の画面を出さずに error になる。
    - 採らない。
  - **A3**: 承認の画面を残し、scope の行も日本語にする (画面 4 枚)。要望に反するので採らない。
- Decision: A1。理由は、「dex が承認を強いる条件は `approval_prompt` が `force` であることの 1 つだけで、その値を送らない形を 1 行で明示でき、theme の有無にも dex の template にも依らないから」。
- 細目:
  - 値は `auto` にする。dex にとっては「`force` でない値」で、それ以上の意味は無い。空の文字列にはしない (oauth2-proxy が force に戻す。(1))。
  - dex の `oauth2.skipApprovalScreen: true` (P1 の `helmfile/releases/dex/values.yaml.gotmpl:72-73`) は残す。承認を飛ばすには、これと A1 の両方が要る。
  - theme の在る側と無い側の両方に効く (oauth2-proxy の値は側に依らない)。本文 D6 の 2 通りの読みは変えない。
  - approval.html は残す。
    - dex の必須の template なので (本文 C5)、V1 も変えない。
    - scope の英語の行は、画面が出ないので直さない。Signpost 11 で承認を戻すときに決める。
  - 契約表の新しい行 (S4c′) に、義務 11 として次を載せる。
    - 文: 「oauth2-proxy は `approval_prompt = "auto"` をちょうど 1 つ持ち、`prompt` を持たない。oauth2-proxy の Deployment の args と env は、承認の parameter を持たない。dex は `skipApprovalScreen: true` を持つ。staticClients は 1 つ (`oauth2-proxy`) で、public でない (`public` が無いか偽)。その redirect の URI は `https://<appHost>/oauth2/callback` の 1 つだけ。dex は gRPC の API を持たない。dex の storage に書けるのは dex だけで、stand-up でそれを記録する」。
    - 理由: app の画面の設計 (本文 D1・D9 の画面の枚数と、approval.html の scope の行を直さないこと) が、この前提に依るため。

**(3) security の評価 (P2 の R1 への入力。判定は security-engineer の R1)**
- 承認の画面が守るもの: 利用者が「どの client が、どの scope を求めているか」を見て、拒めること。
  - dex v2.44.0 は同意を保存しない ((1))。
  - 失うのは要求ごとの 1 回の click で、記録は元から無い。
- 前提 (閉じた集合。今の platform の値で成り立つ):
  - (i) staticClients は `oauth2-proxy` の 1 つ (P1 の `helmfile/releases/dex/values.yaml.gotmpl:75-88`)。prod と local の overlay は client を足さない。
  - (ii) その redirect の URI は `https://<appHost>/oauth2/callback` の 1 つ (本文 C3、`:87-88`)。client は public でない (`public` の key が無いか、値が偽)。
    - public の client は secret を持たず、dex は redirect の URI を別の規則で扱う (security-engineer の指摘。本追補では source を確かめていない)。
  - (iii) dex の gRPC の API (client を足せる口) を設定していない。dex の values の 3 つの file は `grpc` を持たない (grep)。
  - (iv) dex の storage に書けるのは dex だけ (記録として置く前提)。
    - client を足せる口は gRPC だけではない。
      - prod の dex の storage は Kubernetes (P1 の `helmfile/releases/dex/values-prod.yaml.gotmpl:63-66`)。local は memory。
      - storage が Kubernetes の場合、namespace `dex` の dex の CRD (oauth2clients) に書ける主体は、client を足せる。
      - dex は、storage の client を staticClients と並べて受ける (security-engineer の指摘。本追補では source を確かめていない)。
    - この前提は描画の検査からは見えない。stand-up の記録で見る ((10) (b))。
- 前提の下で言えること:
  - code の届き先は、自分たちの oauth2-proxy の callback 1 つに閉じる。
  - 承認の画面の有無は、code の届き先も、callback の側の照合も変えない。変わるのは「利用者が 1 回 click するか」だけ。
  - password の connector では、利用者は毎回 password を入れる。入力そのものが意思の表示で、承認の click はそれに何も足さない。
- 別の client が足されたとき:
  - skip は server 全体の値なので、足した client にも承認の画面が出ない。
  - (i)〜(iv) のどれかを崩す変更は、承認の扱いを決め直す追補と R1 の後でなければ merge しない。
  - 承認を戻す手段は、server 全体の `skipApprovalScreen` を偽にすることだけ。
  - `approval_prompt` は要求の側が決める値なので、他の client の要求を守らない。`force` に戻しても、自分たちの oauth2-proxy の画面が戻るだけ。
  - (4) の描画の検査は、(i)〜(iii) を崩す変更を赤にする。(iv) は描画からは見えないので、(10) (b) の stand-up の記録で見る (Signpost 11)。
- Google の connector (ADR-0034 S3):
  - S3 は client を足さないので、(i)〜(iii) は変わらない。dex の承認の画面と、Google 側の同意の画面は別のもの。
  - ただし、Google の session が残っている人は、何も入力せずに login を終えうる。その場合、承認の click がその人の唯一の操作だった。
    - 得られるのは本人の identity の session だけで、他人の identity にはならない。
    - それでも受け入れるかは、S3 の追補と R1 が決める。
  - dex の Google の connector が、上流に送る prompt をどう扱うかは未確認。S3 が確かめる。
- 評価 (architect と security-engineer): 前提 (i)〜(iv) の下で、security の後退は無い。
  - 根拠 (security-engineer、2026-12-28):
    - `skipApprovalScreen: true` は、既に platform の main に在る。
    - 承認を強いるのは、要求の側の `approval_prompt` の値だけ。
    - そのため A1 で変わるのは、「自分たちの oauth2-proxy が、自ら承認の画面を求めるのをやめる」ことだけ。
  - 条件: 前提 (i)〜(iii) は機械で縛る ((4))。(iv) は記録で見る ((10) (b))。

**(4) 機械の判定 (段 P2)**
- 描画の検査:
  - 位置づけ: P2 の selftest。V3・V4 と同じく、apply の前の必須の gate とする。置き場は P2 が決める。
  - oauth2-proxy の側で確かめること:
    - 描画した `configFile` に、key `approval_prompt` がちょうど 1 つあり、値が `"auto"` である。
    - key `prompt` が無い。
    - `configFile` が効く形である。chart の `alphaConfig` は有効にしない (有効にすると `configFile` は無視される。chart 10.4.3 の `values.yaml` の注記)。
    - 描画した Deployment の args と env に、`--approval-prompt`・`--prompt`・`OAUTH2_PROXY_APPROVAL_PROMPT`・`OAUTH2_PROXY_PROMPT` が無い。flag と env は、設定の file より優先するため (security-engineer の指摘)。
  - dex の側で、描画した config について確かめること:
    - `oauth2.skipApprovalScreen` が真。
    - `staticClients` がちょうど 1 つで、`id` が `oauth2-proxy`。
    - その `redirectURIs` が `["https://<appHost>/oauth2/callback"]` と完全一致する。
    - その client に `public` の key が無いか、値が偽。
    - `grpc` の key が無い。
  - theme の在る側と無い側の両方に当てる。
  - 植えた case (どれも赤):
    - `approval_prompt = "force"`。
    - 行を消す (既定の force に戻る)。
    - 値を空にする。
    - `prompt` を足す。
    - staticClients を 2 つにする。
    - redirect の URI を 1 つ足す。
    - `skipApprovalScreen` を偽にする。
    - `grpc` を足す。
    - client に `public: true` を足す。
    - oauth2-proxy の Deployment の args に `--approval-prompt=force` を足す。
    - oauth2-proxy の Deployment の env に `OAUTH2_PROXY_PROMPT` を足す。
- verify-auth: 本文 V5 に (c) を足して読む (下の (12))。
- P2 は dex の values を変えない。そのため P1 の `[V3-absent-diff]` の `PRE_REF` ((8)) は動かさない。

**(5) 決定: 承認の直しは段 P2 に入れる (P2a に分けない)**
- Options:
  - **同じ PR (採る)**: P2 の範囲に、oauth2-proxy の values の 1 行と (4) の検査を足す。
  - **別の段 P2a を P2 の前に入れる**:
    - P2a の merge から P2 の merge までの間、platform の main の verify-auth は `[2/4]` の「`/approval` に進まない」で赤になる ((1) の `:208-211`)。
    - これは追補 1 (5) の [V13] の赤とは違い、OIDC の基本の流れの検査そのものが止まる。
    - 逆の順にしても、P2 の verify-auth が承認の画面を赤にする。
- Decision: 同じ PR。理由は、「設定と、それを確かめる verify-auth が同じ platform の commit で切り替われば、rollback を含めて、どの commit を checkout しても設定と検査が食い違わないから」。
- P2 の範囲の読み替え (本文 D16 の P2 の行に足して読む):
  - `helmfile/releases/oauth2-proxy/values.yaml.gotmpl` の `configFile` に、`approval_prompt = "auto"` を足す。注記に本追補を書く。
  - (4) の描画の検査と、その植えた case。
  - `scripts/verify-auth.sh` の login の 3 か所 (`:203-227`、`:415-426`、`:452-480`) を、(12) の同じ形にする。
    - admin の login (`:415-426`) は今、送信の後の行き先を確かめていない。ここにも同じ判定を通す。
    - 冒頭の注記 (`:1-7`) も直す。
  - 規模の見込み: ~380 / 5 (本文の見込みは ~300 / 2)。400 行・15 file を超えるときの扱いは CoS が決める (追補 2 (9) と同じ型)。

**(6) 記録と決定: P1 が決めた名前と振る舞い (review の指摘「ADR に記録が無い」を受ける)**

名前 (P1 の commit `7b38421`):

| 名前 | 値と形 | 置き場 |
|---|---|---|
| 緊急の値 | `dexThemeEmergencyOff: {enabled, expiresOn}`。既定は `{enabled: false, expiresOn: ""}`。`expiresOn` は UTC の `YYYY-MM-DD` (引用符つきの文字列) で、期限の当日まで有効。off のときは `""` | `helmfile/environments/default.yaml.gotmpl:45-47`。判定は `helmfile/helmfile.yaml.gotmpl:113-123` |
| 側の判定の結果 | `dexThemeRead: {present, chartYaml}`。state が計算する。env の file や `--state-values-set` で与えると、描画が `fail` する | `helmfile/helmfile.yaml.gotmpl` の 2 つ目の document (`:125-131`) |
| mount の path | `/srv/dex-theme`。`config.frontend.dir` と `mountPath` は同じ値で、`readOnly: true` | `helmfile/releases/dex/values.yaml.gotmpl:16`・`:123` |
| 再起動の鍵 | `podAnnotations` の `falco-ctf.dev/dex-theme-sha256` (値は annotation の `sha256`) | 同 `:111` |
| image | repository `ghcr.io/dexidp/dex`、tag `v2.44.0`。digest は index の digest (追補 2 (6)) | 同 `:45-48` |
| release `dex-theme` | namespace `dex`、`createNamespace: true`。`values:` を持たない。消し方は (7) で決め直す | `helmfile/helmfile.yaml.gotmpl` の release `dex-theme` (`:306-310`) |

- 追補 2 (12) が P1 に委ねた 2 点の扱い:
  - dex-theme の namespace の用意 (`createNamespace: true`): 合意する。
  - 無い側で前の release を消すか: (7) で決め直す。
- 決定 (CTO 代行、2026-12-28): **緊急の値の期限切れは、描画の時点で `fail` にする。** review の指摘を受けたもので、手で走らせる script だけに頼らないため。
  - 実装: P1 の `7b38421` で入った (`helmfile/helmfile.yaml.gotmpl:121-122`)。
    - 形の検査 (field の集合・bool・文字列・実在の日付。`:113-120`) の後に、描画する端末の時計の UTC の日付 (`dateInZone … now "UTC"`) と `expiresOn` の文字列を比べる。
    - 形を先に検査しているので、文字列の順と日付の順は一致する。
    - sync・diff・template のどれでも止まる。
  - 読み替え: 追補 1 (1) の「P1 の selftest (V3・V4) は、次の 3 つを赤にする」の 3 つ (field の欠け、日付の形、期限切れ) は、どれも「描画が `fail` する。selftest もそれを赤として確かめる」と読む。
  - 読み替え: 追補 1 (1) の「selftest は描画の日を引数で受け、植えた case は固定の日で走らせる」は、次と読む。
    - 描画は、描画する端末の時計の UTC の日付で判定する。**描画の日を値で与える口を作らない。** 値で今日を偽ると、期限の判定を外せるため。
    - check の script の `--today` は、出力した入力 (`--inputs`) を後から確かめるときだけに使う。
    - 植えた case:
      - 期限が固定の過去の日 (例: `2000-01-01`) → 描画が `fail`。
      - 期限が UTC の今日 → 緑。selftest は今日を UTC で求める。UTC の 0 時をまたぐと誤りうるので、そのときは走らせ直す。
  - architect の条件 (yes, if): 期限の上限も描画で縛る。`expiresOn` が描画の日 (UTC) + 14 日より後なら `fail` にする。
    - 理由: 追補 1 (1)(c)(d) の「切り替えから 14 日」「延長は 1 回につき 14 日まで」は、どの描画の時点でも「残りは 14 日以下」を意味する。上限が無いと、遠い先の日付を 1 つ書くだけで期限が開いたままになる。
    - `7b38421` には、まだこの上限が無い。
    - 植えた case: + 15 日 → `fail`、+ 14 日 → 緑。
  - runbook (P3) に書く: 期限切れで描画が止まったら、次のどちらかの PR を通す。
    - 延長の PR (追補 1 (1)(d))。
    - 緊急の値を off に戻す PR。Chart.yaml の在る pin では theme が戻る。Chart.yaml の無い pin (例: v2026.12.11) では、`isFile` によって無い側のまま。
- 決定 (P1): theme の在る側では、`dnsSuffix`・`appHost`・email の domain (`authPolicyEmailDomain`) のどれかが DNS の名前の形でなければ (空を含む)、描画が `fail` する。
  - 描画: `helmfile/releases/dex/values.yaml.gotmpl:34-38`。
  - check の script: `[V3-app-urls]`・`[V3-login-hint]` (`scripts/check-dex-theme-render.sh:151-153`)。
  - `appHost` の既定は `""` (`default.yaml.gotmpl:153`)。そのため、env が値を与えないと、在る側の描画は止まる。
- P1 の selftest に足されたもの (`7b38421`):
  - `[V3-absent-diff]`: 無い側の dex の config と Deployment が、ADR の前の描画 (`PRE_REF`) と比べて、image・版の label・`web.headers`・`checksum/config` のほかは同じ (`check-dex-theme-render.sh:35-37`・`:69-73`・`:175`)。
  - `[V3-theme-objects]`: release `dex-theme` が描くのは ConfigMap `dex-theme` だけ (`:158`)。
  - `[V3-items-keys]`: `items` の key が、どれも ConfigMap の key である (`:160`)。
  - 相対の `appChartBase` (env の file の形) での描画 (`--relative-base`。`scripts/test-dex-theme-render.sh:37`)。
  - 合意する。
- 契約表への載せ方 (architect の判定): **上の表の名前は platform の内部の名前で、契約ではない。** 契約表の行には、振る舞いだけを義務として載せる。
  - 理由:
    - app はどの名前も読まない。app が読まれる面は、Chart.yaml の annotation 1 つだけ (本文 D14)。
    - 名前を公開の契約表に載せると、platform の中だけの改名でも両リポ同時 PR が要る。また、表と platform の 2 か所に正ができる。
  - 義務 7 (2 通りの読み) に足す文: 「緊急の値は期限の日付を持つ。期限の翌日 (UTC) 以降の描画と、期限が描画の日 + 14 日より後の描画は `fail` する。無い側への切り替えで、release `dex-theme` を消さない ((7))」。
  - 義務 10 に足す文: 「theme の在る側で、`dnsSuffix`・`appHost`・email の domain のどれかが DNS の名前の形でなければ、描画が `fail` する」。
  - 義務 11: (2) の承認の画面。
  - 名前の記録の正は、この (6) の表とする。platform が名前を変えるときは、platform の PR の本文にこの表との違いを書く (本 ADR は直さない)。

**(7) 決定: 在る側から無い側へ切り替えるとき、release `dex-theme` を消さない (state に宣言しない)**
- 事実 (切り替えの順の実測、local の colima):
  - 在る側 → 無い側 (緊急の値を on にした sync):
    - helmfile は、release `dex-theme` の削除 (`installed: false`) を、dex の upgrade より先に行った。
    - 旧い pod (theme を mount) は、ConfigMap が消えた後も動き続けた。新しい pod (mount なし) が ready になってから終了した。
    - `FailedMount` も rollback も無かった。
  - 無い側 → 在る側: dex の `needs` によって dex-theme が先に入り、問題は無かった。
  - 残る懸念:
    - dex の新しい rollout が失敗すると、atomic で前の版 (theme を mount する版) に戻る。
    - そのとき ConfigMap が無いので、戻った版の新しい pod は mount で止まりうる。configMap の volume は `optional` を設定していないので、既定の `false`。
    - その場合、dex は 1 つも動かない。緊急の経路と rollback の経路は、どちらも dex の版や設定を変えた直後に通る経路なので、この形は起こりうる。
- Options:
  - **K1 (採る)**: 無い側では、release `dex-theme` を state に宣言しない。`installed: false` にもしない。
    - 変更点: helmfile は宣言の無い release に触らないので、ConfigMap は cluster に残る。dex は mount しない。
    - 失敗した rollout が atomic で戻っても、戻った版の pod は ConfigMap を mount できる。
    - コスト:
      - 無い側の間、使われない ConfigMap が namespace `dex` に 1 つ残る。workload も Service も無い (V3-theme-objects)。
      - teardown は cluster ごと消すので、外に残るものは無い (`scripts/check-teardown-coverage.sh` の allowlist の `dex-theme`)。
      - 在る側に戻ると、`needs` の順で dex-theme が先に upgrade される。
    - リスク: 残った ConfigMap の中身は、最後に在る側を描いたときの版のまま。dex は mount しないので、画面には出ない。
    - 可逆性: 宣言を戻せば、今の形 (消す形) に戻る。
    - 効き始める閾値: 次の、在る側から無い側への切り替え。
  - **K2**: 緊急の切り替えの手順に、「dex だけを先に sync し、rollout の成功を確かめてから dex-theme を消す」(2 段の sync) を書く。
    - 採らない。手順の文に頼ることになるうえ、rollback の pin で全部の release を sync すると、helmfile の順で先に消える。
  - **K3**: volume を `optional: true` にする。
    - 採らない。ConfigMap が無いと dex は `frontend.dir` の template と `robots.txt` を読めず、起動しない (本文 C5)。止まる場所が mount から起動に移るだけになる。
- Decision: K1。理由は、「消す操作と dex の upgrade の順を helmfile が決める限り、消さない形だけが、atomic の戻りを含むどの順でも、戻った dex に ConfigMap を残すから」。
- P1 の変更 (`helmfile/helmfile.yaml.gotmpl` の release `dex-theme`、`:306-310`):
  - release の項全体を、`dexThemeRead.present` が真のときだけ描く条件で囲む。無い側では、`releases:` にこの項が現れない。
  - `installed:` は `.Values.dex.enabled` だけにする。dex を無効にするときは、dex と一緒に消える。
  - 注記の「Not installed on the theme-less read (dexThemeRead above), so a sync removes a stale one」を、「無い側では宣言しない。helmfile は宣言の無い release に触らないので、ConfigMap は残り、atomic で戻った dex が mount できる (ADR-0061 追補 3 (7))」に直す。
- P1 の check の変更 (`scripts/check-dex-theme-render.sh`):
  - 無い側では、`state.json` の `releases` に名前 `dex-theme` の項が 1 つも無いことを確かめる。`installed: false` の項も赤にする。
  - check の名前は P1 が決める。
  - 植えた case (`scripts/test-dex-theme-render.sh`): 無い側の state に `dex-theme` を `installed: false` で宣言する → 赤。
- 読み替え:
  - (6) の表の release `dex-theme` の行は、K1 の形と読む。
  - 追補 1 (1) の「dex-theme の release・`frontend`・theme の volume が 3 つとも無ければ、無い側」の「release」は、「描画と state に宣言された release」と読む。cluster に残った ConfigMap は、側の判定に使わない。
  - 追補 2 (12) の「無い側に移ったとき、前に入れた dex-theme の release を消すかどうかも P1 が決める」は、K1 で決まった。
- 誤解を防ぐ注記: 本 ADR の後の dex の振る舞いの正は、描画の結果と V5 (b) である。「ConfigMap が cluster に在る」ことは、theme が効いていることを意味しない。runbook (P3) の確認の手順は、ConfigMap の有無ではなく、verify-auth の V5 (b) の結果で書く。

**(8) 決定: `[V3-absent-diff]` の `PRE_REF` の動かし方**
- 事実: `PRE_REF` は、ADR の前の platform の commit (`b8ffa839`)。check はその commit の dex を `git archive` で取り出して描き、無い側の描画と比べる (`scripts/check-dex-theme-render.sh:35-37`・`:69-73`)。
- 決定:
  - **`PRE_REF` は、platform の main から辿れる commit だけを指す。** 変更を入れる PR の中の commit は指さない。
    - 理由: squash で merge した後や branch を消した後は、その commit が新しい clone から辿れない。`git archive` が失敗し、check が赤 (「cannot render the pre-ADR dex」) になる。
  - dex の values か chart の版を意図して変える PR (本文 D8 の版の更新を含む) は、同じ PR で次のどちらかを行う。
    - (a) `[V3-absent-diff]` の除外に、変えた key を名前で足す (閉じた集合。PR の番号か ADR の項を注記に書く)。PR 本文に、除外を足す前の check の赤の出力 (変わった key の一覧) を貼る。
    - (b) その変更が、既に main に入った commit に含まれている場合に限り、`PRE_REF` をその commit に進め、(a) で足した除外のうち、その commit が覆うものを消す。
  - どちらの場合も、main の check は緑のまま。(a) で除外が溜まったら、次に dex に触る PR で (b) を行う。
  - P2 は dex の values を変えないので、どちらも行わない ((4))。
- runbook (P3) と platform の `docs/` に書く 1 行: 「dex の values か chart の版を変える PR は、同じ PR で `check-dex-theme-render.sh` の `[V3-absent-diff]` の除外に key を足すか、`PRE_REF` を main の commit に進める (ADR-0061 追補 3 (8))」。
- 読み替え: `check-dex-theme-render.sh:35-36` の注記「a later deliberate change of dex's values or chart moves this ref in the same PR」は、上の (a)(b) の形と読む。注記の文は P1 か次の dex の PR で直す。

**(9) H1・H3・H5・H6 の結果**
- H1 (V7 (a)): 正の側。
  - ConfigMap 1 つを `items` で mount すると、dex は起動し、template の error は出なかった。
  - `..data` と時刻つきの directory は、mount の root にだけある。`templates/` の中は通常の file 9 つだけ。
  - root の `templates`・`themes`・`robots.txt` は `..data/…` への symlink で、dex はそれを辿って読む。
  - 読み替え: 本文 V7 (a) の「参考として、directory の mount で起動しないことも 1 回記録する」は行わない。決定の条件は H1 の正の側で、負の側は採らなかった案 (O1 (c)) の裏づけにとどまるため。
  - 追補 2 (6) の image の比べ方 ((a′)・(a″)) は、local の arm64 の node で合った (imageID は index の digest そのもの)。amd64 の node の記録は、本番の cluster で取る。
- H3: 使い終わった state で入力の画面を開き直すと、400 と日本語の error の画面 (「もう一度ログイン」の link つき) が出た (curl)。browser の戻るボタンでの確認は、V7 (c) に残る。
- H5: 正。
  - helmfile の実機の版は 1.4.3 (helm は v3.21.4)。`scripts/check-dex-values-render.sh:30` の注記の 0.169.0 とは違う。注記は P3 で直す。
  - `isFile`・`readFile`・`fromYaml` (Chart.yaml と annotation の値の 2 段) は、実物の描画で動いた。
  - basePath:
    - state の file の中の `isFile` は、`helmfile/` から引く。
    - dex の values の template の中の `readFile` は、`releases/dex/` から引く。
    - そのため values の template は、state が見た相対の path に `../../` を足して読む (`helmfile/releases/dex/values.yaml.gotmpl:19-22`)。
  - `--state-values-set` の値は、values の template の `.Environment.Values` に届かない (P1 の実測。platform の main の注記 (2026-09-02) と同じ)。そのため、state が側と path (`dexThemeRead`) を計算し、環境を宣言し直して渡す。
  - 読み替え: 追補 2 (12) の理由 (v0.169.0 の `readFile` は preRender で空を返す) は、v0.169.0 の source の読みで、1.4.3 では確かめていない。ただし手順は 1.4.3 の実物で動いたので、そのまま効く。手順は次の 3 つ。
    - state は `isFile` だけを使う。
    - `readFile` は values の template で使う。
    - 空の読みは `fail` にする。
- H6: `~0.24.0` は 0.24.1 に解決していた (local の sync の前の release が `dex-0.24.1`)。
  - 決定 (CTO 代行): 本文 D8 のとおり、0.24.0 に固定する。P1 は、この values で 0.24.1 との描画の差が label だけであることを実測した。
  - architect: 異論なし。theme と版ごとの表 (V1 (c)(d)) を確かめた版は 0.24.0 で、0.24.1 に合わせるなら D8 の手順 (版ごとの表の追加) が要るため。
  - 条件:
    - 差が label だけであることは、local の values での実測にとどまる。prod の overlay では未確認。
    - P1 の PR の本文に、上流の repo の chart の 2 つの tag (`dex-0.24.0` と `dex-0.24.1`) の間の `templates/` の差分を貼る。R1 は、差分が values に依らないことを確かめる。
    - prod も、0.24.1 から 0.24.0 に下がりうる (環境ごとの解決の版は未確認)。

**(10) prod の pin の前に残る確認**
- (a) CEO の手: prod と vm-prod で `helmfile build` を通す。2 つ目の document の `environments:` の宣言し直しが、`secrets:` と kubeContext を壊さないことを確かめる。
  - sops の復号を伴うので、CEO の手で、AI の session の外で行う。
  - 出力の `renderedvalues` には、復号した secret の全部が入る。全文を、端末・file・AI の session に出さない。
  - 抽出の段で filter に通し、filter の出力だけを見る。filter が選ぶのは次の 3 つだけ。
    - `renderedvalues` の key の名前 (値は選ばない)。`secrets:` の file が読まれたことは、その file の key の名前が在ることで見る。
    - kubeContext の行。
    - `dexThemeRead` の値。
  - 記録に貼るのは、filter の出力だけ。
  - 壊れると分かったら、pin を止め、P1 の値の渡し方を決め直す追補を書く。
- (b) P3:
  - check の script を CI に配線する。platform の Actions が止まっている間は、apply の前に手で走らせた結果を、stand-up の記録 (private) に貼る。
  - helmfile の版の注記を 1.4.3 に直す。
  - (6) の期限切れの手順と、(8) の 1 行を runbook に書く。
  - stand-up の手順に、1 手を足す: prod と vm-prod で、namespace `dex` の dex の client の object (oauth2clients) の数を記録する ((3) の (iv))。
    - staticClients は storage に書かれない見込みなので、期待する数は 0。この見込みは、最初の記録で確かめる。
    - 0 でなければ、pin と参加者の入場を止めて調べる。
- (c) (2)・(5) の P2、(7) の P1 の変更、(12) の V7 の段階 2。

**(11) 段の表の読み替え (本文 D16 と追補 2 (9) に足して読む)**
- P1 の規模の実績:
  - `7b38421` で、merge base からの差分は 6 file・+515/−2 (見込みは ~300 / 5)。
  - (6) の上限と (7) の変更で、もう少し増える。merge の時点の数は、P1 の PR 本文が正。
  - 400 行を超えることの扱いは CoS が決める (追補 2 (9) と同じ型)。
  - 6 file は次のとおり: `helmfile/environments/default.yaml.gotmpl`・`helmfile/helmfile.yaml.gotmpl`・`helmfile/releases/dex/values.yaml.gotmpl`・`scripts/check-dex-theme-render.sh`・`scripts/test-dex-theme-render.sh`・`scripts/check-teardown-coverage.sh`。
- P2: 範囲は (5) のとおり。前提は P1。branch は P1 の branch の上に重ねる (stacked の深さ 2)。
- V7 の段階 2 (全体の流れ) は、P2 の branch で行う。承認の画面が出ない形は P2 にしか無いため。
  - 要るもの (V7 の段階 1 の記録のとおり):
    - app の T3b の head (または新しい tag) の image を、local の colima に載せる。
    - P2 の branch で、全部の release を sync する。
    - Ingress の形の移行が要るかを判定する。
    - `verify.sh` を通す。
  - 読み替え: 本文 D16 の T3b の行の前提「P1 の branch を使った colima の V7 (a)(b)(c)(e)」を、次と読む。
    - V7 (a)(e) は、P1 の branch で行う (段階 1)。
    - V7 (b)(c)(d)(g) は、P2 の branch で行う (段階 2)。
    - T3b の merge は、段階 2 の記録の後。merge の順 (app → platform) は変えない。
  - V7 (e) の screenshot のうち、password の画面と error の画面は、段階 1 の local で撮れる。`/` の page は、段階 2 の後に撮る。

**(12) V の読み替え**
- V5 に (c) を足して読む (P2。verify-auth と selftest):
  - 正しい資格情報を送った応答が 303 で、`Location` の scheme・host・path が `https://<APP_HOST>/oauth2/callback` と一致する (query は見ない)。
  - `Location` が dex の `/approval` なら赤。表示は「承認の画面が出た (ADR-0061 追補 3)」。それ以外の行き先も赤。
  - その後、redirect を辿って元の host に着く。今の `[3/4]` の着地の判定と、ttyd の HTML の判定は残す。
  - script は `/approval` に POST しない。
  - 当てる範囲:
    - login の 3 か所 (参加者・admin・`oidc_login`) の全部。
    - theme の在る側と無い側の両方。V5 (b) の「未適用」とは別で、(c) は側に依らず、緑か赤のどちらかになる。
  - 植えた case (selftest の stub):
    - `/approval` への 303 → 赤。
    - 別の host の `/oauth2/callback` への 303 → 赤。
    - `https://<APP_HOST>/oauth2/callback` への 303 → 緑。
- V7 (b) に 1 手を足して読む: password を送った後、承認の画面を経ずに app に戻ることを Chrome で確かめる。承認の画面が出たら赤。
  - H2 の流れからは `/approval` の段が抜け、dex の form の送信に対する 303 が、直接 app の host に向かう。
  - `form-action` の集合 (本文 D7) は変えない。H2 の判定 (Chrome が redirect の行き先に `form-action` を当てるか) は、この流れで行う。
- V7 に (g) を足して読む (段階 2。(7) の後の P1 で行う):
  - 在る側 → 無い側: 緊急の値を on (期限つき) にして sync する。次の 4 つを記録する。
    - helmfile の結果に `DELETED RELEASES: dex-theme` が無い。
    - ConfigMap `dex-theme` が残る。
    - dex が theme の無い側で起動する。
    - verify-auth の V5 (b) が「未適用」、V5 (c) が緑。
  - 無い側 → 在る側: 緊急の値を off に戻して sync する。dex-theme が dex より先に upgrade され、theme が戻ることを記録する。
  - 参考 (任意): 無い側への切り替えで dex の rollout をわざと失敗させ、atomic で戻った dex が ConfigMap を mount して起動することを 1 回記録する。失敗のさせ方は local の値だけで行い、記録の本文に書く。

**(13) architect の判定 (同意権)**
- (2) の承認の画面 (契約表の義務 11 の新設を含む): **yes, if**
  - 1. (4) の描画の検査と、その植えた case が P2 に入る。
  - 2. (12) の V5 (c) とその植えた case が P2 に入り、login の 3 か所の全部に当たる。
  - 3. P2 の R1 が (3) の前提 (i)〜(iii) を確かめる。あわせて、(iv) の記録の手順が P3 に入ること、Google の connector の項を S3 の残りとすることを記録する。
  - 4. P2 の PR 本文に、oauth2-proxy が解決した chart の版と image の tag (helmfile の diff か描画から取る) を貼る。v7.15.2 でない場合は、その版の `LegacyProvider.convert` を R1 が確かめる。
- (6)〜(8) の P1 の名前と振る舞い: **yes, if**
  - 1. (6) の期限の上限 (描画の日 + 14 日) と、その植えた case が P1 に入る。描画の日を値で与える口を作らない。
  - 2. (7) の K1 の変更 (release の宣言の条件、`installed:` の式、注記、check、植えた case) が P1 に入る。
  - 3. (8) の `PRE_REF` の規則を、check の script の注記に反映する。P1 で直せなければ、次に dex に触る PR で直す。
- (9) の H6 の固定: **yes, if** (9) の H6 の条件 (chart の `templates/` の差分を P1 の PR 本文に貼る) を満たす。

**(14) Signposts (本文の Signposts に 11〜15 として足して読む)**
11. dex に 2 つ目の client を足す、redirect の URI を足す、client を public にする、dex の gRPC の API を有効にする、または dex 以外の主体が dex の storage に書けるようにする。
    → (3) の前提が崩れる。承認の扱いを追補で決め、R1 の後に merge する。承認を戻す手段は、server 全体の `skipApprovalScreen: false` だけ。`approval_prompt = "force"` は自分たちの client の画面を戻すだけで、他の client を守らない。承認を戻すなら、approval.html の scope の行の文もそこで決める。
12. oauth2-proxy の chart か image を上げて、legacy の変換 (既定の `force`、`prompt` の優先) が変わる。または `approval_prompt` が廃止される (field の注記は「Deprecated by OIDC 1.0」)。または設定が `alphaConfig` に移る。
    → V5 (c) が赤になる。新しい設定の形 (login の URL の parameter) で同じ値を置く追補を書く。
13. dex の版を上げる (本文 D8)。
    → D8 の手順 (1) の差分の対象に、`server/oauth2.go` (`approval_prompt` の読み、`prompt` を読むようになったか) と `server/handlers.go` (`finalizeLogin` の skip の条件) を足して読む (読み替え)。あわせて、次の 2 つを差分で見る。(a) login の session の機能 (一度の入力の後、次の login で入力を求めない仕組み) が入ったか。入ったなら、(3) の「入力そのものが意思の表示」の前提を見直す。(b) public の client と、device の flow の redirect の扱いが変わったか。同じ PR で (8) を行う。
14. 緊急の値の期限切れの `fail` で、stand-up か rollback の描画が 1 回でも止まる。
    → 期限の前に警告を出すか (例: 残り 3 日で警告) を見直す。
15. `charts/dex-theme/files/` の file を消すか改名する変更が入る。または、dex の upgrade の失敗で atomic に戻った dex が、mount で止まる事例が 1 回でも出る。
    → ConfigMap は、版の違う 2 つの dex の間で共有される 1 つの物である。新しい版で items の key が減ると、戻った版の新しい pod は無い key を待ちうる。
    → ConfigMap の名前に中身の hash を含める形 (版ごとに別の ConfigMap。追補 2 (1) の名前の定数と、`contract` の変更) を追補で検討する。

**(15) Verification (本追補の分)**
- platform (P2):
  - (4) の描画の検査と、その植えた case。
  - verify-auth の V5 (c) と、selftest の植えた case。
- platform (P1):
  - 期限による描画の `fail`:
    - 固定の過去の日 → `fail`。
    - UTC の今日 → 緑。
    - 今日 + 14 日 → 緑。
    - 今日 + 15 日 → `fail`。
  - `dnsSuffix`・`appHost`・email の domain が、空か DNS の名前の形の外 → 描画の `fail`。
  - `[V3-absent-diff]`・`[V3-theme-objects]`・`[V3-items-keys]` と、その植えた case (`7b38421` で済み)。
  - (7) の、無い側の state に `dex-theme` の項が無いことの検査と、その植えた case。
- app: 変更なし。approval.html は、V1 (a) の 9 つのまま。
- 機械でないもの (記録):
  - V7 の段階 2 の、(b) の 1 手と (g)。
  - (9) の H6 の差分。
  - (10) (a) の prod と vm-prod の build (CEO の手)。
  - (10) (b) の、namespace `dex` の client の object の数 ((3) の (iv))。
