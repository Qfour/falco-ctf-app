# 51 — nimbus-desk Egress (調査 B)

モジュール `scenarios/ir-nimbus-desk/` の 2 本目の調査型の課題 (速い人向け)。`50-nimbus-desk-triage`
(調査 A) と**同じ事案・同じ保全の時点**の、通信の側の記録を読む。証拠の束は課題ごとに別で、
`mountDir` も別 (`/srv/ir/evidence-b`)。ADR-0056 D1 (b) で、2 つの課題の mount dir は等しくも入れ子にも
できず、束は (席, 課題) ごとの Secret `ctf-evidence-<cid>` に入る (D11)。だから共有せず、調査 B に要る
記録だけを持つ。

## 設問と答えの出どころ

| id | format | 席ごと | 答えの出どころ |
|---|---|---|---|
| `dest-host` | `name` (空間 2688) | 可 | `egress-gateway.log` の nimbus-desk の Pod の `verdict=deny` の `dst` (address) → `dns-answers.tsv` でその address を返した問い合わせの id → `cluster-dns.log` のその id の行の `query` |
| `lookup-name` | `name` (空間 2688) | 可 | `falco-alerts.jsonl` の 3 件のうち Discovery に当たる段のアラート (API server への接続) の宛先の address → 同じ 2 段 (`dns-answers.tsv` → `cluster-dns.log`) |

2 問とも席ごとの値で、固定の設問は無い。`lookup-name` は、以前の固定の `tactic-order` (`sequence`)
の置き換えである (ADR-0056 追補 26)。段と Tactic を対応づける学び (L3) は、`lookup-name` の答えを
特定する過程に残した: prompt は Tactic の名前だけを言い、どの段か (どのアラートか) は参加者が決める。

答えの値は、ここにも journey にも書かない。練習版の値は `edition/practice/answers.tsv`
(`make edition-practice CID=51-nimbus-desk-egress` の生成物)、イベント版の値は platform 側の render で
席ごとに作る (ADR-0056 D8 / D12)。

設計の前提 (ADR-0056 追補 27): template は公開で、練習版の解き方は公開である (この README の想定解)。
イベント版は原稿の構造を変える (B4 (2) が写しを、B18 が答えの行の形の流用を拒否する)。

## 2 問の型 (ADR-0056 追補 29・31・33 の 2 段の型、A7-x の PR 6)

2 問とも、block の行 21 行 (答え 1 + 囮 K = 20、`decoys: 20`) と、鍵で結んだ手がかりの行 21 行と、clue
1 語で書く (課題 50 の 4 問と同じ型)。block は render が各行の時刻で並べ替え、手がかりの行は render が
鍵の語の順に並べ替える ((r3))。どちらの file も、行の順・行の番号は答えを指さない。

| | block (render が各行の時刻で並べ替える) | 鍵 | 手がかりの行 (block の外) | clue (1 語) |
|---|---|---|---|---|
| Q5 `dest-host` | `cluster-dns.log` の nimbus-desk の Pod の問い合わせ 21 行。時刻 = filler `dt-*` (1 つの窓 17:21:00〜17:22:39)、`query=` = 答え / 囮の印 | `id=` (問い合わせの id。hexid 12 桁の filler `dk-*`) | `dns-answers.tsv`: `<id>` TAB `<address>` | 答えの手がかりの行の address (拒否された送信の宛先) |
| Q6 `lookup-name` | `cluster-dns.log` の nimbus-desk の Pod の問い合わせ 21 行。時刻 = filler `pt-*` (1 つの窓 17:14:08〜17:15:31 = shell の起動と API server への接続の間) | `id=` (`pk-*`) | 同上 | 答えの手がかりの行の address (API server への接続の宛先) |

- `cluster-dns.log` は問い合わせの側の記録 (時刻・client・Pod・id・名前・type・rcode) で、返した address を
  持たない。返した address は `dns-answers.tsv` (応答の側の記録。id と address だけ、時刻なし) にだけある。
  block の行は印 (時刻・鍵・答え / 囮) のほかは同じ文字列 (B17)。手がかりの行は 2 問とも 2 列で、2 列とも
  伏せると同じ形 (E2 の (e4))。clue の列 (2 列目) の語は、block ごとに 21 行で互いに違う ((b17-3) の (i))。
- block の外の問い合わせ (固定の 20 行: mail・監視・legacy-status・docs の crawl・customer の host・webhook) は
  literal の id を持ち、その応答も `dns-answers.tsv` に literal の行で在る。clue の address を持つ
  `<hex12>` TAB `<address>` の行は、block ごとに答えの手がかりの行の 1 行だけ ((o3))。
- clue は address (security-engineer の条件つきの承認、2026-12-01)。address は名義の識別子として使い (大小・
  順序に物語上の意味を持たせない)、E2 の (e8) が clue の列を確かめる (下の「address の配り」)。
- 鍵の空間は 16^12 で、block の鍵の数 21 より十分大きい (E2 の (e5))。鍵は単独の語 (`id=` の値、
  手がかりの行の 1 列目) で、block の行どうし・手がかりの行どうしで同じ語の番号に在る (E2 の (e6))。2 つの
  block の鍵は全部同じ宣言 (hexid 12 桁)。
- 空間: 2 問とも name の語彙の位置の連結 (追補 35) で 16 × 12 × 14 = 2688 ≥ 2 × 60 × 21 = 2520 (B8 (a2))。
  **60 席まで**。dest の語は `<木の名前>-<地域>-<数>.example`、peer の語は `<色の名前>-<記号>-<数>.int.example`
  で、意味で送信先や API server を示す語を置かない (どの語も答えにも囮にもなる)。2 つの語彙は重ならない
  (peer の値は全部 `.int.example` で終わる。renderer は slot の組の中でしか値を分けない)。
- slot の数: 宣言 150 (答え 2、block の時刻 42・鍵 42、`cluster-dns.log` の docs の crawl 1、
  `egress-proxy.log` 30、`pod-flows.log` 33)、暗黙の囮を含めて 190 (上限 512)。

### address の配り (E2 の (e8)。2 問それぞれの block ごと)

| 区分 | Q5 `dest-host` の答えの group | Q6 `lookup-name` の答えの group |
|---|---|---|
| /8 | 21 (全部 203/8) | 21 (全部 192/8) |
| /16 | 21 | 21 |
| /24 | 21 (全部 203.0.113.0/24) | 21 (全部 192.0.2.0/24) |
| 種類 | 21 (RFC 5737) | 21 (RFC 5737) |

2 問とも、どの区分も全部の語が 1 つの group (ADR-0056 追補 37 の「全部が 1 つ」の側)。21 語とも dotted-quad
(先行の 0 なし)、重複なし、32 bit の整数として等差でない (1 語を除いても等差でない。等差の部分列は最長 3 項)。
2 問の 42 個の出どころは、下の注 3。

### イベント版を作る人が変えるもの (B18。練習版の clue で grep すると event の答えに届かないように)

- clue の literal (2 問の答えの手がかりの行の address) と、それを持つ記録: Q5 は共有の `egress-gateway.log` の
  拒否の 3 行 (50 と同じ file を同時に書き直す)、Q6 は `falco-alerts.jsonl` の API server への接続の
  アラートと、`pod-flows.log` のその接続の行。50 の export (`falco-events.jsonl`) の API server 宛ての全部の
  行も合わせる。
- 囮の address (全部)、fetch された / されなかった囮の分け方、proxy の記録の回数、`pod-flows.log` の接続の
  回数と port、block の外の問い合わせの literal の id。どれも練習版の集合を写さない。`pod-flows.log` は、
  接続が 1 本の囮を答えと同じ port に置き、「1 本 ∧ その port」で 10 個以上を残す。
- clue の語を literal で持つ記録の**行の位置** (B20)。`pod-flows.log` の行は address を単独の語で持つので
  B20 が数える。`egress-gateway.log` と `falco-alerts.jsonl` の行は address を port や URL と 1 語に
  持つ (`203.0.113.x:443` の形) ので B20 の語の照合に掛からない = 行を移したかは R1 が見る。
- address は道具で一様に引いたまま使い、答えの順位を見て選び直さない (「答えを端や中央に置かない」と
  決めると、それ自体が公開の除外になり、調べずに当てる率が上がる)。この練習版の 2 問の address は、どちらも
  道具で 1 回だけ引いた値で、順位を見ていない (注 3)。意味のある特徴 (範囲の最初の address など)
  に答えを置かない。引いた後に、clue の列の 21 語で下の表の (v1) の形 (階段・ほぼ等間隔・連番・共通の接頭辞・切りのよい数の並び)
  を数える。address は手で書かない (手で書くと並びに癖が出る)。道具は `scoreboard edition clue-draw` (salt は
  `edition clue-salt` で作る。ADR-0056 D20)。clue の列の address は、区分 (/8・/16・/24・種類) ごとに、全部を
  1 つの group に置くか、全部を別々の group に置く (ADR-0056 追補 37。混ざった分布は E2 が拒否する)。道具は各語の
  /24 を保つので、/24 を決めてから引く。
- 語彙 (位置の語の list)、block の窓 (50 の slot の窓と重ねない)、囮の物語 (link preview の確認・社内の
  endpoint の名前の問い合わせ)。

## 想定解 (手順)

```bash
cd /srv/ir/evidence-b
cat preservation-note.txt
# Q5: 拒否された宛先の address (dst の : より前)
grep 'verdict=deny' egress-gateway.log | grep nimbus-desk
# その address を返した問い合わせの行 (dns-answers.tsv を先に読んで id を集める = どちらの file の
# 行の順にも依らない)。出る 1 行の query が答え
awk -v a=<address> 'NR == FNR {if ($2 == a) id[$1]; next} {for (i = 1; i <= NF; i++) if ($i ~ /^id=/ && (substr($i, 4) in id)) print}' dns-answers.tsv cluster-dns.log
# Q6: 3 件のアラートを並べ、Discovery に当たる 1 件 (API server への接続) の宛先の address を取る
jq -r '[.time, .rule, .output_fields["fd.name"]] | @tsv' falco-alerts.jsonl
# 同じ awk に、その address を渡す。出る 1 行の query が答え
```

`awk` の `$2 == a` は列の値の完全一致なので、先頭が同じ address (たとえば末尾の桁が足りない address) の行を拾わない。

## 囮とノイズ (設計)

- Q5: 囮 20 は、同じ Pod の web service が、まとめて保存された ticket の link の host を確かめた問い合わせ
  (link preview の確認。同じ 100 秒の窓)。そのうち 10 は、後で ticket が開かれて egress proxy から取りに
  行った host (`egress-proxy.log` は接続した address を `upstream=` で持つ。9 個は 3 回、1 個は 2 回。2 個は
  category で拒否された 403)、10 は誰も ticket を開かず取りに行かなかった host (proxy の記録に無い)。
  答えの address が在るほかの記録は gateway の拒否の 3 行だけ。
- Q6: 囮 20 は、同じ Pod の web service が同じ 84 秒の間に引いた社内の endpoint の名前 (`*.int.example`)。
  21 個の address は全部 `pod-flows.log` に接続の行を持つ (答えは API server への接続の 1 行、囮は 1〜3 行)。
  答えの address が在るほかの記録は、`falco-alerts.jsonl` の Discovery の段のアラートと、上の `pod-flows.log` の接続の 1 行だけ。アラートは
  3 件で、address を持つのはそのアラートだけ (段の決定は軽い。brief の見立て)。
- アラートは `tags` を持たない (50 の export も同じで、全部の行から外した。tags を出力に含めない設定の形)。
  default の rule の tags には Tactic の名前が入るので、残すと「Tactic から段を決める」が grep 1 回で
  済んでしまう。段は rule とアラートの中身 (何をしたか) から決める。

### 候補の件数 (答えを含む件数。2 問とも block の 21 行が候補)

| 見方 | `dest-host` | `lookup-name` |
|---|---|---|
| node / rule / process / Pod / type / rcode のどれか | 21 | 21 |
| 時刻の窓・prompt の条件 (拒否の前 / shell の起動と接続の間) | 21 | 21 |
| 起点に近い順の k 件 (拒否の直前・接続の直前ほか) | 答えの順位は席ごとに一様 (block は並べ替わる)。この練習版: smtp の問い合わせ (block の直後の固定の行) に近い順で 12 番目 | 同左。この練習版: shell の起動に近い順で **1** 番目 (block の最初の行。注 1) |
| (v1) clue の列の値の範囲 (/8・/16・/24・種類) | 21 | 21 (全部 192.0.2.0/24・RFC 5737) |
| (v1) 順位 (最小・最大・中央・その隣・group の端・上位 / 下位 k 件) | 21 個の順位のどれも 1 個ずつ。順位を見ずに引いた値なので、どの順位も 1/21 (注 1・3) | 同左 |
| (v1) 間隔: 最も孤立した値 (最も近い値との差の最大) | 囮 (同じ最大の差の 2 個) | 囮 |
| (v1) 間隔: 最も詰まった値 (最も近い値との差の最小) | 囮 (差 1 の 2 個) | 囮 (差 1 の 7 個) |
| (v1) 間隔の順位 (最も近い値との差が答えと同じかそれ以下の値の数。答えを含む) | 12 | 17 |
| (v1) 範囲の最初・最後の address (末尾 .0・.1・.254・.255) | 21 個の中に無い | 21 個の中に無い |
| (v1) 切りのよい数 (末尾が 0 の語) | 囮に 1 個。答えは違う | **1** (答えだけ。注 2) |
| (v1) 階段・連番・等差・共通の接頭辞 | 無し (等差は最長 3 項、1 語を除いても 3 項。隣り合う差が同じ値で続く所は無い。差 1 の組が 1 つ。注 3) | 連番 3 項が 1 か所 (囮だけ。隣り合う差 1 が 2 回続く。3 回以上続く所は無い)。ほかに差 1 の組が 2 つ。等差は最長 3 項、1 語を除いても 3 項。共通の接頭辞は /24 (区分) だけ (注 3) |
| (v1) 末尾の byte の桁・文字列の長さ | 11 (3 桁・13 文字) | 15 (3 桁・11 文字) |
| (v1) 末尾の byte の偶奇 | 10 (奇数) | **9** (偶数。注 1) |
| (v1) address の先頭の一致 (clue を `$` 無しで grep) | 1 (= 完全一致。決め手) | 1 (同じ) |
| (v2) proxy の記録に在る address を除いた後 (拒否された送信は取得されない) | 11 | 21 (proxy に address は無い) |
| (v2) 上の 11 個の順位 (最小・最大・中央・その隣) | 11 個の順位のどれも 1 個ずつ (注 1) | — |
| (v2) 上の 11 個の、最も近い値との差が答えと同じかそれ以下の値の数 (答えを含む) | 10 | — |
| (v2) `pod-flows.log` に無い address を除いた後 | — (宛先は社外) | 21 (全部在る) |
| (v2) `pod-flows.log` の port 443 の接続を持つものだけ | — | 17 (443 でない 4 個は 6379・9092・9443) |
| (v2) `pod-flows.log` の接続が 1 本のものだけ | — | 10 (囮の 1 本の 9 個は、答えと同じく全部 port 443) |
| (v2) 接続が 1 本 ∧ port 443 | — | 10 (同じ 10 個) |
| (v2) 接続が 1 本 ∧ port 443 ∧ 末尾が 3 桁 | — | **7** (注 1) |
| (v2) 接続が 1 本 ∧ port 443 ∧ 範囲 (RFC 5737) | — | 10 (範囲は 21 個とも同じ) |
| (v3) 名前だけ (同じ語彙・同じ zone) | 21 | 21 |
| (v4) 突き合わせの 1 段目だけ (address を得る / id で 2 file を結ぶ) | 21 (名前に届かない / 21 組) | 21 |
| (v5) 名前と、対応する応答の行の出現の数 | 21 (名前 1 回、id 2 回) | 21 |
| (v6) 答えの語だけが意味・種類・形で外れる (別の zone・不審な語・address の範囲) | 21 | 21 (範囲は上の (v1)) |
| (v7) clue の値の、束の全体での出現の数 | 10 (答え 4 回 = 応答 1 + 拒否 3、囮 9 個も 4 回 = 応答 1 + proxy 3) / 1 回は 10 個 | 10 (答え 3 回 = 応答 1 + アラート 1 + 接続 1、囮 9 個も 3 回 = 応答 1 + 接続 2) / 2 回は 9 個、4 回は 2 個 |
| (v7) file ごとの出現 (proxy / `pod-flows.log`) | 11 (proxy に無い) | 10 (接続 1 行) |
| address が gateway の拒否に在る (Q5) / Discovery のアラートの宛先 (Q6) | **1** (決め手) | **1** (決め手) |

10 件未満になるのは、(a) どちらの設問も **別の記録の宛先と、DNS の応答の address の完全一致** (拒否の `dst`、
Discovery の段のアラートの宛先) を使ったとき = 決め手の突き合わせ (address の先頭の一致 (1) と、file ごとの
出現 (gateway・アラートにだけ在る) は、同じ突き合わせの別の書き方)、(b) 下の注 1 の、意味を持たない偶然の特徴と
順位の見方、(c) 注 2 の 1 行、のどれかである。

注 1 (太字の、決め手でない 10 件未満の行のうち、注 2 のほか): 意味を持たない偶然の特徴 / 順位の見方である。値は
道具で引いたもので (時刻は render が席ごとに引く filler)、その特徴を選ぶ理由を参加者は持たない (どの特徴・順位も、
調べずに当たる率は変わらない)。どんな値にも、
たまたま少数しか持たない特徴が在り、「どの特徴の見方でも 10 件以上」は乱数の値では満たせない。内容の査定の
基準 (2026-12-01、ADR-0056 の追補 36 の基準): 直すのは、作者の癖の形 (階段・ほぼ等間隔・連番・共通の接頭辞・切り
のよい数の並び) と、意味のある特徴で答えが外れている場合 (範囲の最初の address のような意味のある末尾、種類・
範囲が答えだけ違う = (v6) と同じ考え) で、答えの順位 (何番目か) と、意味を持たない偶然の特徴 (桁数・偶奇など。
範囲の最初の address のような、意味のある末尾を除く) は直さず、事実をここに書く。「答えを端や中央に置く / 置かない」
も規則にしない (それ自体が公開の除外になり、調べずに当てる率が上がる)。

注 2 (Q6 の「切りのよい数 (末尾が 0 の語)」= 1): 2 問目の答えは、21 個の中で末尾の byte が 0 で終わる唯一の語
である (接続が 1 本 ∧ port 443 の 10 個の中でも唯一)。道具が引いた値のままで、引き直していない。切りのよい数は、
並び (作者の癖の形) なら直す対象だが、ここは 1 語で並びではない。一方で、手で割り当てた基盤の address は切りの
よい数になりやすい、という読みも在りうる (意味のある特徴か、偶然の特徴か)。どちらと見るかは内容の査定で決める
(未決。決まるまで値は変えない)。イベント版は自分の値を引くので、この練習版の位置を写さない。

注 3 (設問ごとの address の出どころ。address の出どころの説明はここだけ): 2 問の 42 個 (各 21 個、答えを含む) は、
2026-12-03 に、道具 `scoreboard edition clue-draw` (salt は `edition clue-salt`。ADR-0056 追補 36・D20) で、全部を
一様に引き直した値である (引き直しは 1 回。順位を見ていない)。道具は各語の /24 を保つので、2 問目は先に全部を
1 つの /24 に書き直してから引いた (追補 37。以前は 12 個が 1 つの /24、9 個が 10/8 の別々の /16 で、区分が混ざって
いた)。
機械の検査 (E2 の (e8)) が address の列で見るのは、重複、等差 (全体と、1 つを除いた残りと、長さ 6 以上の部分列)、
区分 (/8・/16・/24・種類) ごとの group (全部が 1 つの group で 2 × attempts 以上か、全部が別々か。追補 37) で、
階段 (同じ差の繰り返し) は hex の列だけに当て、address の列には当てない。この表の連番・隣り合う差・「ほぼ等間隔」は、
repo の外の一時的な数える script と目で確かめた範囲である。
- 順位を見ずに引くと、答えが列の端や中央に来ることも在る。この練習版がその例で、1 問目の答えは 21 個の中央
  (proxy に在る address を除いた 11 個でも中央)、2 問目の答えは 21 個の最大 (接続が 1 本 ∧ port 443 の 10 個でも
  最大) で、引き直していない。引き直すと、「答えは端・中央に無い」という公開の除外になる。練習版の答えは公開なので
  実害は無い。
- 2 問目の連番 3 項 (囮だけ) も、道具が引いたままである。答えを含まず、候補の件数を減らさない。
- 以前の 2 問目の答えは、順位を見て選んだ値で、その前は /24 の最初の address だった (「API server は範囲の最初の
  address に在る」という知識で 2〜4 件に絞れた)。今の値では、範囲の最初・最後の address は 2 問とも列に無い。

決め手の段数: Q5 は `egress-gateway.log` → `dns-answers.tsv` → `cluster-dns.log` の 3 file・2 段。Q6 は
段の決定 (3 件のアラート) の後に、`falco-alerts.jsonl` → `dns-answers.tsv` → `cluster-dns.log` の 2 段。
機械が数えるもの: B19 (clue 1 つ = 真部分集合は空集合だけ。2 問とも block の 21 行と手がかりの行 21 行で、
答えの宣言の値が 21 種類 ≥ 2 × 5)。人が数えるもの: この表。

表の件数は、2 問の (v1)〜(v7) の全行を、注 3 の引き直しの後の練習版の証拠 (`edition/practice/evidence/`) で
数え直した (2026-12-03。repo の外の一時的な script で数え、手で照らした)。等差の長さ (部分列と 1 語を除いた残り)、
隣り合う差、束の全体での出現の数 (address を前後の数字・点で切った完全一致) もその script で数えた。値に依らない
行 ((v3)・(v5)) も、21 行の全部で数えた。

残課題 (LOW): `journey.yaml` の解答のヒントの「先頭が同じ address の行もある」という注意書きは、この練習版では
成り立たない (clue の address を先頭にもつ別の address の行が無い)。hint の変更は別の内容の査定が要るので、
この PR では触らない。

## 時刻 (調査 A と同じ世界。ADR-0056 追補 26 の B15・B16)

- `time.base` は 50 と同じ文字列 (2026-10-21T16:28:00Z = 50 の答えの窓の始まり)。この課題に席ごとの
  時刻の設問は無い。filler の窓の秒は、この `time.base` からの秒 (17:10:00 = 2520)。
- B15: template の literal の時刻は、すべて 50 の template の literal の時刻のどれか (共有の
  `egress-gateway.log`、アラート 17:14:07・17:15:32・17:18:44、保全の時刻、50 の記録と同じ秒に置いた
  DNS / proxy の行、`pod-flows.log` の API server への接続 17:15:32)。この束にだけある瞬間 (2 つの block の
  問い合わせ、proxy の取得、社内の接続、docs の crawl) は filler で書く。
- 窓: Q6 の block は shell の起動 (17:14:07) と API server への接続 (17:15:32) の間、Q5 の block は 50 の
  Q2 の窓 [17:19:00, 17:21:00) の後から、その後の固定の smtp の問い合わせ (17:22:47) と最初の拒否
  (17:23:40) の前まで。proxy の取得は Q5 の block の後、`pod-flows.log` の接続は API server への接続の
  前後に散らす。どの filler の窓も、50 の slot の窓 ([16:28:00, 17:10:00)・Q2・Q3・Q4 の写しの時刻) と
  重ならず、保全 (17:49:50) より前に収まる。
- B13・B16: 50 の答えの窓 [16:28:00, 17:10:00) には、この束の時刻を 1 つも置かない (literal も filler も)。
  50 の最初の shell の時刻 (席ごとの答え) は、この束に現れない。
- **イベント版で 50 の時刻をずらす (50 の `time.base` と template を同じだけ動かす) なら、この課題の
  `time.base` と template の literal の時刻も同じだけずらす。** B15 が検査する。

## 調査 A との分離 (ADR-0056 追補 26 の B13・B14)

- この束には、調査 A の席ごとの答え (最初の shell の時刻、資格情報の file・まとめた file・調べた結果の
  file の path) を出さない。選んだアラートは、それらを含まない 3 件 (2 回目以後の shell、API server への
  接続、設定の file の読み取り)。調査 A の束には、この課題の答え (2 つの名前) を出さない (A の束に DNS の
  記録は無い)。
- 2 つの束の `egress-gateway.log` は byte で同じ内容で、slot の印を持たない (B14)。調査 A の束の
  gateway の記録は、拒否の行の `dst_name` が `-` (名前なし) なので、この課題の答えを導けない。共有の
  宣言 (`investigate.evidence.shares` と `investigate.evidence.timeline`) は、この課題の
  `falco-rule.yaml` で宣言済み (A7-x の PR 3)。`falco-alerts.jsonl` (全文のアラート 3 件) は、50 の簡易な
  export (PR 5-1) と同じ行を持たない。
- 保全の記録の container の説明は 50 と同じ事実 (desk-init が 2 時間ごとに desk-keycheck を資格情報の
  file ごとに起こす、desk-keyrotate は設定の file の secret を回す) を、別の文で書いた (B14 の shingle を
  上げない)。

## 解説

- L1・L2: アラートに出ない送信 (Falco は外向きの接続を記録していない) を、通信の記録から再構成する。
  拒否された通信には名前が無く、名前は DNS の問い合わせの記録から、id で応答の記録と結んで取る。正常な
  処理 (link preview の確認、社内の endpoint の名前の問い合わせ) が、同じ Pod から同じ形で出ているので、
  Pod だけ・時刻だけ・ほかの記録に address が在ることだけでは絞れない。
- L3: Tactic から段を決める。Discovery は、入り込んだ先に何があり、どこへ届くかを調べる段で、この事案
  では API server への接続がそれに当たる。段 5 (送信の試み) は Command and Control と Exfiltration の
  どちらにも読める (brief §4 の注)。
