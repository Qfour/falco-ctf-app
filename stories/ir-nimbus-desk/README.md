# ir-nimbus-desk — 2 つの調査が共有する証拠

この Story の 2 つの Scenario は、同じ架空の事案の、同じ保全の時点を読む。

| act | id | 読む記録 |
|---|---|---|
| `triage` (main) | `50-nimbus-desk-triage` | container の process・file の書き込み・Falco のアラートの記録 |
| `egress` (extra) | `51-nimbus-desk-egress` | 外向きの通信・DNS の記録 |

2 つの Scenario の README (`challenges/<id>/README.md`) は、ほかの Scenario を名指さず、その Scenario
自身の file と窓の事実だけを書く (ADR-0057 A7、D3 の C8)。**2 つにまたがる契約 (ADR-0056 追補 26 の
B13〜B16) は、Story の事実としてこの file に書く**。宣言は `egress` の `falco-rule.yaml` の
`investigate.evidence.shares` と `investigate.evidence.timeline`、検査は `scoreboard edition check` と
`make test` の実 tree の test。

## 束は Scenario ごとに別で、共有するのは世界

- `mountDir` は `triage` が `/srv/ir/evidence`、`egress` が `/srv/ir/evidence-b`。ADR-0056 D1 (b) で、
  2 つの課題の mount dir は等しくも入れ子にもできず、束は (席, 課題) ごとの Secret
  `ctf-evidence-<cid>` に入る (D11)。だから束は共有せず、それぞれ自分の設問に要る記録だけを持つ。
- 共有するのは、(1) 時系列 (`time.base` と、literal の時刻の集合)、(2) file 1 つ (`egress-gateway.log`)、
  (3) 保全の記録の container の事実。

## 時系列と窓 (B15・B16)

- 2 つの `time.base` は同じ文字列 (2026-10-21T16:28:00Z)。これは `triage` の答えの窓の始まりでもある。
  `egress` に席ごとの時刻の設問は無く、filler の窓の秒は、この `time.base` からの秒 (17:10:00 = 2520)。
- **B15**: `egress` の template の literal の時刻は、すべて `triage` の template の literal の時刻のどれかと
  同じ文字列。共有の `egress-gateway.log`、アラート 17:14:07・17:15:32・17:18:44、保全の時刻、`triage` の
  記録と同じ秒に置いた DNS / proxy の行、`pod-flows.log` の API server への接続 17:15:32。`egress` にだけ
  ある瞬間 (2 つの block の問い合わせ、proxy の取得、社内の接続、docs の crawl) は filler で書く。
- **B16**: 席ごとの時刻の窓の中には、literal の時刻を置かない。`triage` の Q1 の答えの窓
  [16:28:00, 17:10:00) には、`egress` の束の時刻を 1 つも置かない (literal も filler も)。そのため共有の
  `egress-gateway.log` は、16:27:13 から 17:10:00 まで行が無い。
- 席ごとの時刻の窓と、その filler の slot は、2 つの Scenario で互いに重ならず、保全 (17:49:50) より前に収まる。

| Scenario | slot | 窓 |
|---|---|---|
| `triage` Q1 | 答えの窓 + `q1w-*` | [16:28:00, 17:10:00) |
| `egress` Q6 | `pt-*` | 17:14:08〜17:15:31 (shell の起動と API server への接続の間) |
| `triage` Q2 | `q2t-*` | 17:19:00〜17:20:59 |
| `egress` Q5 | `dt-*` | 17:21:00〜17:22:39 (`triage` の Q2 の窓の後から、固定の smtp の問い合わせ 17:22:47 と最初の拒否 17:23:40 の前まで) |
| `triage` Q4 | `q4t-*` | 17:53:00〜17:54:59 (写しの記録の時刻) |
| `triage` Q3 | `q3t-*` | 17:57:00〜17:58:59 (同上) |

窓の前の固定の記録は container の log の 16:15:12 (事案の始まり)、窓の後の最初の固定の event は
`triage` の 2 回目の Run shell untrusted の 17:11:48。窓の端は固定の時刻の前後に保つ。

## 分離 (B13)

- `triage` の束に、`egress` の席ごとの答え (2 つの名前) を出さない。`triage` の束に DNS の記録は無い。
- `egress` の束に、`triage` の席ごとの答え (最初の shell の時刻、資格情報の file・まとめた file・調べた
  結果の file の path) を出さない。`egress` が選んだアラート (`falco-alerts.jsonl` の 3 件) は、2 回目以後
  の shell、API server への接続、設定の file の読み取りで、それらを含まない。

## 共有の file (B14)

- `egress-gateway.log` は、2 つの束で byte で同じ内容で、slot の印を持たない (共有の file は、片方の束の
  席ごとの値を持てない)。`triage` の束の gateway の記録は、拒否の行の `dst_name` が `-` (接続の時点で
  拒否したので host 名は記録に無い) で、`egress` の答えを導けない。
- `triage` の `falco-events.jsonl` は、container と process の field を持たない簡易な export で、`egress`
  の `falco-alerts.jsonl` (全文のアラート 3 件) と同じ行を持たない (B14 の shingle)。3 件の時刻は、
  `triage` の export の固定の行に残る (B15)。
- 保全の記録の container の説明は、2 つの束で同じ事実 (desk-init が 2 時間ごとに desk-keycheck を資格情報の
  file ごとに起こす、desk-keyrotate は設定の file の secret を回す) を、別の文で書く (B14 の shingle を
  上げない)。
- アラートの export は、2 つの束とも `tags` を持たない (全部の行)。default の rule の tags には ATT&CK の
  Tactic の名前が入り、`egress` の「Tactic から段を決める」設問が grep 1 回で済んでしまうため。

## イベント版で一緒に変えるもの

- `time.base` を動かすなら、2 つの template の literal の時刻をすべて同じだけずらし、2 つの `time.base` も
  同じ値にする。ずらさずに `time.base` だけを動かすと、窓が literal の時刻を含み、B16 で止まる
  (`edition check` の B16)。窓の幅を変える (席の数が変わる) ときも、窓の端を固定の時刻の前後に保つ。
- 席を 60 より増やすときは、`triage` の Q1 の窓と Q2〜Q4 の語彙、`egress` の `time.base` と filler の窓と
  語彙を、一緒に広げる。
- `egress` の Q5 の答えの address (共有の `egress-gateway.log` の拒否の 3 行) と、Q6 の答えの address
  (API server への接続のアラート) を書き直すとき、同じ address の行をほかの束の file にも持つなら、同時に
  書き直す。共有の `egress-gateway.log` は両方の束で同じ file、`triage` の `falco-events.jsonl` の API
  server 宛ての全部の行も合わせる。

## 残課題

- `triage` の `snapshot-copy.log`・`file-writes.tsv` が、`egress` の file (`dns-answers.tsv`・
  `pod-flows.log` を含む) と B14 の shingle (θ = 0.5) に当たらないことは、`make test` の実 tree の test
  で確かめる (`file-writes.tsv` は hex の 2 列の行だけ)。
