# challenges/ — シナリオ (個別の課題) の定義とコンテンツ所有区分

各 `<NN>-<slug>/` は 1 課題。scoreboard がここを直接読み込むため、課題の正典はこのディレクトリ。

**directory 名 = challenge id は `^[0-9]{2}-[a-z0-9-]{1,60}$`** (2 桁の番号、`-`、小文字の slug)。外れた名前の directory があると scoreboard は起動しない (正典は `internal/catalog/challengeid`)。

## ファイル別の所有区分

| ファイル | 所有 | 役割 |
|---|---|---|
| `README.md` (課題ごと) | operator doc | 運営・出題者向けの想定解 / 運用メモ (docs サイトの元ネタにもなる) |
| `journey.yaml` | **content-lead** | 参加者向けの guided journey narrative (tagline / briefing / steps / hints / docsUrl。investigate は questions。名前は持たない = card の title。title の key は読み手が拒否する、ADR-0057 V24)。**表示専用 — 採点には一切影響しない** |
| `card.yaml` | content-lead | シナリオの card (ADR-0057 D2): 名前 (`title`)・要約 (`summary`)・宣言した分 (`minutes`)・★ (`level`)・`requires`・ATT&CK の `attack.primary` (前置きの課題は代わりに `prologue: true`)。名前・★・主の Technique の 1 か所。**`title` と `summary` は公開の文** (ヒント・答え・flag を書かない)。型は書かない (`falco-rule.yaml` の `type:`)。下の「card.yaml」節 |
| `falco-rule.yaml` | content-lead + security-lead | scoreboard の採点メタ (type / expectedRules / forbiddenRules / expectedFlag)。採点真正性の一次ソース。ATT&CK の対応は持たない (`card.yaml`) |
| `rule.yaml` | content-lead | docs サイト表示用の Falco ルール抜粋 (デプロイ中の実ルールセットから抽出) |
| `fixtures/`, `values.yaml`, `plant.sh` | app-lead + content-lead | 課題環境の仕込み。`values*.yaml` は `make gen-values` 生成物 (手書き禁止) |

## card.yaml (ADR-0057 D2)

```yaml
title: Web プロセスからのシェル起動
summary: Web サーバのプロセスがシェルを起こす、Web RCE の典型的な挙動を Falco に検知させる。
minutes: 8
level: 3
requires:
  challenges: []
  seatState: []
attack:
  primary:
    tactic: Execution
    techniqueId: T1059.004
  also: []
```

- `title`: plain で key の行に書く (引用符・行末の comment を付けない。`scripts/gen-attack-layer.py` がこの行を読む)。手口が分かる短い名前 (Story の物語の名前や「Boss」のような Story の印は入れない)。`: ` (コロンと空白) は plain に書けないので `—` を使う。`summary`: 1 行の公開の文 = 何の手口を学ぶ Scenario か。解き方・答え・flag・ヒントの本文・検知を避ける具体の手、ほかの Scenario の番号や名前を書かない。
- 名前・★ の写し (課題の `README.md` の H1 = docs のページの題、`PARTICIPANT-HANDBOOK.md`・`PRESENTATION.md`・`docs-site/docs/story.md` の表、`fixtures/welcome.txt` の ★) は card と一致させる。
- `minutes`: 整数 >= 1、宣言した値 (Story の時間の検査 C2 の左辺)。`level`: 1..5 (★)。
- `requires.challenges`: その課題が成り立つために、同じ Story の中で先に要る課題の id (無ければ `[]`)。Story の合成の検査 C3 が「Story に在り、先に在る」を強制するので、「先に解くと分かりやすい」(推奨) は書かない (書くと、その課題を推奨の課題の無い Story に入れられなくなる)。今の 16 課題はどれも単独で成り立つので、全部 `[]` (ADR-0057 追補 4 (7) の決定、S6b)。`requires.seatState`: 語彙はまだ無い (値は拒否される)。2 つの key は空でも書く。
- `attack.primary`: `tactic` は ATT&CK v19 の Tactic の名前、`techniqueId` は Technique の id。`tactic:` と `techniqueId:` の行も plain で、行末に comment を付けない。`also`: 任意。札に関連として出すだけ (表の列には使わない)。
- 前置きの課題 (今は `00-tutorial`) は `attack` を書かず、`prologue: true` を書く (ATT&CK の表に載らない)。

- 検査は `make test` (`internal/catalog` の `LoadCards` と実 tree の test)。card の無い課題・課題の無い card・ATT&CK の表 (`internal/attack/enterprise.tsv`) に無い Technique・Tactic に属さない Technique・対象外の Tactic (`internal/attack/excluded.tsv`) への `attack.primary` は落ちる。
- 表に無い Technique を使うときは、先に `internal/attack/enterprise.tsv` に 1 行足す (`internal/attack/README.md`)。
- card を変えたら `make gen-attack` (Navigator layer と coverage の表) を走らせて commit する。layer が card と食い違うと `make test` が落ちる。
- 調査型の課題は ATT&CK の表に載るが、Navigator layer (Falco の検知の範囲) には数えない (ADR-0057 D8)。

## journey.yaml ⇔ 課題 README の drift 保証

`journey.yaml` (参加者向け narrative) と 課題ごとの `README.md` (operator 想定解) は
**別々に手書きされる**。両者の想定解手順が食い違うと参加者体験が壊れるため、以下で整合を担保する:

1. **challengeId 整合は起動時に自動検証済み**。`internal/catalog/journey.go` の `LoadJourneys`
   が各 `journey.yaml` の `challengeId` を catalog と突き合わせ、実在しない課題を指す journey は
   scoreboard 起動失敗 (fail-loud) になる。孤立した journey.yaml は本番に載らない。
2. **想定解 prose の drift は軽量運用で担保** (P15 スコープ): 課題の想定解 (steps / hints) を
   変更したら、同じ PR で `journey.yaml` と 課題 `README.md` の両方を更新する。content-lead が
   `/review-challenge` で両ファイルの手順一致を確認する。
   重い生成機構 (README → journey.yaml codegen 等) は現時点では**作らない** — 10 課題規模では
   レビューでの整合確認で十分で、生成器の維持コストが価値を上回るため。

> docsUrl は `/missions/<NN>-<slug>/` の相対パスで書く。docs は別ホスト (`docs.<suffix>`) に
> あるため、scoreboard は `DOCS_BASE_URL` env が非空なら journey API 応答で絶対 URL 化する
> (空なら相対のまま = local dev)。詳細は `internal/scoreboard/api/api.go` の `docsURL`。
