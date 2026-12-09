# 開発フロー正典 (dev-flow)

全変更パターンのフロー・ゲート・コマンドはここが唯一の正典。
CLAUDE.md は概要のみ持ち、詳細はこのファイルを参照する。

## パターン自動判定

`git diff --name-only main...HEAD` の結果から判定。
複数パターン混在時は優先順: **A > D > B > C**

| 変更ファイル | パターン |
|---|---|
| `cmd/**`, `internal/**`, `go.mod`, `go.sum`, `scoreboard/Dockerfile`, `auth-policy/Dockerfile` | **A: Go コード** |
| `images/*/Dockerfile`, `Dockerfile.test`, `Dockerfile.tidy`, `Dockerfile.gen`, `Dockerfile.e2e`, `Dockerfile.edition-practice` | **D: イメージ** |
| `charts/**` のみ | **B: Chart** |
| `challenges/**` のみ | **C: Challenge** |

Stop hook (`scripts/claude-hook-stop.sh`) がセッション終了時に自動判定して
必要なゲートを走らせる。

---

## パターン A: Go コード変更 (`cmd/`, `internal/`)

```mermaid
flowchart TD
  A["[Sonnet] コード修正\nPostEdit: go vet 自動"] --> B["make test\nStop hook で自動"]
  B -->|fail| A
  B -->|pass| C{イメージ変更あり?}
  C -->|ロジック変更のみ| D["/commit (Haiku)"]
  C -->|Dockerfile 等も変更| E["make scan TAG=local\nbuild も自動実行"]
  E -->|CVE あり| F["/sysdig-remediate <image>"]
  F --> A
  E -->|Clean| D
  D --> G{auth-policy/scoreboard\ningest に触れた?}
  G -->|Yes| H["/security-audit"]
  G -->|No| I["/review-code"]
  H --> I
  I --> J["PR 作成"]
```

| ゲート | タイミング | 必須 | コマンド |
|---|---|---|---|
| go vet | PostEdit 自動 | ✅ | `scripts/claude-hook-postedit.sh` |
| make test | Stop 自動 | ✅ | `make test` |
| make scan | build 後 (手動) | イメージ変更時 | `make scan TAG=local` |
| /security-audit | PR 直前 | auth-policy/ingest 触れた時、または `internal/store` の `migrations` スライスに新規エントリを追加した時 (ADR-0020 — 採点真正性テーブルの防波堤) | `/security-audit` |
| security-engineer レビュー | PR 直前 | `internal/dnsname/**` (test を含む。ADR-0047。CSP の `frame-ancestors` に連結される値と `--dns-suffix` / `--app-host` の文法の 1 定義。変更の規則は conventions の契約表「DNS 名の文法 (ADR-0047)」行) を変える時 ✅ | `/security-audit` (または `/review-5x` の R1) |
| security-engineer レビュー | PR 直前 | `internal/ttydproxy/**` と `cmd/ttyd-proxy/**` (test を含む。ADR-0044 / ADR-0048。ttyd-proxy は root shell の前段で、CSP の `frame-ancestors` の文法と WebSocket Upgrade の Origin の検査点) を変える時 ✅ | `/security-audit` (または `/review-5x` の R1) |
| security-engineer レビュー | PR 直前 | `internal/sourcehygiene/**` または `internal/hintleak/**` (test と testdata を含む)、`scripts/sourcehygiene-scan.py` / `scripts/test-sourcehygiene-scan.sh` (ADR-0045。platform / workspace が同じ規則を当てる参照 scanner と mutant harness) を変える時 ✅ (ADR-0043。hintleak は I16 の n-gram 検査の本体で、述語は sourcehygiene の表を import する。表・文脈規則・bidi・test の変更は採点境界 V8 / I16 の変更。test を消す PR も I16 を弱める) | `/security-audit` (または `/review-5x` の R1) |
| security-engineer レビュー | PR 直前 | 無料で見える文の閉じた表の test 2 本 (`internal/scoreboard/api/storytext_table_test.go`・`internal/scoreboard/api/journeyrow_table_test.go`) を変える時 ✅ (I16 の機構 (4)。ADR-0057 追補 17 (1)。行を「対象外」に移すと V20 / V21 の Target が減る) | `/security-audit` (または `/review-5x` の R1) |
| security-engineer レビュー | PR 直前 | `Makefile` の `IMAGES :=` の行または `docker build -t $(REGISTRY)/…` の build 行、`internal/contracttable/buildline*.go`、`internal/contracttable/testdata/build-path-cases.tsv`、`scripts/check-no-tracked-links.sh` を変える時 ✅ (ADR-0054。release が docker daemon に送る context を決める面。`-f` の付け替えや context の拡大は Dockerfile を触らずに release の context を変える。test と表を消す PR も検査を弱める) | `/security-audit` (または `/review-5x` の R1) |
| /review-code | PR 直前 | ✅ | `/review-code` |

---

## パターン B: Chart 変更 (`charts/`)

```mermaid
flowchart TD
  A["[Sonnet] chart 修正\nPostEdit: helm lint + template 自動"] --> B["Stop hook: make lint"]
  B -->|fail| A
  B -->|pass| C["/commit (Haiku)"]
  C --> D["/review-manifests (render を確認)"]
  D --> E["PR 作成"]
```

`make build` / `make scan` は不要 (イメージ変更なし)。
deploy/ kustomize は廃止 — k8s マニフェストは `charts/{scoreboard,auth-policy,ctf-user}` の Helm chart が正典。

| ゲート | タイミング | 必須 | コマンド |
|---|---|---|---|
| helm lint + template | PostEdit 自動 | ✅ | `scripts/claude-hook-postedit.sh` |
| make lint | Stop 自動 | ✅ | `make lint` (helm lint charts/*) |
| /review-manifests | PR 直前 | ✅ | `/review-manifests` |

---

## パターン C: Challenge 追加 (`challenges/<NN>-<slug>/`)

```mermaid
flowchart TD
  A["[challenge-author] スケルトン生成\n+ falco-rule.yaml レビュー"] --> B["[Sonnet] fixtures/values.yaml\nREADME 仕上げ\nPostEdit: schema 検証 自動"]
  B --> C["make dev → /api/state 確認"]
  C -->|catalog エラー| B
  C -->|OK| D["/commit (Haiku)"]
  D --> E["/review-challenge"]
  E --> F["PR 作成"]
```

`make build` / `make scan` は不要 (challenges/ はイメージ非依存)

| ゲート | タイミング | 必須 | コマンド |
|---|---|---|---|
| falco-rule.yaml schema | PostEdit 自動 | ✅ | `scripts/claude-hook-postedit.sh` |
| /api/state 確認 | 手動 | ✅ | `make dev` → curl /api/state |
| /review-challenge | PR 直前 | ✅ | `/review-challenge` |
| security-engineer レビュー | PR 直前 | `challenges/*/fixtures/**` または `journey.yaml` の `hints[]` を変える時 ✅ (ADR-0026 V8 / I16。n-gram 検査 `internal/hintleak` は逐語一致しか捕まえない。言い換えによるヒント漏えいは文面レビューだけが防ぐ) | `/security-audit` (または `/review-5x` の R1) |

---

## パターン D: イメージ変更 (`images/*/`, `Dockerfile.*`)

```mermaid
flowchart TD
  A["[Sonnet] Dockerfile 修正\nPostEdit: docker build --check 自動"] --> B["make scan TAG=local\nbuild も自動実行"]
  B -->|CVE あり| C["/sysdig-remediate <image>"]
  C --> A
  B -->|Clean| D["/commit (Haiku)"]
  D --> E["/security-audit\nDockerfile は常に必須"]
  E --> F["PR 作成"]
```

| ゲート | タイミング | 必須 | コマンド |
|---|---|---|---|
| docker build --check | PostEdit 自動 | ✅ | `scripts/claude-hook-postedit.sh` |
| make scan | 手動 | ✅ | `make scan TAG=local` |
| /security-audit | PR 直前 | ✅ 常に必須 | `/security-audit` |

---

## 全ゲート早見表

| ゲート | A | B | C | D |
|---|---|---|---|---|
| go vet (PostEdit) | ✅ 自動 | — | — | — |
| helm lint + template (PostEdit) | — | ✅ 自動 | — | — |
| falco-rule schema (PostEdit) | — | — | ✅ 自動 | — |
| docker build --check (PostEdit) | — | — | — | ✅ 自動 |
| make test (Stop) | ✅ 自動 | — | — | — |
| make lint (Stop) | — | ✅ 自動 | — | — |
| scan 未実施 警告 (Stop) | イメージ変更時 | — | — | ✅ |
| secret 検出 (PreCommit) | ✅ blocking | ✅ blocking | ✅ blocking | ✅ blocking |
| make scan | イメージ変更時 | — | — | ✅ 必須 |
| /review-code | ✅ 必須 | — | ✅ 必須 | — |
| /review-manifests | — | ✅ 必須 | — | — |
| /review-challenge | — | — | ✅ 必須 | — |
| /security-audit | auth触れた時、`internal/ttydproxy/**` / `cmd/ttyd-proxy/**` (ADR-0048)、`internal/dnsname/**` (ADR-0047)、`internal/hintleak/**` / `internal/sourcehygiene/**` (ADR-0043)・`scripts/sourcehygiene-scan.py` / `scripts/test-sourcehygiene-scan.sh` (ADR-0045)、閉じた表の test 2 本 (`internal/scoreboard/api/storytext_table_test.go`・`journeyrow_table_test.go`、ADR-0057 追補 17 (1)) | — | fixtures/ か `hints[]` を変えた時 ✅ (V8) | ✅ 必須 |

---

## CVE 調査・修正フロー (パターン A/D)

```bash
# make scan 後に scan-logs/ から resultId を確認
ls scan-logs/

# CVE 調査 (pipeline-only 環境: findings API が空になるため resultId から直接取得)
/headless-cloud-security:sysdig-investigate [image-name]

# CVE 修正 PR 生成
/headless-cloud-security:sysdig-remediate <image-name>
```

pipeline-only 環境では SysQL の findings API が空。
`scan-logs/` の resultId を使って `get_scan_result` で直接 CVE を取得すること。

---

## CI との役割分担

| チェック | ローカル | CI |
|---|---|---|
| go test | Stop hook 自動 | PR blocking (test) |
| helm lint + template | Stop hook 自動 | PR blocking (chart-lint) |
| flag/values hygiene | pre-commit hook | PR blocking (flag-guard) |
| image build | `make build` (scan に内包) | 全 PR |
| CVE scan | `make scan` — 主チェック | PR blocking |
| image push | なし | main マージ・tag push のみ |

ローカルの `make scan` は PR 前の検査 (native arch の build を scan する。`--platform linux/amd64`・`--no-cache` の release の build ではない)。CI scan は安全網。**release の gate は platform の `scripts/scan-release-images.sh` (workspace ADR-WS-0010。push する image そのものを scan し、不合格なら push しない)。**

⚠ **`go test` 行の「Stop hook 自動」は `make test` (= `Dockerfile.test` でコンテナ実行、
`falco-go` skill 参照) を指す。** ホストで素の `go test ./...` を直接叩く経路
(コンテナを経由しない) では、I15 (`internal/apispec/ingressparity` /
`internal/scoreboard/ingress_journey_parity_test.go`、ADR-0021) の検査が
`helm` の不在で **`t.Skip` — 失敗ではなく静かにスキップ**される
(`requireHelm`/`requireHelmForIngressJourney` が `exec.LookPath("helm")` を見て
分岐)。ホストに `helm` が入っていれば素の `go test` でも動くが、それは偶然の一致に
過ぎない — **I15 が実際に検査していることの保証は `make test` (Dockerfile.test 経由、
`go install helm.sh/helm/v3/cmd/helm@<pin>` 同梱) のみ**。「`go test ./...` が緑だった」
を「I15 が通った」と読み替えないこと。

例外 (意図的): **V12 (`internal/apispec/ingressparity/authurl_test.go`、ADR-0034) は
`helm` が無いと `t.Skip` ではなく `t.Fatal` で FAIL する** (`v12MustHelm`)。skip された
V12 は「どの Ingress も認証されている」を静かに緑にしてしまうため。ホストで素の
`go test ./...` を回して V12 で落ちたら、コードの不具合ではなく `helm` の不在
(または `helm dependency build` 未実行) を疑う。`make test` では `Dockerfile.test` が
helm を同梱して依存を解決するので起きない。
