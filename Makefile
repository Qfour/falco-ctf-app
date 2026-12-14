# falco-ctf-app — application-side build / dev / deploy targets.
#
# Conventions:
#   REGISTRY/TAG control image naming. TAG defaults to the current git SHA.
#   For local k8s deploy: make load-colima then `helmfile -e local apply` in
#   falco-ctf-platform (canonical). `make deploy-local` installs just the two
#   app charts for app-only iteration.
#   For local CVE scan: make scan TAG=local (builds first automatically)

REGISTRY     ?= docker.io/falco-ctf
TAG          ?= $(shell git rev-parse --short HEAD)
# platform の release scan gate が読む。1 行のまま、継続行にしない (ADR-WS-0010 D8)
IMAGES       := scoreboard auth-policy collector ttyd ttyd-proxy challenge docs detect-grader
SYSDIG_URL   ?= https://app.au1.sysdig.com

# Go toolchain runs inside Docker (no local Go required). `test` uses
# `docker build` so it works under Colima too, where bind mounts of the
# host repo are not shared into the VM.
GO_IMAGE ?= golang:1.26-alpine

.PHONY: help dev dev-down build push load-colima deploy-local helm-dep-build lint check-seccomp check-chartparse check-flag-isolation check-namespace-ownership check-answers-secret check-answers-secret-selftest check-image-hygiene check-image-hygiene-selftest check-image-type-rule test e2e e2e-serve check-e2e-verdict tidy gen gen-home-fragments gen-tutorial-fragments gen-stories check-gen-stories gen-values gen-attack check-flags check-template-hex check-portal-render check-rules check-freshness check-adr check-dockerignore check-build-context check-go-base-digest check-apk-pins check-apk-pins-selftest clean scan check-apk-pins-lint fmt-check edition-practice check-retired-chart-values

help:
	@echo "Targets:"
	@echo "  dev             — docker compose up (scoreboard hot-reload on http://localhost:8000)"
	@echo "  dev-down        — docker compose down"
	@echo "  build           — docker build all images ($(REGISTRY)/<name>:$(TAG))"
	@echo "  push            — docker push all images"
	@echo "  load-colima     — load images into colima k3s containerd (local only)"
	@echo "  deploy-local    — helm upgrade --install scoreboard + auth-policy charts (local)"
	@echo "  helm-dep-build      — helm dependency build for every chart that declares one (P21 item 5: falco-ctf-common)"
	@echo "  lint                — helm-dep-build + helm lint all charts/ + check-seccomp + check-chartparse + check-flag-isolation + check-namespace-ownership + check-answers-secret + check-retired-chart-values (the charts refuse the values the S4 rename retired, ADR-0057 D1)"
	@echo "  check-seccomp       — fail if any rendered chart container's effective seccompProfile != RuntimeDefault"
	@echo "  check-chartparse    — self-test of scripts/lib/chartparse.py, the shared rendered-chart reader check-seccomp.py imports (cases + real ctf-user render + mutants)"
	@echo "  check-flag-isolation — fail if the ctf-user chart lets a flag reach the challenge container (ADR-0001 Verification 1)"
	@echo "  check-namespace-ownership — fail if any chart (except ctf-user) renders its own kind: Namespace (ADR-0011)"
	@echo "  check-answers-secret — fail if the scoreboard chart's answers Secret is reachable outside the scoreboard container, or the render allows a placement ADR-0056 D8 / D13 forbids"
	@echo "  check-image-hygiene — fail if the built challenge image's /opt/ctf/plant-seed/ snapshot carries flag/hash material or drifts from its real counterpart (ADR-0001 Verification 2-8), or if /opt/ctf/missions is not exactly <id>/fixtures/** (ADR-0026 V1-V3)"
	@echo "  check-image-hygiene-selftest — mutation test: derived images with one deliberate violation each must FAIL check-image-hygiene (ADR-0026 V6)"
	@echo "  test            — go test ./... (runs in $(GO_IMAGE) container)"
	@echo "  fmt-check       - fail if a Go file is not gofmt-formatted (scripts/fmt-check.sh; needs gofmt on the host; make test runs it in the container; ADR-0056 V88)"
	@echo "  e2e             — browser E2E (ADR-0031): real scoreboard + real Chromium in Dockerfile.e2e; verdict made on the host, needs python3 (advisory CI job: e2e)"
	@echo "  e2e-serve       — SEED=<name> [AS=user1] [E2E_PORT=8787] [STORY=nimbusbreach-full]: seeded portal with injected identity on 127.0.0.1 only (ADR-0031 D1 (a))"
	@echo "  check-e2e-verdict — planted-defect fixtures for the e2e verdict (ADR-0031 V6)"
	@echo "  tidy            — go mod tidy (runs in $(GO_IMAGE) container)"
	@echo "  gen             — regenerate Go types from OpenAPI specs (docs/openapi-*.yaml)"
	@echo "  gen-home-fragments — regenerate Portal Home tab HTML fragments (docs-site/home-fragments.yaml)"
	@echo "  gen-tutorial-fragments — regenerate Portal Tutorial tab HTML fragments (docs-site/tutorial-chapters.yaml)"
	@echo "  gen-stories     — regenerate stories/<id>/story.gen.yaml from its story.yaml (ADR-0055 D5, ADR-0057 D3; run before gen-values)"
	@echo "  check-gen-stories — fail naming each stories/<id>/story.gen.yaml that differs from what its source generates (writes nothing)"
	@echo "  gen-values      — regenerate challenge values.yaml / values-all.yaml / values-story-<name>.yaml from plant.sh + stories/"
	@echo "  gen-attack      — regenerate ATT&CK Navigator layer + coverage tables from challenges/*/card.yaml (ADR-0057 D2)"
	@echo "  edition-practice — CID=<cid>: re-render challenges/<cid>/edition/practice/ from its edition.yaml + template/ with scoreboard edition render --practice in Dockerfile.edition-practice (no Go on the host; ADR-0056 D20); commits nothing"
	@echo "  check-flags     — fail if real flags leak into tracked files or values are stale; + deploy-user.sh --flags-file validation tests + deploy-time missions allowlist (ADR-0026 V4, 3-8) selftest; + self-tests of the shared shell case-table reader scripts/lib/casetable.sh and the deploy-user.sh stub harness scripts/lib/deploy-user-harness.sh (app#509); + deploy-user.sh seat-grammar check against the shared case table (app#480); + deploy-user.sh challenge-id / story-name grammar check against their shared case tables (app#494); + the shell evidence-bundle digest against the shared case table and deploy-user.sh --evidence-dir / --evidence-digests with stub kubectl / helm (ADR-0056 V16 / V17 / V49 / V50); + fail on any tracked email outside the reserved domains (ADR-0034 V17); + fail on a tracked file with the header of an event's render output (scripts/check-edition-headers.sh + its self-test, ADR-0056 V84); + fail on a tracked path with the layout of an event's evidence bundle, evidence/<seat>/<cid>/<file> at any depth (same script and self-test, ADR-0056 V93); + deploy-user.sh, validate-flags-file.sh and assert-flag-isolation.sh refuse the names the S4 rename retired (scripts/check-retired-names.sh + its self-test, ADR-0057 D1)"
	@echo "  check-template-hex — fail if a raw hex color literal appears under view/templates/ (recursive: index.html + portal/*.tmpl; app#116 — single design-token source is static/tokens.css)"
	@echo "  check-portal-render — (macOS, optional; not in CI) run the portal evade-card render functions under jsc and assert ADR-0027 D6 (no clean claim for a non-current evade; dirty always shown; escaping)"
	@echo "  check-rules     — fail if a challenge references a non-existent Falco rule"
	@echo "  check-freshness — fail if a Dockerfile base image cycle is past EOL (needs network)"
	@echo "  check-dockerignore — fail if .dockerignore stops excluding decrypted/credential files (*.dec.yaml, *.dec.json, kubeconfig*, *.secret.*) or a tracked file matches them (app#322)"
	@echo "  check-build-context — fail if a git-tracked file is not in the repo-root Docker build context (.dockerignore evaluated by docker; needs docker; app#501)"
	@echo "  check-go-base-digest — fail unless every golang:<tag>@sha256:<digest> in the Dockerfiles and workflows is the same value (app#499; + selftest)"
	@echo "  check-apk-pins  — fail if an apk exact pin in any Dockerfile is no longer in its stage's base image index, or apk add uses a range / @edge / --repository, or a --upgrade pin is on a package the base does not have (ADR-0036 D1+D2+D5; absorbs check-e2e-pins; needs docker + network; also run daily by apk-pins.yaml)"
	@echo "  check-apk-pins-lint — offline: the real tree's grammar (D1 + F4), at least one pin, and the parser read every apk add, and every exact pin is in images/apk-pin-allowlist.txt or inside apk add --upgrade (D2 class check); file:line per violation (ADR-0036 V1+V2; own step in flag-guard)"
	@echo "  check-apk-pins-selftest — offline: the checker's own test: planted defects (vanished version, range, @edge, --repository, no pin) must fail, --lint must go red on them, and each D2 class check is caught when mutated away (ADR-0036 V1+V2)"
	@echo "  check-adr       — fail on ADR number collisions, filename/header drift, or docs/adr/README.md index gaps (#181); prints the next free ADR number on success"
	@echo "  scan            — sysdig-cli-scanner on all built images (SYSDIG_SECURE_API_TOKEN required)"
	@echo "  clean           — remove built images locally"

dev:
	docker compose up --build

dev-down:
	docker compose down

build:
	docker build -t $(REGISTRY)/scoreboard:$(TAG)  -f scoreboard/Dockerfile  .
	docker build -t $(REGISTRY)/auth-policy:$(TAG) -f auth-policy/Dockerfile .
	docker build -t $(REGISTRY)/collector:$(TAG)   -f collector/Dockerfile   .
	docker build -t $(REGISTRY)/ttyd:$(TAG)        -f images/ttyd/Dockerfile      images/ttyd
	docker build -t $(REGISTRY)/ttyd-proxy:$(TAG)  -f images/ttyd-proxy/Dockerfile .
	docker build -t $(REGISTRY)/challenge:$(TAG)   -f images/challenge/Dockerfile .
	docker build -t $(REGISTRY)/docs:$(TAG)        -f images/docs/Dockerfile        .
	docker build -t $(REGISTRY)/detect-grader:$(TAG) -f images/detect-grader/Dockerfile images/detect-grader
	$(MAKE) check-image-hygiene

# check-image-hygiene first: prod is CI-free and an operator runs `make push` by
# hand, so an image that was never through V1-V3 (e.g. `make build` failed) must
# not be pushable (ADR-0026). It checks the challenge image about to be pushed.
push: check-image-hygiene
	@for img in $(IMAGES); do docker push $(REGISTRY)/$$img:$(TAG); done

load-colima: build
	./scripts/build-and-load.sh

# App-only cluster iteration. The full local stack (ingress / dex / oauth2-proxy
# / falco) comes from falco-ctf-platform `helmfile -e local apply`; this installs
# just the two app charts with local-equivalent values (images tagged :dev via
# make load-colima). Namespaces are created by the charts.
deploy-local: helm-dep-build
	helm upgrade --install scoreboard charts/scoreboard -n scoreboard \
	  --set image.tag=dev \
	  --set env.expectedEmailDomain=ctf.local \
	  --set persistence.storageClassName=local-path \
	  --set ingress.host=scoreboard.192.168.64.2.nip.io --set ingress.tls=true \
	  --set ingress.journeyHost=scoreboard.192.168.64.2.nip.io \
	  --set ingress.authSignin='http://auth.192.168.64.2.nip.io/oauth2/start?rd=$$scheme://$$host$$escaped_request_uri'
	@# ADR-0034 D2: auth-policy refuses to start without a roster, so the dev
	@# roster Secret (key roster.yaml) must exist before the pod. The dev admin
	@# must NOT be a roster seat's canonical email (startup error), hence
	@# admin@ctf.local and not user1@ctf.local.
	kubectl -n auth-policy create secret generic auth-policy-roster \
	  --from-file=roster.yaml=scripts/dev-roster.yaml --dry-run=client -o yaml | kubectl apply -f -
	helm upgrade --install auth-policy charts/auth-policy -n auth-policy \
	  --set image.tag=dev \
	  --set env.expectedEmailDomain=ctf.local --set env.adminEmails=admin@ctf.local

# P21 item 5 (REFACTORING.md): charts/{scoreboard,auth-policy,collector,docs,
# ctf-user} pull in the charts/falco-ctf-common library chart
# (securityContext / default-deny NetworkPolicy / labels / image named
# templates — step1 landed the first two, step2 added labels+image and
# onboarded docs+ctf-user) via a local `file://../falco-ctf-common`
# dependency in their Chart.yaml. Helm resolves file:// dependencies onto disk
# (charts/<chart>/charts/falco-ctf-common-*.tgz + Chart.lock) — this is a NEW
# step in the local dev loop: without it, `helm lint`/`helm template`/`helm
# upgrade` on any of those five charts fails with "found in Chart.yaml, but
# missing in charts/ directory". The only chart with no `dependencies:` key
# is falco-ctf-common itself — the loop below is a harmless no-op for it.
# Safe to re-run; only touches the gitignored charts/<chart>/charts/ vendor
# dirs + Chart.lock.
helm-dep-build:
	@for c in charts/*; do \
	  if grep -q '^dependencies:' "$$c/Chart.yaml" 2>/dev/null; then \
	    echo "== helm dependency build $$c =="; \
	    helm dependency build "$$c"; \
	  fi \
	done

lint: helm-dep-build check-seccomp check-chartparse check-flag-isolation check-namespace-ownership check-answers-secret check-retired-chart-values
	@for c in charts/*; do echo "== $$c =="; helm lint "$$c"; done

# Hard Invariant guard (see .claude/rules/falco-ctf-app-conventions.md
# "SecurityContext"): every rendered chart's containers must have an
# effective seccompProfile.type of RuntimeDefault. helm lint/template alone
# don't inspect content, so without this a Pod-level seccompProfile
# regression (e.g. charts/ctf-user/templates/pod.yaml) would go undetected.
check-seccomp:
	python3 scripts/check-seccomp.py

# Self-test of the reader check-seccomp.py (and later chart checks) share:
# block/flow style, the three container groups, fail-closed on unsupported
# syntax, the seccomp decision itself, and mutants of the reader and of
# check-seccomp.py that the cases must turn red. Renders charts/ctf-user, so it
# needs the vendored dependency (helm-dep-build).
check-chartparse: helm-dep-build
	python3 scripts/test-chartparse.py

# ADR-0001 (Option B) Verification 1: allowlist-type static assert that no
# flag ever reaches the `challenge` container (env/envFrom/volumeMount/Role)
# across every render-matrix scope. See scripts/check-flag-isolation.sh.
check-flag-isolation:
	./scripts/check-flag-isolation.sh

# ADR-0011 follow-up (platform#111): fail if any chart (except ctf-user,
# which the ADR explicitly excludes) renders its own kind: Namespace object.
# Namespace ownership for auth-policy/collector/scoreboard/docs is now the
# sole responsibility of platform's `namespaces` bootstrap release — see
# scripts/check-namespace-ownership.sh and docs/adr/0011-namespace-bootstrap-single-owner.md.
check-namespace-ownership:
	./scripts/check-namespace-ownership.sh

# ADR-0056 V2 / D13: the answers table's Secret (charts/scoreboard answersSecret) is
# mounted into the scoreboard container only, and the render refuses the placements
# D8 / D13 forbid. The default render never enables it, so without this the template
# branch is never rendered in CI. Needs the vendored dependency (helm-dep-build).
check-answers-secret: helm-dep-build check-answers-secret-selftest
	./scripts/check-answers-secret.sh

# The structural check of check-answers-secret.sh run against a hand-written good
# render and deliberately wrong ones (a second container or an initContainer that
# mounts the volume, no readOnly, ...): each must be refused. No helm needed.
check-answers-secret-selftest:
	python3 -I scripts/check-answers-secret.py --selftest

# ADR-0057 D1 / V1: the charts refuse at render time the values the S4 rename retired
# (templates/retired-values.yaml of charts/scoreboard and charts/ctf-user). Needs the
# vendored dependency (helm-dep-build).
check-retired-chart-values: helm-dep-build
	./scripts/check-retired-chart-values.sh

# ADR-0001 Verification 2-8 / DoD 15: re-verify the challenge image's
# /opt/ctf/plant-seed/ build-time snapshot at every build (fail-closed —
# prod is CI-free, so `build` is the only gate that always runs; see
# scripts/check-image-hygiene.sh for why this can't live in CI alone).
check-image-hygiene:
	./scripts/check-image-hygiene.sh $(REGISTRY)/challenge:$(TAG)

# ADR-0026 V6: proves check-image-hygiene.sh can actually fail (23 cases:
# derived images with one deliberate violation each, plus build-context cases).
# Not part of `make build` (it builds extra throwaway images); CI's image-hygiene
# job runs it after the check. It TEMPORARILY EDITS challenges/ and restores it
# with `git checkout`: never run it on a tree with uncommitted changes under
# challenges/, and never in parallel with another run.
check-image-hygiene-selftest:
	./scripts/test-check-image-hygiene.sh $(REGISTRY)/challenge:$(TAG)

test:
	docker build -f Dockerfile.test --progress=plain -t falco-ctf/gotest:local .

# ADR-0056 F-fmt (V88): fail if a Go file is not gofmt-formatted. Needs gofmt on the
# host; where there is none, `make test` runs the same check in its container.
fmt-check:
	./scripts/fmt-check.sh .

# Browser E2E (ADR-0031). Not part of `make test`: that only COMPILES the
# e2e-tagged code (`go vet -tags e2e`). The E2E cases run inside a BuildKit RUN
# with no network; BuildKit exports nothing from a failed RUN, so the run script
# always exits 0 and leaves `go test -json` + its exit code in the export dir, and
# scripts/e2e-verdict.py judges them HERE, fail-closed: exit code, this run's id and
# SHA (a stale or cached verdict is refused; "<sha>-dirty" when the work tree has
# uncommitted changes, since the build context is the tree), no skip, and the set of passed tests
# equal to internal/e2e/expected_tests.txt. E2E_OUT is fixed (it is rm -rf'd):
# `override` makes the assignment win over `make e2e E2E_OUT=...` and over an
# E2E_OUT in the environment (under `make -e`), which a plain `:=` does not.
override E2E_OUT := .e2e-out
e2e:
	rm -rf $(E2E_OUT)
	mkdir -p $(E2E_OUT)
	@run_id="$$(date +%s)-$$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"; \
	sha="$$(git rev-parse HEAD)"; \
	if [ -n "$$(git status --porcelain)" ]; then sha="$$sha-dirty"; echo "warning: uncommitted changes — the verdict is for the work tree, not for HEAD" >&2; fi; \
	echo "== make e2e: run $$run_id, HEAD $$sha =="; \
	docker build -f Dockerfile.e2e --target export --progress=plain \
	  --build-arg E2E_RUN_ID="$$run_id" --build-arg E2E_GIT_SHA="$$sha" \
	  -o $(E2E_OUT) . || exit 1; \
	python3 scripts/e2e-verdict.py --dir $(E2E_OUT) --expected internal/e2e/expected_tests.txt \
	  --run-id "$$run_id" --sha "$$sha"

# The same child + proxy + seed as `make e2e`, for a person (or Claude in
# Chrome) to look at. The one published port is bound to the host's loopback
# (-p 127.0.0.1:...), and the container is read-only, capability-less and
# non-root. The charset checks on SEED / AS below are an early, readable error,
# not a boundary (make expands the values into the recipe before any shell sees
# them); the boundary is the e2e-serve binary, which validates SEED, AS
# (harness.EmailFor) and E2E_PORT again. Until ADR-0031 stage P is complete
# (D1 (a) (i)-(v)), only a person opens this — not Claude in Chrome.
E2E_PORT ?= 8787
# AS is make's built-in name for the assembler (default "as"), so `?=` would keep
# that: take it from the command line only, else user1.
E2E_USER := $(if $(filter command line,$(origin AS)),$(AS),user1)
# STORY (ADR-0057 S7b): the story under stories/ the seeded scoreboard scores, from the
# command line only (like AS, so a STORY in the environment does not pick it); default the
# 9/3 story. The binary checks it again (catalog.ValidStoryName). SEED=fresh works with any
# story; clean-05 / dirty-05 need 05-silent-search in it.
E2E_STORY := $(if $(filter command line,$(origin STORY)),$(STORY),nimbusbreach-full)
e2e-serve:
	@case "$(SEED)" in ''|*[!a-z0-9-]*|-*) echo "error: SEED=<name> is required ([a-z0-9-]); see internal/e2e/harness/seed.go (fresh, clean-05, dirty-05)" >&2; exit 2;; esac
	@case "$(E2E_USER)" in ''|*[!a-z0-9-]*|-*|*-|??????????????????????????????????????????????????????*) echo "error: AS must match ^[a-z0-9]([a-z0-9-]{0,51}[a-z0-9])?$$ (a seat: 1 to 53 characters, ending in a letter or digit)" >&2; exit 2;; esac
	@case "$(E2E_PORT)" in ''|*[!0-9]*) echo "error: E2E_PORT must be a number >= 1024" >&2; exit 2;; esac
	@case "$(E2E_STORY)" in ''|*[!a-z0-9-]*|-*|*-) echo "error: STORY must be a story name under stories/ ([a-z0-9-], not starting or ending with -)" >&2; exit 2;; esac
	docker build -f Dockerfile.e2e --target serve -t falco-ctf/e2e-serve:local .
	docker run --rm --name falco-ctf-e2e-serve \
	  -p 127.0.0.1:$(E2E_PORT):$(E2E_PORT) \
	  --read-only --tmpfs /tmp:rw,mode=1777 --cap-drop ALL --security-opt no-new-privileges \
	  -e SEED=$(SEED) -e AS=$(E2E_USER) -e E2E_PORT=$(E2E_PORT) -e STORY=$(E2E_STORY) \
	  falco-ctf/e2e-serve:local

check-e2e-verdict:
	./scripts/check-e2e-verdict.sh

# Uses a `docker build -o .` export stage so it works under Colima (which
# does not share the host repo path into its VM by default).
tidy:
	docker build -f Dockerfile.tidy --target export -o . .

# Re-generates internal/*/oapi/types.gen.go from docs/openapi-*.yaml.
# Commit the result; CI diff-check will catch spec/code drift.
gen:
	docker build -f Dockerfile.gen --target export -o . .

# Regenerates internal/scoreboard/view/homefragments_gen.go from docs-site/docs/*.md
# + challenges/<NN>-<slug>/rule-explain.md, per docs-site/home-fragments.yaml
# (content-lead's contract). Commit the result.
gen-home-fragments:
	docker build -f Dockerfile.gen-home-fragments --target export -o . .

# Regenerates internal/scoreboard/view/tutorialfragments_gen.go from
# docs-site/docs/{index,cheatsheet}.md + docs-site/tutorial/*.md, per
# docs-site/tutorial-chapters.yaml (content-lead's contract, P24). Commit
# the result.
gen-tutorial-fragments:
	docker build -f Dockerfile.gen-tutorial-fragments --target export -o . .

# ADR-0055 D5 / ADR-0057 D3: stories/<id>/story.gen.yaml from that directory's story.yaml,
# by cmd/gen-stories in Dockerfile.gen-stories (the export stage, as
# gen-home-fragments does; no Go on the host, no network in the generator's build or run).
# Run it before gen-values, which reads the generated files. Commit the result.
# check-gen-stories is the same run with --check. Both fail on a directory of stories/
# with no story.yaml (S2c: the scoreboard refuses its story.gen.yaml too) and on a tree with
# no source at all (a wrong root does not read as "nothing to generate"). `go test ./...`
# runs the same --check on the committed tree (cmd/gen-stories/realtree_test.go), in the required test job.
gen-stories:
	docker build -f Dockerfile.gen-stories --target export -o . .

check-gen-stories:
	docker build -f Dockerfile.gen-stories --target check --progress=plain .

gen-values:
	./challenges/gen-values.sh

# ADR-0056 D20 (A4e-3b): the practice edition of one investigate challenge, rendered by
# `scoreboard edition render --practice` inside Dockerfile.edition-practice (the export stage, as
# `make gen` does; no Go on the host, no network in the build of the binary or in the render).
# The export goes to a new temporary directory and not to `-o .`: an export is written over what
# is there and removes nothing, so a file the new render no longer makes would stay behind in
# practice/. Only after the build succeeded is the host's practice/ replaced by the exported one,
# by the steps of internal/edition's replaceTreeAtomic: the export is moved to a temporary name in
# challenges/<cid>/edition/ (the same directory, so the last step is a rename), the practice/
# that is there is moved aside to a second name, the new one is renamed to practice/, and what was
# moved aside is removed. A failure on the way moves it back (practice/ is as it was), and a
# practice/ that was not there is made. Each step tests its own status (the recipe has no -e).
# CID is checked here for an early, readable error; the command checks it again. Nothing is
# committed: review `git diff`, then commit by hand.
edition-practice:
	@case "$(CID)" in ''|-*|*[!a-z0-9-]*) echo "error: CID=<challenge id> is required (an investigate challenge with challenges/<cid>/edition/)" >&2; exit 2;; esac
	@test -d "challenges/$(CID)/edition" || { echo "error: challenges/$(CID)/edition/ does not exist" >&2; exit 2; }
	@ed="challenges/$(CID)/edition"; dest="$$ed/practice"; \
	tmp="$$ed/.practice.tmp-make-$$$$"; old="$$ed/.practice.old-make-$$$$"; \
	out="$$(mktemp -d)" || exit 1; \
	if [ -z "$$out" ] || [ ! -d "$$out" ]; then echo "error: no temporary directory for the export" >&2; exit 1; fi; \
	trap 'rm -rf "$$out" "$$tmp"' EXIT; \
	docker build -f Dockerfile.edition-practice --target export --build-arg CID="$(CID)" -o "$$out" . || exit 1; \
	new="$$out/challenges/$(CID)/edition/practice"; \
	if [ ! -d "$$new" ] || [ -z "$$(ls -A "$$new")" ]; then echo "error: the export holds no practice/ of $(CID)" >&2; exit 1; fi; \
	for p in "$$tmp" "$$old"; do if [ -e "$$p" ] || [ -L "$$p" ]; then echo "error: $$p is in the way (remove it)" >&2; exit 1; fi; done; \
	mv "$$new" "$$tmp" || { echo "error: the export could not be moved beside practice/; practice/ is as it was" >&2; exit 1; }; \
	had=0; \
	if [ -e "$$dest" ] || [ -L "$$dest" ]; then \
	  if [ -L "$$dest" ] || [ ! -d "$$dest" ]; then echo "error: $$dest is not a directory (a link or a file is not replaced)" >&2; exit 1; fi; \
	  mv "$$dest" "$$old" || { echo "error: practice/ could not be moved aside; it is as it was" >&2; exit 1; }; \
	  had=1; \
	fi; \
	if [ -e "$$dest" ] || [ -L "$$dest" ] || ! mv "$$tmp" "$$dest"; then \
	  if [ "$$had" = 1 ]; then \
	    if [ -e "$$dest" ] || [ -L "$$dest" ] || ! mv "$$old" "$$dest"; then echo "error: the earlier practice/ could not be moved back: it is $$old (move it back to $$dest, do not remove it)" >&2; exit 1; fi; \
	  fi; \
	  echo "error: the new practice/ could not be put in place; practice/ is as it was" >&2; exit 1; \
	fi; \
	if [ "$$had" = 1 ] && ! rm -rf "$$old"; then echo "warning: practice/ is the new render; the earlier one, moved aside, could not be removed (remove it): $$old" >&2; fi; \
	echo "== $$dest/ is the new render: review git diff, then commit it =="

# Regenerates challenges/attack-navigator-layer.json + challenges/ATTACK-COVERAGE.md and
# stories/*/attack-coverage.md from attack.primary of challenges/*/card.yaml and the pinned
# ATT&CK table internal/attack/*.tsv (ADR-0057 D2; investigate challenges are not in the
# Navigator layer, D8). Idempotent. `go test ./internal/catalog/` is red on a stale layer.
gen-attack:
	python3 scripts/gen-attack-layer.py

check-flags:
	./scripts/check-flags.sh
	./scripts/check-flags-file-validation.sh
	./scripts/test-casetable-lib.sh
	./scripts/test-deploy-user-harness.sh
	./scripts/check-seat-grammar.sh
	./scripts/check-deploy-user-ids.sh
	./scripts/check-retired-names.sh
	./scripts/check-evidence-digest.sh
	./scripts/check-deploy-user-evidence.sh
	./scripts/check-missions-allowlist-assert.sh
	./scripts/check-story-seat-readers.sh
	./scripts/test-check-image-hygiene.sh --type-rule-only
	./scripts/check-emails.sh
	./scripts/check-emails-selftest.sh

# ADR-0056 V22, docker-free: the `type:` rule of the challenge image builder and of
# check-image-hygiene.sh V2 (extracted from the real files, run on synthetic trees)
# and the V1 reference set. The same step runs in CI's required flag-guard job; the
# image-based part of the selftest stays in check-image-hygiene-selftest.
check-image-type-rule:
	./scripts/test-check-image-hygiene.sh --type-rule-only

check-template-hex:
	./scripts/check-template-hex.sh

# jsc (JavaScriptCore) ships with macOS; not part of `make test` / CI.
check-portal-render:
	./scripts/check-portal-render.sh

check-rules:
	./scripts/check-challenge-rules.sh

check-freshness:
	./scripts/check-freshness.sh

check-adr:
	./scripts/check-adr-numbers.sh

# app#322 (ADR-0031 H1 (h)): .dockerignore must keep excluding decrypted /
# credential files from every build context. --selftest proves the guard
# rejects broken inputs. See scripts/check-dockerignore.sh.
check-dockerignore:
	./scripts/check-dockerignore.sh
	./scripts/check-dockerignore.sh --selftest

# app#501: the build context (what .dockerignore lets into `make test`) must hold
# every tracked file, or a test inside the build cannot read it. Evaluated by
# docker itself; --selftest proves a dropped tracked file and an empty context
# fail. See scripts/check-build-context.sh.
check-build-context:
	./scripts/check-build-context.sh
	./scripts/check-build-context.sh --selftest

# app#499: the Go builder is written in every Dockerfile and in checks.yaml's
# container.image; one lagging copy scans or builds with another Go. The set is
# derived from `git ls-files`, so there is no list to keep. See
# scripts/check-go-base-digest.sh.
check-go-base-digest:
	./scripts/check-go-base-digest.sh
	./scripts/check-go-base-digest.sh --selftest

# ADR-0036 D1 + D5: needs docker and network (the pins are compared with the index inside
# each stage's base image). --lint (the real tree's grammar, pin count and coverage) and
# --selftest (the checker's own test) are offline and run as two steps in the flag-guard job.
check-apk-pins:
	./scripts/check-apk-pins.sh

check-apk-pins-lint:
	./scripts/check-apk-pins.sh --lint

check-apk-pins-selftest:
	./scripts/check-apk-pins.sh --selftest

scan: build
	@command -v sysdig-cli-scanner >/dev/null 2>&1 || \
	  { echo "error: sysdig-cli-scanner not found — install from https://docs.sysdig.com/en/docs/sysdig-secure/vulnerabilities/pipeline/"; exit 1; }
	@[ -n "$$SYSDIG_SECURE_API_TOKEN" ] || \
	  { echo "error: SYSDIG_SECURE_API_TOKEN is not set"; exit 1; }
	@SCAN_FAIL=0; for img in $(IMAGES); do \
	  echo "==> scanning $(REGISTRY)/$$img:$(TAG)"; \
	  sysdig-cli-scanner --apiurl $(SYSDIG_URL) $(REGISTRY)/$$img:$(TAG) || SCAN_FAIL=1; \
	done; exit $$SCAN_FAIL

clean:
	@for img in $(IMAGES); do docker rmi -f $(REGISTRY)/$$img:$(TAG) 2>/dev/null || true; done
