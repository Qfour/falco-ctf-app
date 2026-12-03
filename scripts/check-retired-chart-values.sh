#!/usr/bin/env bash
# ADR-0057 D1 / V1 (stage S4f): the charts refuse, at render time, the values the S4 rename
# retired (templates/retired-values.yaml of charts/scoreboard and charts/ctf-user):
#
#   charts/scoreboard  env.<old name of storyFile>, also empty    -> helm template fails, `ADR-0057 D1`
#                      <old name of the helmfile's scoreboardStory> -> the same
#   charts/ctf-user    the old values key (an old generated file)  -> the same
#                      challengeId=<old mode><name>                 -> the same
#
# with a control per chart (the new names render), and a self-test: a copy of the chart
# without retired-values.yaml must render every refused input (so the refusal is that file's,
# not an accident of the input). The old names are written once, as OLD_* below:
# cmd/rename-story's map keeps exactly these four literals in this file.
#
# Needs helm and the vendored dependencies (make helm-dep-build). Usage:
# ./scripts/check-retired-chart-values.sh   (make lint; CI chart-lint)
set -euo pipefail
cd "$(dirname "$0")/.."
REPO_ROOT="$(pwd)"

OLD_ENV_KEY='scenarioFile'
OLD_HELMFILE_KEY='scoreboardScenario'
OLD_VALUES_KEY='scenario'
OLD_MODE='scenario:'
MARK='ADR-0057 D1'
STORY_NAME='nimbusbreach-full'

command -v helm >/dev/null || { echo "FAIL: helm is not on PATH (this check renders the charts)" >&2; exit 1; }
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
RC=0
fail() { echo "  FAIL: $1" >&2; RC=1; }
pass() { echo "  ok:   $1"; }

STORY_VALUES="${REPO_ROOT}/challenges/values-story-${STORY_NAME}.yaml"
[[ -f "${STORY_VALUES}" ]] || { echo "FAIL: ${STORY_VALUES} not found (make gen-values)" >&2; exit 1; }
printf '%s:\n  missions:\n    - 01-initial-recon\n' "${OLD_VALUES_KEY}" > "${WORK}/old-values.yaml"

# render <chart dir> <args...> -> RENDER_RC, RENDER_OUT
render() {
  local chart="$1"
  shift
  set +e
  RENDER_OUT="$(helm template "${chart}" "$@" 2>&1)"
  RENDER_RC=$?
  set -e
}
# refused <label> <chart dir> <args...>: helm template must fail, saying MARK.
refused() {
  local label="$1"
  shift
  render "$@"
  if [[ "${RENDER_RC}" -eq 0 ]]; then
    fail "${label}: helm template ACCEPTED it (want a render-time fail saying '${MARK}')"
  elif ! grep -qF "${MARK}" <<< "${RENDER_OUT}"; then
    fail "${label}: helm template failed, but not with '${MARK}': $(head -c 300 <<< "${RENDER_OUT}")"
  else
    pass "${label}: refused at render time"
  fi
}
# renders <label> <chart dir> <args...>: helm template must succeed.
renders() {
  local label="$1"
  shift
  render "$@"
  if [[ "${RENDER_RC}" -ne 0 ]]; then
    fail "${label}: helm template failed: $(head -c 300 <<< "${RENDER_OUT}")"
  else
    pass "${label}: renders"
  fi
}

SB="${REPO_ROOT}/charts/scoreboard"
CU="${REPO_ROOT}/charts/ctf-user"
CU_BASE=(--set-string username=user1)

echo "==> charts/scoreboard refuses the retired values (ADR-0057 D1 / V1)"
renders "scoreboard, default values (control)" "${SB}" --namespace scoreboard
renders "scoreboard, env.storyFile set (control)" "${SB}" --namespace scoreboard --set-string "env.storyFile=/app/stories/${STORY_NAME}/story.gen.yaml"
refused "scoreboard, env.${OLD_ENV_KEY} set" "${SB}" --namespace scoreboard --set-string "env.${OLD_ENV_KEY}=/app/stories/${STORY_NAME}/story.gen.yaml"
refused "scoreboard, env.${OLD_ENV_KEY} empty" "${SB}" --namespace scoreboard --set-string "env.${OLD_ENV_KEY}="
refused "scoreboard, ${OLD_HELMFILE_KEY} set" "${SB}" --namespace scoreboard --set-string "${OLD_HELMFILE_KEY}=${STORY_NAME}"

echo "==> charts/ctf-user refuses the retired values key and mode"
renders "ctf-user, a single challenge (control)" "${CU}" "${CU_BASE[@]}" --set-string challengeId=02-credential-files
renders "ctf-user, story:<name> with its generated values (control)" "${CU}" "${CU_BASE[@]}" -f "${STORY_VALUES}" --set-string "challengeId=story:${STORY_NAME}"
refused "ctf-user, a values file with the old key" "${CU}" "${CU_BASE[@]}" -f "${WORK}/old-values.yaml" --set-string challengeId=02-credential-files
refused "ctf-user, challengeId=${OLD_MODE}<name>" "${CU}" "${CU_BASE[@]}" -f "${STORY_VALUES}" --set-string "challengeId=${OLD_MODE}${STORY_NAME}"

echo "==> self-test: without retired-values.yaml, every refused input renders (or fails otherwise)"
# copy_without <chart dir> <label> -> COPY, the chart (charts/ vendored deps included) without
# templates/retired-values.yaml.
copy_without() {
  COPY="${WORK}/$2"
  cp -R "$1" "${COPY}"
  if [[ ! -f "${COPY}/templates/retired-values.yaml" ]]; then
    fail "self-test $2: the chart has no templates/retired-values.yaml to take out"
    return 1
  fi
  rm "${COPY}/templates/retired-values.yaml"
}
# not_refused <label> <chart dir> <args...>: without the file, MARK must not appear.
not_refused() {
  local label="$1"
  shift
  render "$@"
  if grep -qF "${MARK}" <<< "${RENDER_OUT}"; then
    fail "self-test ${label}: still refused with '${MARK}' without retired-values.yaml (the refusal is not that file's)"
  else
    pass "self-test ${label}: not refused without retired-values.yaml"
  fi
}
if copy_without "${SB}" scoreboard-without; then
  not_refused "scoreboard, env.${OLD_ENV_KEY} empty" "${COPY}" --namespace scoreboard --set-string "env.${OLD_ENV_KEY}="
  not_refused "scoreboard, ${OLD_HELMFILE_KEY} set" "${COPY}" --namespace scoreboard --set-string "${OLD_HELMFILE_KEY}=${STORY_NAME}"
fi
if copy_without "${CU}" ctf-user-without; then
  not_refused "ctf-user, a values file with the old key" "${COPY}" "${CU_BASE[@]}" -f "${WORK}/old-values.yaml" --set-string challengeId=02-credential-files
  not_refused "ctf-user, challengeId=${OLD_MODE}<name>" "${COPY}" "${CU_BASE[@]}" -f "${STORY_VALUES}" --set-string "challengeId=${OLD_MODE}${STORY_NAME}"
fi

if [[ "${RC}" -ne 0 ]]; then
  echo "retired chart values check FAILED" >&2
  exit 1
fi
echo "retired chart values check passed"
