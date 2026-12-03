#!/usr/bin/env bash
# ADR-0057 D1 / V1 (stage S4f): the shell CLIs refuse the names the S4 rename retired, as a
# usage error (exit 2) and before any kubectl / helm call. None of them reads an old name as
# something else (an old mode as a single challenge id, the old flag as anything):
#
#   deploy-user.sh with the old flag of --stories-dir    -> exit 2 `unknown flag`, no call
#   deploy-user.sh <seat> <old mode><name>                -> exit 2 `invalid challenge id`, no call
#   validate-flags-file.sh ... <old mode><name> ...       -> exit 2 `ADR-0057 D1` (without the
#                                                            refusal it is an empty scope, and
#                                                            an empty scope accepts the file)
#   assert-flag-isolation.sh ... <old mode><name> ...     -> exit 2 `ADR-0057 D1`, no kubectl call
#
# Each case has a control with the new name that gets further, so a refusal is not an artefact
# of a broken stub, and a self-test: a copy of the script whose refusal is taken out must turn
# the case red. The old names are written once, as OLD_* below: cmd/rename-story's map keeps
# exactly these two literals in this file, and its check fails on any other spelling of the
# old word under scripts/.
#
# No cluster, helm or docker: stub helm / kubectl (scripts/lib/deploy-user-harness.sh).
# Every verdict is an exit status or an exact string. Usage: ./scripts/check-retired-names.sh
# (make check-flags; CI flag-guard)
set -euo pipefail
cd "$(dirname "$0")/.."
REPO_ROOT="$(pwd)"
# shellcheck source=lib/casetable.sh
source "${REPO_ROOT}/scripts/lib/casetable.sh"
# shellcheck source=lib/deploy-user-harness.sh
source "${REPO_ROOT}/scripts/lib/deploy-user-harness.sh"

OLD_DIR_FLAG='--scenarios-dir'
OLD_MODE='scenario:'
STORY_NAME='nimbusbreach-full'
MARK='ADR-0057 D1'
CHART_REL='charts/ctf-user'
REAL_CHART="${REPO_ROOT}/${CHART_REL}"

ct_init "${REPO_ROOT}"
ct_init_stubs
# The operator's own FALCO_CTF_* must not reach any run.
unset FALCO_CTF_REGISTRY FALCO_CTF_IMAGE_TAG

for f in deploy-user.sh validate-flags-file.sh assert-flag-isolation.sh values.yaml; do
  [[ -f "${REAL_CHART}/${f}" ]] || { echo "FAIL: ${CHART_REL}/${f} not found" >&2; exit 1; }
done

# scratch <mode>: a challenges dir and a stories dir holding what deploy-user.sh looks for
# after its checks (values-all.yaml; the story's story.gen.yaml and values-story-<name>.yaml),
# so a control reaches `helm upgrade` and a refusal can only be the name.
scratch() {
  CDIR="${WORK}/challenges"; SDIR="${WORK}/stories"
  rm -rf "${CDIR}" "${SDIR}"
  mkdir -p "${CDIR}" "${SDIR}/${STORY_NAME}"
  : > "${CDIR}/values-all.yaml"
  : > "${CDIR}/values-story-${STORY_NAME}.yaml"
  printf 'id: %s\ntitle: t\nchallenges:\n  - 01-initial-recon\nunranked: []\nseat:\n  - 01-initial-recon\n' "${STORY_NAME}" > "${SDIR}/${STORY_NAME}/story.gen.yaml"
  printf 'flags:\n' > "${WORK}/flags.yaml"
}

# --- the cases: each takes the chart dir to run and returns 0 when the script behaves ---
deploy_old_flag() {
  scratch
  ct_run "$1/deploy-user.sh" --challenges-dir "${CDIR}" "${OLD_DIR_FLAG}" "${SDIR}" -- user1 all
  ct_check_reject "deploy-user.sh ${OLD_DIR_FLAG} <dir>" x "unknown flag" || return 1
  ct_run "$1/deploy-user.sh" --challenges-dir "${CDIR}" "${OLD_DIR_FLAG}=${SDIR}" -- user1 all
  ct_check_reject "deploy-user.sh ${OLD_DIR_FLAG}=<dir>" x "unknown flag"
}
deploy_old_flag_control() {
  scratch
  ct_run "$1/deploy-user.sh" --challenges-dir "${CDIR}" --stories-dir "${SDIR}" -- user1 all
  ct_check_reached_upgrade "deploy-user.sh --stories-dir <dir> all (control)"
}
deploy_old_mode() {
  scratch
  ct_run "$1/deploy-user.sh" --challenges-dir "${CDIR}" --stories-dir "${SDIR}" -- user1 "${OLD_MODE}${STORY_NAME}"
  ct_check_reject "deploy-user.sh <seat> ${OLD_MODE}<name>" x "invalid challenge id"
}
deploy_old_mode_control() {
  scratch
  ct_run "$1/deploy-user.sh" --challenges-dir "${CDIR}" --stories-dir "${SDIR}" -- user1 "story:${STORY_NAME}"
  ct_check_reached_upgrade "deploy-user.sh <seat> story:<name> (control)" || return 1
  if ! grep -qF -- " --set-string challengeId=story:${STORY_NAME} " <<< "$(ct_upgrade_call) "; then
    echo "    the control's helm upgrade does not carry challengeId=story:${STORY_NAME}" >&2
    return 1
  fi
}
validate_old_mode() {
  scratch
  ct_run "$1/validate-flags-file.sh" "${WORK}/flags.yaml" "${REPO_ROOT}/challenges" "${OLD_MODE}${STORY_NAME}" "${SDIR}"
  ct_check_reject "validate-flags-file.sh ... ${OLD_MODE}<name>" x "${MARK}" || return 1
  if [[ -s "${CT_RUN_OUT}" ]]; then
    echo "    validate-flags-file.sh wrote to stdout although it refused" >&2
    return 1
  fi
}
validate_old_mode_control() {
  scratch
  ct_run "$1/validate-flags-file.sh" "${WORK}/flags.yaml" "${REPO_ROOT}/challenges" "story:${STORY_NAME}" "${SDIR}"
  if grep -qF "${MARK}" "${CT_RUN_ERR}"; then
    echo "    validate-flags-file.sh refused the new mode as an old one" >&2
    return 1
  fi
}
assert_old_mode() {
  scratch
  ct_run "$1/assert-flag-isolation.sh" ctf-user1 "${REPO_ROOT}/challenges" "${OLD_MODE}${STORY_NAME}" "${SDIR}" -
  ct_check_reject "assert-flag-isolation.sh ... ${OLD_MODE}<name>" x "${MARK}"
}
assert_old_mode_control() {
  scratch
  ct_run "$1/assert-flag-isolation.sh" ctf-user1 "${REPO_ROOT}/challenges" "story:${STORY_NAME}" "${SDIR}" -
  if grep -qF "${MARK}" "${CT_RUN_ERR}"; then
    echo "    assert-flag-isolation.sh refused the new mode as an old one" >&2
    return 1
  fi
}

# mutant <label> <file of the chart> <line prefix> <replacement line> -> MUTANT_DIR, a copy of
# the chart's scripts and values.yaml where the ONE line of <file> starting with <prefix> is
# <replacement>. A prefix that is not exactly one line fails the self-test (the script moved).
mutant() {
  local label="$1" file="$2" prefix="$3" repl="$4" dir l n=0
  dir="${WORK}/mut-${label}"
  mkdir -p "${dir}"
  cp -p "${REAL_CHART}"/*.sh "${REAL_CHART}/values.yaml" "${dir}/"
  while IFS= read -r l || [[ -n "${l}" ]]; do
    case "${l}" in
      "${prefix}"*) printf '%s\n' "${repl}"; n=$((n + 1)) ;;
      *) printf '%s\n' "${l}" ;;
    esac
  done < "${dir}/${file}" > "${dir}/${file}.new"
  mv "${dir}/${file}.new" "${dir}/${file}"
  chmod +x "${dir}/${file}"
  MUTANT_DIR="${dir}"
  if [[ "${n}" -ne 1 ]]; then
    fail "self-test ${label}: '${prefix}' starts ${n} line(s) of ${file}, want 1 (the script changed: fix the mutant)"
    return 1
  fi
}

# expect <label> <case fn>: green on the real chart.
expect() {
  if "$2" "${REAL_CHART}"; then pass "$1"; else fail "$1"; fi
}
# expect_red <label> <case fn> <file> <prefix> <replacement>: red on the mutant.
expect_red() {
  local label="$1" fn="$2"
  mutant "${label}" "$3" "$4" "$5" || return 0
  if "${fn}" "${MUTANT_DIR}" 2>/dev/null; then
    fail "self-test ${label}: the case stayed green on a copy whose refusal was taken out"
  else
    pass "self-test ${label}: red without the refusal"
  fi
}

echo "==> the retired names are usage errors, before any kubectl / helm call (ADR-0057 D1 / V1)"
expect "deploy-user.sh refuses ${OLD_DIR_FLAG} (both forms)" deploy_old_flag
expect "deploy-user.sh --stories-dir reaches helm upgrade (control)" deploy_old_flag_control
expect "deploy-user.sh refuses the mode ${OLD_MODE}<name>" deploy_old_mode
expect "deploy-user.sh story:<name> reaches helm upgrade (control)" deploy_old_mode_control
expect "validate-flags-file.sh refuses the mode ${OLD_MODE}<name> (exit 2, nothing on stdout)" validate_old_mode
expect "validate-flags-file.sh does not refuse story:<name> as an old name (control)" validate_old_mode_control
expect "assert-flag-isolation.sh refuses the mode ${OLD_MODE}<name> before kubectl" assert_old_mode
expect "assert-flag-isolation.sh does not refuse story:<name> as an old name (control)" assert_old_mode_control

echo "==> self-test: each refusal, taken out of a copy, turns its case red"
expect_red old-flag-taken-as-new deploy_old_flag deploy-user.sh '    --stories-dir)' "    --stories-dir|${OLD_DIR_FLAG})"
expect_red old-mode-taken-as-an-id deploy_old_mode deploy-user.sh "CHALLENGE_ID_PATTERN='" "CHALLENGE_ID_PATTERN='^.*\$'"
expect_red validate-refusal-removed validate_old_mode validate-flags-file.sh "  ${OLD_MODE}*)" '  never-a-mode:*)'
expect_red assert-refusal-removed assert_old_mode assert-flag-isolation.sh "  ${OLD_MODE}*)" '  never-a-mode:*)'

ct_finish "retired names check"
