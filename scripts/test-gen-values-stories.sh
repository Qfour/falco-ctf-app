#!/usr/bin/env bash
# Self-test of the story checks in challenges/gen-values.sh (ADR-0055 V1).
#
# WHY: a check that nothing has ever made red stays green forever. gen-values.sh
# refuses, with exit 1 and a message that names the story, (a) a story whose
# `id:` is not the name of its directory (or has no `id:`), and (b) a challenge id
# listed twice in one story. Each case below copies the real challenges/ and
# stories/ into a throwaway directory, adds ONE story directory to the copy, and
# runs the copied gen-values.sh (generation mode; it writes only inside the copy):
#
#   controls (the check is not simply red; each must exit 0 and be silent about V1)
#     s-ok         id == directory name, two distinct challenges
#     s-quoted     id == directory name, written "quoted" with a trailing comment
#   violations (each must exit 1, with the message that names the story)
#     s-mismatch   `id: s-other` in directory s-mismatch
#     s-noid       no top-level `id:`
#     s-unsafe     an id outside the echo grammar: refused, and its value not printed
#     s-dup        01-initial-recon listed twice (02-credential-files once)
#   the seat (ADR-0057 D3 / D4, S5c; each must exit 2, nothing generated)
#     s-noseat     no `seat:` key
#     s-emptyseat  `seat: []`
#     s-seatranked `seat:` is the ranked lane only, the unranked one left out
#     s-nounranked no `unranked:` key
#   the seat read again by 2-7, by ADR-0007 V1 and by V1's render_story, the reader failing there only
#   (s-readfail; each must exit 2 naming the check, nothing written)
#   and V-C9-3 (iv): a story with an unranked challenge (s-ur) generates a values file whose
#   story.missions is its seat, the ranked challenge and then the unranked one.
#
# The real stories/ tree rides along in every case, so exit 0 in a control also shows
# the shipped stories pass; a violation case is red for the one story it adds, and
# the message is what proves it is red for that reason. A run that executed fewer cases
# than listed fails (a loop that ran nothing proves nothing).
#
# The Go side of the same rule (an id that is not its directory's name, in
# LoadStories) is internal/catalog/story_test.go.
#
# Usage: ./scripts/test-gen-values-stories.sh   (called by scripts/check-flags.sh;
#        CI flag-guard, make check-flags)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

cp -R "${REPO_ROOT}/challenges" "${tmp}/challenges"
cp -R "${REPO_ROOT}/stories" "${tmp}/stories"
# gen-values.sh reads a story's seat through ../charts/ctf-user/story-seat.sh (ADR-0057 D4)
mkdir -p "${tmp}/charts/ctf-user"
cp "${REPO_ROOT}/charts/ctf-user/story-seat.sh" "${tmp}/charts/ctf-user/story-seat.sh"
GEN="${tmp}/challenges/gen-values.sh"

# Two challenges every checkout has (both are in stories/nimbusbreach-full).
CID_A="01-initial-recon"
CID_B="02-credential-files"
for c in "${CID_A}" "${CID_B}"; do
  if [ ! -d "${tmp}/challenges/${c}" ]; then
    echo "FAIL: the self-test needs challenges/${c} (rename it here too)" >&2
    exit 1
  fi
done

ran=0
rc=0
out=""

fail() { # <message>: names the case, prints what gen-values.sh said, exits 1
  echo "FAIL: ${1}" >&2
  echo "  gen-values.sh exit=${rc}, output:" >&2
  printf '%s\n' "${out}" | sed 's/^/    /' >&2
  exit 1
}

# run_case <label> <dir> <want exit: 0|1> <story.gen.yaml body> [needle...]
# Adds stories/<dir>/story.gen.yaml to the copy, runs gen-values.sh, removes it again.
# A needle must appear in the output; a needle starting with '!' must NOT appear.
run_case() {
  local label="$1" dir="$2" want="$3" body="$4" needle plain
  shift 4
  mkdir "${tmp}/stories/${dir}"
  printf '%s' "${body}" > "${tmp}/stories/${dir}/story.gen.yaml"
  rc=0
  out="$(bash "${GEN}" 2>&1)" || rc=$?
  rm -rf "${tmp}/stories/${dir}"
  rm -f "${tmp}/challenges/values-story-${dir}.yaml"
  if [ "${rc}" -ne "${want}" ]; then
    fail "${label}: expected exit ${want}, got ${rc}"
  fi
  for needle in "$@"; do
    case "${needle}" in
      '!'*)
        plain="${needle#!}"
        case "${out}" in
          *"${plain}"*) fail "${label}: the output must not contain: ${plain}" ;;
        esac
        ;;
      *)
        case "${out}" in
          *"${needle}"*) ;;
          *) fail "${label}: the output does not contain: ${needle}" ;;
        esac
        ;;
    esac
  done
  ran=$((ran + 1))
  echo "ok (selftest): ${label} -> exit ${want}"
}

# lanes <ranked ids> <unranked ids or ''> -> the challenges:, unranked: and seat: lists of a
# story.gen.yaml in the form cmd/gen-stories writes (ADR-0057 D3; seat = the two lanes)
lanes() {
  local id out
  out=$'challenges:\n'
  for id in $1; do out="${out}  - ${id}"$'\n'; done
  if [ -z "$2" ]; then
    out="${out}"$'unranked: []\n'
  else
    out="${out}"$'unranked:\n'
    for id in $2; do out="${out}  - ${id}"$'\n'; done
  fi
  out="${out}"$'seat:\n'
  for id in $1 $2; do out="${out}  - ${id}"$'\n'; done
  printf '%s' "${out}"
}

# --- controls -----------------------------------------------------------------
run_case "control: id equals the directory name" s-ok 0 \
  $'id: s-ok\ntitle: Ok\n'"$(lanes "${CID_A} ${CID_B}" '')"$'\n' \
  '!ADR-0055 V1 VIOLATION'

run_case "control: a quoted id with a trailing comment equals the directory name" s-quoted 0 \
  $'id: "s-quoted"   # the name of the directory\ntitle: Q\n'"$(lanes "${CID_A}" '')"$'\n' \
  '!ADR-0055 V1 VIOLATION'

# --- violations ---------------------------------------------------------------
run_case "id is not the name of its directory" s-mismatch 1 \
  $'id: s-other\ntitle: M\n'"$(lanes "${CID_A}" '')"$'\n' \
  "ADR-0055 V1 VIOLATION: story directory 's-mismatch' declares id 's-other'" \
  "want 's-mismatch'"

run_case "no top-level id" s-noid 1 \
  $'title: N\n'"$(lanes "${CID_A}" '')"$'\n' \
  "ADR-0055 V1 VIOLATION: story 's-noid'" \
  "has no top-level 'id:'"

run_case "an id outside the echo grammar is refused and not printed" s-unsafe 1 \
  $'id: \'x;y\'\ntitle: U\n'"$(lanes "${CID_A}" '')"$'\n' \
  "ADR-0055 V1 VIOLATION: story directory 's-unsafe'" \
  "not echoed" \
  '!x;y'

run_case "a challenge listed twice in one story" s-dup 1 \
  $'id: s-dup\ntitle: D\n'"$(lanes "${CID_A} ${CID_B} ${CID_A}" '')"$'\n' \
  "ADR-0055 V1 VIOLATION: story 's-dup': challenge '${CID_A}' is listed more than once" \
  "!challenge '${CID_B}' is listed more than once"

# --- the seat (ADR-0057 D3 / D4, S5c): exit 2, nothing generated ---------------
run_case "no seat: key" s-noseat 2 \
  $'id: s-noseat\ntitle: N\nchallenges:\n  - '"${CID_A}"$'\nunranked: []\n' \
  "seat: is missing" "has no seat to read"

run_case "seat: is empty" s-emptyseat 2 \
  $'id: s-emptyseat\ntitle: E\nchallenges:\n  - '"${CID_A}"$'\nunranked: []\nseat: []\n' \
  "seat: is empty"

run_case "seat: is the ranked lane only" s-seatranked 2 \
  $'id: s-seatranked\ntitle: R\nchallenges:\n  - '"${CID_A}"$'\nunranked:\n  - '"${CID_B}"$'\nseat:\n  - '"${CID_A}"$'\n' \
  "seat: is not challenges: followed by unranked:"

run_case "no unranked: key" s-nounranked 2 \
  $'id: s-nounranked\ntitle: U\nchallenges:\n  - '"${CID_A}"$'\nseat:\n  - '"${CID_A}"$'\n' \
  "unranked: is missing"

# --- the seat read again by a check, after it was validated: the reader's status is kept ------
# charts/ctf-user/story-seat.sh: a caller reads story_seat_ids with its status checked, never
# through a process substitution. The copied lib is changed so that story_seat_ids answers
# rc 2 for the story s-readfail only when <function> is on the call stack; the validation of
# the seat (which runs first) reads it as the lib does. gen-values.sh must stop with exit 2
# before writing anything, naming the check; a lost status would plant nothing and go on.
LIB_COPY="${tmp}/charts/ctf-user/story-seat.sh"
cp "${LIB_COPY}" "${tmp}/story-seat.sh.orig"
fail_reader_under() { # <function>
  sed 's/^story_seat_ids() {$/story_seat_ids_lib() {/' "${tmp}/story-seat.sh.orig" > "${LIB_COPY}"
  if ! grep -qxF 'story_seat_ids_lib() {' "${LIB_COPY}"; then
    echo "FAIL: the self-test could not rename story_seat_ids in the copied lib (it changed: update fail_reader_under)" >&2
    exit 1
  fi
  printf '%s\n' \
    'story_seat_ids() {' \
    '  case "$1 ${FUNCNAME[*]} " in' \
    "    */s-readfail/story.gen.yaml*\" ${1} \"*) echo 'stub: the seat cannot be read' >&2; return 2 ;;" \
    '  esac' \
    '  story_seat_ids_lib "$@"' \
    '}' >> "${LIB_COPY}"
}
readfail_story=$'id: s-readfail\ntitle: F\n'"$(lanes "${CID_A} ${CID_B}" '')"$'\n'

fail_reader_under run_2_7_all_scopes
run_case "2-7 reads a seat that cannot be read: exit 2, nothing written" s-readfail 2 \
  "${readfail_story}" \
  "stub: the seat cannot be read" \
  "gen-values: 2-7: story 's-readfail': its seat could not be read" \
  '!wrote '

fail_reader_under run_verification_1_all_scopes
run_case "ADR-0007 V1 reads a seat that cannot be read: exit 2, nothing written" s-readfail 2 \
  "${readfail_story}" \
  "stub: the seat cannot be read" \
  "gen-values: ADR-0007 V1: story 's-readfail': its seat could not be read" \
  '!wrote '

# The third read: V1's render_story (the seat read inside it, its plant ids read before it
# pass). The story plants nothing (no evade challenge), so a lost status would read as an empty
# plant.mounts that is allowed and go on to write.
fail_reader_under "render_story run_verification_1_all_scopes"
run_case "ADR-0007 V1 renders a story whose seat cannot be read: exit 2, nothing written" s-readfail 2 \
  "${readfail_story}" \
  "stub: the seat cannot be read" \
  "gen-values: ADR-0007 V1: story 's-readfail': its seat could not be read" \
  '!wrote '

cp "${tmp}/story-seat.sh.orig" "${LIB_COPY}"

want_cases=13
if [ "${ran}" -ne "${want_cases}" ]; then
  echo "FAIL: ran ${ran} cases, expected ${want_cases}" >&2
  exit 1
fi

# --- ADR-0057 V-C9-3 (iv): an unranked challenge's materials are in the story's values ------
# The story ranks CID_A and has CID_B in its unranked lane: the generated
# values-story-s-ur.yaml lists both under story.missions (the missions-scope initContainer
# copies their fixtures), in seat order.
mkdir "${tmp}/stories/s-ur"
printf '%s' $'id: s-ur\ntitle: U\n'"$(lanes "${CID_A}" "${CID_B}")"$'\n' > "${tmp}/stories/s-ur/story.gen.yaml"
rc=0
out="$(bash "${GEN}" 2>&1)" || rc=$?
if [ "${rc}" -ne 0 ]; then
  fail "the story with an unranked challenge: expected exit 0, got ${rc}"
fi
gen_out="${tmp}/challenges/values-story-s-ur.yaml"
want_missions="$(printf 'story:\n  missions:\n    - %s\n    - %s' "${CID_A}" "${CID_B}")"
if [ ! -f "${gen_out}" ]; then
  fail "the story with an unranked challenge: no values-story-s-ur.yaml was generated"
fi
got_tail="$(sed -n '/^story:$/,$p' "${gen_out}")"
if [ "${got_tail}" != "${want_missions}" ]; then
  out="${got_tail}"
  fail "the story with an unranked challenge: story.missions is not the seat (${CID_A} then ${CID_B})"
fi
rm -rf "${tmp}/stories/s-ur"
rm -f "${gen_out}"
ran=$((ran + 1))
echo "ok (selftest): an unranked challenge is in story.missions of the generated values (V-C9-3 (iv))"

want_cases=14
if [ "${ran}" -ne "${want_cases}" ]; then
  echo "FAIL: ran ${ran} cases, expected ${want_cases}" >&2
  exit 1
fi
echo "ok: gen-values.sh story checks accept the controls and refuse each violation (${ran} cases)"
