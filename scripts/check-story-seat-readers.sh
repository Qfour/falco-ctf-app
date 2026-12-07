#!/usr/bin/env bash
# ADR-0057 V9 (stage S5c): the shell readers that decide what a seat Pod holds read a story's
# generated stories/<name>/story.gen.yaml through ONE reader of its `seat:` list,
# charts/ctf-user/story-seat.sh (story_seat_ids), and the builtin-only assert through its own
# collect_story_seat (held to the lib by scripts/check-missions-allowlist-assert.sh). A reader
# that parsed `challenges:` (the ranked lane) itself would leave the unranked lane's materials,
# flags and Secrets out of its scope without a word.
#
# The rules, on every *.sh file under challenges/, charts/ and scripts/ (comment lines, whole
# lines starting with #, are not read):
#   R1  no file parses a story list itself: no regex anchored at a story key (`^challenges:`,
#       `^ *unranked:`, `^[[:space:]]*seat:`, as an awk / grep / sed program writes it), no
#       case pattern or awk string of one (`'seat:'*`, `index($0, "seat:")`), no awk variable
#       set to one (`-v key=seat`), no yq / jq path at one and no Python subscript of one
#       (OWN_PARSE_RE below), except charts/ctf-user/story-seat.sh (the reader) and this file;
#   R2  story_gen_list (the lib's list reader) is called in the lib only, and
#       collect_story_list (the assert's) in the assert only;
#   R3  each reader of READERS calls its reader of the seat (`story_seat_ids "` or, for the
#       assert, `collect_story_seat "`); a reader that is not there is a failure (it moved:
#       update READERS), and so is a scan that found fewer files than READERS has.
# R1 and R2 are not limited to READERS, so a new reader that parses the lists itself is red
# without being listed. Python is not scanned: scripts/gen-attack-layer.py reads the ranked
# challenges: of a story for its coverage page, which is not what a seat holds (ADR-0057
# amendment 6).
#   C1  the lib defines story_seat_ids, and C2 story_seat_ids "<a file that cannot be read>"
#       answers rc 2 with nothing on stdout and a diagnostic on stderr. Both are a cross-repo
#       contract (.claude/rules/falco-ctf-app-conventions.md, "Challenges path"; ADR-0057
#       amendment 9): platform sources the lib of its pinned app checkout and calls the
#       function by this name, with one argument, to read a story's seat:.
#
# Self-test: the rules run on a copy of the readers and the lib; the copy as it is passes, and
# each mutation (a reader that parses challenges: with awk, one whose call of story_seat_ids is
# gone, a case pattern of seat:, each further form of R1 (`^ *`, `^[[:space:]]*`, an awk index
# of a literal, `-v key=`, yq, a Python subscript and get, `^(a|key):`), a call of the assert's list reader
# elsewhere, a reader that is missing, the lib's function renamed, the lib answering another rc for an unreadable file) is
# red. Every verdict is an exit status or an exact count.
#
# Usage: ./scripts/check-story-seat-readers.sh   (make check-flags; CI flag-guard)
set -euo pipefail
cd "$(dirname "$0")/.."
REPO_ROOT="$(pwd)"

LIB_REL='charts/ctf-user/story-seat.sh'
ASSERT_REL='charts/ctf-user/assert-flag-isolation.sh'
SELF_REL='scripts/check-story-seat-readers.sh'
# <file>|<the call of its reader of the seat>
READERS=(
  'challenges/gen-values.sh|story_seat_ids'
  'charts/ctf-user/validate-flags-file.sh|story_seat_ids'
  'charts/ctf-user/deploy-user.sh|story_seat_ids'
  'charts/ctf-user/assert-flag-isolation.sh|collect_story_seat'
  'scripts/check-flag-isolation.sh|story_seat_ids'
  'scripts/check-missions-allowlist-assert.sh|story_seat_ids'
  'scripts/check-flags-file-validation.sh|story_seat_ids'
)
# R1, as one ERE over a code line. KEY is a story key; each alternative is one way of reading it:
#   a regex anchored at the key, whatever stands between ^ and it (`^seat:`, `^ *seat:`,
#     `^[[:space:]]*seat:`, `^\s*seat:`): non-letters, bracket expressions, a backslash class;
#     and the same with the key in a group of alternatives (`^(seat|challenges):`);
#   the key quoted alone (`'seat:'*`, `'seat:*'`, `index($0, "seat:")`, `$1 == "seat:"`);
#   an awk variable set to the key (`-v key=seat`, the lib's own form);
#   yq / jq with a path at the key (`yq '.seat[]'`, `jq -r '.["seat"]'`);
#   a Python (or jq) subscript or get of the key (`d["seat"]`, `.get('seat')`), which also
#     catches the lines of a heredoc'd script.
KEY='(challenges|unranked|seat)'
OWN_PARSE_RE="\\^([^a-z'\"/]|\\[[^]]*\\]|\\\\[a-z])*${KEY}:"
OWN_PARSE_RE+="|\\^([^a-z'\"/(]|\\[[^]]*\\]|\\\\[a-z])*\\(([A-Za-z_]+\\|)*${KEY}(\\|[A-Za-z_]+)*\\):"
OWN_PARSE_RE+="|['\"]${KEY}:(['\"]|\\*)"
OWN_PARSE_RE+="|-v[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=['\"]?${KEY}(['\"]|[[:space:]]|\$)"
OWN_PARSE_RE+="|(^|[^[:alnum:]_.-])(yq|jq)[[:space:]].*[.\"']${KEY}([^[:alnum:]_-]|\$)"
OWN_PARSE_RE+="|\\[[[:space:]]*['\"]${KEY}['\"][[:space:]]*\\]|\\.get\\([[:space:]]*['\"]${KEY}['\"]"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

RC=0
fail() { echo "  FAIL: $1" >&2; RC=1; }
pass() { echo "  ok:   $1"; }

# code_lines <file> -> "<line no>:<line>" for every line that is not a whole-line comment
code_lines() {
  grep -nvE '^[[:space:]]*#' "$1" || true
}

# scan <root> -> one line per violation on stdout (nothing = clean)
scan() {
  local root="$1" f rel hits entry file call n=0
  while IFS= read -r f; do
    [ -n "${f}" ] || continue
    n=$((n + 1))
    rel="${f#"${root}/"}"
    if [ "${rel}" = "${LIB_REL}" ] || [ "${rel}" = "${SELF_REL}" ]; then
      continue
    fi
    hits="$(code_lines "${f}" | grep -E -- "${OWN_PARSE_RE}" || true)"
    if [ -n "${hits}" ]; then
      printf 'R1 %s: parses a story list itself, not through story_seat_ids: %s\n' "${rel}" "${hits%%$'\n'*}"
    fi
    hits="$(code_lines "${f}" | grep -F -- 'story_gen_list' || true)"
    if [ -n "${hits}" ]; then
      printf 'R2 %s: calls story_gen_list (the lib'"'"'s own list reader): %s\n' "${rel}" "${hits%%$'\n'*}"
    fi
    if [ "${rel}" != "${ASSERT_REL}" ]; then
      hits="$(code_lines "${f}" | grep -F -- 'collect_story_list' || true)"
      if [ -n "${hits}" ]; then
        printf 'R2 %s: calls collect_story_list (the assert'"'"'s own list reader): %s\n' "${rel}" "${hits%%$'\n'*}"
      fi
    fi
  done < <(find "${root}/challenges" "${root}/charts" "${root}/scripts" -type f -name '*.sh' 2>/dev/null | LC_ALL=C sort)
  if [ "${n}" -lt "${#READERS[@]}" ]; then
    printf 'R3 scanned %d shell file(s) under %s, fewer than the %d readers: the tree is not there\n' "${n}" "${root}" "${#READERS[@]}"
  fi
  for entry in "${READERS[@]}"; do
    file="${entry%%|*}"
    call="${entry#*|}"
    if [ ! -f "${root}/${file}" ]; then
      printf 'R3 %s: not found (a reader of the seat moved: update READERS)\n' "${file}"
      continue
    fi
    if ! code_lines "${root}/${file}" | grep -qF -- "${call} \""; then
      printf 'R3 %s: does not call %s "<story.gen.yaml>" (its reader of the seat)\n' "${file}" "${call}"
    fi
  done
}

# lib_contract <root> -> one line per break of the lib's cross-repo contract (nothing = kept):
# C1 the lib defines story_seat_ids; C2 on a file that cannot be read it answers rc 2, nothing
# on stdout, a diagnostic on stderr.
lib_contract() {
  local root="$1" lib="$1/${LIB_REL}" err="${WORK}/contract-err" rc out diag
  if [ ! -f "${lib}" ]; then
    printf 'C1 %s: not found\n' "${LIB_REL}"
    return 0
  fi
  if ! grep -qE '^story_seat_ids\(\) \{$' "${lib}"; then
    printf 'C1 %s: does not define story_seat_ids (platform calls it by this name)\n' "${LIB_REL}"
    return 0
  fi
  : > "${err}"
  set +e
  out="$(
    # shellcheck source=/dev/null
    . "${lib}" && story_seat_ids "${root}/no-such-dir/story.gen.yaml" 2>"${err}"
  )"
  rc=$?
  set -e
  diag='nothing'
  if [ -s "${err}" ]; then
    diag='a diagnostic'
  fi
  if [ "${rc}" -ne 2 ] || [ -n "${out}" ] || [ "${diag}" = 'nothing' ]; then
    printf 'C2 %s: story_seat_ids on a file that cannot be read answered rc %d, %d byte(s) on stdout, %s on stderr; want rc 2, nothing, a diagnostic\n' \
      "${LIB_REL}" "${rc}" "${#out}" "${diag}"
  fi
}

echo "==> ADR-0057 V9: the readers of a story read its seat through one reader"
out="$(lib_contract "${REPO_ROOT}")"
if [ -n "${out}" ]; then
  fail "the lib's contract: $(printf '%s' "${out}" | tr '\n' ';')"
else
  pass "the lib's contract: story_seat_ids is defined, and an unreadable file is rc 2 with a diagnostic only"
fi
out="$(scan "${REPO_ROOT}")"
if [ -n "${out}" ]; then
  fail "the tree: $(printf '%s' "${out}" | tr '\n' ';')"
else
  pass "the tree: no reader parses a story list itself, and the ${#READERS[@]} readers read the seat"
fi

# --- self-test ------------------------------------------------------------------------------
# copy_tree <dir>: the readers and the lib, at their paths under <dir>
copy_tree() {
  local entry file
  for entry in "${READERS[@]}"; do
    file="${entry%%|*}"
    mkdir -p "$1/$(dirname "${file}")"
    cp -p "${REPO_ROOT}/${file}" "$1/${file}"
  done
  mkdir -p "$1/$(dirname "${LIB_REL}")"
  cp -p "${REPO_ROOT}/${LIB_REL}" "$1/${LIB_REL}"
}
# mutated <label> <rule> <setup...>: a fresh copy, the setup command run in it, and the scan
# must report <rule>
mutated() {
  local label="$1" rule="$2" dir
  shift 2
  dir="${WORK}/m-${label}"
  copy_tree "${dir}"
  if ! ( cd "${dir}" && "$@" ); then
    fail "self-test ${label}: the mutation could not be made (the reader changed: update it)"
    return 0
  fi
  out="$(scan "${dir}"; lib_contract "${dir}")"
  case "${out}" in
    *"${rule} "*) pass "self-test ${label}: ${rule} is reported" ;;
    *) fail "self-test ${label}: the mutation was not reported as ${rule}: [${out}]" ;;
  esac
}
append() { # <file> <line>
  printf '%s\n' "$2" >> "$1"
}
rename_def() { # <file>: the lib's definition line `story_seat_ids() {` becomes `story_seat_idz() {`; it must be there
  grep -qxF -- 'story_seat_ids() {' "$1" || { echo "self-test: the definition of story_seat_ids is not in $1" >&2; return 1; }
  sed 's/^story_seat_ids() {$/story_seat_idz() {/' "$1" > "$1.new"
  mv "$1.new" "$1"
}
rename_call() { # <file> <name> <new name>: every `<name> "` becomes `<new name> "` (plain names, no regex character); the call must be there
  grep -qF -- "$2 \"" "$1" || { echo "self-test: '$2 \"' is not in $1" >&2; return 1; }
  sed "s/$2 \"/$3 \"/g" "$1" > "$1.new"
  mv "$1.new" "$1"
}

echo "==> self-test: each way of reading a story list without the reader is red"
control="${WORK}/control"
copy_tree "${control}"
out="$(scan "${control}"; lib_contract "${control}")"
if [ -n "${out}" ]; then
  fail "self-test control: the copy of the readers is not clean: [${out}]"
else
  pass "self-test control: the copy of the readers is clean"
fi
mutated awk-challenges R1 append challenges/gen-values.sh "awk '/^challenges:/ { f = 1 }' stories/x/story.gen.yaml"
mutated grep-seat R1 append charts/ctf-user/validate-flags-file.sh "grep -E '^seat:' \"\${story_file}\""
mutated case-pattern R1 append charts/ctf-user/deploy-user.sh "case \"\${l}\" in 'challenges:'*) inblock=1 ;; esac"
mutated caret-space-star R1 append challenges/gen-values.sh "sed -n '/^ *seat:/,/^[^ ]/p' \"\${f}\""
mutated caret-posix-class R1 append charts/ctf-user/deploy-user.sh "awk '/^[[:space:]]*unranked:/ { f = 1 }' \"\${f}\""
mutated awk-index-literal R1 append scripts/check-flag-isolation.sh "awk 'index(\$0, \"seat:\") == 1 { f = 1 }' \"\${f}\""
mutated awk-var-key R1 append charts/ctf-user/validate-flags-file.sh "awk -v key=challenges 'index(\$0, key \":\") == 1' \"\${f}\""
mutated yq-path R1 append scripts/check-missions-allowlist-assert.sh "yq -r '.seat[]' \"\${f}\""
mutated python-subscript R1 append scripts/check-flags-file-validation.sh "python3 -c 'import sys, yaml; print(yaml.safe_load(open(sys.argv[1]))[\"seat\"])' \"\${f}\""
mutated python-get R1 append challenges/gen-values.sh "    print(doc.get('unranked'))"
mutated caret-alternation R1 append charts/ctf-user/deploy-user.sh "grep -E '^(seat|challenges):' \"\${f}\""
mutated no-call R3 rename_call charts/ctf-user/validate-flags-file.sh story_seat_ids story_seat_idz
mutated assert-no-call R3 rename_call charts/ctf-user/assert-flag-isolation.sh collect_story_seat collect_story_sea
mutated lib-reader-elsewhere R2 append scripts/check-flag-isolation.sh 'story_gen_list "$f" challenges'
mutated assert-reader-elsewhere R2 append challenges/gen-values.sh 'collect_story_list "$f" challenges'
mutated reader-missing R3 rm -f scripts/check-flags-file-validation.sh
mutated lib-renamed C1 rename_def charts/ctf-user/story-seat.sh
mutated lib-rc C2 append charts/ctf-user/story-seat.sh 'story_seat_ids() { return 1; }'

if [ "${RC}" -eq 0 ]; then
  echo "OK: the story readers read the seat through one reader (ADR-0057 V9), and the check can fail."
else
  echo "FAIL: see FAIL lines above." >&2
fi
exit "${RC}"
