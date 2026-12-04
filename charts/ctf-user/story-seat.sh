# shellcheck shell=bash
# The ONE shell reader of a story's seat (ADR-0057 D3 / D4, stage S5c). Sourced, never executed
# (mode 100644), by every shell reader that decides what a seat Pod holds:
#   challenges/gen-values.sh            the plant, the mounts and story.missions of
#                                       values-story-<name>.yaml
#   charts/ctf-user/validate-flags-file.sh   the evade challenges whose flag the file must carry
#   charts/ctf-user/deploy-user.sh      refuses a story file without a readable seat before any
#                                       kubectl / helm call
#   scripts/check-*.sh                  the self-tests that state what a story's seat is
# charts/ctf-user/assert-flag-isolation.sh is builtin-only (no awk) and keeps its own reader,
# collect_story_list, of the same form; scripts/check-missions-allowlist-assert.sh holds the two
# to the same verdicts over one case table (story_seat_cases there).
# scripts/check-story-seat-readers.sh (ADR-0057 V9) fails when a reader of a story.gen.yaml reads
# a list of it without this file (or, for the assert, without collect_story_list).
#
# What a seat holds is the generated stories/<name>/story.gen.yaml's `seat:` list and nothing
# else: the ranked lane (`challenges:`) and then the unranked lane (`unranked:`), both written by
# cmd/gen-stories (ADR-0057 D3, amendments 1 and 3). The terminal holds the materials of an
# unranked challenge from the deploy on (D4: the lane opens after the ranked one; a seat Pod is
# not made again when it opens). The two lanes are read here only to hold `seat:` to them: a file
# whose seat is missing, empty or not the ranked lane followed by the unranked one is refused (a
# hand-edited or stale file must not decide what a seat holds).
#
# The form read (cmd/gen-stories writes exactly this; TestGenerated_ReaderShape holds it):
#   <key>:            at column 0, alone on its line, then one "  - <id>" line per id;
#   <key>: []         at column 0: the empty list.
# Any other line starting with "<key>:" (a flow list, a value, a trailing space or comment) is
# refused, and so is the key written twice or not at all. Within a block the item lines are read
# as before S5c: an indented "- <id>" line, a trailing "#..." and spaces cut; the block ends at the
# first line that starts with a character other than a space or a tab.
#
# Written for bash 3.2 (macOS) as well as 5: no mapfile, no associative arrays.
#
# API:
#   story_gen_list <story.gen.yaml> <key>  -> the ids of the top-level list <key>, one per line,
#                                             in order; rc 3 (nothing usable printed) when the
#                                             key's line is not there exactly once in one of the
#                                             two forms above, rc 2 when the file cannot be read
#   story_seat_ids <story.gen.yaml>        -> the seat, one id per line, in order; rc 2 with a
#                                             diagnostic on stderr (the file's path and what is
#                                             wrong, never an id) when there is no seat to read
# A caller reads the result with an explicit status check (`if ! x="$(story_seat_ids f)"`), never
# through a process substitution, whose status is lost.

[[ "${BASH_SOURCE[0]}" != "$0" ]] || { echo "charts/ctf-user/story-seat.sh is sourced, not executed" >&2; exit 2; }

story_gen_list() {
  awk -v key="$2" '
    BEGIN { n = 0; bad = 0; inblock = 0 }
    index($0, key ":") == 1 {
      n++
      rest = substr($0, length(key) + 2)
      if (rest == "") {
        inblock = 1
      } else if (rest == " []") {
        inblock = 0
      } else {
        bad = 1
        inblock = 0
      }
      next
    }
    inblock && /^[^[:space:]]/ { inblock = 0 }
    inblock && /^[[:space:]]*-[[:space:]]*/ {
      line = $0
      sub(/^[[:space:]]*-[[:space:]]*/, "", line)
      sub(/[[:space:]]*#.*$/, "", line)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
      if (line != "") print line
    }
    END { if (n != 1 || bad) exit 3 }
  ' "$1"
}

# story_seat_refuse <file> <what is wrong>
story_seat_refuse() {
  printf '%s: %s (ADR-0057 D3 / D4: what a seat holds is read from seat:, the ranked challenges and then the unranked ones; run make gen-stories)\n' "$1" "$2" >&2
}

story_seat_ids() {
  local f="$1" ranked unranked seat want
  if [ ! -f "${f}" ]; then
    story_seat_refuse "${f}" "the story file is not a file"
    return 2
  fi
  if ! ranked="$(story_gen_list "${f}" challenges)"; then
    story_seat_refuse "${f}" "the top-level challenges: is missing, written more than once or not a block list"
    return 2
  fi
  if ! unranked="$(story_gen_list "${f}" unranked)"; then
    story_seat_refuse "${f}" "the top-level unranked: is missing, written more than once or not a block list or []"
    return 2
  fi
  if ! seat="$(story_gen_list "${f}" seat)"; then
    story_seat_refuse "${f}" "the top-level seat: is missing, written more than once or not a block list"
    return 2
  fi
  if [ -z "${ranked}" ]; then
    story_seat_refuse "${f}" "challenges: lists no challenge"
    return 2
  fi
  if [ -z "${seat}" ]; then
    story_seat_refuse "${f}" "seat: is empty"
    return 2
  fi
  want="${ranked}"
  if [ -n "${unranked}" ]; then
    want="${want}"$'\n'"${unranked}"
  fi
  if [ "${seat}" != "${want}" ]; then
    story_seat_refuse "${f}" "seat: is not challenges: followed by unranked:"
    return 2
  fi
  printf '%s\n' "${seat}"
}
