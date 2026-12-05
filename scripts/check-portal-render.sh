#!/usr/bin/env bash
# Render check for the participant portal's evade card (ADR-0027 D6, V7).
#
# Extracts esc() (core-util.tmpl) and the evade render functions
# (pane-story.tmpl: evalPending / evadeSection / dirtySection /
# autoSolveStatus / submitForm) from the SOURCE, runs them under jsc
# (JavaScriptCore) for every status x dirty x requireExfil x exfilReceived
# combination and asserts on the produced HTML:
#   (a) a non-current, non-dirty evade never says the attempt is clean /
#       submittable / will auto-clear on a clean attempt
#   (b) a dirty evade shows the dirty card (and its reset button) in EVERY status
#   (c) the current evade keeps the existing copy
#   (d) a dirtyRules entry containing markup is escaped, never emitted raw
#
# Optional target (`make check-portal-render`), NOT part of `make test` / CI:
# jsc ships with macOS (no node in this repo's toolchain). It runs the real
# functions, but it is not a browser: layout, CSS and the click handlers are
# out of scope (that is the E2E harness, ADR-0031, not yet built).
set -euo pipefail
cd "$(dirname "$0")/.."

JSC="${JSC:-}"
if [ -z "$JSC" ]; then
  if command -v jsc >/dev/null 2>&1; then
    JSC="$(command -v jsc)"
  else
    JSC=/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc
  fi
fi
if [ ! -x "$JSC" ]; then
  echo "check-portal-render: jsc not found (macOS only; set JSC=/path/to/jsc)" >&2
  exit 2
fi

P=internal/scoreboard/view/templates/portal
out="$(mktemp -t portal-render.XXXXXX)"
trap 'rm -f "$out"' EXIT

python3 - "$P" > "$out" <<'PY'
import re, sys
p = sys.argv[1]
util = open(p + '/core-util.tmpl', encoding='utf-8').read()
m = re.search(r'^const esc = .*$', util, re.M)
assert m, 'esc definition not found in core-util.tmpl'
story = open(p + '/pane-story.tmpl', encoding='utf-8').read()

def fn(name):
    start = story.find('\n  function ' + name + '(')
    assert start >= 0, 'function ' + name + ' not found in pane-story.tmpl'
    nxt = story.find('\n  function ', start + 2)
    return story[start:nxt if nxt >= 0 else len(story)]

print(m.group(0))
for n in ('evalPending', 'submitForm', 'dirtySection', 'autoSolveStatus', 'evadeSection'):
    print(fn(n))
print(open('scripts/check-portal-render.js', encoding='utf-8').read())
PY

"$JSC" "$out"

# Second check: a payload in every string field of the Story screen, the card head, the
# pager, the solved banner and the ATT&CK table (scripts/check-portal-payload.js; the same
# file runs under goja in `make test`, portal_payload_test.go). The functions to cut are
# listed in the harness itself (its /*@<partial> <names>@*/ comments).
payload="$(mktemp -t portal-payload.XXXXXX)"
trap 'rm -f "$out" "$payload"' EXIT
python3 - "$P" > "$payload" <<'PY'
import re, sys
p = sys.argv[1]

def cut(part, name):
    src = open(p + '/' + part, encoding='utf-8').read()
    if part == 'core-util.tmpl':
        m = re.search(r'^const ' + re.escape(name) + r' = .*$', src, re.M)
        assert m, 'const ' + name + ' not found in core-util.tmpl'
        if not m.group(0).rstrip().endswith('{'):
            return m.group(0)
        end = src.find('\n};', m.start())
        assert end >= 0, 'const ' + name + ' has no closing }; in core-util.tmpl'
        return src[m.start():end + 3]
    start = src.find('\n  function ' + name + '(')
    assert start >= 0, 'function ' + name + ' not found in ' + part
    rest = src[start + 1:]
    end = rest.find('\n  }\n')
    assert end >= 0, 'function ' + name + ' has no closing brace in ' + part
    return rest[:end + 4]

h = open('scripts/check-portal-payload.js', encoding='utf-8').read()
h, n = re.subn(r'/\*@(\S+) ([^@]*)@\*/', lambda m: '\n'.join(cut(m.group(1), x) for x in m.group(2).split()), h)
assert n == 3, 'want 3 /*@...@*/ cut lists in check-portal-payload.js, got %d' % n
print(h)
PY

"$JSC" "$payload"
