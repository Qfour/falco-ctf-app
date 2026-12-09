# stories/ — composable, ATT&CK-aligned stories (P27)

A **story** is the composition an event runs: an ordered set of challenges (ADR-0057 D1
names this side *story*; a single challenge keeps the code name `challenge`).

A **challenge** (`challenges/<NN>-slug>/`) is a reusable unit. `nimbusbreach-full`
(challenges 01→10, recon → cred access → evade → harvest → … → exfil boss) is
the original flagship story — a single strong narrative every event has run
so far. As of P27 (REFACTORING.md), `stories/` is a **general mechanism**: a
story is any subset/order of challenges (declared in the acts of its
`story.yaml`, composed into the generated `story.gen.yaml`), and
new stories can mix challenges freely (see `tutorial-intro` for a working
example: `00,01,03` — not an ascending run through all 10). `nimbusbreach-full`
staying ascending-only is that story's own narrative choice, not a
constraint the mechanism imposes on future stories.

Who writes which text (ADR-0057 addendum 13 (1), A7): a challenge's
`journey.yaml` holds the challenge's own text (`tagline`, `briefing`, `steps`,
`hints`; the challenge's name is its card's `title`, and the reader refuses a
`title` key: ADR-0057 addendum 19 (5), V24), which names no other challenge and
no story. `bridge` is
not a key of `journey.yaml`: the reader refuses a `journey.yaml` that has one,
with any value (an empty string and a null too), naming the file and the
reason, and it refuses any other key outside the schema, at the top level and
in a hint, for every type (ADR-0057 addendum 19 (3), V22). The story's voice is
its own: the `intro` and `bridge` of its acts in `story.yaml`, and the `bridge`
of each ranked challenge in the optional `narrative.yaml` (see below), shown
above the next challenge's briefing as 「前回からの引き」 and in the banner when
the challenge clears. A challenge of the unranked lane has no bridge: its row's
`bridge` and its detail's `leadIn` are always empty (addendum 19 (2), V23). Any
subset or order of challenges therefore reads without a contradiction; the
story writes what leads from one to the next.

Within `nimbusbreach-full`, what differs between events is the **format** —
the time budget and how much is hands-on vs walked through (解説). A format
never changes that story's challenges or order; it just decides which
missions participants solve themselves and which the facilitator demonstrates,
always completing the full 01→10 arc.

## `story.yaml`: the source, and `story.gen.yaml` is GENERATED (ADR-0057 D3)

Each `stories/<id>/` holds one source file, `story.yaml` (ADR-0057 D3, stage S5;
it replaced the two source files of ADR-0055 D3 / D4). Its keys, decoded strictly
(an unknown key, a repeated key, an anchor or a second document fails):

- `id` (the directory's name), `title`, `summary`, `outcomes` (3 to 5).
- `acts:` — the chapters, in order, one or more. Each has an `id` (unique in the
  story), a `title`, a `kind` and optionally an `intro` and a `bridge`, and either
  lists its `challenges:` (challenge ids of `challenges/`) or takes those of an
  act of another story with `from: <story>/<act>` — one step only: the act taken
  lists its own challenges, so a chain or a cycle fails. `from:` brings the
  challenge ids only; the title, intro, bridge and `narrative.yaml` stay the
  story's own (addendum 2). An act with `from:` may write `narrative: inherit`
  (the one value) to take the `narrative.yaml` entries of the challenges it shows
  from that story; an entry of this story's own replaces one as a whole, and
  where the next challenge differs from that story's, this story writes its own
  entry, or the generator fails (addendum 13 (3)).
- `kind` is `prologue` (the first act only, at most one: the 0問目; a prologue
  takes `from:` a prologue only), `main`, or `extra` (a chapter for the fast
  participants, after a main act; ranked like a main act).
- `epilogue:` — optional `{title, text}`, the closing text.
- `timebox: {minutes, introMinutes, closingMinutes}`; `formats:` — optional
  `<name>: {handsOnMinutes, debriefMinutes, playbook}` (a playbook file of the
  directory; a format changes the time and the run of show, never the challenges).
- `shared:` — a challenge two acts hold is shown once, at its first place, only
  when listed here.
- `weights:` — optional, `<challenge id>: 1`; v1 refuses any other weight (no
  path carries one to the scoring yet).
- `unranked: {open: afterStory, challenges: [...]}` — optional: the challenges a
  participant may play after every ranked one is solved, without rank (ADR-0057
  D4). Left out, the lane is closed. No shipped story has one.

There is no `flags:`, `hints:`, `requires:` or `requirements:` key: flags are the
event's, a challenge's prerequisites are its card's, and the requirements are
derived.

Today: `nimbusbreach-full` (one main act, 01→10, the 9/3 story),
`nimbusbreach-with-tutorial` (the prologue `from: onboarding/tutorial` and the main
act `from: nimbusbreach-full/killchain`), `onboarding` (the 0問目 alone, as a
prologue), `tutorial-intro` (the 0問目 and two examples), `ir-nimbus-desk` (a
main act, 50, and an extra act, 51) and `nimbus-desk-incident` (the next event, the
defender's side: a main act 06 → 02, then the two acts of `ir-nimbus-desk` taken with
`from:`; see below).

## `nimbus-desk-incident`: the third chapter, and why its unranked lane is closed

The product brief gives this story three chapters: re-enact (06 → 02), investigate
(50, then 51 as an extra act) and write the detection (D1, then D2 as an extra). The
detect challenges D1 and D2 do not exist yet, and an act needs one challenge or more
(`internal/catalog/storydef.go`), so the third chapter is **not an act** for now. It is
run as the facilitator's demonstration and a show-and-tell inside the closing:
`timebox.closingMinutes` is 50 (that chapter's 35 and the debrief's 15), the `epilogue`
says so, and `playbook-2h.md` and `debrief.md` hold the run of show. The rule the
facilitator writes is kept in private notes, never here (it would be D1's answer).
**When D1 and D2 exist**: add them as acts (D1 `main`, D2 `extra`; whether the extra
acts go last is that change's call), set `closingMinutes` back to 15, and turn the
playbook's demonstration into hands-on time. A choice question among prepared
conditions (an investigate challenge, the brief's other fallback) is a new challenge,
not part of this story yet.

The unranked lane (ADR-0057 D4) is left closed. The candidates were the 9/3 story's
challenges this story does not hold: 01, 03, 04, 05, 07, 08, 09 and 10.

- The material of an unranked challenge is on the seat from the start, and its hints and
  steps are checked against this story's ranked hints (hintleak, scope
  `story/nimbus-desk-incident`, ADR-0057 addendum 6 (3)). Every candidate but 10 shares
  10-rune runs with the hints of 06 or 02 (the closing line of the first hint before the
  rule name, and the cheat sheet pointers of sections 2 and 3), so the check would be red
  until those hints are reworded (the hints are the challenges', S6b).
- 01 stays out also after a review of its participant text against 50 and 51 by hand
  (a question the check cannot answer: whether a text makes a question easier).
  Keeping 01 out of a story does not take its card off the screen: the ATT&CK table lists the card
  of every challenge of the tree, in or out of the story (`catalog.BuildMatrix`; `lane: outside` in
  `GET /api/story`'s `cards[]`), so 01's title and summary are readable in the Discovery column once
  the portal's filter "この Story の Scenario だけを表示" (on by default) is turned off; the card does
  not open, and a column is `covered` only by the cards of the story's seat.
- 03, 05 and 10 are evade challenges: each adds a required event flag, and 10 also needs
  the exfil receiver, is the 9/3 boss (24 minutes) and its text builds on 01 to 09.
- Once the hints are reworded, 08 and 09 (trigger; their rules are already in the 9/3
  story's requirements; no flag, no edition) are the first ones to open.

**`story.gen.yaml` is generated from that file — do not edit it.** Edit
`story.yaml`, then run `make gen-stories` **before**
`make gen-values` (gen-values reads the generated `story.gen.yaml`), then
`make gen-attack`, and commit the results. `go test ./...` (the required
`test` job) fails when a committed `story.gen.yaml` is not what its source
generates (`cmd/gen-stories/realtree_test.go`). The generated file keeps the
shape every consumer reads (`id`, `title`, a block list `challenges:` = the ranked
challenges, in order) and adds a `source:` block (the acts: id, kind, `from` and
the challenges each act shows), a `requirements:` block (ADR-0055 D6: derived from
the challenges of the seat, read by the platform), `unranked:` (the unranked lane,
`[]` when closed) and `seat:` (the ranked challenges and then the unranked ones:
what the seat holds); it has no `tactics:`. The names (ADR-0057 D1, stage S4:
`stories/<name>/story.gen.yaml`, `STORY_FILE`, `story:<name>`, `--stories-dir`,
`scoreboardStory`) are refused in their retired form by the scoreboard, the charts
and the deploy scripts.

```
stories/<story>/
├── story.yaml        # the source (ADR-0057 D3)
├── story.gen.yaml    # GENERATED by make gen-stories: id, title, ordered
│                     # challenge ids (machine-read), source, requirements,
│                     # unranked, seat
├── narrative.yaml    # optional (ADR-0014, ADR-0057 addendum 13 (2)):
│                     # overrides: {<challengeId>: {bridge: <non-empty>}},
│                     # the story's bridge of each challenge; strict decode
│                     # (a briefing, an unknown key or an empty bridge
│                     # fails, V19); the briefing stays journey.yaml's
├── playbook-<format>.md   # facilitator run-of-show for a time budget
├── debrief.md        # post-event walkthrough (all missions, reusable)
└── attack-coverage.md  # GENERATED (P27-3) — do not hand-edit, see below
```

## `attack-coverage.md` (P27-3)

The tactics a story covers are derived from its challenges, never declared:
the generated `story.gen.yaml` has no `tactics:` (ADR-0055 D6; before the
migration it was an advisory, hand-written list).

`make gen-attack` (`scripts/gen-attack-layer.py`) discovers every
`stories/*/story.gen.yaml` in addition to its existing global
`challenges/attack-navigator-layer.json` / `challenges/ATTACK-COVERAGE.md`
generation (unchanged — those two files still aggregate *every* challenge
under `challenges/`, independent of story membership), and additionally:

- writes `stories/<name>/attack-coverage.md` — the same Tactic/Technique
  table, scoped to just that story's `challenges:` list
Regenerate with `make gen-attack` after `make gen-stories`.

## Ordering principle (nimbusbreach-full specifically, not the mechanism)

`nimbusbreach-full`'s 01–10 order is its own canonical storyline and **that
story keeps ascending order — never reorder it.** This keeps its narrative
aligned with the scoreboard, which always sorts a story's `challenges:` as
declared. Editions of `nimbusbreach-full` select *how* its missions are run
(hands-on / 解説), not *which* — the full 01→10 arc is always covered by every
`nimbusbreach-full` edition. **This principle does not extend to other
stories** — `tutorial-intro` already deliberately runs `00,01,03` (skipping
02), and new stories are free to pick whatever subset/order fits their own
narrative.

## Placement rule: no evade challenge after an investigate challenge (ADR-0056 V39)

In a story's `challenges:` order, an `investigate` challenge must not come before
an `evade` challenge: put every `evade` challenge first. The unranked lane is held to
the same rule on its own (`make gen-stories` refuses either lane; ADR-0057 D4). The evade clean gate taints
only the participant's *current* mission, and an investigate challenge has no
forbidden rule, so while one is left unsolved and current, a fire of a rule that a
later evade challenge forbids taints nobody (ADR-0003 W2). The scoreboard refuses to
start on such an order (`catalog.LoadScored`, with or without `STORY_FILE`: with
no story the order is the sorted challenge ids), and
`internal/catalog/story_guard_test.go` checks every `stories/*/story.gen.yaml`.
The investigate challenges are `50-nimbus-desk-triage` (ADR-0056 A7) and
`51-nimbus-desk-egress`, the two challenges of `ir-nimbus-desk`; their ids are in the
50+ band so that they also sort after every evade challenge when no story gives the
order. Every story here satisfies
the rule.

## How the scoreboard uses it

The scoreboard bakes `stories/` into its image. `STORY_FILE` (chart value
`env.storyFile`) restricts scoring + `/api/state` to a story's challenges:

```
STORY_FILE=/app/stories/nimbusbreach-full/story.gen.yaml   # 01→10
```

Which challenges a story scores is its `challenges:` in `stories/<id>/story.gen.yaml`
(and the "Today:" list above). Restrict is fail-closed: a story referencing a missing
challenge id won't start. For `STORY_FILE` unset, see the next section.

## Challenges a story does not list

A challenge is in a story only when an act of that story lists it. Which story holds a
challenge is the story's definition, not the challenge's: the challenge's README,
journey and welcome text do not name a story (ADR-0057 A7). What an operator needs:

- With `STORY_FILE` set, the catalog is `Restrict`ed to the story's `challenges:`
  (fail-closed). A challenge that story does not list appears in neither scoring,
  `GET /api/state`, the leaderboard nor the total; one it does list is counted.
  `00-tutorial` is not in `nimbusbreach-full`, and is in `onboarding`, `tutorial-intro`
  and `nimbusbreach-with-tutorial` (as the 0問目; the last one counts it with 01→10).
  `11-cloud-cred-hunt`, `12-cover-tracks` and `13-archive-loot` are in no story today.
- With `STORY_FILE` unset (local `make dev`) every challenge under `challenges/` is
  loaded, so 00 and 11 to 13 show up as well. That is for development, not for scoring.
- 11, 12 and 13 are trigger challenges with no flag and no `plant.sh`, so they can be
  launched alone (`deploy-user.sh <username> <NN-slug>`). Adding one to a story is that
  story's choice (an act's `challenges:`); it does not change any other story's order.

## How the participant workspace uses it (P27-1)

`charts/ctf-user`'s `deploy-user.sh` has a third challenge-id mode,
`story:<name>`, alongside `all` and a single `<NN-slug>`:

```
deploy-user.sh <username> story:tutorial-intro
```

This is a **separate consumer of `story.gen.yaml` from the scoreboard's
`STORY_FILE` above** — the two are not automatically kept in sync (an
operator picking a `scoreboardStory` for an event must also deploy
workspaces with the matching `story:<name>`). Only the challenges listed in
`<name>/story.gen.yaml`'s `challenges:` get their flag planted and their
fixtures/README visible under `/opt/ctf/missions/` in the participant's shell;
challenges outside the list are unreachable regardless of what `all` mode
would have planted (`challenges/gen-values.sh` generates a
`challenges/values-story-<name>.yaml` per story; after editing a
`story.yaml`, run `make gen-stories` and then `make gen-values`). Before P27-1, the workspace had no
such scoping — every deploy planted/exposed every challenge, so scoring could
be restricted to a story while the workspace still leaked every other
challenge's content. `charts/ctf-user/assert-flag-isolation.sh` verifies this
boundary at deploy time (checks 3-1..3-8; 3-8 also runs in `all` / single-challenge mode since ADR-0026 V4).

## Story + formats

| | challenges | notes |
|---|---|---|
| story `nimbusbreach-full` | all 10, ascending (trigger + evade + boss) | the one unified storyline; scoreboard shows all 10 |
| format `2h` (`playbook-2h.md`) | hands-on 01,02,03,04,06,08 · 解説 05,07,09,10 | **本番リハーサル** (30m intro / 60m hands-on / 30m 解説); completes the full arc in 2h |

Longer formats (本番) just move 解説 missions into hands-on — same story,
same order, more time. Add a new format = add a `playbook-<format>.md` and its
entry under `formats:` in `story.yaml`; never delete challenges or reorder.
