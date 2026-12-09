# scoreboard SQLite schema

Authoritative source: `internal/store/store.go`. This document mirrors
that source — if they disagree, **the Go code wins**. Update both in
the same PR.

## Connection

```
file = $SCOREBOARD_DB                                   default /var/lib/scoreboard/scoreboard.db
DSN  = <file>?_pragma=journal_mode(WAL)
                &_pragma=synchronous(NORMAL)
                &_pragma=busy_timeout(5000)
```

- WAL → reader-writer concurrency, durable on crash
- `synchronous=NORMAL` → trade a small durability risk on power loss for
  ~10× write throughput. Acceptable: a CTF run is short and the
  authoritative state (`/api/state`) is recomputed from this DB
- `busy_timeout=5000` → block up to 5 s on contention before erroring
  (single-writer process so this rarely matters in practice)

## Driver

`modernc.org/sqlite` — pure-Go translation of SQLite C. CGO not
required. Static binary builds with `CGO_ENABLED=0` work. Performance
is acceptable at CTF scale (50 users, < 100 events/s peak). For a
significant scale-up, switch to mattn/go-sqlite3 or migrate to
PostgreSQL (see "Migration paths" below).

## Schema Overview

```mermaid
erDiagram
    solved {
        TEXT user PK "extracted from ctf-<username> namespace"
        TEXT challenge PK "catalog id e.g. 01-read-shadow"
        TEXT at "RFC3339Nano UTC — receipt time for trigger, submit time for evade"
    }
    display_names {
        TEXT user PK
        TEXT name
        TEXT set_at
    }
    avatars {
        TEXT user PK
        TEXT avatar "prepared avatar id (<glyph>-<color>), never an image"
        TEXT set_at
    }
    hint_release {
        TEXT mission PK
        INTEGER hint PK "1-based hint index, operator-released"
        TEXT at
    }
    exfil {
        TEXT user PK
        TEXT challenge PK
        TEXT flag "collector-delivered value, last-write-wins"
        TEXT at
    }
    hint_views {
        TEXT user PK
        TEXT challenge PK
        INTEGER hint_idx PK "1-based, participant self-revealed"
        TEXT at
        INTEGER after_solve "1 = solved row existed when opened (migration 4)"
    }
    step_checks {
        TEXT user PK
        TEXT challenge PK
        INTEGER step_idx PK
        TEXT at
    }
    evade_dirty {
        TEXT user PK
        TEXT challenge PK
        TEXT rule PK "one forbidden rule name that fired"
        TEXT at
    }
    answer_attempts {
        TEXT user PK
        TEXT challenge PK
        TEXT question PK "question id of an investigate challenge"
        INTEGER n "attempts spent; never the text of an answer"
        INTEGER correct "0 or 1"
    }
    freeze_log {
        INTEGER id PK "the highest id is the deadline in effect"
        TEXT set_at
        TEXT freeze_at "RFC3339Nano UTC; NULL clears the deadline"
        TEXT set_by "admin identity, never empty"
    }
    ruleFires["ruleFires (in-memory only)"] {
        TEXT user PK
        TEXT rule
        FLOAT unix_seconds "server receipt time — presentational only"
    }
    eventsPerUser["eventsPerUser (in-memory only)"] {
        TEXT user PK
        INTEGER count "monotonic, dashboard display only"
    }

    solved }o--|| exfil : "same (user, challenge) key space"
    evade_dirty }o--|| exfil : "same (user, challenge) key space"
```

`ruleFires` and `eventsPerUser` are in-memory only, reset on every
scoreboard restart — see "In-memory only" below. Every other table above
is a real SQLite table, loaded into an in-memory mirror at startup
(`loadFromDB`) and kept in sync on every write.

## Tables

### `solved`

One row per (user, challenge) — the user-visible "Alice solved
`01-read-shadow` at 2026-05-11T10:00Z" record. **First-solve wins**:
re-firing the same trigger does not update `at`.

```sql
CREATE TABLE solved (
  user      TEXT NOT NULL,
  challenge TEXT NOT NULL,
  at        TEXT NOT NULL,             -- RFC3339Nano UTC
  PRIMARY KEY (user, challenge)
);
```

| column      | type | semantics                                                       |
|-------------|------|-------------------------------------------------------------------|
| `user`      | TEXT | extracted from `ctf-<username>` namespace                       |
| `challenge` | TEXT | catalog id (e.g. `01-read-shadow`)                              |
| `at`        | TEXT | **scoreboard receipt time** for trigger solves; **submit time** for evade/detect solves. Falco's `time` field is **not** used here on purpose — see ADR below |

Writes: `INSERT OR IGNORE` (idempotent — first solve wins).
Reads: full table scan into memory at startup, then incremental
updates kept in `Store.solved` in process memory. Snapshots come from
the in-memory map (the DB is the persistence backing store, not a
query target). `Store.IsSolved` (ADR-0003 A1) reads this same map for
the Grader's attempt-scope current() derivation.

### `display_names`

Participant/operator-set leaderboard display name. **Last-write-wins** — every
writer overwrites, there is no first-set-only rule (an older version of this
page said the participant path was first-set-only; it never was in the store,
and the spec and `Store.SetDisplayName` / `Store.SetProfile` are the canon).
Writers: exactly two. `POST /api/users/{user}/profile` (self-or-admin, ADR-0034
D8, together with the avatar in one transaction, via `Store.SetProfile`) and the
admin `POST /api/admin/users/{user}/display-name` (`Store.SetDisplayName`). The
collector-forwarded participant `POST /api/users/{user}/display-name` (the
workspace's `setname`) was removed in ADR-0034 S1. `POST
/api/admin/users/{user}/profile-reset` deletes the row (the name falls back to
the seat). `POST /api/admin/reset` leaves it alone.

```sql
CREATE TABLE display_names (
  user   TEXT PRIMARY KEY,
  name   TEXT NOT NULL,
  set_at TEXT NOT NULL
);
```

### `avatars`

Added by migration 2 (ADR-0034 D10). The participant-chosen avatar **id** — a
key into the table in `internal/scoreboard/avatar` (`<glyph>-<color>`, 48 ids),
never an image. Same lifecycle as `display_names`: last-write-wins, written
with the display name in one transaction by `POST /api/users/{user}/profile`,
deleted by `profile-reset`, preserved by `POST /api/admin/reset`. The column set
is closed and pinned by `TestMigrate_AvatarsTable_ColumnSetIsPinned` (ADR-0034
V7): there is no email, real-name or image column, and adding one needs a new
ADR. A row whose `avatar` is no longer in the Go table is read as the seat's
default (`avatar.Resolve`), so no response ever carries an unknown id.

```sql
CREATE TABLE avatars (
  user   TEXT PRIMARY KEY,
  avatar TEXT NOT NULL,
  set_at TEXT NOT NULL
);
```

### `answer_attempts`

Added by migration 3 (ADR-0056 D7, Proposed). The attempt budget of one
question of an investigate challenge for one participant: `n` attempts spent,
and `correct` (0 or 1) once the question is answered. **It holds no answer**:
not the text, not a hash of it, not a time (D13). The column set is closed and
pinned by `TestMigrate_AnswerAttemptsTable_ColumnSetIsPinned`; `n >= 0` and
`correct IN (0, 1)` are CHECKs, so a corrupt row is a failed write, not a free
attempt.

Unlike the solve tables it has no in-memory mirror: `Store.TryAnswerAttempt` is
one transaction that checks the challenge is not solved, the question is not
answered and `n` is below the limit (`catalog` `attempts`), and adds one
(creating the row). The answer is compared only after that commits
(`scoring.Grader.SubmitAnswer`, the only caller of the two writes,
`TryAnswerAttempt` and `MarkAnswerCorrect`). `POST /api/admin/reset` clears it
in the same transaction as the solves (the reset is one transaction over all
its tables now); `ResetDirty` does not touch it. A question answered whose
challenge was not solved (a failed write) is finished by the next submission.

```sql
CREATE TABLE answer_attempts (
  user      TEXT NOT NULL,
  challenge TEXT NOT NULL,
  question  TEXT NOT NULL,
  n         INTEGER NOT NULL DEFAULT 0 CHECK (n >= 0),
  correct   INTEGER NOT NULL DEFAULT 0 CHECK (correct IN (0, 1)),
  PRIMARY KEY (user, challenge, question)
);
```

### `hint_release`

**Orphaned (app#84, P22-1 follow-up).** Was an operator-controlled
per-mission hint release gate (a hint index was not even offerable to
participants until the operator released it), read/written via the
`GET /api/hints` / `POST /api/admin/hints` routes and the store's
`ReleaseHint`/`ReleasedHints` methods. All of that code was removed as
dead code once the participant-side docs-site hint timer it served was
retired (P22-1, app#83). The table itself is kept per ADR-0020's additive-only
migration discipline — no code path reads or writes it anymore; any
pre-existing rows are inert. Dropping it would require a new ADR that
supersedes ADR-0020's additive-only rule; none is planned, so this is an
accepted permanent leftover. Distinct from `hint_views` below (which
records a specific participant's own reveal, and remains live).

```sql
CREATE TABLE hint_release (
  mission TEXT NOT NULL,
  hint    INTEGER NOT NULL,
  at      TEXT NOT NULL,
  PRIMARY KEY (mission, hint)
);
```

### `exfil`

One row per (user, challenge) — the collector's most recent flag
delivery receipt for a `requireExfil` evade challenge (the boss capstone,
`10-final-exfil`). Last-write-wins (`ON CONFLICT DO UPDATE`), unlike
`solved`'s first-write-wins.

```sql
CREATE TABLE exfil (
  user      TEXT NOT NULL,
  challenge TEXT NOT NULL,
  flag      TEXT NOT NULL,
  at        TEXT NOT NULL,
  PRIMARY KEY (user, challenge)
);
```

`HasExfil` requires an EXACT flag match (the solve gate); `HasExfilAny`
is flag-agnostic (drives the Journey UI's "collector received your flag"
live status without leaking the value). `PendingExfilSolves` enumerates
every row here whose pair is not yet in `solved` — the auto-solve
Sweeper's (P16) work queue.

**ADR-0003 A2-2 (CEO enforce decision, 2026-08-18):** `ResetDirty` (below)
deletes a pair's `exfil` row in the SAME call that clears its
`evade_dirty` rows. A reset restarts the WHOLE attempt — a `requireExfil`
challenge needs a brand-new delivery after a reset, not just a clean
taint (otherwise "fire a forbidden rule → reset → the Sweeper auto-solves
off the stale receipt" reopens the App-H2 exploit through a different
door).

### `hint_views`

Journey UI: per-participant hint reveals (progressive hint gating, #40's
per-hint-index score penalty schedule prices these). Idempotent —
re-revealing an already-opened hint is a no-op (the first `at` and
`after_solve` stay).

```sql
CREATE TABLE hint_views (
  user      TEXT NOT NULL,
  challenge TEXT NOT NULL,
  hint_idx  INTEGER NOT NULL,
  at        TEXT NOT NULL,
  PRIMARY KEY (user, challenge, hint_idx)
);
-- migration 4 (ADR-0058 addendum 1 D7′):
ALTER TABLE hint_views ADD COLUMN after_solve INTEGER NOT NULL DEFAULT 0;
```

`after_solve` is decided once, by `Store.RecordHintView`, under the same
lock `MarkSolved` holds: 1 when the pair already had a `solved` row, else 0.
"Solved" is that row only. The default 0 is the billed side: rows written
before migration 4 stay 0 (no backfill). Only exactly 1 can make a hint free,
and only together with `at` strictly after the solve's `at`
(`store.HintTime.StrictlyAfter`: false when either time does not parse or they
are equal); deadline checks use `store.HintTime.CountsBefore` (an unparsed
`at` counts as before). Never order hint times with `store.SolveTime.Compare`
(it puts unparsed text last, which would make such a hint free). Rows with
`after_solve = 1` whose time is not strictly after the solve's are counted in
the start-up log (`hint_after_solve_unordered`). `loadFromDB` reads both
columns, so a database without `after_solve` fails `Open`.

### `freeze_log`

Added by migration 5 (ADR-0058 D6). The deadline F, as an append-only log:
`Store.SetFreeze` appends one row (F, or NULL to clear it, the admin identity
and when); the row with the highest `id` is in effect, mirrored in memory
(`Store.Freeze`, a `store.Cutoff`). A value equal to the one in effect (the same
instant, or none and none) appends no row; an input it refuses (an empty
identity, a zero time, a time that does not read back) is `store.ErrInvalidFreeze`
and leaves F as it was. Records (`solved`, `hint_views`) keep being
written after F; only the score and the rank are to leave them out
(`Cutoff.CountsSolve`: a parsed `at` at or before F; an unparsed one does not
count. `Cutoff.CountsHint`: all but a parsed `at` strictly after F). Nothing
reads the stored F for the score yet: `scoring.Grader.UserScoreAt` takes F, but
`UserScore` and `RevealCost` apply none until ADR-0058 PR E2 wires F to them and
to the solve count together. `freeze_at`
is written as RFC3339Nano UTC and must read back (`SetFreeze` refuses one that
does not); a deadline in effect that does not parse fails `Open` (read as none,
it would count every late record). `POST /api/admin/reset` clears it in the
same transaction as the solves.

```sql
CREATE TABLE freeze_log (
  id        INTEGER PRIMARY KEY,
  set_at    TEXT NOT NULL,
  freeze_at TEXT,
  set_by    TEXT NOT NULL CHECK (set_by <> '')
);
```

### `step_checks`

Journey UI: per-participant self-check ticks for a mission's `steps`.
Presentational only (a step tick never contributes to the solve
verdict — that stays with `solved` / trigger fire / evade flag).

```sql
CREATE TABLE step_checks (
  user      TEXT NOT NULL,
  challenge TEXT NOT NULL,
  step_idx  INTEGER NOT NULL,
  at        TEXT NOT NULL,
  PRIMARY KEY (user, challenge, step_idx)
);
```

### `evade_dirty`

App-H2 + **ADR-0003 (attempt scope)**: the evade solve gate's
forbidden-rule taint. A row's mere EXISTENCE means (user, challenge) is
dirty — there is no expiry, no `windowSeconds` lookback (that field was
removed from the catalog schema by ADR-0003; it never gated a solve
decision even before removal — see the ADR), and no "clean again after N
seconds".

```sql
CREATE TABLE evade_dirty (
  user      TEXT NOT NULL,
  challenge TEXT NOT NULL,
  rule      TEXT NOT NULL,
  at        TEXT NOT NULL,
  PRIMARY KEY (user, challenge, rule)
);
```

A row is only ever written for the participant's CURRENT mission
(`scoring.Grader.markDirtyOnRuleFire` — ADR-0003 §A1: attempt scope). Once
written, the pair stays dirty FOREVER until `ResetDirty` explicitly
deletes it — no amount of waiting clears a persisted row, and (I1: single
replica, `Recreate` strategy) a scoreboard restart reloads this table from
disk exactly like `solved` and `exfil` do, so a restart cannot resurrect
the old "wait it out" or "restart auto-solves everything" exploits (App-H2
exploits #1 and #2).

`MarkDirty` is **fail-closed** (ADR-0003 A5): the in-memory taint
(`Store.dirtyRules`) is set BEFORE the SQL write is attempted, and stays
set even if that write errors — an over-taint is recoverable via
`ResetDirty`; a taint silently never set because of a transient DB error
is not.

## In-memory only (NOT in SQLite)

- **`Store.ruleFires`** — a `map[user] -> []ruleFire{rule, unix_seconds}`,
  bounded to the last `RetentionSeconds` (= 300) **per user**. Purely
  presentational: the Journey UI's trigger "you just fired X"
  `detectedRules` live-status projection (`triggerDetectWindowSeconds =
  60` in `internal/scoreboard/api/api.go`) and the participant `/me`
  recent-fires feed. It backs **no solve decision** — the evade
  forbidden-rule gate is the persisted `evade_dirty` taint above, and the
  trigger solve verdict is recorded by `ingest` the instant a matching
  rule fires, independent of this map. Reset on every restart is
  acceptable because nothing scoring-relevant depends on it surviving one.
- **`Store.eventsPerUser`** — `map[user] -> count`, the dashboard's
  "Events" column. Explicitly `DROP TABLE IF EXISTS events_per_user` runs
  on every `Open()` (a prior persisted version of this table is dropped
  on upgrade) — this counter is display-only and resets to 0 on restart.

Why not persisted: both are cheap-to-lose display aids on the ingest hot
path (`ruleFires` is written on *every* Falco event); persisting either
would cost SQLite write throughput for no scoring benefit.

## ADR: solve `at` is receipt time, not Falco time

Original design (Python era, ported initially to Go) used Falco's
`time` field for `solved.at`. Falco / falcosidekick can buffer or
batch events; with a stale `time`, the dashboard would show "20m ago"
right after a successful trigger.

Now: `at` = `time.Now()` at receipt (`ingest.receive` in Go), for BOTH
the trigger solve timestamp and the evade taint timestamp
(`evade_dirty.at`). There is no windowed evade check that keys off
Falco's `time` at all — that was true even before ADR-0003 removed the
catalog's `windowSeconds` field (the field had already stopped gating any
decision as of App-H2/PR #124; the correction below fixes a
long-standing factual error in an earlier revision of this document,
which claimed otherwise).

Test: `TestFalcoEvents_SolveTimestampUsesReceiptTime`.

## Invariants

1. **Single writer.** Scoreboard runs with `replicas: 1, strategy:
   Recreate`. Multiple writers would corrupt the in-memory state and
   conflict on `INSERT OR IGNORE` semantics for first-solve tracking
2. `solved` rows are append-only. We never `UPDATE solved` after
   insert (use `INSERT OR IGNORE` to enforce first-solve-wins)
3. `events_per_user` (in-memory) is monotonic non-decreasing
4. `at` is RFC3339Nano UTC text. Order is compared on the parsed time
   (`store.SolveTime.Compare`), never the text: string comparison is wrong
   inside one second (`…:05.2Z` < `…:05Z`). A value that does not parse
   still counts, sorts after every parsed time, keeps its text, and is
   counted in the start-up log (`solved_at_unparsed`). ADR-0058 D3
5. Catalog ids (`solved.challenge`, `evade_dirty.challenge`, `exfil.challenge`,
   …) are case-sensitive matches against the keys of
   `internal/catalog.Catalog`. Renaming a challenge directory orphans
   rows — handle via a one-off SQL migration in the release notes
6. **`evade_dirty` is attempt-scoped, not global** (ADR-0003 A1): a row
   only exists because a forbidden rule fired while that (user, challenge)
   pair was the participant's CURRENT mission. `ResetDirty` is the ONLY
   way back to clean, and it ALSO deletes the pair's `exfil` row (A2-2) —
   never assume `evade_dirty` and `exfil` can be reset independently

## Migration history

Rolling back across several versions composes: apply the rollback step of every
row above the target version (each `DELETE` and the like), newest first, then set
`PRAGMA user_version` to the target. Do it to `scoreboard.db` and, if it exists,
`unranked.db`; when restoring copies instead, take both from the same point.

| Version | Date       | Change                                                        |
|---------|------------|---------------------------------------------------------------|
| v1      | 2026-05-08 | Initial schema (`solved`, `events_per_user`). Inherited from the Python implementation; Go port preserves the schema exactly so existing PVC data carries over without migration |
| v1.1    | 2026-06-08 through 2026-07-13 | Incremental additions as participant-facing features landed: `display_names` (operator + self-service leaderboard names), `hint_release` (operator-released hints), `exfil` (P16 auto-solve receipts), `hint_views` + `step_checks` (P15 Journey UI). `events_per_user` table dropped in favour of an in-memory-only counter (display-only, no scoring impact) — see "In-memory only" above |
| v2      | 2026-08-18 | App-H2 (PR #124): `evade_dirty` added (persistent evade forbidden-rule taint), replacing the old in-memory `ruleFires`-windowed evade gate |
| v2.1    | 2026-08-18 | ADR-0003 (attempt scope, same-day follow-up after PR #124 was found to block every regular participant — see the ADR): no schema change. `evade_dirty` writes are now scoped to the participant's CURRENT mission (was: unconditional fan-out to every evade challenge sharing the fired rule name — #124's regression). `ResetDirty` now also deletes the pair's `exfil` row (A2-2 enforce decision) |
| `PRAGMA user_version` 2 | 2026-10-13 | ADR-0034 D10 (migration 2): `avatars (user PRIMARY KEY, avatar, set_at)` added; `display_names` unchanged. `POST /api/admin/reset` preserves it like `display_names`. Column set pinned by a test (no email / name / image column) |
| `PRAGMA user_version` 3 | 2026-11-16 | ADR-0056 D7 (migration 3): `answer_attempts (user, challenge, question, n, correct)` added (the answer budget of an investigate challenge; no answer text). `POST /api/admin/reset` clears it and is now one transaction over all the tables it clears; `ResetDirty` leaves it alone. Rolling back to a build without migration 3 needs `PRAGMA user_version = 2` **and `DELETE FROM answer_attempts;`** (the table is additive and the older build never reads it, but its admin reset does not clear it: a re-upgrade after such a reset would keep answered rows while the solves are gone) |
| `PRAGMA user_version` 4 | 2026-12-10 | ADR-0058 addendum 1 D7′ (migration 4): `hint_views.after_solve INTEGER NOT NULL DEFAULT 0` added (existing rows read 0 = billed). Scoring reads it since ADR-0058 PR F2 (#781): `scoring.Grader.HintCost` frees a hint only with `after_solve = 1`. The migration adds the column only when absent and refuses one with another definition. Rolling back to a build without migration 4 needs the database rolled back too: restore the pre-migration copy, or `PRAGMA user_version = 3` (the older build ignores the column; its rows read 0 = billed; a re-upgrade keeps the column and its values). The same image opens a second SQLite file, `unranked.db`, through the same `store.Open` (only when the story has unranked challenges), so it is also stamped v4: apply the rollback to `scoreboard.db` and, if it exists, `unranked.db`, and when restoring copies keep the two files from the same point |
| `PRAGMA user_version` 5 | 2026-12-10 | ADR-0058 D6 (migration 5): `freeze_log (id, set_at, freeze_at, set_by)` added (the deadline; no row = none). Rolling back to a build without migration 5 needs `PRAGMA user_version = 4` **and `DELETE FROM freeze_log;`** (the older build never reads it and its admin reset does not clear it: a deadline set before the rollback would be in effect again after a re-upgrade). Apply it to `scoreboard.db` and, if it exists, `unranked.db` |

**Upgrade note (app#124 5x review, R1 LOW):** the `d24fe02` build (App-H2
before ADR-0003's attempt scope landed) wrote `evade_dirty` rows with NO
scope check — any evade challenge sharing a fired rule name got tainted,
including 03/05/10 the instant a participant legitimately cleared the
earlier twin trigger mission (02/04) that requires firing the exact same
rule. Those rows are still on disk after upgrading to v2.1: attempt scope
only changes how NEW rows get written, it does not retroactively clean up
rows the old unscoped code already wrote. Left in place, they permanently
block 03/05/10 for every participant who reached them while `d24fe02` was
running — indistinguishable from a live participant who genuinely fired a
forbidden rule (the reset endpoint still works, but nobody would think to
call it for something that isn't their fault).

Prod has never run `d24fe02` (no prod deployment happened during that
narrow window — this only matters for a dev/test PVC that was live while
`d24fe02` was running and gets reused rather than recreated). Run this once
against any such PVC before relying on the attempt-scoped gate:

```sql
DELETE FROM evade_dirty;
```

This is safe: it is exactly what the per-participant `ResetDirty` endpoint
does one row at a time, just applied to every row at once, and does NOT
touch `exfil` (a `requireExfil` challenge's already-delivered receipt is
unaffected — only stale taints are being cleared, not receipts).

## Migration paths (when scale demands)

| Trigger                                | Move to                                    |
|----------------------------------------|--------------------------------------------|
| Need > 1 scoreboard replica            | PostgreSQL + extract `ruleFires` to Redis  |
| Read-path latency > 100ms p99          | SQLite snapshot + read-replica process     |
| Multi-tenant (multiple CTF instances)  | DB-per-tenant or schema-per-tenant         |

None of these are needed today.

## Inspecting live data

```bash
# Inside the running pod (read-only — DON'T modify the live DB by hand):
kubectl exec -n scoreboard deploy/scoreboard -- \
  sh -c 'apk add --no-cache sqlite >/dev/null 2>&1 || true; \
         sqlite3 /var/lib/scoreboard/scoreboard.db ".tables"'

# Pull a copy locally:
kubectl cp scoreboard/<pod>:/var/lib/scoreboard/scoreboard.db ./scoreboard.db
sqlite3 ./scoreboard.db 'SELECT user, challenge, at FROM solved ORDER BY at;'
sqlite3 ./scoreboard.db 'SELECT user, challenge, rule, at FROM evade_dirty;'
```

The `apk add sqlite` only works on the Alpine final stage — fine for
debug but not part of the image build.
