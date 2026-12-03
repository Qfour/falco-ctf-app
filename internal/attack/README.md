# internal/attack — the pinned ATT&CK table (ADR-0057 D2)

Two data files, read by this package (embedded into the binary) and by
`scripts/gen-attack-layer.py`:

| file | what | whose |
|---|---|---|
| `enterprise.tsv` | MITRE ATT&CK Enterprise: the version pin (`version 19`, ADR-0024), every tactic in the order of the matrix, and the techniques the challenge cards (`challenges/<id>/card.yaml`) use, with the tactics each belongs to | MITRE's data, vendored |
| `excluded.tsv` | the tactics this kit leaves out on purpose, each with a `reasonKey` (the column state `excluded`; the sentence is content's) | this kit's decision (ADR-0015 / 0016 / 0018, ADR-0057 T9) |

The columns of the ATT&CK table are the tactic rows of `enterprise.tsv`, in their order.
No screen, generator or test writes a list of tactics of its own.

**The data is UNVERIFIED** (the `verified:` line of the header of `enterprise.tsv`): it was
written from the repo's own mapping (ADR-0024) and from memory, not from MITRE's published
file. Check it before relying on it, and replace the `verified:` line with the record.

## Adding a technique (one row)

1. Find the technique on MITRE's v19 data (the version of the `version` row; a different
   version is a different decision: ADR-0024).
2. Add one row to `enterprise.tsv`, fields separated by one TAB:
   `technique<TAB><id><TAB><its own name><TAB><TAxxxx>[,<TAxxxx>...]`.
   A sub-technique (`T1234.005`) takes its own name only (`Unix Shell`, not
   `Command and Scripting Interpreter: Unix Shell`); its parent (`T1234`) needs a row of its
   own, and the sub-technique's tactics must be among its parent's.
3. Note in the commit where the row was checked (the page of MITRE's data). Keep the
   `retrieved:` / `verified:` header lines true.
4. Use it in a card: `attack.primary: {tactic: <the tactic's name>, techniqueId: <id>}`.
   The catalog refuses a card whose technique is not in this file, whose technique does
   not belong to the named tactic, or whose primary tactic is in `excluded.tsv`.
5. `make gen-attack` (the Navigator layer and the coverage tables) and commit the result.

`go test ./internal/attack/ ./internal/catalog/` checks the format (`Parse`) and every real
card against the table.
