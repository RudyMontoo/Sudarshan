# Evals

`golden/<case-id>/` holds one known outcome per folder:
- `event.json` — canonical event
- `repo.json` — dependencies and call sites (twin snapshot)
- `expected.json` — `relevant`, `reachable`, `severity`, `fix`, `must_cite` (file:line list)
- `SOURCES.md` — why the answer is right, links, the KEV check, and the SHA-256 of each cited line

Values:
- `repo.json` — `url`, full `commit`, `licence`, `dependencies` and `call_sites` of the event's package only. `package` is the event's name for it (`pyyaml`); `symbol` keeps the import name (`yaml.safe_load`).
- `relevant` — true exactly when an installed version is inside the event's range.
- `reachable` — `proven`, `not_reachable` or `unknown`.

| `relevant` | `reachable` | Means | `severity` and `fix` |
| --- | --- | --- | --- |
| true | `proven` | affected | both set |
| true | `not_reachable` | not affected | both null |
| true | `unknown` | affected when a system answers it, because "we cannot tell" is never "safe"; not allowed in `expected.json` | — |
| false | `unknown` | not affected; the question of reach is never asked | both null |

- `exploited` in `event.json` can only be true or false. `SOURCES.md` has one `- KEV:` line per CVE: listed (with the day) or not listed, the day it was checked, and CISA's file at a fixed commit. If it was not checked, the line says `not checked:` and why, and the `false` in `event.json` then means nothing.
- No source code is copied: links, line numbers and hashes only.

`golden/approved.json` holds a hash of every case Rudra approved. `tests/test_golden_set.py` fails when an approved case changes. A case that is not listed there waits for review and does not count.

Rules: at least one not-affected case for every affected case; never edit `expected.json` to make a failing run pass.
Run: `make eval` → MLflow experiment `sudarshan-reasoner`.
