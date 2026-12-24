# FIX-dt5-dynamic-import · Find calls on packages loaded with `await import(...)`

Date: 2026-12-25
Session: a147ba56-098c-4daf-9fb4-875bf5d5d046
Phase / part: 2 Digital Twin
Status: done, waiting for Rudra (review, commit, merge)

## 1. Goal and requirement IDs
- DT-5: call sites through "imports ... aliases resolved within the file". The spec text does not
  change: a dynamic import is an import.
- Found while writing the golden case `mermaid-xss-memos-affected`: the twin found no call in Memos.
- Out of scope: values that are read, not called (PROP-026 family, needs a spec change).

## 2. Plan
Rudra said by voice to keep working on what seems right and that approval would follow. No written
plan was approved for this fix, so please review it as a change you have not seen.

1. Failing tests. 2. One function that resolves an expression to a package and symbol, used for
both names and calls. 3. Old and new version compared on real repos.

## 3. What changed
- `await import("m")` works like `require("m")`: whole module, `.default`, `.name`, `{ a }`, `{ a: b }`.
- A module used in place counts: `require("m").a()`, `require("m")()`, `(await import("m")).a()`.
- `m.default` is the module itself, so `axios.default.get` is stored as `axios.get`.

## 4. Docs checked
| What | How checked | Output |
| --- | --- | --- |
| tree-sitter node names | parsed a sample with both installed grammars | `await_expression` > `call_expression` with function `import` |

## 5. Files changed
| File | Change |
| --- | --- |
| `services/twin/src/sudarshan_twin/call_sites_javascript.py` | the fix |
| `tests/services/twin/test_call_sites.py` | 19 new test cases |
| `tests/test_hooks.py` | the phrase naming the 5th newest changelog entry |
| `logs/` | this log, changelog |

## 6. Tests
Before the fix: 15 failed, 55 passed in `test_call_sites.py`. After:
```
$ uv run pytest tests/services -q
1319 passed, 99 deselected
$ uv run pytest tests -q --ignore=tests/services
809 passed, 94 deselected
$ uv run ruff check . ; uv run ruff format --check . ; uv run mypy --strict .
All checks passed! / 183 files already formatted / no issues found in 183 source files
```
Not run: the Postgres and Syft integration tests.

Old and new version on the JavaScript and TypeScript files of real repos (files over 300 kB skipped):

| Repo | Files | New rows | Rows gone |
| --- | --- | --- | --- |
| Memos | 230 | 2 (`mermaid.initialize`, `mermaid.run`) | 0 |
| Uptime Kuma | 164 | 18 | 3 |
| n8n | 2,523 | 5 | 0 |
| LangChain.js | 2,833 | 226 | 1 |

The 4 rows that are gone are the same calls under a better name (`axios.default` is now `axios`).

## 7. Known limits
- `import("m").then(m => m.a())` is not followed: `import("m")` alone is a promise.
- Names are still resolved per file, not per function, as before.
- As with FIX-dt5-new-calls: a repo that had no call sites now has some, so its answer can move from
  `unknown` to `not_reachable`. That is wrong when the flawed use is one the twin still misses.
- Stored rows change only when the twin scans a repo again.
- The approved golden case for Memos still says "our own scan finds no call here". That was true when
  it was written. Changing the text would undo its approval, so it stays.

## 8. Questions for Rudra
None.

## 9. Permissions asked
None needed: the twin, its tests and logs only.

## 10. Review
No separate code review ran. Run `/code-review` before the merge.

## 11. Hand-off: commands for Rudra
Batch 5 is already committed and pushed (21d5eeb). This is a second commit on the same branch, so
one pull request carries both. It also holds the P2-2 tick and the draft plan for P2-3.
```bash
git add services/twin/src/sudarshan_twin/call_sites_javascript.py tests/services/twin/test_call_sites.py tests/test_hooks.py docs/ROADMAP.md logs/CHANGELOG.md logs/work/2026-12-25_P2-2-batch-5.md logs/work/2026-12-25_FIX-dt5-dynamic-import.md logs/work/2026-12-25_P2-3-plan.md
git commit -m "fix(twin): find calls on dynamically imported packages [FIX-dt5-dynamic-import]" -m "Implements DT-5. Log: logs/work/2026-12-25_FIX-dt5-dynamic-import.md"
git push
```
