# FIX-dt5-new-calls · Find `new X(...)` and read TypeScript in the twin's call-site parser

Date: 2026-12-24
Session: a147ba56-098c-4daf-9fb4-875bf5d5d046
Phase / part: Phase 2 (fix to Phase 1 code) / 2 Digital Twin
Status: waiting for Rudra

## 1. Goal and requirement IDs
- Requirement IDs in scope: DT-5. FI-4 is tested, not changed.
- Spec: `specs/02-digital-twin.md`
- Out of scope: `evals/golden/` (changed on another branch), the filters' own code (PROP-025).
- The task ID is new; the roadmap has no entry for this fix.

## 2. Plan
- Part 1: count `new X(...)` as a call site.
- Part 2: read `.ts`, `.mts`, `.cts` and `.tsx`. This first stopped at PROP-024, because spec 02 v1
  said "Python + JS call sites" and no TypeScript grammar was installed. Done after approval.
- Approved by Rudra: no separate plan approval for part 1; the task came from the session
  `local_141cf193-a52e-4b4a-8287-dc3540401d44`. Part 2: yes, see §9.
- RULEBOOK §7 puts code that follows a docs change in its own task. Both are here because the
  task had asked for this code from the start.

## 3. Docs checked (no API from memory)
| Library / API | How checked | Output |
| --- | --- | --- |
| tree-sitter-javascript 0.25.0, `new_expression` | parsed small samples with the installed grammar | its field is `constructor` (not `function`); `new X;` has no `arguments` |
| tree-sitter-typescript 0.23.2 | `https://pypi.org/pypi/tree-sitter-typescript/json` | latest release, 2024-11-11, MIT, prebuilt wheels, no known vulnerabilities listed there |
| its API | installed `__init__.pyi` | `language_typescript()`, `language_tsx()` |
| fits tree-sitter 0.25.0 | loaded both and parsed 20 samples | both load (ABI 14) |
| its node names | same samples | `import_require_clause`, `non_null_expression`, `as_expression`, `satisfies_expression`, `type_assertion` (type first) |

## 4. Files changed
| File | Change | Why |
| --- | --- | --- |
| `services/twin/src/sudarshan_twin/call_sites_javascript.py` | `new_expression` resolved like `call_expression`; TypeScript and TSX parsers; `import x = require("m")`; looks through parentheses and type assertions | DT-5 |
| `services/twin/src/sudarshan_twin/call_sites.py` | four new suffixes | DT-5 |
| `services/twin/pyproject.toml`, `uv.lock` | `tree-sitter-typescript==0.23.2`, nothing else moved | PROP-024 |
| `specs/02-digital-twin.md` | v1 line: "Python + JS/TypeScript" | PROP-024 |
| `tests/services/twin/test_call_sites.py` | 10 `new` tests, 17 TypeScript test cases | DT-5 |
| `tests/services/filters/test_reachability.py` | 2 tests, from source text to FI-4's answer | DT-5, FI-4 |
| `tests/test_hooks.py` | pinned phrase moved one entry | the new changelog line shifts the window |
| `logs/PROPOSALS.md` | PROP-024 approved, PROP-025 open | RULEBOOK §7 |
| `logs/CHANGELOG.md`, this log | records | RULEBOOK §5 |

## 5. Commands run (with output)
Part 1, tests first, on the unfixed code, then after the fix:
```
$ uv run pytest -q tests/services/twin/test_call_sites.py tests/services/filters/test_reachability.py
10 failed, 36 passed in 0.48s
E  AssertionError: assert <Reachability.not_reachable> is <Reachability.proven>   (the filters test)
46 passed in 0.46s
```
The 11th new test (`..._new_on_a_name_never_imported_is_not_reported`) passed before the fix too;
it guards against reporting the browser's own `WebSocket` as the `ws` package.

Part 2, same command. For the first run the two new functions were temporary aliases of the
JavaScript extractor, so the tests failed on behaviour and not on a missing import:
```
13 failed, 51 passed in 0.52s
64 passed in 0.45s
```
Five of the 18 new cases passed in that first run, because the JavaScript grammar recovers from
simple type annotations.

FI-4's answer from a scratch script (`extract` → `reachability_of`), before and after part 1:
```
harmless call + vulnerable new                     not_reachable -> proven
only new, advisory names the class                 unknown       -> proven
only new, advisory names a method on the object    unknown       -> not_reachable   (wrong, PROP-025)
default import, advisory names the class           unknown       -> not_reachable   (wrong, PROP-025)
express() then app.use(), advisory: express.use    not_reachable -> not_reachable   (wrong, already so)
```

TypeScript text through the JavaScript grammar, the shortcut that was rejected:
```
load<Config>(a);              has_error=False, call sites: []        <- lost without any sign
const x: string = load(a);    has_error=True,  call sites: [yaml.load]
```

## 6. Tests
- Before (failing as expected): see §5.
- After, `make check`: exit 0.
```
1968 passed, 123 deselected, 2 warnings in 34.17s
```
- Two earlier `make check` runs stopped at ruff (one test's formatting, two long docstring lines);
  both fixed.
- `uv lock --check`: passes.
- Not run: integration tests (they need compose); rebuilding and scanning the twin image (docker
  is ask-first; the `images.yml` workflow has a Trivy job); a rerun on the real n8n, Node-RED and
  chrome-remote-interface repos. The proof here is on small files.

## 7. Decisions made inside the spec
- A `new` is stored exactly like a plain call: same columns, nothing marking it. The table has no
  field for it, and adding one is a schema change.
- Calls are found through `x!`, `(x as T)`, `(x satisfies T)` and `(<T>x)`. These change only the
  static type, and missing one could bring back the wrong `not_reachable`.
- `new (require("ws").Server)()` stays unread, like `require("ws").Server()` already is.
- `export import x = require("m")` is not read: the grammar itself reports an error on it.

## 8. Unknowns and questions for Rudra
- PROP-025: what should FI-4 answer when the twin cannot follow the object? · pending. Reading
  TypeScript makes it matter more: TypeScript-only repos used to get `unknown` every time.

## 9. Permissions asked
| What | Why | Answer |
| --- | --- | --- |
| Look up and add `tree-sitter-typescript`; edit the v1 line in spec 02 | DT-5, PROP-024 | "yes", 2026-12-24 |

## 10. Spec-reviewer verdict
Not run: subagents are blocked in this session. Checked by hand against DT-5: imports, calls,
constructor calls and aliases are covered for JavaScript and TypeScript. Run `/code-review` on the
PR.

## 11. Why this way (learning notes)
The grammar gives `new X()` its own node type, with the class under `constructor` rather than
`function`. A small table from node type to field lets both share one path, so they cannot drift
apart. TypeScript reuses the same code with its own parser, because the node names are the same but
the JavaScript grammar loses some calls without reporting an error. A missed call was worse than it
looked: FI-4 treats "found some calls, none match" as proof, so half a view of the code is more
dangerous than none.

Quiz for Rudra:
1. Why did a repo with no call sites get a safer answer than a repo with one harmless call?
2. Why does `new VM().run(x)` give one call site and not two?
3. Why do `.ts` and `.tsx` need two different grammars?

## 12. Hand-off: commands for Rudra
Run in `/home/rudra/dev/sudarshan/.claude/worktrees/infallible-dubinsky-621bbb`.
```bash
git status
git diff --stat
git diff
git switch -c task/FIX-dt5-new-calls
git add services/twin/src/sudarshan_twin/call_sites.py services/twin/src/sudarshan_twin/call_sites_javascript.py services/twin/pyproject.toml uv.lock specs/02-digital-twin.md tests/services/twin/test_call_sites.py tests/services/filters/test_reachability.py tests/test_hooks.py logs/PROPOSALS.md logs/CHANGELOG.md logs/work/2026-12-24_FIX-dt5-new-calls.md
git commit -m "fix(twin): find new X(...) and read TypeScript call sites [FIX-dt5-new-calls]" -m "Implements DT-5, PROP-024. Tests: 1968 passed. Log: logs/work/2026-12-24_FIX-dt5-new-calls.md" -m "Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>"
git push -u origin task/FIX-dt5-new-calls
```
Then open the PR, run `/code-review` and `/security-review`, and merge when happy. After the merge,
rebuild the twin image; repos already scanned get TypeScript call sites at their next snapshot.

The hooks wrote this session's `commands.jsonl` lines in the main checkout, not in this worktree,
so they are not in this commit.

**Conflict with golden set batch 2.** Both branches add a line at the top of `logs/CHANGELOG.md`
and move the same phrase in `tests/test_hooks.py`. Whichever merges second needs both changelog
lines, and this assertion in `tests/test_hooks.py`:
`assert "Drafted the four Phase 2 blockers" in result.stdout`
