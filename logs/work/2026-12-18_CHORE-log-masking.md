# CHORE-log-masking · the shape that got past `log_tool_use.sh` into `logs/commands.jsonl:1781`

Date: 2026-12-18
Session: bf48d148-f0e2-4f12-9964-0e6ce0b07d2b
Phase / part: Phase 1 (chore, no part) / tooling — `scripts/log_tool_use.sh` (F0-7), Gitleaks gate (F0-6)
Status: done — PROP-017 approved with three amendments 2026-12-18, all applied; `make check` green (1634 passed); waiting for Rudra's commit

## 1. Goal and requirement IDs
- Requirement IDs in scope: **F0-7** (`log_tool_use.sh` appends to `logs/edits.jsonl` and
  `logs/commands.jsonl`), **F0-6** (Gitleaks secret scan on every PR) — `specs/00-foundation.md` §F0-6, §F0-7.
- Goal: find which logged command carried the credential-like value Gitleaks flagged
  (`generic-api-key`) at `logs/commands.jsonl` line 1781, explain why the hook's masking
  missed it, and propose the minimal masking rule plus tests.
- Out of scope: any edit to `scripts/**` or `.claude/**` (frozen, RULEBOOK §2) — the change
  goes through **PROP-017** and waits for written approval. No rewrite of journal history,
  no change to the Gitleaks workflow, no `.gitleaksignore`.
- **The value itself is never printed, quoted or reconstructed in this log.** Everything
  below describes shape only (name shape, separator, length, entropy, position).

## 2. Plan
Read-only investigation first (done, §5), then — **only after approval of PROP-017**:

- Files to create or change:
  | File | Change | Gate |
  | --- | --- | --- |
  | `scripts/log_tool_use.sh` | one widened name vocabulary + one new separator form in `mask()` (PROP-017 §Proposed change), plus a comment block explaining the 2026-12-18 incident, in the style of the existing P1-1 / P1-9d notes | **frozen — PROP-017 approval required** |
  | `tests/test_hooks.py` | 6 tests below | GO (`tests/**`) |
  | `logs/PROPOSALS.md` | PROP-017 (already written, status `open`) | GO (`logs/**`) |
  | `logs/DECISIONS_LOG.md` | one line: why the vocabulary is aligned with Gitleaks' keyword list rather than widened freely | GO |

- Tests to add (all values built at run time via `fake_secret()` / `uuid.uuid4()`, never a
  literal — same reason `tests/_support.py::fake_secret` exists):
  1. `test_f0_7_a_quoted_colon_assignment_is_masked` — the exact 2026-12-18 shape: a
     `uv run python -c "…"` command containing a dict entry whose **key string ends in a
     Gitleaks keyword** and whose value is a run-time UUID. Asserts the value is absent
     from `logs/commands.jsonl` and the key name survives.
  2. `test_f0_7_a_spaced_assignment_is_masked` — `API_KEY = "<fake_secret>"` (Python
     spacing). Today's `ASSIGNMENT` regex requires `=` with no space, so this leaks.
  3. `test_f0_7_the_gitleaks_keyword_vocabulary_is_masked` — parametrised over the
     keywords the hook does **not** know today (`api`, `auth`, `access`, `creds`), each in
     both the `=` and the `:` form.
  4. `test_f0_7_a_url_host_is_not_masked` — `curl https://api.github.com/repos/x` and
     `psql host:5432` survive untouched: the new rule must not eat hosts, ports or paths
     (the journal has to still say what ran — RULEBOOK §5).
  5. `test_f0_7_the_existing_three_shapes_still_mask` — regression re-run of the P1-1 and
     P1-9d cases through the widened regexes (they must not be weakened by the rewrite).
  6. Strengthen `test_the_repos_own_command_journal_carries_no_unmasked_secret`
     (`tests/test_hooks.py:696`) to scan both journals with a **Gitleaks-`generic-api-key`-shaped**
     matcher (keyword · separator · 10–150 word chars · Shannon entropy ≥ 3.5) instead of
     only the two shapes the hook happens to mask. This is the test that would have caught
     line 1781 at `make check` time instead of at the push. Two fixes while there:
     the assertion message must report **name and value length only** (it currently
     interpolates `match.group(0)`, i.e. it would print the secret it just found), and the
     scan must tolerate the `{"redacted": …}` placeholder line.

- Commands to run: `uv run pytest tests/test_hooks.py -q` (before and after), then `make check`.

- ASK-FIRST actions in this task (RULEBOOK §3b):
  | Action | Needed for |
  | --- | --- |
  | Edit `scripts/log_tool_use.sh` | the fix itself — **PROP-017** |
  | Fetch Gitleaks' default `config.toml` (`generic-api-key` regex, keyword list, entropy) from the internet, **or** run `docker run --rm -v … zricethezav/gitleaks:… detect` on a synthetic fixture | closing UNKNOWN-1/§8 — confirming the upstream rule rather than my reconstruction of it |

- Approved by Rudra: **yes, 2026-12-18**, with three amendments (recorded in full in
  PROP-017 under "Rudra's answer"):
  1. keep the `auth` keyword but require a non-letter after it, so `author` is not masked
     (`auth`, `auth_*`, `authorization` yes);
  2. verify Gitleaks' default `generic-api-key` rule by reading it from github.com /
     raw.githubusercontent.com only, note the version read, and record in the PROP that
     our scan image tag is unpinned;
  3. fix `tests/test_hooks.py:696`'s self-scan so it covers the new shapes and its failure
     message never interpolates the matched text.

  Amendment 1 is `AUTHORIZATION|AUTH(?![A-Za-z])` — the lookahead alone rejects
  `authorization` too, so the long form is spelled out beside it. All three applied; no
  deviation from the approved plan otherwise.

## 3. Docs checked (no API from memory)
| Library / API | How checked | Link / output |
| --- | --- | --- |
| Gitleaks `generic-api-key` rule (regex, keywords, entropy) | **verified** 2026-12-18 per amendment 2, read-only, raw.githubusercontent.com | `https://raw.githubusercontent.com/gitleaks/gitleaks/master/config/gitleaks.toml` → `entropy = 3.5`; keywords `access, api, auth, key, credential, creds, passwd, password, secret, token`; value class `[\w.=-]{10,150}` or `[a-z0-9][a-z0-9+/]{11,}={0,3}`; separators `=`, `>`, `:{1,3}=`, `||`, `:`, `=>`, `?=`, `,` after `[ \t\w.-]{0,20}` of filler. Transcribed verbatim into `tests/test_hooks.py::GITLEAKS_GENERIC_API_KEY` |
| …the same rule in source | read-only, raw.githubusercontent.com | `.../cmd/generate/config/rules/generic.go` → same keyword list; `api` is case-sensitive upstream (`(?-i:[Aa]pi|API)`), this hook stays case-insensitive, which is the stricter side of that difference |
| Gitleaks version read | read-only, github.com | `https://github.com/gitleaks/gitleaks/releases/latest` → latest release **v8.30.1**; the config was read from **master on 2026-12-18** (26 commits since that release; raw paths expose no commit SHA, so the read is dated, not pinned) |
| `gitleaks-action` pinning | read-only, raw.githubusercontent.com | `.../gitleaks-action/e0c47f4…/action.yml` → `using: node24`, **not** a container action; its README: `GITLEAKS_VERSION` is optional and unset "defaults to a hard-coded version number". `.github/workflows/secret-scan.yml` does not set it → **the gate's rule set is unpinned from our side**. Recorded in PROP-017 per amendment 2, with "pin `GITLEAKS_VERSION`" named there as a follow-up and deliberately not done |
| Python `re`, `json`, `math`, `collections.Counter`, `hashlib` | stdlib, already used by the hook and by `tests/_support.py` | — |

The reconstruction used during the investigation (§5.2) turned out to be correct on every
point that mattered: keyword set, filler, separator set, value class and the 3.5 entropy
floor. UNKNOWN-1 is closed, and the test now carries the upstream regex itself rather than
a paraphrase of it.

## 4. Files changed
| File | Change | Why (requirement ID) |
| --- | --- | --- |
| `scripts/log_tool_use.sh` | `SECRET_WORD` widened to Gitleaks' keyword list, with `AUTHORIZATION|AUTH(?![A-Za-z])` for amendment 1; new `SPACED_ASSIGNMENT` regex for the `NAME = value` / `'name': value` / `"name": value` shapes, applied in `mask()` between `ASSIGNMENT` and `FLAG`; header comment records this incident beside the P1-1 and P1-9d notes | F0-7 — the journal must not carry a value the F0-6 gate calls a secret (PROP-017) |
| `tests/test_hooks.py` | 42 new tests (§6) plus the self-scan rewrite (amendment 3) | F0-7 |
| `logs/PROPOSALS.md` | PROP-017 raised, then set to **approved with three amendments**, with the verification, the version read and the unpinned-gate caveat written in | RULEBOOK §7 |
| `logs/work/2026-12-18_CHORE-log-masking.md`, `logs/CHANGELOG.md`, `logs/DECISIONS_LOG.md` | this log, one changelog line, one decision line | RULEBOOK §5 |

Deliberately **not** changed: `.github/workflows/secret-scan.yml` (pinning
`GITLEAKS_VERSION` is its own frozen-file decision, named in PROP-017), and the three
already-committed benign journal lines 464 / 467 / 506, left as history.

## 4b. Follow-up after CI (2026-12-18, after commit 17f44da)
Gitleaks flagged **this log's line 280** on the PR. Content: prose containing a backticked
example of a quoted name/value pair whose value was an env-var *name* — 23 characters,
entropy 3.59, no credential in it — i.e. the exact benign P1-1 shape the paragraph was
describing. Writing the shape down to explain the shape is how the shape spreads.

Both occurrences now describe the pattern in words instead of showing it:
`logs/work/2026-12-18_CHORE-log-masking.md` §7 and `logs/DECISIONS_LOG.md` line 106 (the
latter is a **2026-12-09 P1-1 entry, not one of mine** — flagged here because the file is
in this commit; the entry's meaning is unchanged, only the example is gone). No ignore rule
and no `gitleaks:allow`, per RULEBOOK and the P1-1 decision.

Rescanned every file in commit 17f44da plus all of `logs/**`, `docs/**` and `specs/**`
(62 files) with the upstream regex and the 3.5 entropy floor: **0 remaining hits in the
changed files.** One pre-existing hit survives outside this task's scope —
`logs/work/2026-12-14_P1-3.md:57`, a backticked dotted module path (19 chars, entropy 3.72)
after an `…en=` separator, no credential — left alone because that file is older history,
not part of this PR's diff, and editing another task's log to satisfy a false positive is
the kind of change that needs your say-so. Flagged for a decision, not fixed.

Why the journal's own three benign lines never tripped CI while the markdown did: in
`commands.jsonl` the example is JSON-escaped, so the character after the value is `\`
rather than a quote or space, and the rule's trailing boundary class does not match it.
Markdown has no such escaping.

## 5. Commands run (with output)

### 5.1 The line, and what is left of it
```
$ wc -l logs/commands.jsonl ; git show HEAD:logs/commands.jsonl | wc -l
1811 logs/commands.jsonl          # working tree, 3 lines from this session
1808                              # HEAD

$ git show HEAD:logs/commands.jsonl | sed -n '1779,1783p' | cut -c1-60
{"ts": "2026-12-18T14:21:15+05:30", "session": "317e02b7-480
{"ts": "2026-12-18T14:21:27+05:30", "session": "317e02b7-480
{"redacted":"line removed, credential-like value"}
{"ts": "2026-12-18T14:21:47+05:30", "session": "317e02b7-480
{"ts": "2026-12-18T14:21:55+05:30", "session": "317e02b7-480
```
So line 1781 is a placeholder, not a blank line (`grep -c '^$'` on HEAD → 0), and the
removal happened **before** the commit: the original text is in no reachable blob. I also
checked every unreachable object — `git fsck --unreachable` lists four dangling journal
blobs (695 / 890 / 431 / 1466 lines); none is long enough to hold a line 1781.

### 5.2 Which command it was
The surviving neighbours bracket it at `14:21:27` (line 1780) and `14:21:47` (line 1782).
The session's own transcript (`~/.claude/projects/-home-rudra-dev-sudarshan/317e02b7….jsonl`,
read through a redacting script — every token ≥ 20 chars replaced by `<LONG:n>` before
display) has exactly one `Bash` tool call in that window, at **14:21:36**, session
`317e02b7-4806-4c97-9fd7-3d4143f949d8` (P1-11 diagnosis). Shape, values elided:

```
uv run python -c "
from sudarshan_common.db import connect
conn = connect()

repo_ids = {
  '<name ending in a Gitleaks keyword>': '<LONG:36>',
  '<name>': '<LONG:36>',
  '<name>': '<LONG:36>',
}
for name, rid in repo_ids.items():
    rows = conn.execute('''
        select commit, committed_at, state, attempts, enqueued_at
        from snapshot_queue where repo_id = %s
        order by enqueued_at
    ''', (rid,)).fetchall()
    …
"
```

**What the value actually is:** a `repo.id` UUID from the *local dev* Postgres — one of
the three repos being diagnosed — written as a Python dict value. Not a credential; a
credential-*shaped* one. The three sibling lines 1782 / 1786 carry the same kind of UUID as
a bare `%s` parameter (`('<LONG:36>',)`) and were **not** flagged, which is the whole
story: position, not content, decided it.

**Why `generic-api-key` fired on this one and not on those.** The dict *key* for the first
entry is a project name that ends in the letters `api`, and `api` is one of the keywords
Gitleaks' generic rule looks for. Reconstructed rule, applied to a synthetic line built
from a fresh `uuid.uuid4()` (no real value involved):

```
$ python3 …  # keyword · ≤20 filler · ['"\s]{0,3} · [:=] · ['"\s]{0,5} · ([\w.=-]{10,150})
matches: True   value entropy: 3.85   len 36   keyword context: "…api': '"
uuid entropy min/med/max over 200 samples: 3.37 3.74 4.00
```
A UUID clears the rule's 3.5 entropy floor most of the time, and 36 chars sits inside
10–150. So: **keyword (inside a longer word) → closing quote → colon → space → quote →
high-entropy 36-char value.** Three characters of coincidence.

### 5.3 Why `mask()` missed it
`scripts/log_tool_use.sh:37-61` masks three shapes. Two gaps, both structural:

1. **Vocabulary.** `SECRET_WORD = (?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL)`.
   Gitleaks' generic keyword list is wider — it also contains `api`, `auth`, `access`,
   `creds`. The hook cannot mask a name it does not consider secret-ish, so the gate and
   the masker disagree about what a secret name looks like, and the gate is the stricter of
   the two. That disagreement is the bug; line 1781 is one instance of it.
2. **Separator.** `ASSIGNMENT` is `\b(NAME)=…` — the `=` must touch the name, and the name
   must not be quoted. The leak was `'name': 'value'`: quote, colon, space. The hook's
   three shapes are all *shell* shapes (`NAME=v`, `--flag v`, `scheme://u:p@h`), and
   `uv run python -c "…"` puts **Python** source on the command line, where assignment is
   `NAME = v` and mapping is `'name': v`. Nothing covers either.

Evidence that gap 2 is not hypothetical — a structural scan of the journals (names and
lengths printed, never values) finds the P1-1 class still sitting in the committed file at
the spaced-`=` form:
```
commands.jsonl 464  kwctx='SECRET_KEY_ENV_VAR = "'  vallen=23 entropy=3.59
commands.jsonl 467  (×3, same shape)
commands.jsonl 506  kwctx='GITHUB_TOKEN_ENV_VAR = "' vallen=22 entropy=3.82
TOTAL high-entropy keyword hits: commands.jsonl 6 · edits.jsonl 0
```
Those six are env-var **names** quoted inside a test-ish command, i.e. benign, and they
match the entropy-3.59 `generic-api-key` incident `fake_secret`'s docstring already
records. They are also exactly what the widened rule would have masked at write time.

### 5.4 Blast radius of the proposed rule
The same scan is the upper bound on what the new rule would have masked across 1811
journal lines: **6 hits, all benign, all in 3 lines**. Over-masking cost is near zero here;
see PROP-017 for the one real cost (`'fastapi': '…'`-style dict keys lose their value).

### 5.5 Dry run of the proposed rule (standalone, hook not touched)
The PROP-017 regexes run against representative commands, values built at run time
(`fake_secret()` / `uuid.uuid4()`), `LEAK` = a built value survived in the output:
```
ok      'fastapi': ***,                                  ← the shape that leaked
ok    API_KEY = ***
ok    FOO_TOKEN=*** ./run                                ← P1-1 shape, unchanged
ok    --password *** ./run                               ← flag shape, unchanged
ok    psql postgresql://sudarshan:***@localhost:5432/db   ← P1-9d shape, unchanged
ok    curl https://api.github.com/repos/psf/requests      ← host/path survive
ok    pg_isready -h localhost:5432                        ← port survives
ok    git log --author=*** --oneline                      ← the known over-masking cost
ok    SECRET_KEY_ENV_VAR = ***                            ← lines 464/467/506 class
ok    uv run pytest tests/test_hooks.py -q
LEAK  select * from dependency where repo_id = '<uuid>'   ← out of reach by design
```
The last line is the documented limit, unchanged by this proposal: no keyword, so neither
the hook nor Gitleaks' generic rule has anything to match on. `--author=***` is the one
real loss and is called out in PROP-017 for a yes/no.

## 6. Tests
Before (the approved plan's step 1 — tests first, against the unchanged hook):
```
$ uv run pytest tests/test_hooks.py -q -k "prop or colon or spaced or vocabulary or auth or author or hosts_ports or journal_carries"
FAILED tests/test_hooks.py::test_f0_7_a_quoted_colon_assignment_is_masked - a...
FAILED tests/test_hooks.py::test_f0_7_a_spaced_or_colon_assignment_is_masked[API_KEY = "<value>"-API_KEY = ***]
FAILED tests/test_hooks.py::test_f0_7_a_spaced_or_colon_assignment_is_masked["api_key": "<value>"-"api_key": ***]
FAILED tests/test_hooks.py::test_f0_7_the_gate_s_keyword_vocabulary_is_masked[=-access]
FAILED tests/test_hooks.py::test_f0_7_the_gate_s_keyword_vocabulary_is_masked[: -token]
FAILED tests/test_hooks.py::test_f0_7_the_auth_keyword_still_masks[authorization]
…
31 failed, 15 passed, 274 deselected in 2.61s
```
The 15 that passed before the fix are the ones asserting the *limits*: the URI host
surviving, hosts/ports/paths surviving, and `--author=` untouched — they pass both before
and after, which is what makes them worth having (they fail on an over-masking fix).

Tests added (42 cases in `tests/test_hooks.py`, every value built at run time via
`fake_secret()` or the new `identifier()` helper, so the file holds no credential-shaped
literal — the reason `fake_secret` exists in the first place):

| Test | Covers |
| --- | --- |
| `test_f0_7_a_quoted_colon_assignment_is_masked` | the line-1781 shape itself: a dict entry whose key ends in a keyword, inside `uv run python -c "…"`. Asserts the key *survives* and the value goes |
| `test_f0_7_a_spaced_or_colon_assignment_is_masked` (6 cases) | `NAME = "v"`, `NAME = v`, `"name": "v"`, `name: v`, `'secret': 'v'`, and extra spaces around `=` |
| `test_f0_7_the_gate_s_keyword_vocabulary_is_masked` (24 cases) | all 8 Gitleaks keywords × 3 separators |
| `test_f0_7_author_is_not_masked` | amendment 1: `git log --author=Rudra` stays readable |
| `test_f0_7_the_auth_keyword_still_masks` (4 cases) | amendment 1's other half: `auth`, `auth_value`, `authorization`, `AUTH-HEADER` |
| `test_f0_7_hosts_ports_and_paths_survive_the_new_separators` (5 cases) | `https://api.github.com/...`, `localhost:5432`, `gh api /rate_limit`, a `python -c` import, `--format=%H` |
| `test_f0_7_a_colon_rule_does_not_eat_a_uri_host` | the one that shaped the implementation: `x-access-token:<tok>@github.com/o/r.git` is both shapes at once, and a `\S*` value class would have eaten the host and path |
| `test_the_repos_own_command_journal_carries_no_unmasked_secret` (rewritten) | amendment 3 |

After:
```
$ uv run pytest tests/test_hooks.py -q
320 passed in 9.83s

$ make check
uv run ruff format --check .   → 163 files already formatted
uv run ruff check .            → All checks passed!
uv run mypy --strict .         → Success: no issues found
1634 passed, 69 deselected, 2 warnings in 20.83s
```
All 20 pre-existing masking tests (P1-1, P1-9d, the flag and short-flag limits, the
"ordinary configuration is left readable" set) pass unchanged — the widened rules were
checked against them, not around them.

## 7. Decisions made inside the spec
- **`SPACED_ASSIGNMENT` is a second regex, not a widened separator on `ASSIGNMENT`**, and
  its bare-value class stops at `@` and `/`. Reason: `ASSIGNMENT`'s `\S*` value is
  deliberately greedy (`SECRET_KEY=<4000 chars>`), but with a colon separator that same
  greed turns `https://x-access-token:<tok>@github.com/o/r.git` into
  `https://x-access-token:***`, destroying the host and path the journal exists to record.
  Two rules keep both behaviours. (→ `logs/DECISIONS_LOG.md`)
- **The journal guard uses the upstream regex verbatim** rather than a hand-written
  approximation, so the guard drifts only when the rule drifts. (→ `logs/DECISIONS_LOG.md`)
- **The guard skips values matching `^[A-Z][A-Z0-9_]*$`.** An all-caps identifier is a
  *name*, not a credential. The P1-1 hit was a constant whose *value* was the **name** of
  an env var — 23 characters, entropy 3.59, no credential anywhere in it — and three lines
  of that same shape are already committed in the journal. Skipping the *shape*
  rather than the line numbers keeps the guard honest about new lines. Cost, stated in the
  test's own comment: a credential spelled in upper snake case would pass this test. The
  hook still masks it by name, which is the actual control; the guard is the belt.

## 8. Unknowns and questions for Rudra
- **UNKNOWN-1 — closed** (amendment 2). The upstream rule is as reconstructed; see §3 for
  what was read and when.
- **UNKNOWN-2 — still open, and no longer blocking:** which Gitleaks invocation caught line
  1781 (CI run or a local one). The answer does not change the fix, but it would tell us
  which rule *version* flagged it. Related and worth a decision: our gate's rule set is
  unpinned (§3, PROP-017) — pinning `GITLEAKS_VERSION` in
  `.github/workflows/secret-scan.yml` is a frozen-file change I did not make.
- **Answered by amendment 2 implicitly:** the three benign committed lines (464 / 467 /
  506) stay as history; the guard skips them by shape, not by line number.

## 9. Permissions asked
| What | Why | Answer |
| --- | --- | --- |
| Edit `scripts/log_tool_use.sh` (frozen) | the masking fix, F0-7 | **approved** 2026-12-18 via PROP-017, with three amendments |
| Read Gitleaks' config over the network (github.com / raw.githubusercontent.com, read-only) | close UNKNOWN-1 | **approved** 2026-12-18, scoped to those two hosts; 4 reads, no clone, no scan run, nothing fetched from anywhere else |
| Pin `GITLEAKS_VERSION` in `.github/workflows/secret-scan.yml` | would make the alignment durable | **not asked, not done** — named as a follow-up in PROP-017 |

## 10. Spec-reviewer verdict
Not run — `spec-reviewer` is a subagent, and this session's standing instruction is not to
spawn agents unless asked. The diff was reviewed by hand against F0-7 and PROP-017's three
amendments instead; say the word and I will run it before you commit.

## 11. Why this way (learning notes)
The masker and the scanner had different definitions of "looks like a secret", and only the
scanner's definition was enforced — so the fix is alignment, not a patch for the one shape
that leaked: the hook now uses the gate's keyword list, and the journal guard now asks the
gate's question (keyword · separator · 10–150 word chars · entropy > 3.5) instead of only
asking what the hook happens to mask. A leak should fail at `make check`, not at the push.
The second lesson is cheaper to state than it was to find: `uv run python -c "…"` smuggles a
second language onto the command line, and every rule in that hook had quietly assumed
shell syntax. The third is the `x-access-token:` case — the widened rule and the URI rule
match the same text, and the naive version of the fix would have masked the credential
*and* the host behind it, which is how masking stops being auditable.

Quiz for Rudra:
1. Line 1782 contains a UUID of the same kind as line 1781's and was not flagged. What
   about 1781's *position* made the difference?
2. `SPACED_ASSIGNMENT`'s bare-value class excludes `@` and `/`. Which test fails if you
   change it to `\S*`, and what does the journal line look like when it does?
3. The journal guard skips values matching `^[A-Z][A-Z0-9_]*$`. What does that skip cost,
   and which control is still standing when it costs it?

## 12. Hand-off: commands for Rudra
```bash
git status
git diff --stat
git diff scripts/log_tool_use.sh

# already on task/chore-log-masking
git add scripts/log_tool_use.sh tests/test_hooks.py \
        logs/PROPOSALS.md logs/CHANGELOG.md logs/DECISIONS_LOG.md \
        logs/work/2026-12-18_CHORE-log-masking.md \
        logs/commands.jsonl logs/edits.jsonl

git commit -m "chore(hooks): mask Python/JSON/YAML name-value shapes in the command journal [CHORE-log-masking]" \
  -m "Implements F0-7 (PROP-017, approved with three amendments). Tests: 1634 passed. Log: logs/work/2026-12-18_CHORE-log-masking.md"

git push -u origin task/chore-log-masking
```
Then open the PR, run `/code-review` and `/security-review`, and merge when happy. The
secret-scan job is the one to watch on this PR: it is the gate this change aligns to.
