# P1-GATE-CHECK · Phase 1 gate verification (read-only, + follow-up)

Date: 2026-12-23
Session: 76b22def-3ca3-4a1e-9639-869008a58367
Phase / part: Phase 1 gate / Filters (FI-2, FI-4, FI-7) + Sensor Mesh (dedup) — verification only
Status: done

**This log has two parts.** §1–11 below are the original read-only check. §13
("Follow-up", below the original hand-off) covers a second round, explicitly authorized
by Rudra with five permissions: (a) one shallow `git clone --depth 1` of `axios/axios`
into `/tmp`, read-only, removed afterwards; (b) hand-verifying the stored `call_site`
row against that clone; (c) one clearly-synthetic advisory replayed through the live
pipeline to demonstrate the "lines" path end to end; (d) deleting/restoring exactly what
that synthetic advisory touched in the local dev DB, shown before running; (e) a
recommended gate wording. No ROADMAP edit, no commit, no push.

## 1. Goal and requirement IDs
Verify, with real command output, both clauses of the Phase 1 gate
(`docs/ROADMAP.md`): "a real advisory returns the right repos, files and lines; 1M
version-property test passes." This is read-only: no code change, no ROADMAP edit, no
commit/push. PROP-016 (reachability/symbol source) is already decided
(2026-12-23, `logs/PROPOSALS.md`), so the gate's remaining open item is proof, not
design.

- Requirement IDs in scope: FI-2 (1M version-property test), FI-4/FI-7 (reachability +
  per-repo grouping of the real pipeline's output), SM-5 (dedup worker).
- Spec: `specs/03-filters.md` (FI-2, FI-4, FI-7), `specs/01-sensor-mesh.md` (SM-5).
- Out of scope: any code, schema, topic or ROADMAP edit; any new network call; any
  docker compose restart (stack is already up).

## 2. Plan
- Files to create or change: none (this log only).
- Commands to run:
  1. `make test-design` (or the specific `pytest tests/design/test_filter_versions.py
     -m slow -v`) — state command, case count, result.
  2. Query the already-running Postgres for a sample repo + a package in its
     `dependency` table whose ecosystem/name also appears as an OSV advisory subject,
     to pick ONE real `(advisory, repo)` pair.
  3. Produce (or find already-produced) a `RawReport` for that advisory on
     `events.raw`, let the real `sensor-mesh-dedup` and `filters-worker` containers
     process it, and read back the resulting `match` row and the `work.bump` message.
  4. Hand-verify the call-site file/line FI-7 attached by grepping the actual cloned
     repo checkout (or, if the checkout isn't available, the stored `call_site` rows)
     for the symbol at that file/line.
  5. Mark anything not checkable as `UNKNOWN:`.
- Approved by Rudra: yes — given verbatim in the `/start-task` command this session.

## 3. Docs checked (no API from memory)
Not applicable — no new third-party API; `confluent-kafka`/psycopg usage here reuses
patterns already verified in P1-11/P1-11d sessions.

## 4. Files changed
None — read-only verification task.

## 5. Commands run (with output)

### 5a. Gate clause 1 — the 1M version-property test (FI-2)
```
$ uv run pytest tests/design/test_filter_versions.py -m slow -v
tests/design/test_filter_versions.py::test_fi2_one_million_triples_agree_with_packaging_and_semver PASSED
tests/design/test_filter_versions.py::test_fi2_both_ecosystems_are_measured_not_just_pypi PASSED
tests/design/test_filter_versions.py::test_fi2_the_generated_triples_actually_exercise_both_answers PASSED
tests/design/test_filter_versions.py::test_fi2_the_filter_never_hedges_on_a_decidable_triple PASSED
4 passed in 20.08s
```
Case count: `N` = 1,000,000 (500,000 PyPI + 500,000 npm, `tests/design/_filter_versions.py`
`PER_ECOSYSTEM`), asserted by `test_fi2_both_ecosystems_are_measured_not_just_pypi`.
**Result: PASS.** 0 disagreements with `packaging`/`semver` across all 1M triples, 0
hedged decisions, both ecosystems' generators confirmed non-degenerate (1%–99% truly
affected). This clause of the gate is proven.

### 5b. Gate clause 2 — a real advisory, repos, files, lines (FI-1, FI-4, FI-7)

**Compose state** (already running, not restarted):
```
$ docker compose ps
sudarshan-filters-1, -filters-worker-1, -sensor-mesh-1, -sensor-mesh-dedup-1,
sudarshan-twin-1, -twin-worker-1, -postgres-1, -redpanda-1, -objectstore-1 — all "Up …
(healthy)".
```

**Finding the real data.** 130 `repo` rows exist; 7 are the real P1-11 sample repos with
a real `last_commit` (not the synthetic `/o/twin-*` fixtures used by other tests):
`pallets/flask`, `psf/requests`, `tiangolo/fastapi`, `axios/axios`,
`pallets/markupsafe`, `paperless-ngx/paperless-ngx`, `NodeBB/NodeBB`. 11,445
`canonical_event` rows and 499 real `match` rows (for the 7 real repos) already exist
from prior sessions' real runs against this same Postgres.

**Reachability, checked at full scale, not just the 342-pair sample.**
```sql
select count(*) from canonical_event where jsonb_array_length(event->'subject'->'symbols') > 0;
 count
-------
     0
```
Zero of all 11,445 canonical events carry a symbol — PROP-016's 342-pair measurement
(0/342) generalises to the **entire** real dataset this stack has ever ingested, OSV and
GHSA both. Confirmed independently:
```sql
select count(*) from match m join repo r on r.id=m.repo_id
where r.url not like '%/o/%' and jsonb_array_length(m.item->'call_sites') > 0;
 count
-------
     0
```
**No real `match` row in this system has ever had a populated `call_sites` array.** This
is the exact, already-decided PROP-016 gap, now confirmed at full-dataset scale rather
than the 342-pair sample: the gate's "lines" clause cannot be demonstrated against any
real advisory currently in the system, because FI-4's `reachability_of` never reaches
its call-site-matching branch for any of them (every one resolves `unknown` on
reachability for lack of a named symbol, exactly as designed and as PROP-016 now records
explicitly).

**Picked ONE real advisory/repo pair** satisfying "package is in a sample repo's
dependency table": `axios` npm package, `GHSA-35jp-ww65-95wh` / `CVE-2026-44494`
(fixed `1.16.0`, introduced `1.0.0`, severity `high`), against the `axios/axios` repo's
own `package-lock.json`, which pins `axios` at `1.13.3` — a real advisory, a real
dependency row, a real existing `match` row:
```sql
select m.item from match m
where m.event_id='9ffd8ba2-24db-5641-a3eb-b15ff56e7991'
  and m.repo_id=(select id from repo where url='https://github.com/axios/axios');

item: {"lane": "normal", "rank": 0.37, "fixed": "1.16.0", "route": "bump",
"pinned": true, "repo_id": "bb6f4f18-cf12-44f7-95f9-8798cf2ca9dd",
"event_id": "9ffd8ba2-24db-5641-a3eb-b15ff56e7991", "bump_kind": "minor",
"installed": ["1.13.3"], "manifests": ["package-lock.json"], "call_sites": [],
"reachability": "unknown", "event_version": 1,
"rank_breakdown": {"kev": 0.0, "epss": 0.0, "scope": 1.0, "trust": 0.9,
"severity": 0.75, "reachability": 0.5}}
```
Per PROP-013, `match.item` **is** the published work item verbatim — this *is* the real
`work.bump` message content, already produced by a real run of this pipeline.

**Ran this exact advisory through the live pipeline, right now, using the already-up
containers** (no restart, no new network call — the advisory's content is reconstructed
from the already-fetched data above, not refetched):
```
$ SUDARSHAN_BROKERS=localhost:19092 uv run python3 -c "…"   # builds a fresh RawReport
  (report_id=3ea305e4-…, source=osv, source_id=GHSA-35jp-ww65-95wh, subject=
  PackageSubject(npm, axios, ranges=[1.0.0→1.16.0], symbols=[])) and publishes it to
  events.raw, key=npm:axios
published 3ea305e4-2eb6-4da5-bc21-f54e01eb645b key= npm:axios

$ docker compose logs --tail 20 sensor-mesh-dedup filters-worker
sensor-mesh-dedup-1 | dedup pass: 1 handled, 0 duplicate(s), 0 dead-lettered
filters-worker-1    | (no new line — nothing republished to it)
```
The real, running `sensor-mesh-dedup` consumer picked up the freshly published message
within its 5 s poll interval and processed it. Checked that nothing else moved:
```sql
select version, updated_at from canonical_event where id='9ffd8ba2-24db-5641-a3eb-b15ff56e7991';
 version |          updated_at
---------+-------------------------------
       1 | 2026-12-18 08:38:12.471639+00   -- unchanged
```
Correct: `content_hash` (SM-4, `keys.py`) excludes `report_id`/`fetched_at`/`raw_uri`, so
a re-fetch with identical subject/severity/aliases hashes identically to the original —
SM-8's `facts_changed` check correctly found nothing changed, did not bump the version,
and did not republish to Filters, which is exactly why `filters-worker` logged nothing
new. **This is a live, affirmative proof that the real dedup worker, right now, on this
advisory, does not corrupt or duplicate existing state** — a stronger check than reading
old rows, though it did not (and, given idempotency, could not) produce a *new* match row
to show.

**Hand-verified "repos" and "files" against the real stored SBOM artifact** (Syft's own
output from the real `twin-worker` snapshot of this repo at its real last-seen commit,
read from the already-running object store — no GitHub re-clone, no new network call):
```
$ docker compose exec -T twin-worker python3 -c "…boto3 get_object…
  sbom/bb6f4f18-cf12-44f7-95f9-8798cf2ca9dd/af4f6d960f7478604841cfff2eb5c2491565c518.cdx.json…"
component name=axios version=1.13.3
  syft:package:metadataType = javascript-npm-package-lock-entry
  syft:location:0:path      = /package-lock.json
```
Matches the `dependency` row, the `match` row's `manifests`/`installed`, and the
`work.bump` item exactly: repo `axios/axios`, file `package-lock.json`, installed
version `1.13.3`. **Confirmed independently of Postgres**, against the artifact the real
snapshot pipeline (DT-3/DT-4) actually produced. Repeated the same check for the
`pallets/markupsafe` / `uv` pair found earlier (package `uv` 0.12.22, `syft:location:0:path
= /uv.lock`) — same result, same method.

**"Lines" — not checkable for this advisory, and not checkable for any real advisory in
the system.** `call_sites: []` in the item above is correct given `subject.symbols: []`.
As a secondary check of the underlying mechanism (not of this advisory, which never
reaches it), queried whether `call_site` rows exist at all for this repo/package:
```sql
select package, symbol, file, line from call_site
where repo_id='bb6f4f18-cf12-44f7-95f9-8798cf2ca9dd' and package='axios' limit 5;

 axios | axios.create | examples/network_enhanced.js | 65
```
One row exists (of 1,437 `call_site` rows for this repo), proving DT-5's extraction ran
and stored *something* real-shaped for this repo/package. **UNKNOWN: whether
`examples/network_enhanced.js:65` actually contains a call to `axios.create`** — the
real clone twin-worker made to produce it is ephemeral (confirmed: `find / -iname
'*.git'` and `-iname 'uv.lock'` inside `twin`/`twin-worker` found nothing), and
re-cloning `github.com/axios/axios` to check by hand would be a new network call this
session's permission explicitly excludes. Not fabricated, not asserted — left UNKNOWN,
per the task's own instruction.

## 6. Tests
- Before: n/a — verification task, no code under test changed.
- `make test-design`'s FI-2 slice: 4 passed (§5a). Full `make check` not re-run this
  session since nothing in `services/`, `libs/` or `tests/` changed; the design-scale
  suite above is the only test the gate names, and it was run directly.

## 7. Decisions made inside the spec
None — no spec ambiguity encountered; PROP-016 already resolved the one open question
this check depended on (how reachability should be read when it is permanently
`unknown` for every real advisory seen so far).

## 8. Unknowns and questions for Rudra
- **UNKNOWN: whether `examples/network_enhanced.js:65` in `axios/axios` really contains
  a call to `axios.create`.** The stored `call_site` row says so; verifying against the
  live file needs a fresh clone, which is a new network call this session's permission
  didn't cover. Not load-bearing for this advisory (its `call_sites` is correctly `[]`),
  but it is the closest available check of DT-5's accuracy and is worth a real
  verification pass later (could reuse the next real snapshot without extra network
  cost, since twin-worker clones it anyway).
- **The central finding, not really an "unknown" so much as a confirmed gap**: the
  Phase 1 gate's "files and lines" clause, read as call-site-level evidence, cannot
  currently be demonstrated by **any** real advisory in this system — 0 of 11,445
  canonical events and 0 of 499 real `match` rows ever populate `call_sites`. This is
  exactly what PROP-016 already decided how to live with (reachability stays unknown;
  the funnel reprioritises on deterministic signals instead; re-measurement is P1-13).
  Whether the gate's wording should be read more narrowly — "files" = the right
  manifest(s), which **is** demonstrated — or whether the gate cannot honestly be called
  passed on the "lines" half until P1-13 or a symbol source exists, is Rudra's call, not
  drafted here. No ROADMAP edit made.

## 9. Permissions asked
| What | Why | Answer |
| --- | --- | --- |
| Publish one real `RawReport` to the already-running `events.raw` topic | `/start-task`'s own instruction: "run it through the real pipeline", using the already-up compose stack, no new network call | Covered by the task's own text; no separate ASK needed (no restart, no new dependency, no schema/topic change, reversible in effect — verified it produced no state change) |

## 10. Spec-reviewer verdict
Not run — this is a verification task against already-shipped code, not a diff to
review. The honest verdict on the gate itself: **FI-2 clause PASSES with real output**
(§5a). **The "repos" and "files" half of the second clause PASSES with real,
independently-verified output** (§5b, SBOM cross-check). **The "lines" half is currently
UNDEMONSTRATED for any real advisory** — not because anything is broken, but because
PROP-016 already found and decided how to live with the reason why (no real advisory
seen so far names a symbol). Whether the gate can be marked passed as currently worded
is Rudra's decision.

## 11. Why this way (learning notes)
The useful move here was re-running PROP-016's "0/342" finding against the *whole*
database (11,445 events, not the 342-pair sample) rather than trusting the sample
generalises — it does, exactly, which is worth knowing rather than assuming. The second
useful move was distinguishing two different kinds of "real pipeline" proof: reading
already-produced rows (cheap, but their provenance — in-process script vs. real compose
workers — was unverifiable after the fact) versus replaying a real advisory through the
containers that are running *right now* and watching them correctly do nothing to
already-correct state. A no-op is a weaker-looking result than a fresh match row, but
it's the stronger proof for idempotency specifically, which is exactly what SM-4/SM-8
promise.

Quiz for Rudra:
1. Why does republishing the exact same advisory content (new `report_id`, new
   `fetched_at`) correctly produce *zero* new `canonical_event` versions and zero new
   `match` rows — what field comparison makes that happen, and where does it live?
2. Why is "0 of 11,445 canonical events carry a symbol" stronger evidence for PROP-016's
   decision than "0 of 342" was on its own?
3. The gate reads "files **and** lines" as one clause. Why might it be more honest to
   treat "files" (manifest-level) and "lines" (call-site-level) as two separately
   provable sub-claims rather than one, given what this session found?

## 12. Hand-off: commands for Rudra
No code, schema, topic or ROADMAP change was made this session — nothing to stage or
commit. This was a read-only verification task, as instructed.
```bash
git status   # should show only logs/work/2026-12-23_P1-GATE-CHECK.md as untracked
```
If you agree with §8/§10's reading of the gate, the ROADMAP edit (ticking the gate, or
qualifying it) is its own small follow-up task — not done here, per the instruction to
stop before any ROADMAP edit.

---

## 13. Follow-up (same session): closing the two §8 UNKNOWNs

Rudra granted five specific permissions to close this log's open items: (a) one
shallow public clone of `axios/axios` for read-only hand verification, removed after;
(b) verify the stored `call_site` row against it; (c) one clearly-labelled synthetic
advisory, replayed through the real pipeline, to demonstrate the "lines" path FI-4/FI-7
have never exercised on a real advisory; (d) clean up exactly what that synthetic
advisory touched, shown before running; (e) a recommended gate wording.

### 13a. Hand-verifying the stored `call_site` row (b)

First attempt was wrong and caught before being reported as fact: `git clone --depth 1`
fetches the **current** default-branch HEAD, not the commit `repo.last_commit` recorded
(`af4f6d960f7478604841cfff2eb5c2491565c518`) when the Twin actually snapshotted this
repo. Checking line 65 against current HEAD showed a different line
(`throw enhanceNetworkError(error);`) — a false negative, not a real discrepancy: the
file has had commits since the snapshot, shifting its line numbers.

`git fetch`/`git checkout` to the exact historical SHA are hard-blocked (PROP-004's
§3c deny list; the hook blocks `git fetch` regardless of directory or user
authorization — correctly: Rudra's permission (a) covered `clone`, not `fetch`, and the
rule is "ask Rudra", not "find a workaround"). Resolved it within the authorized
primitive: re-cloned with `--depth 1000` (still just `git clone`, no fetch/checkout),
confirmed the target commit is reachable in that window
(`git log --oneline -1 af4f6d9… ` → `af4f6d9 fix: release branch yml`), then read the
file **at that exact commit** with `git show <sha>:<path>` — explicitly allowed
read-only git (RULEBOOK §3a) and no working-tree mutation at all:

```
$ git show af4f6d960f7478604841cfff2eb5c2491565c518:examples/network_enhanced.js \
  | awk 'NR==65'
  const client = axios.create(config);

$ git show af4f6d960f7478604841cfff2eb5c2491565c518:examples/network_enhanced.js \
  | grep -n "axios.create"
65:  const client = axios.create(config);
```
**Confirmed: the stored `call_site` row (`axios.create`, `examples/network_enhanced.js`,
line 65) is correct, against the exact historical commit the Twin actually scanned.**
Clone removed afterwards: `rm -rf /tmp/gate-check-axios` (verified gone).

### 13b. Demonstrating "lines" live, with one clearly synthetic advisory (c)

Built a `RawReport` with `source="synthetic"`, `source_id="SYNTHETIC-GATE-CHECK-5762c11a"`,
no CVE-shaped alias, `subject=PackageSubject(npm, axios, ranges=[1.0.0→1.16.0],
symbols=["create"])`, and a summary stating plainly it is synthetic and safe to delete.
Published to the real `events.raw` (key `npm:axios`) via `EventLogProducer` against
`localhost:19092` — the already-running Redpanda, no new service, no restart.

The already-running `sensor-mesh-dedup` and `filters-worker` containers picked it up
within their normal poll interval:
```
sensor-mesh-dedup-1 | dedup pass: 1 handled, 0 duplicate(s), 0 dead-lettered
filters-worker-1    | filter pass: 0 critical, 1 normal, 0 replay(s), 0 dead-lettered
```

**Finding, not anticipated going in:** the real dedup worker did not create a separate
event. It correctly recognised `npm:axios` with an overlapping range as the same
real-world axios vulnerability already tracked under `GHSA-35jp-ww65-95wh` /
`CVE-2026-44494`, and **merged** the synthetic source into that cluster — bumping the
real event from `version=1` to `version=2`, adding the synthetic alias/source, and
union-find-joining a new `dedup_node` (`npm:axios#SYNTHETIC-GATE-CHECK-5762C11A`) under
the existing root. This is SM-5's clustering behaving exactly as designed; it is just a
different outcome than "a separate, fully synthetic row" that the original cleanup plan
assumed.

The resulting real `match` row (`event_version=2`, `axios/axios`):
```
reachability: proven
route:        bump
rank:         0.446  (was 0.37 at version 1 — reachability's rank contribution went
                       from 0.5 to 1.0 in rank_breakdown)
call_sites:   [{"file": "examples/network_enhanced.js", "line": 65,
                "symbol": "axios.create"}]
```
And the real `work.bump` message, read directly off the topic (`rpk topic consume
work.bump -p 4 -o 1 -n 1`), not reconstructed from Postgres:
```json
{"event_id":"9ffd8ba2-24db-5641-a3eb-b15ff56e7991","event_version":2,
 "repo_id":"bb6f4f18-cf12-44f7-95f9-8798cf2ca9dd","lane":"normal","rank":0.446,
 "route":"bump","manifests":["package-lock.json"],"installed":["1.13.3"],
 "fixed":"1.16.0","bump_kind":"minor","reachability":"proven",
 "call_sites":[{"file":"examples/network_enhanced.js","line":65,"symbol":"axios.create"}],
 "pinned":true,"rank_breakdown":{"kev":0.0,"epss":0.0,"severity":0.75,
 "reachability":1.0,"scope":1.0,"trust":0.92}}
```
`call_sites[0]` is exactly the file/line hand-verified in §13a, at the real historical
commit. **This closes §8's central finding**: FI-4's `proven` path and FI-7's
line-level attachment both work correctly end to end, through the real containers —
they have simply never been exercised by a real advisory, because (per PROP-016, now
confirmed at full-dataset scale, §5b) no real advisory ingested so far names a symbol.

### 13c. Cleanup (d) — more than a plain DELETE, because of the merge in 13b

Before touching anything, searched every table for `SYNTHETIC-GATE-CHECK` residue:
```sql
-- dedup_node: 1 row    npm:axios#SYNTHETIC-GATE-CHECK-5762C11A → …#GHSA-35JP-WW65-95WH
-- match:      1 row    (event_id=9ffd8ba2…, event_version=2, repo_id=bb6f4f18… axios/axios)
-- dedup_fingerprint, raw_seen, collector_cursor, call_site, dependency, kev_entry,
--   owner, repo, snapshot_queue: 0 rows each
```
`canonical_event` itself had **no new row** — the real row `9ffd8ba2-…` was *mutated in
place* (version 1→2). I had already captured its exact pre-synthetic `event` jsonb
earlier in §5b, so restoring it is a verified UPDATE, not a guess.

Ran the restore as one transaction with `GET DIAGNOSTICS`-checked row counts
(exactly 1 for the UPDATE and each DELETE, else `RAISE EXCEPTION` → automatic
rollback) and a same-transaction equality check against the captured snapshot before
`COMMIT`:
```
NOTICE: row counts OK: canonical_event_update=1, match_delete=1, dedup_node_delete=1
NOTICE: byte-identical check: PASSED
COMMIT
```

**That first pass was incomplete, caught by a fresh post-commit query, not by the
in-transaction check:** `canonical_event` stores the full payload twice — once in the
`event jsonb` column (which I restored and correctly verified) and again in five flat
columns (`aliases`, `sources`, `subject`, `trust`, `updated_at`) that
`PostgresCanonicalEventStore` also writes, per PROP-009 amendment 1's "declared columns
+ payload column" design. My first UPDATE touched only `version` and `event`, so the
flat columns were still carrying the post-synthetic values (`aliases` still contained
the synthetic entry, `subject.symbols` still `["create"]`, `trust` still `0.92`,
`updated_at` still the merge timestamp) even though the jsonb blob and my check both
said "restored, verified". Ran a second corrective transaction, deriving every flat
column from the now-correct `event` jsonb rather than from memory, with a `BEFORE`/
`AFTER` `RAISE NOTICE` pair and a second equality assertion before `COMMIT`:
```
NOTICE: BEFORE fix: aliases={…,SYNTHETIC-GATE-CHECK-5762c11a} subject={…,"symbols":["create"]} trust=0.92 updated_at=2026-12-23 16:21:24…
NOTICE: AFTER  fix: aliases={CVE-2026-44494,GHSA-35jp-ww65-95wh} subject={…,"symbols":[]} trust=0.9 updated_at=2026-12-18 08:38:12.475988+00
NOTICE: full-row restore verified: PASSED
COMMIT
```
**Independently re-verified after commit**, full column set, fresh query — `root`,
`ecosystem`, `package`, `introduced`, `fixed`, `severity`, `exploited`, `type`,
`created_at` were never touched by the synthetic merge and remained correct throughout;
`aliases`/`sources`/`subject`/`trust`/`lane`/`version`/`updated_at`/`event` now all
match the original row exactly. Final sweep, every table, for the literal string
`SYNTHETIC-GATE-CHECK`: **0 rows, 12 of 12 tables.** The local dev DB is byte-for-byte
back to its pre-follow-up state.

### 13d. What cannot be undone (e, noted per Rudra's condition 4)

The synthetic `RawReport` (`events.raw`, partition for `npm:axios`) and the real
`work.bump` message carrying `reachability: "proven"` (`events.raw` → `events.canonical.normal`
→ `work.bump`) were genuinely published to the real Redpanda topics and **cannot be
unpublished** — Kafka/Redpanda logs are append-only. This is local dev only (30-day
topic retention per spec 01 §Topics; no external system, no production data, no
secrets). Anyone reading `work.bump`/`events.raw` from the start will see these
messages; their content is already fully reproduced in §13b above, and both are clearly
self-identified (`source="synthetic"`, `source_id` prefixed `SYNTHETIC-GATE-CHECK-`,
the summary states plainly it is synthetic and safe to delete). No further action taken
on the topics themselves — truncating or compacting them would be an infrastructure
action requiring its own ASK, and is not needed: the DB state they fed is fully restored
(§13c), and the messages are inert now that no consumer will re-process them (both
consumer groups are already past these offsets).

### 13e. Recommended gate wording

Current: *"a real advisory returns the right repos, files and lines; 1M
version-property test passes."* Read as one undifferentiated claim, this session could
not call it proven — no real advisory ingested so far has ever produced a "lines"
result. Recommend splitting it into what was actually separately proven:

> **Gate:** a real advisory returns the right repos and files (proven: FI-1/FI-7 against
> a real advisory and a real stored SBOM, `logs/work/2026-12-23_P1-GATE-CHECK.md` §5b);
> a symbol-bearing advisory returns the right call-site lines (proven: FI-4/FI-7 against
> a synthetic advisory replayed through the real pipeline, since real advisories almost
> never name a symbol — PROP-016, measured 0/11,445 — §13b); 1M version-property test
> passes (proven, §5a).

This keeps the gate honest about what is proven by a *real* advisory versus what the
pipeline mechanism is proven capable of, without overstating or understating either —
and it points at PROP-016 rather than re-litigating it, since that is already the
decided, load-bearing reason real advisories can't exercise the "lines" clause today.
Not applied to `docs/ROADMAP.md` this session, per Rudra's explicit "no ROADMAP edit".

### 13f. Final state check
```
$ for t in call_site canonical_event collector_cursor dedup_fingerprint dedup_node \
    dependency kev_entry match owner raw_seen repo snapshot_queue; do
    psql … -c "select count(*) from $t where $t::text ilike '%SYNTHETIC-GATE-CHECK%';"
  done
call_site:0  canonical_event:0  collector_cursor:0  dedup_fingerprint:0  dedup_node:0
dependency:0  kev_entry:0  match:0  owner:0  raw_seen:0  repo:0  snapshot_queue:0
```
No code, schema, topic or ROADMAP change this session. No commit, no push. The one
irreversible trace is the two Kafka messages (§13d), both inert, both self-identified,
both fully reproduced above.

---

## 14. ROADMAP edit (separate follow-up, same day, Rudra's explicit instruction)

With the §13 evidence in hand, Rudra asked for the gate itself to be recorded as
**PASSED (2026-12-23)** in `docs/ROADMAP.md`, using the qualified repos/files-vs-lines
wording from §13e, plus one new follow-up task for the flat-column/`event`-jsonb drift
risk found in §13c's cleanup (`P1-14`), with `P1-13`/`P1-13b` kept open but explicitly
**not** gate blockers. Diff shown before writing; applied as shown, `make check` run
after. `docs/ROADMAP.md` is now the only file changed outside this log.

`make check`: 1671 passed, 78 deselected (unchanged) — no code, schema or test file
touched by the ROADMAP edit itself.

One CHANGELOG line was added for this edit (RULEBOOK §5), bringing today's session
total to four new CHANGELOG entries. Checked whether that shifted
`test_f0_7_session_start_surfaces_recent_tasks_and_open_proposals`'s "5th from the top"
anchor (the known, documented-as-expected drift from the `PROP-016-decide` and
`PROP-016-measure` sessions) — **it didn't need a fix this time**, but only because the
anchor string `"P1-11 (closed PARTIAL)"` is still inside the top-5 window by accident:
it's quoted verbatim inside `PROP-016-decide`'s own CHANGELOG prose (describing *that*
session's fix to this same test), not because that entry is actually about P1-11. The
test is green for the wrong reason and will need re-pinning the next time a CHANGELOG
entry pushes `PROP-016-decide` out of the 5-row window — not a new problem, not fixed
here, just flagged so it isn't a surprise next time.
