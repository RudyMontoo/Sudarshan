# Proposals to change frozen items

Nothing here is applied until Rudra writes `approved` (docs/RULEBOOK.md §7).

Template:

## PROP-000 · <title>
Status: open | approved | rejected | changes needed
Raised: YYYY-MM-DD by session <id> during <TASK-ID>
Problem:
Evidence (test, metric, doc link):
Proposed change:
Files / docs affected:
Impact on other parts:
How it would be tested:
Rudra's answer:

---

## PROP-001 · MinIO's community image can no longer be pulled; pick the local S3 store
Status: approved (option 1, RustFS) — 2026-12-05, in the P0-2 session
Raised: 2026-12-05 by session d54efa69-85b2-49ec-b828-01e4413f24f1 during P0-2

Problem:
F0-3 names MinIO as the local object store, and `docs/ARCHITECTURE.md` lists "MinIO locally;
S3 / GCS in cloud". MinIO no longer publishes a freely pullable community server image, so
`docker compose up -d` cannot start the stack as specified. Object storage is not optional
here: MLflow artifacts (EO-1) and Langfuse's event upload bucket both need an S3 endpoint,
and from Phase 1 on the Sensor Mesh stores raw payloads and SBOMs there.

Evidence (test, metric, doc link):
- `docker compose pull` → `pull access denied for minio/minio, repository does not exist or
  may require 'docker login'`.
- `minio/minio` is absent from the Docker Hub `minio` namespace: a tag query returns
  `{"message":"object not found"}`, and the namespace listing (40+ repos: `operator`,
  `mint`, `warp`, `sidekick`, …) contains no `minio` server repo.
- `quay.io/minio/minio`, which `github.com/minio/minio/docs/docker/README.md` still
  documents (Context7 `/minio/minio`), refuses anonymous pulls:
  `401 Unauthorized` from `HEAD https://quay.io/v2/minio/minio/manifests/latest`, and the
  authenticated-only tag list returns nothing. A third-party mirror description
  (`alpine/minio` on Docker Hub) points at `github.com/minio/minio/issues/21647`, the
  community-image removal.
- Every other image in the stack verified fine with `docker manifest inspect`, so this is
  specific to MinIO, not to this machine or its network.

Proposed change (one of, Rudra picks):
1. **RustFS** (`rustfs/rustfs`) — S3-compatible, Apache-2.0, and already what MLflow's own
   `docker-compose/` bundle ships with (Context7 `/websites/mlflow_self-hosting`: "provisions
   MLflow, PostgreSQL, and RustFS"). Lowest-risk swap: same S3 API, same env-var shape.
2. **SeaweedFS** (`chrislusf/seaweedfs`) with its S3 gateway — mature, Apache-2.0, but a
   different operational model and no vendor-documented MLflow/Langfuse recipe.
3. **LocalStack** S3 only — handy for tests, not meant as a durable local store.
4. **Keep MinIO and authenticate** — needs a MinIO account and credentials in `.env`, which
   breaks "clone and `docker compose up -d`" for a fresh machine, and risks a licence/
   subscription question. Not recommended.

Recommendation: option 1, RustFS, with the compose service still named `minio` → renamed
`objectstore` so no spec text silently lies about what runs.

Files / docs affected:
- `specs/00-foundation.md` F0-3 (the word "MinIO"), `docs/ARCHITECTURE.md` stack table
  ("Object storage" row), `docs/INFRA.md` namespace table (`encore-data`, `encore-obs`),
  `specs/07-eval-ops.md` EO-1 (artifact store).
- `docker-compose.yml`, `deploy/` (bucket bootstrap), `tests/test_compose.py`.

Impact on other parts:
S3 API only, so `sensor_mesh` (raw payloads), `twin` (SBOMs), `context` (contexts),
`forge` (sandbox logs) and `ops` (eval artifacts) keep using boto3 against an endpoint URL;
only the endpoint's image and name change. Cloud stays S3/GCS, untouched.

How it would be tested:
`tests/test_compose.py` keeps asserting an object store with a pinned tag, a healthcheck and
the bucket-bootstrap one-shot; the proof is `docker compose up -d`, `mc`/`aws s3`-equivalent
bucket listing, MLflow logging an artifact, and (behind the `tracing` profile) Langfuse
accepting an event upload.

Rudra's answer: approved, option 1 (RustFS) — 2026-12-05, in the P0-2 session. The doc/spec
wording still says MinIO; that edit is P0-2b with ADR-009.

---

## PROP-002 · Rename the product from ENCORE to Sudarshan
Status: approved
Raised: 2026-12-06 by session d54efa69-85b2-49ec-b828-01e4413f24f1 during P0-R

Problem:
The product needs a name that carries its meaning. "Sudarshan" — "good vision", the name of
Vishnu's protective discus — says what the system does: it watches, and it protects.
"ENCORE" says nothing about watching or protecting.

Evidence (test, metric, doc link):
Not a technical defect, so there is no failing test or metric. The evidence is the owner's
decision, given in writing in `RENAME_TO_SUDARSHAN.md` step 4 ("I (Rudra) approve this
change") and confirmed in the P0-R session on 2026-12-06.

Proposed change:
Rename the product everywhere it is a *name*: prose in `CLAUDE.md`, `README.md`, `docs/`,
`specs/`, `.claude/**`, `scripts/` messages, `logs/TEMPLATE.md`; the Python distributions
(`encore-*` → `sudarshan-*`) and modules (`encore_*` → `sudarshan_*`); the `ENCORE_*`
environment variables; Docker image, project, network and OS-user names; and the Postgres,
bucket and Prometheus-job names that embed it. **Nothing about the design, the frozen
workflow, the 8 parts, the topics, the schemas or ADR-001 … ADR-008 changes.**

History is explicitly not rewritten: `logs/CHANGELOG.md` existing lines, earlier
`logs/work/*`, the hook journals, and ADR-001 … ADR-009 keep the old name, because they
record what was true when written.

Files / docs affected:
Every frozen area (`docs/**`, `specs/**`, `CLAUDE.md`, `.claude/**`, `scripts/**`,
`pyproject.toml`, `docker-compose.yml`), plus `libs/`, `services/`, `tests/`, `deploy/`
and `uv.lock`.

Impact on other parts:
None behavioural. Each part keeps its folder, its spec, its requirement IDs and its tests;
only the strings change. The risk is purely mechanical — a missed import or a stale env-var
name — so the existing 119 tests plus a `grep -rni encore` sweep are the proof.

How it would be tested:
`uv sync`, `uv run ruff format --check . && ruff check . && mypy --strict .`,
`uv run pytest tests -q` (119 tests must still pass), then `docker compose up -d --build`
with the F0-3 health checks, and a final `grep -rni encore` whose only hits are history.

Rudra's answer: approved — 2026-12-06, in place, no folder move, ADR-010 recorded.

---

## PROP-003 · Document the `.venv` repair needed after the repo directory moves
Status: done — `.venv` note added to `README.md` during P1-2 (approved 2026-12-14)
Raised: 2026-12-06 by session 34b7857c-f325-4698-891d-908770e98f2d during P0-3

Problem:
A uv-managed `.venv` stores absolute paths. Every console script in `.venv/bin/` carries the
shebang of the path the venv was created at, so renaming or moving the repo directory breaks
`uv run <tool>` for every entry point while leaving `uv run python -m <tool>` working. The
P0-R rename (`dev/encore` → `dev/sudarshan`) did exactly this, and the P0-3 session opened
with `uv run pytest` and `uv run mypy` both failing:

    /home/rudra/dev/sudarshan/.venv/bin/mypy: /home/rudra/dev/encore/.venv/bin/python3:
    bad interpreter: No such file or directory

The trap is that the documented repair does not repair it. `uv sync` compares the installed
package set against `uv.lock`, finds it correct, prints "Checked 40 packages" and rewrites
nothing — so `make install` will not fix a clone that has been moved. `uv sync --reinstall`
does, because it reinstalls each package and regenerates its entry-point scripts.

Evidence (test, metric, doc link):
- `head -1 .venv/bin/pytest` → `#!/home/rudra/dev/encore/.venv/bin/python3` before the fix,
  `#!/home/rudra/dev/sudarshan/.venv/bin/python3` after.
- `uv sync` → `Resolved 42 packages in 8ms / Checked 40 packages in 1ms`, tools still broken.
- `uv sync --reinstall` → 40 packages reinstalled, `uv run pytest --version` → `pytest 9.2.0`.
- Full detail in `logs/work/2026-12-06_P0-3.md` §5.

Proposed change:
Add a short "if you moved or renamed the repo" line to `README.md`'s setup section naming
`uv sync --reinstall`, and state there that `make install` (plain `uv sync`) is not enough.
Optionally, a `make reinstall` target. No code, no behaviour change.

Files / docs affected:
`README.md` (frozen), and `Makefile` only if the optional target is wanted.

Impact on other parts:
None. Documentation of a local-environment repair; nothing in the workflow, topics, schemas
or any part's behaviour is involved.

How it would be tested:
Nothing automatable worth the cost — the failure needs the repo directory to be renamed. The
proof is the §5 transcript above. If `make reinstall` is added, the F0-4 tests in
`tests/test_makefile.py` cover it by construction (every declared target must parse).

Rudra's answer: agreed on 2026-12-06 that this becomes its own small task, later. Not started.

---

## PROP-004 · The permission layer vetoes the git hook, and the protected-path hook misses relative paths
Status: approved — 2026-12-08, in the P0-7 session
Raised: 2026-12-08 by session 9408ee7a-4305-4ea3-916e-1b324c291ec6 during P0-7

Problem:
Three frozen-file changes that F0-7 ("verify every `.claude/` hook and agent") cannot be
honestly closed without.

1. **`scripts/block_git_writes.sh` matched the subcommand only.** Its blocklist contained
   five subcommands that are read-only in some forms and writes in others — `branch`,
   `tag`, `stash`, `worktree`, `submodule` — so `git branch --show-current`, `git tag -l`,
   `git stash list`, `git worktree list` and `git submodule status` were all refused.
   RULEBOOK §3a explicitly allows read-only git, and §3c's blocked list never mentions
   `branch` at all.
2. **`.claude/settings.json`'s deny list vetoes the hook.** `permissions.deny` is consulted
   *before* the PreToolUse hook runs, so the subcommand-wide `Bash(git tag *)` and
   `Bash(git stash *)` kept refusing `git tag -l` and `git stash list` even after (1) was
   fixed — the hook's verdict was never reached. The same list was also *missing* seven
   §3c writes (`mv`, `am`, `apply`, `fetch`, `filter-branch`, `update-ref`, `gc`), which
   therefore rested on the hook alone with no defence in depth.
3. **`scripts/block_protected_paths.sh` misses relative paths.** `*/secrets/*` and
   `*/deploy/prod/*` need a leading path component, so a bare `secrets/github-app.pem` or
   `deploy/prod/values.yaml` was allowed through. Carried over from `P-06` in
   `logs/work/2026-12-05_SETUP.md:204`, which deferred it "to P0-7"; that entry named only
   `secrets/`, but `deploy/prod/` has the identical bug.

Evidence (test, metric, doc link):
- (1) `git branch --show-current` → `exit=2` and `git stash list` → `exit=2` against the
  old script; probe transcript in `logs/work/2026-12-06_P0-7.md` §2a.
- (2) Live, with the fixed hook in place but the old deny list: `git tag -l` →
  *"Permission to use Bash with command git tag -l has been denied"*, while the hook's own
  verdict for the same command was `exit=0`. That proves the two layers disagreed and that
  deny is evaluated first.
- (3) `secrets/github-app.pem` → `exit=0` and `deploy/prod/values.yaml` → `exit=0` against
  the old script, while `x/secrets/a.pem` → `exit=2`. All 155 existing hook tests passed,
  because every one of them prefixed `REPO_ROOT` and so only ever tested anchored paths.

Proposed change:
- `scripts/block_git_writes.sh`: decide on the subcommand **and its arguments**, with a
  read-only allowlist per mixed subcommand and default-deny for everything else.
- `.claude/settings.json`: drop the subcommand-wide tag/stash deny entries; add the seven
  missing §3c writes to deny; add the seven exact read-only forms to allow — exact, because
  a globbed `Bash(git branch *)` would also allow `git branch -D main`.
- `scripts/block_protected_paths.sh`: anchor a relative path with `./` before matching.

Files / docs affected:
`scripts/block_git_writes.sh`, `scripts/block_protected_paths.sh`, `.claude/settings.json`
(all frozen, RULEBOOK §2/§3b); `tests/test_hooks.py` (new). No spec, ADR, topic, schema or
workflow text changes: RULEBOOK §3a/§3c already describe the intended behaviour, so this
makes the harness match the rulebook rather than the other way round.

Impact on other parts:
None on any Sudarshan part — this is the builder's own harness. The risk is local and
one-directional: a mistake could let a git write through. Hence default-deny (anything not
on the read-only allowlist is refused), a fail-closed `except` that blocks when the command
cannot be parsed, and a test over every §3c command in both layers.

How it would be tested:
`tests/test_hooks.py`, which drives each real script as a subprocess with real hook JSON:
one test per F0-7 bullet, both spec-00 hook edge cases, relative-path cases for (3), and
cross-layer tests asserting that every deny pattern is also hook-blocked and every allowed
read-only form is also hook-allowed, so the two layers cannot silently diverge again.

Rudra's answer: **approved**, all three — 2026-12-08, in the P0-7 session. Deny must match
RULEBOOK §3c; allow gets only the exact read-only forms.

---

## PROP-005 · The collector Protocol in spec 01 cannot advance its own cursor
Status: approved — 2026-12-09, in the P1-1 session
Raised: 2026-12-09 by session 8c364e2d-1d4b-40ce-89b4-9131e643aee0 during P1-1

Problem:
`specs/01-sensor-mesh.md` §Interfaces requires the cursor to be persisted in
`collector_cursor` and written **after** the batch is published, but the `Collector`
Protocol it sketches gives a collector no way to say what the new cursor *is*:

```python
class Collector(Protocol):
    name: str
    base_trust: float
    schedule: timedelta
    def fetch(self, since: Cursor) -> Iterator[RawReport]: ...
```

`fetch` only yields `RawReport`s, and a `RawReport` carries nothing a runner could turn
into a cursor. So as written, the contract requires a cursor to be stored and makes
storing it impossible.

The ingest runner cannot infer it either, because the cursor is deliberately
source-shaped (the same spec's three v1 sources disagree): OSV pages a modified-since
timestamp, GHSA uses a REST `Link` page cursor, CISA KEV has a `catalogVersion`. Any
guess the runner made — "the newest `published_at` I saw" — would be wrong for at least
two of the three, and silently wrong: a cursor that is too new skips reports for good.

Evidence (test, metric, doc link):
- `specs/01-sensor-mesh.md:22-27` — the Protocol block and the sentence "Cursor persisted
  in `collector_cursor(name PK, cursor jsonb, updated_at)`, written **after** the batch is
  published".
- `tests/services/sensor_mesh/test_ingest.py::test_cursor_is_saved_after_the_batch_is_published`
  is the test that cannot be written without it; it asserts the ordering by observing that
  all three reports had reached the producer *and* the producer had been flushed at the
  moment of the save.
- Proven load-bearing by mutation (P1-1 task log §5): moving the save above the flush
  fails that test; advancing the cursor on a `SourceUnavailable` fails
  `test_source_unavailable_does_not_advance_the_cursor`.

Proposed change:
Add one method to the Protocol in `specs/01-sensor-mesh.md` §Interfaces, so the spec
matches the code P1-1 ships:

```python
    def cursor_after(self, previous: Cursor) -> Cursor: ...   # P1-1, PROP-005
```

Nothing else changes: not the table, not the "written after the batch is published" rule,
not the topics, not a requirement ID, not an ADR.

Files / docs affected:
`specs/01-sensor-mesh.md` (frozen, RULEBOOK §2/§3b) — the §Interfaces code block only.
Code: `services/sensor_mesh/src/sudarshan_sensor_mesh/collectors/base.py` (the Protocol)
and `ingest.py` (its one caller), both new in P1-1.

Impact on other parts:
Only on the Sensor Mesh, and only on collectors that do not exist yet — P1-2 (OSV), P1-3
(GHSA), P1-4 (CISA KEV) each implement the method for their own cursor shape, which is
the point. No topic payload, table schema or Reasoner output changes, so no other part
sees it.

How it would be tested:
`FakeCollector.cursor_after` in `tests/services/sensor_mesh/_fakes.py` already drives it,
and the cursor tests cover the three outcomes the method feeds: saved after a clean batch,
held at its previous value on `SourceUnavailable`, and held on a raised `MalformedPayload`.
A collector that forgets the method is a mypy --strict error at the call site, because the
Protocol is what `IngestRunner.run_once` accepts.

Rudra's answer: **approved** — 2026-12-09, in the P1-1 session: record it as PROP-005 and
add it to spec 01's collector Protocol in this task, so the spec matches the code.

---

## PROP-006 · SM-1 names `/v1/querybatch` for OSV, but querybatch cannot drive a poll
Status: open
Raised: 2026-12-09 by session 35355fda-da85-4bc8-bfcb-0feebc085da9 during P1-2

Problem:
`specs/01-sensor-mesh.md` SM-1 specifies the OSV collector as "OSV (`/v1/querybatch` +
GCS daily exports for backfill)", and §Interfaces says OSV's cursor is "a modified-since
timestamp". Those two cannot both be satisfied by `querybatch`:

- `POST /v1/querybatch` answers **per package or per commit** only. Its request body is a
  list of `{package, version, page_token}` queries, so it needs a list of packages to ask
  about before it can return anything.
- That list is the Digital Twin's dependency index, which does not exist until P1-7/P1-8
  — two tasks *after* P1-2 in the frozen phase order.
- OSV publishes no endpoint that returns everything modified since T. The whole-database
  access is the GCS dump (`gs://osv-vulnerabilities/<ECOSYSTEM>/all.zip`, HTTP mirror at
  `https://storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/all.zip`), where
  "modified since" means filtering each record's own `modified` field client-side.

A package-keyed poll is also a different product: it can only ever see advisories for
packages we already depend on, so Sudarshan would never learn about an advisory before
the twin knows the dependency.

Evidence (test, metric, doc link):
- Context7 `/google/osv.dev`, `docs/api/post-v1-querybatch.md`: request is
  `{"queries": [{"package": {...}, "version": ..., "page_token": ...}]}`; response is
  `{"results": [{"vulns": [...], "next_page_token": ...}]}`. Every query is keyed by
  package or commit; there is no modified-since form.
- Context7 `/google/osv.dev`, `docs/api/get-v1-vulns.md`: the only other read path is
  `GET /v1/vulns/{id}`, which needs an id we do not have yet.
- Context7 `/google/osv.dev`, `docs/data.md`: the dumps, including
  `gs://osv-vulnerabilities/all.zip` for every ecosystem and the per-ecosystem zips.
- `specs/01-sensor-mesh.md:50` (SM-1) and `:27-28` (the cursor rule).

Proposed change:
Reword SM-1's OSV clause so it matches what the source actually offers and what P1-2
ships — the GCS dump filtered on `modified` for the poll, with `querybatch` named as the
package-keyed lookup it is, for a later task once the twin can supply packages:

> SM-1 v1 collectors: OSV (GCS daily exports, filtered on each record's `modified`;
> `/v1/querybatch` for package-keyed lookups once the twin's index exists), GHSA (GitHub
> REST `GET /advisories`), CISA KEV (JSON feed). …

Nothing else changes: not the requirement ID, not the cursor rule, not a topic, table,
payload field or ADR. §Interfaces already says the OSV cursor is a modified-since
timestamp, which is what the dump path implements.

Files / docs affected:
`specs/01-sensor-mesh.md` SM-1 (frozen, RULEBOOK §2/§3b) — one clause.
Code: `services/sensor_mesh/src/sudarshan_sensor_mesh/collectors/osv.py` and
`sources.py`, both new in P1-2.

Impact on other parts:
None outside the Sensor Mesh. `events.raw` keeps the same key and the same `RawReport`
payload, so Filters, Twin and everything downstream see no difference. GHSA (P1-3) and
CISA KEV (P1-4) are untouched — each has its own feed and its own cursor shape.

How it would be tested:
`tests/services/sensor_mesh/test_osv_collector.py` drives the dump path offline against
fixture zips in `tests/fixtures/osv/`: modified-since filtering, the cursor being the
newest `modified` seen, and the cursor held on `SourceUnavailable` / `MalformedPayload`.
The querybatch path has no test because this task does not build it.

Rudra's answer: **approved** — 2026-12-09, in the P1-2 session: reword SM-1's OSV clause in this
task so the spec matches the code, exactly as PROP-005 was handled in P1-1.

---

## PROP-007 · SM-1 calls the GHSA cursor "a REST Link page cursor"; it has to be a modified-since timestamp instead
Status: approved — 2026-12-14, in the P1-3 session
Raised: 2026-12-14 by session 29978b0e-594e-4580-8dde-09d744b7e2f2 during P1-3

Problem:
`specs/01-sensor-mesh.md` §Interfaces says GHSA's cursor is "a REST `Link` page cursor".
That cannot be the cursor **persisted across polls** (`collector_cursor`), for two reasons
found while building the collector:

1. `GET /advisories` defaults to `sort=published&direction=desc`. Storing the `Link:
   rel="next"` cursor from one poll and handing it back on the next would walk **further
   into the past**, never towards new advisories — the opposite of what a poll needs.
   Switching to `sort=updated&direction=asc` fixes the direction, but:
2. GitHub documents `before`/`after` only as "cursors from Link headers", with no
   statement that one stays valid when reused in a **separate request minutes or hours
   later** — unlike the documented date-range query syntax, which is simply a value this
   code can construct for itself. Treating an unspecified-lifetime token as a durable
   cursor risks a cursor that silently stops working (a 4xx/404 on replay, or worse, a
   cursor that is accepted but now points somewhere unintended) with no documented
   fallback.

Evidence (test, metric, doc link):
- `docs.github.com/en/rest/security-advisories/global-advisories` (fetched 2026-12-14,
  Rudra's approval in the P1-3 session): `sort` — "Default: `published`"; `direction` —
  "Default: `desc`"; `updated` — "only return advisories that were updated on a date or
  date range. … see 'Understanding the search syntax.'"; `before`/`after` described only
  as cursors taken from the Link header, nothing about their lifetime.
- `docs.github.com/en/search-github/getting-started-with-searching-on-github/
  understanding-the-search-syntax` (same fetch): `updated:>=2017-04-01` is the documented
  inclusive "on or after" syntax — the same shape OSV's `modified_since` already uses.
- `docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api`: confirms
  `Link` pagination is for walking pages of **one** request's result set; nothing there
  describes cross-request cursor durability either.

Proposed change:
Reword SM-1's GHSA clause (and the cursor line in §Interfaces) so the persisted cursor is
a modified-since timestamp, matching OSV's and PROP-006's precedent:

> SM-1 v1 collectors: … GHSA (GitHub REST `GET /advisories`, `sort=updated&direction=asc`,
> filtered on each record's own `updated_at` against the stored watermark; a `Link`
> `rel="next"` cursor still pages through one poll's result set, but is never the
> persisted cursor) …

Nothing else changes: not the requirement ID, not a topic, table, payload field or ADR.
The collector still fetches two type-filtered passes per poll (default/`reviewed` and
`type=malware`, since `type` takes one value, not a list — confirmed in the same fetch),
each with its own `updated_since` watermark in the stored `Cursor` dict, because mixing
them into one watermark would let one type's advisories gate the other's forward
progress.

Files / docs affected:
`specs/01-sensor-mesh.md` SM-1 and the §Interfaces cursor sentence (frozen,
RULEBOOK §2/§3b) — a clause and a sentence.
Code: `services/sensor_mesh/src/sudarshan_sensor_mesh/collectors/ghsa.py` and `github.py`,
both new in P1-3.

Impact on other parts:
None outside the Sensor Mesh. `events.raw`'s key and `RawReport` payload are unchanged,
so Filters/Twin/downstream see no difference. OSV (P1-2) and CISA KEV (P1-4) are
untouched — each already has, or will have, its own cursor shape.

How it would be tested:
`tests/services/sensor_mesh/test_ghsa_collector.py`: records not newer than the watermark
are skipped; `cursor_after` is the newest `updated_at` seen per type, held on an empty
batch, never moves backwards; the reviewed and malware watermarks advance independently.

Rudra's answer: **approved** — 2026-12-14, in the P1-3 session: reword SM-1's GHSA clause
and the §Interfaces cursor sentence in this task, exactly as PROP-005 and PROP-006 were
handled in P1-1 and P1-2.

---

## PROP-008 · SM-1's CISA KEV "collector" isn't `Collector`-shaped; it's a persisted lookup, and needs its own table
Status: approved — 2026-12-14, in the P1-4 session
Raised: 2026-12-14 by session 7f176368-cb89-4bda-90d5-96706e3e6d3f during P1-4

Problem:
Spec 01 §Requirements lists SM-1's v1 collectors as "OSV (…), GHSA (…), CISA KEV (JSON
feed). Each has `base_trust` and schedule" — reading as three peers, each implementing
the `Collector` Protocol (`fetch() -> Iterator[RawReport]`, `cursor_after()`) and
publishing to `events.raw`, the same way `OsvCollector`/`GhsaCollector` do. CISA KEV's
catalog entries (`cveID`, `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`,
`dueDate`, `knownRansomwareCampaignUse`, `shortDescription`, `notes`, `cwes[]` — confirmed
`WebFetch` against the live catalog JSON, approved by Rudra, this session) carry **no
package-registry name or ecosystem** — `vendorProject`/`product` are free-text vendor
names ("Vite"), not `pypi`/`npm`/… identifiers. `RawReport.subject` is a required,
frozen discriminated union (`PackageSubject | DomainSubject | VendorSubject |
RegulationSubject | SanctionsSubject`, F0-8), and v1's only event types
(`vulnerability`, `malicious_package`) are both package-subject shaped. There is no
"CVE-only, no known package" `Subject` member, so a `KevCollector.fetch()` cannot yield
a `RawReport` the way OSV/GHSA do without either inventing a bogus subject (silently
wrong) or refusing every entry (defeats the purpose).

Evidence (test, metric, doc link):
- `WebFetch` of `https://www.cisa.gov/sites/default/files/feeds/known_exploited_
  vulnerabilities.json` (this session, Rudra's approval): top-level `title`,
  `catalogVersion`, `dateReleased`, `count`, `vulnerabilities[]`; entry fields as listed
  above. No package/ecosystem field anywhere in the entry.
- `docs/EVENT_MODEL.md` §Subject: the five-member union, none of which fits "a CVE with
  no known affected package".

Proposed change:
1. CISA KEV is not a `Collector` and does not publish to `events.raw`. It is a
   **persisted lookup of exploited CVEs** — its own module
   (`services/sensor_mesh/collectors/cisa_kev.py`), polled on its own 1 h schedule, that
   fetches the catalog, dead-letters unparseable entries (same pattern as OSV/GHSA), and
   upserts the rest into a new table. SM-5's dedup worker (P1-5) consults this table by
   alias (`cveID`) when building/updating a `CanonicalEvent`, to set `exploited=true` and
   route to the critical lane (SM-7) — **including upgrading an event that already
   exists** if KEV adds the CVE later than OSV/GHSA first reported it (Rudra's explicit
   instruction, this session; recorded as a requirement for P1-5 in
   `logs/work/2026-12-14_P1-4.md` §8a, not yet a spec line because P1-5 hasn't started).
2. New table, added to spec 01 §Interfaces → Tables:
   ```sql
   CREATE TABLE kev_entry (
       cve_id text PRIMARY KEY,
       vendor_project text NOT NULL,
       product text NOT NULL,
       vulnerability_name text NOT NULL,
       date_added date NOT NULL,
       due_date date NOT NULL,
       known_ransomware_campaign_use text NOT NULL,
       short_description text NOT NULL,
       cwes text[] NOT NULL DEFAULT '{}',
       added_at timestamptz NOT NULL
   );
   ```
   Its own poll cursor (catalogVersion / newest `dateAdded` seen) uses the existing,
   already-frozen `collector_cursor` table under `name='cisa_kev'` — no schema change
   there.
3. Reword SM-1's CISA KEV clause to read: "CISA KEV (JSON feed; not a `Collector` —
   persisted to `kev_entry`, consulted by alias when SM-5 builds or updates a
   `CanonicalEvent`)."

Nothing else changes: not GHSA's or OSV's clauses, not a topic, not the Reasoner output
schema, not an ADR.

Impact on other parts:
P1-5 (SM-5 dedup worker) gains one more concrete requirement: read `kev_entry` by alias
and upgrade an existing `CanonicalEvent` to `exploited=true` / critical lane, not only
set it on brand-new events. Nothing else downstream changes — `events.raw`'s schema and
OSV/GHSA's behaviour are untouched.

How it would be tested:
`tests/services/sensor_mesh/test_kev_lookup.py` (fixtures in `tests/fixtures/kev/`):
catalog parses into `kev_entry` rows; a malformed entry is dead-lettered and iteration
continues; `cursor_after` tracks the newest `dateAdded` seen and never moves backwards;
an unchanged `catalogVersion` with no new `dateAdded` yields nothing to upsert; a 5xx/
rate-limit raises `SourceUnavailable` and the cursor does not advance.

Rudra's answer: **approved** — 2026-12-14, in the P1-4 session: add the `kev_entry`
table and reword SM-1's CISA KEV clause as proposed.

---

## PROP-009 · Nothing maps a dedup cluster to the `canonical_event` it produced
Status: approved — 2026-12-14, in the P1-5 session
Raised: 2026-12-14 by session b0dbc811-5021-4123-9fd0-581bd9ef3c69 during P1-5

Problem:
Spec 01 §Tables defines the dedup side completely — `dedup_node(id, kind, parent, rank)`
for the union-find and `dedup_fingerprint(fp, root)` for fingerprint lookups — and
defines `canonical_event` by reference ("see `docs/ARCHITECTURE.md`, plus columns: type
text, subject jsonb, trust real, lane text, version int"). Neither side carries the link
between them. Given a `RawReport`, SM-5 can resolve a cluster root; it then has no way to
answer "which canonical event, if any, does this cluster already have?", which is exactly
what SM-8 needs ("a later report adding an alias, range or fix bumps `version` and
re-publishes" — you cannot bump the version of an event you cannot find) and what the
P1-4 §8a late-KEV upgrade needs (find the event for a CVE that has just become
known-exploited).

Evidence (test, metric, doc link):
- `specs/01-sensor-mesh.md` §Tables, lines 42–49: the three table definitions, with no
  shared column between the dedup tables and `canonical_event`.
- `docs/ARCHITECTURE.md` §Core data model, `canonical_event`: `id uuid PRIMARY KEY,
  ecosystem, package, introduced, fixed, severity, exploited, aliases text[], sources
  jsonb, created_at`. No cluster key.
- SM-8 (`specs/01-sensor-mesh.md:60`) and `logs/work/2026-12-14_P1-4.md` §8a, which
  records the late-KEV requirement this blocks.
- The alternative that needs no schema change — looking the event up by
  `aliases && ARRAY[…]` — cannot serve an ID-less cluster (ADR-001 measures 5% of
  reports as ID-less, and `tests/design/_dedup.py` reproduces that share), because such
  a cluster has no alias to match on. It also needs a GIN index on `aliases` to avoid a
  sequential scan per report.

Proposed change:
Add one column to `canonical_event`, in both places the table is written down:

```sql
CREATE TABLE canonical_event (
  id    uuid PRIMARY KEY,
  root  text NOT NULL UNIQUE,   -- the dedup cluster this event belongs to (PROP-009)
  ...   -- every existing column unchanged
);
```

`root` is the union-find root id as stored in `dedup_node.parent`, so cluster → event is
one indexed lookup and alias → event is `dedup_node` → root → `canonical_event`. `UNIQUE`
is the point: it makes "one canonical event per real-world event", the stated goal of
spec 01, a database constraint rather than a convention. When two clusters merge, the
losing cluster's event is superseded and re-published at a bumped `version` (SM-8).

Nothing else changes: not `CanonicalEvent` (F0-8) or its exported JSON schema — `root` is
dedup bookkeeping, not a fact about the world, and no consumer of the lane topics has any
use for it — not a topic, not an ADR, not `dedup_node` or `dedup_fingerprint`.

Impact on other parts:
None outside the Sensor Mesh. Filters, Context, Forge, Shield and Delivery all consume
`CanonicalEvent` off the lane topics, whose payload is untouched. `docs/ARCHITECTURE.md`
§Core data model gains the column; §Services already lists `canonical_event` as
`sensor_mesh`'s own table.

How it would be tested:
`tests/services/sensor_mesh/test_dedup_worker.py`: a second report for a known cluster
finds the existing event through `root` and bumps its version rather than creating a
second event; two clusters merging leaves exactly one event for the merged root;
`tests/test_db_schema.py` asserts the column and its UNIQUE constraint exist.

Rudra's answer: **approved** — 2026-12-14, in the P1-5 session: add the `root` column as
proposed, and make the `specs/01-sensor-mesh.md` §Tables edit and the new SQL files.

### Amendment 1 (raised and approved 2026-12-14, same session): `event jsonb`
`root` alone is not enough to make the table hold what it has to hold. Implementing
PROP-009 showed that the column set `docs/ARCHITECTURE.md` §Core data model and spec 01
§Tables declare between them has **no column for two frozen `CanonicalEvent` fields**:

- `epss` — which SM-2 explicitly says is "stored on the canonical event", and
- `first_seen_at` — which `docs/EVENT_MODEL.md` marks as where NFR-1's clock starts.
  (`created_at` is not it: that is when *we* inserted the row, not the first public
  signal.)

So a round trip through `canonical_event` as declared would silently drop both. Two ways
out: three more flat columns (`epss real`, `first_seen_at timestamptz`, and `updated_at`,
which is also absent), or one column holding the published payload.

Taken, with Rudra's approval: **one column, `event jsonb NOT NULL`**, holding the
`CanonicalEvent` exactly as published, and it is what `PostgresCanonicalEventStore.
by_root` reads back. The flat columns above it stay exactly as the frozen docs write
them and are what P1-10's Filters index on; the payload is what the Sensor Mesh itself
round-trips. The alternative was rejected because adding flat columns one frozen field
at a time is how a table and a model drift apart — and the model is the frozen one.

Also added, as ordinary indexes rather than schema changes: `dedup_node_by_parent` (the
recursive CTE in `kinds_of` walks `parent`) and a partial index
`canonical_event_unexploited` (the §8a reconcile pages through `exploited = false`).

Tested by `test_prop_009_canonical_event_can_hold_every_frozen_field` and, against real
Postgres, `test_sm8_a_canonical_event_round_trips_every_frozen_field`.

Rudra's answer to amendment 1: **approved** — 2026-12-14, in the P1-5 session.

### Amendment 2 (found in review 2026-12-14): the survivor of a cluster merge
Rudra asked in review what happens to `event_id` when two clusters that each already
produced an event are later joined. The answer was "nothing good": `event_id` is derived
from the cluster root, union-by-rank decides which root survives, and the losing
cluster's event was left in the table — never read again, never retired, while Delivery
still held open suggestions against it.

Fixed in the worker, within this proposal's schema and without a model change:
- the **oldest** event (by `first_seen_at`, `event_id` breaking ties) keeps its id and
  absorbs the others' facts, because downstream work is keyed on `event_id` (ADR-005
  hashes it into the delivery key) and "oldest" is the only choice that is a fact about
  the world rather than about union-by-rank;
- the retired rows are deleted, and `save` clears any row holding the survivor's `id`
  under its old `root` first — `id` is the primary key, so `ON CONFLICT (root)` cannot
  catch that collision on its own;
- the retired `event_id`s are announced on `review.queue` as `kind="merged_clusters"`.

**Closed by PROP-011 amendment 3 (2026-12-17, P1-9b session):** `CanonicalEvent` now has
`superseded_by: UUID | None`, set on the retired side of a merge, and the retired event
is republished once under its own id so Delivery can close its suggestions
automatically; the `review.queue` announcement stays alongside it as well.

Tested by `test_sm8_a_merged_cluster_keeps_the_older_events_id`,
`test_sm5_a_later_merge_leaves_exactly_one_event_for_the_joined_cluster`,
`test_sm5_a_retired_event_id_is_announced_on_review_queue`,
`test_sm5_merging_is_idempotent_when_the_bridging_report_is_replayed`,
`test_sm5_a_refused_union_never_reports_the_other_cluster_as_merged`,
`test_sm5_a_cluster_merge_sets_superseded_by_and_republishes_the_retired_event` and,
against real Postgres, `test_sm5_a_merge_survivor_can_move_root_without_a_primary_key_collision`.

---

## PROP-010 · SM-2 stores an `epss_percentile` the frozen `CanonicalEvent` has no field for
Status: approved — 2026-12-14, in the P1-5 session
Raised: 2026-12-14 by session b0dbc811-5021-4123-9fd0-581bd9ef3c69 during P1-5

Problem:
SM-2 reads "EPSS enrichment: daily score per CVE stored on the canonical event (`epss`,
`epss_percentile`); not a source of events." The canonical event it names is frozen and
has one field, `epss: float | None` — there is no `epss_percentile` in
`docs/EVENT_MODEL.md`'s `CanonicalEvent`, in `libs/sudarshan_common/models.py` (F0-8) or
in the exported `libs/sudarshan_common/schemas/canonical_event.json`. P1-5 is the task
that joins the EPSS score onto the event, so it is the first task that has to obey both
sentences at once, and it cannot.

Evidence (test, metric, doc link):
- `specs/01-sensor-mesh.md:54` (SM-2) names both fields.
- `docs/EVENT_MODEL.md` §CanonicalEvent and
  `libs/sudarshan_common/src/sudarshan_common/models.py:195-215` define `epss` and no
  percentile.
- No reader exists for a percentile anywhere in the repo or the specs: SM-7
  (`specs/01-sensor-mesh.md:59`), `docs/EVENT_MODEL.md` §Lanes and ADR-004 all route on
  the raw probability (`epss ≥ 0.5`, config `SUDARSHAN_EPSS_CRITICAL`);
  `grep -rn epss_percentile` outside SM-2 returns nothing.

Proposed change:
Reword SM-2 to drop the field it cannot store:

> SM-2 EPSS enrichment: daily score per CVE stored on the canonical event (`epss`); not
> a source of events.

The frozen model, the exported schema and the lane topics are untouched. P1-4's
`parse_epss_csv` already reads FIRST.org's `percentile` column into
`EpssScore.percentile`, so the value remains available in memory if a later phase finds a
consumer for it and proposes adding the field properly.

Impact on other parts:
None. Nothing consumes a percentile today, and the alternative — adding the field to
`CanonicalEvent` — would change a frozen payload that Filters, Context, Reasoner, Forge,
Shield, Delivery and the review page all validate against, for a value none of them read.

How it would be tested:
`tests/services/sensor_mesh/test_canonical.py`: the merged event carries the EPSS
probability for a CVE alias and the lane flips to critical at the configured threshold;
`tests/test_models.py`'s existing schema-parity tests keep passing unchanged, which is
the proof the frozen schema was not touched.

Rudra's answer: **approved** — confirmed 2026-12-15, in the P1-10 session. P1-10 is the
first task that has to obey both sentences at once (FI-5 ranks on "EPSS percentile"), and
it cannot; the rank reads the raw `epss` probability, as SM-7, ADR-004 and
`docs/EVENT_MODEL.md` §Lanes already do.

Status note, for accuracy: the **SM-2 wording was already applied during P1-5**
(`specs/01-sensor-mesh.md:57` cites "PROP-010, approved 2026-12-14") while this entry
still read "pending" — the approval was given in that session and never written back
here. P1-10 closes the gap: this status line, and the matching **FI-5** edit in
`specs/03-filters.md`, which P1-5 had no reason to touch.

---

## PROP-011 · A withdrawn advisory cannot be marked withdrawn: no field on either model
Status: approved with amendments — 2026-12-17, in the P1-9b session
Raised: 2026-12-14 by session b0dbc811-5021-4123-9fd0-581bd9ef3c69 during P1-5

Problem:
Spec 01 §Edge cases requires "Withdrawn advisory (OSV `withdrawn`) → canonical event
marked withdrawn, re-published so downstream closes open suggestions as 'withdrawn'",
and FI-9 depends on it ("Withdrawn event → emit `work.withdraw` so Delivery closes/
updates open suggestions", `specs/03-filters.md:29`), as does DH-8. Neither frozen model
has anywhere to put the flag: `RawReport` has no `withdrawn` field, so a collector cannot
carry it, and `CanonicalEvent` has none, so the worker cannot set it. P1-2 and P1-3 each
hit this, kept the upstream timestamp in the stored raw payload, and deferred the marking
to P1-5 (`collectors/osv.py:388-389`,
`tests/services/sensor_mesh/test_ghsa_collector.py:173-189`). P1-5 cannot close it
either, for the same reason: the fix is two frozen payload changes, not a worker change.

Evidence (test, metric, doc link):
- `specs/01-sensor-mesh.md:78` (edge case), `specs/03-filters.md:29` (FI-9),
  `specs/08-delivery-hub.md:35` (DH-8) — three requirements that need the flag.
- `docs/EVENT_MODEL.md` §RawReport and §CanonicalEvent — no `withdrawn` in either.
- `tests/services/sensor_mesh/test_osv_collector.py:180-195` and
  `test_ghsa_collector.py:173-189` — both assert the flag survives only in the stored
  payload, and both say in their docstrings that marking the canonical event is P1-5.

Proposed change (as approved, with Rudra's 4 amendments, 2026-12-17):
Add the nullable timestamp to `RawReport`, `SourceRef` and `CanonicalEvent`, plus
`superseded_by` to `CanonicalEvent` (PROP-009 amendment 2, same change), and fill it in
the two collectors that have it upstream:

```python
class SourceRef(BaseModel):
    withdrawn: datetime | None = None   # this source's own latest withdrawn signal

class RawReport(BaseModel):
    withdrawn: datetime | None = None   # OSV `withdrawn`, GHSA `withdrawn_at`

class CanonicalEvent(BaseModel):
    withdrawn: datetime | None = None   # set only once every row in `sources` is
    superseded_by: UUID | None = None   # set on the retired side of a cluster merge
```

Amendment 1 (unanimous, not "earliest non-null wins"): `CanonicalEvent.withdrawn` is
set only when **every** `SourceRef` in the cluster carries a withdrawn timestamp; a
partially withdrawn cluster is left unchanged, with each source's own state kept on its
`SourceRef` row. When all agree, the cluster's `withdrawn` is the **latest** of their
timestamps.

Amendment 2 (un-withdraw): a later, non-withdrawn report from a source that previously
withdrew clears that source's `SourceRef.withdrawn` back to `None`, which (per
amendment 1) un-withdraws the cluster the same way — `facts_changed` already detects
either flip and bumps `version` / re-publishes (SM-8) with no special case needed.

Amendment 3 (`superseded_by` wired, not just declared): on a cluster merge (SM-5), the
retired event is republished once, to its own lane topic, with `superseded_by` set to
the survivor's `event_id` and its own `version` bumped, in addition to the existing
`review.queue` announcement.

A default of `None` on every new field keeps the `required` list of the exported
schemas unchanged, so every existing producer stays valid. Regenerated
`libs/sudarshan_common/schemas/{raw_report,canonical_event}.json`.

Impact on other parts:
Filters gains the field FI-9 needs — `worker.handle` now has
`if event.withdrawn: return self.handle_withdrawal(event)`; the topic, the payload and
the existing FI-9 tests did not change. Delivery's DH-8 withdraw path gains its trigger.
Every other part validates the same payload with a few more optional fields, so nothing
else breaks. The two collectors (`osv.py`, `ghsa.py`) each gained one line to fill
`RawReport.withdrawn`, and their "survives in the stored payload" tests now also assert
it reaches the model.

How it was tested:
`tests/services/sensor_mesh/test_osv_collector.py` / `test_ghsa_collector.py`: the
withdrawn timestamp reaches `RawReport.withdrawn`, as well as the stored payload.
`test_dedup_worker.py`: `test_sm8_a_partially_withdrawn_cluster_stays_not_withdrawn`
(amendment 1), `test_sm8_a_fully_withdrawn_cluster_is_withdrawn_and_republished`
(amendment 1, latest-wins), `test_sm8_an_un_withdrawn_source_reverses_and_republishes_
the_cluster` (amendment 2),
`test_sm5_a_cluster_merge_sets_superseded_by_and_republishes_the_retired_event`
(amendment 3). `tests/services/filters/test_worker.py`:
`test_fi9_handle_routes_a_withdrawn_event_to_handle_withdrawal`. `tests/test_models.py`:
the exported schemas match the models and the `required` lists are unchanged.
`make check`: 1590 passed (see `logs/work/2026-12-17_P1-9b.md`).

Rudra's answer: **approved with amendments** — 2026-12-17: (1) canonical `withdrawn`
only when every source report in the cluster is withdrawn, latest time wins; a
partially withdrawn cluster is left unchanged; (2) un-withdraw reverses and
re-publishes with a version bump; (3) `superseded_by: UUID | None` lands in this same
change, set on cluster merge; (4) tests for the partial/full-withdrawn and merge cases.
Implemented in the P1-9b session (`docs/ROADMAP.md`).

---

## PROP-012 · The twin's snapshot needs two columns and one table that no spec declares
Status: approved — 2026-12-14, in the P1-7 session
Raised: 2026-12-14 by session e42760ad-7db8-459e-85af-a21800501aef during P1-7

Problem:
Two of P1-7's requirements name facts and behaviour the frozen schema has nowhere to put.

**(a) `pinned` and `vendored` have no column.** `specs/02-digital-twin.md` §Edge cases
requires "Lockfile missing → versions from manifest ranges flagged `pinned=false`
(filters treat as 'possibly affected')" and "Monorepo with 30 manifests and vendored code
(`vendor/`, `third_party/` marked `vendored=true`)". §Tables grants `dependency` only
three new columns — "dependency gains: direct boolean, scope text, purl text" — and
`docs/ARCHITECTURE.md` §Core data model declares it with five. Both flags are per-row
facts about a dependency, so neither can be derived later: whether a lockfile existed and
whether a path was vendored are known **only** inside the snapshot that read the repo.
This is the same shape of gap as PROP-011 (a required flag with no field).

**(b) "enqueue snapshot" names a queue that does not exist.**
`specs/02-digital-twin.md:19` defines `POST /webhooks/github` as "push events
(HMAC-verified) → **enqueue snapshot**", and DT-1 requires an initial full snapshot on
register. But `docs/ARCHITECTURE.md:61` gives the twin **no** output topic ("—"), so
there is no event-log queue to enqueue onto, and no spec declares a queue table. A
snapshot is a clone plus a Syft run — minutes, per the 10-minute timeout in §Edge cases —
so it cannot run inside the webhook request: GitHub's delivery would time out, and a
failed delivery is not retried on its own.

Evidence (test, metric, doc link):
- `specs/02-digital-twin.md:57,59` — the two edge cases naming `pinned=false` and
  `vendored=true`; `specs/02-digital-twin.md:36` — the `dependency` column list that has
  neither; `docs/ARCHITECTURE.md:87-95` — the frozen five-column table.
- `specs/03-filters.md` FI-1 is the consumer: "possibly affected" needs `pinned`.
- `specs/02-digital-twin.md:19,41` — "enqueue snapshot" and DT-1's initial snapshot;
  `docs/ARCHITECTURE.md:61` — the twin row with "—" where every other part has topics.
- `specs/02-digital-twin.md:61` — "Webhook replay / out-of-order pushes → only newer
  commit wins (compare commit timestamps)" needs the pushed commit's timestamp to be
  *stored* somewhere between the webhook and the snapshot; nothing holds it today.
- `specs/02-digital-twin.md:63` — "snapshot times out at 10 min, marked stale, alert"
  confirms a snapshot is a background job, not a request handler.
- Rudra chose the queue-table option in this session (2026-12-14), which is why it is
  written up here rather than guessed.

Proposed change:
Two additions to `specs/02-digital-twin.md` §Tables, and nothing else — no new topic, no
new service, no payload change, so the frozen workflow and every other part are untouched.

```sql
-- (a) dependency gains two more flags, alongside direct/scope/purl
--     pinned   false when the version came from a manifest range, no lockfile (FI-1)
--     vendored true for paths under vendor/ or third_party/
-- (b) the queue the webhook enqueues onto
CREATE TABLE snapshot_queue (
  repo_id      uuid NOT NULL,
  commit       text NOT NULL,
  committed_at timestamptz,            -- the push's commit timestamp (§Edge cases)
  state        text NOT NULL,          -- queued | running | done | failed
  attempts     int NOT NULL DEFAULT 0,
  enqueued_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (repo_id, commit)
);
```

`pinned` and `vendored` both default to the safe value (`pinned` defaults false only when
the extractor says so; the column itself is `NOT NULL DEFAULT true` so an existing row
cannot become silently unpinned). The PK `(repo_id, commit)` is what makes DT-8
idempotency a database constraint rather than a convention: the same push delivered twice
cannot enqueue two snapshots, which is exactly the "webhook replay" edge case.

Impact on other parts:
- Filters (FI-1) gains the `pinned` flag it already assumes and the `vendored` flag that
  keeps a vendored copy from being reported as a live dependency.
- No other part reads `snapshot_queue`; it is internal to the twin, like `schema_version`
  is internal to the schema applier.
- `docs/ARCHITECTURE.md` §Core data model's `dependency` block stays as written; spec 02
  already declares its additions by reference ("additions to `docs/ARCHITECTURE.md`"), so
  only spec 02 changes.

How it would be tested:
`tests/services/twin/test_snapshot.py`: a repo with a lockfile yields `pinned=true`, the
same repo with the lockfile removed yields `pinned=false` for the same packages; a package
found under `vendor/` yields `vendored=true` and one outside it `false`.
`test_webhook.py`: the same delivery twice leaves one `snapshot_queue` row (DT-8); a push
whose `committed_at` is older than the repo's `last_snapshot_at` commit is not enqueued.
`tests/test_db_schema.py`: the new migration applies once and is recorded.

Rudra's answer: **approved** — 2026-12-14, in the P1-7 session: both `dependency` columns
and `snapshot_queue` with `PRIMARY KEY (repo_id, commit)`; edit spec 02 and add migrations
006–008 in this task, so the spec matches the code (the PROP-005 precedent).

---

## PROP-013 · `match` as declared cannot hold the work item FI-8 makes it responsible for
Status: approved — 2026-12-15, in the P1-10 session
Raised: 2026-12-15 by session 308868ef-86ed-4324-8628-d07265e1d10c during P1-10

Problem:
`specs/03-filters.md` §Interfaces declares the table and, three lines below it, the work
item payload — and the two do not fit each other:

```
match(event_id, event_version, repo_id, manifests text[], installed text[],
      reachability text, rank real, route text, PRIMARY KEY(event_id, event_version, repo_id))

{"event_id":"…","event_version":2,"repo_id":"…","lane":"critical","rank":0.93,
 "route":"bump","manifests":["requirements.txt"],"installed":["5.3"],"fixed":"6.0.1",
 "bump_kind":"major","reachability":"proven","call_sites":[{…}]}
```

Five payload facts have no column: `lane`, `fixed`, `bump_kind`, `call_sites[]`, and
FI-3's `pinned` (which the example omits but FI-3 requires: "mark `pinned=false`").

That is only a problem because of FI-8: "Idempotent on `(event_id, event_version,
repo_id)`; a newer event version supersedes older items." `match` is therefore the
record a replay is answered *from*. With no payload stored, a replay would have to
re-derive the item by reading the Digital Twin again — and the twin is rewritten on
every push (DT-2's delete-then-insert). So the same `(event_id, event_version,
repo_id)` could legitimately produce a *different* work item on a replay than it did
the first time. That is worse than a missing column: it is idempotency that passes its
own test and is not idempotent against a moving twin.

Evidence (test, metric, doc link):
- `specs/03-filters.md:11` (the table) and `:15-17` (the payload) — the five fields.
- `specs/03-filters.md:28` (FI-8) — what makes the table load-bearing.
- `specs/03-filters.md:24` (FI-3) — `pinned`, which the example payload omits.
- `specs/02-digital-twin.md` DT-2 — "delete-then-insert per repo", i.e. the twin a
  re-derivation would read is not the twin the first answer was computed from.
- The identical gap was found and resolved one phase earlier: PROP-009 amendment 1 added
  `canonical_event.event jsonb` because the declared column set could not hold two frozen
  `CanonicalEvent` fields (`epss`, `first_seen_at`).

Proposed change:
One column, in `specs/03-filters.md` §Interfaces:

```sql
match(event_id, event_version, repo_id, manifests text[], installed text[],
      reachability text, rank real, route text,
      item jsonb NOT NULL,              -- the work item exactly as published (PROP-013)
      PRIMARY KEY(event_id, event_version, repo_id))
```

Every declared column stays exactly as frozen — those are what FI-8 keys on and what the
review page and P1-11 query. `item` holds the published payload verbatim. Rejected
alternative: five more flat columns, which is precisely what PROP-009 amendment 1 called
"how a table and a model drift apart", one frozen payload field at a time.

Files / docs affected:
`specs/03-filters.md` §Interfaces (frozen, RULEBOOK §2/§3b) — one line in the table.
Code: `libs/sudarshan_common/sql/012_match.sql` (new) and
`services/filters/src/sudarshan_filters/stores.py` (new in P1-10).

Impact on other parts:
None. `item` is Filters' own bookkeeping; no other part reads `match`. The work topics'
payloads are unchanged, so Context, Reasoner, Forge, Shield and Delivery see no
difference. Two ordinary indexes ship with it (`match_by_event` for FI-8's
highest-version lookup, `match_by_route_rank` for the review page's ordering); neither is
a schema change.

How it would be tested:
`tests/services/filters/test_worker.py`: a replay of the same `(event_id, event_version,
repo_id)` publishes nothing twice and leaves one row; a newer version supersedes the
older item; an older version arriving late is ignored; and the P1-4 §8a late-KEV upgrade
re-ranks and re-publishes at the bumped version. `tests/test_db_schema.py` asserts the
migration applies once and is recorded.

Rudra's answer: **approved** — 2026-12-15, in the P1-10 session, together with the
migration and the `specs/03-filters.md` §Interfaces edit, on the PROP-009 precedent.

---

## PROP-014 · Spec 03's example work-item payload contradicts FI-6 on major bumps
Status: open
Raised: 2026-12-15 by session 308868ef-86ed-4324-8628-d07265e1d10c during P1-10

Problem:
`specs/03-filters.md` §Interfaces shows a work item that routes a **major** bump to
`work.bump`:

```json
{"event_id":"…","event_version":2,"repo_id":"…","lane":"critical","rank":0.93,
 "route":"bump","manifests":["requirements.txt"],"installed":["5.3"],"fixed":"6.0.1",
 "bump_kind":"major","reachability":"proven", …}
```

FI-6, eleven lines below it, says the opposite: "fixed version exists and bump is
**patch/minor** and reachability ≠ needs-code-change → `work.bump`. **Major bump**, no
fix, or advisory needs a code change → `work.judge`." And the example's own numbers are
a major bump by both ecosystems' rules: `5.3 → 6.0.1` changes the major component.

So the two cannot both be implemented. A reader building from the example alone ships a
filter that sends breaking upgrades down the no-LLM template path — exactly the silent
wrong answer ADR-006's economics assume Filters does not produce.

Evidence (test, metric, doc link):
- `specs/03-filters.md:15-17` (the payload) against `specs/03-filters.md:26` (FI-6).
- P1-10 hit it as a failing test, not as a reading: `test_fi7_a_matching_event_produces_
  one_work_item` was written from the example and failed with
  `assert <Topic.work_judge> is <Topic.work_bump>`, because the implementation follows
  FI-6. Both readings are now pinned by tests — the FI-6 one by
  `test_fi6_the_default_major_fix_routes_to_judge_not_bump`, which uses the example's
  own `5.3 → 6.0.1`.
- `bump_kind("pypi", "5.3", "6.0.1")` → `BumpKind.major` (`versions.py`, PEP 440 release
  components).

Proposed change:
Correct the **example**, not the requirement — FI-6 is the normative sentence, it is
consistent with ADR-006, and it is what P1-10 implements. One field, one value:

> `"route":"judge"` (was `"bump"`), with `"bump_kind":"major"` unchanged

Alternatively, if the example is meant to illustrate the *bump* path specifically, the
smaller edit is to change the versions instead — `"installed":["5.3"]`,
`"fixed":"5.3.1"`, `"bump_kind":"patch"`, `"route":"bump"` — which keeps the example
showing the cheap path while agreeing with FI-6. Rudra picks; P1-10 has a test for each
shape either way.

Files / docs affected:
`specs/03-filters.md` §Interfaces (frozen, RULEBOOK §2/§3b) — one JSON field, or three.
No code change: `services/filters/` already implements FI-6, so this makes the spec
self-consistent rather than changing behaviour.

Impact on other parts:
None behavioural. The Fix Forge (FF-1) consumes `work.bump` and would be the part harmed
by the example's reading — it templates a version bump with no judgment step — so this
removes a trap from the task that builds it (P3-3) rather than changing anything that
exists.

How it would be tested:
Already tested, both ways, in `tests/services/filters/test_worker.py`:
`test_fi6_the_default_major_fix_routes_to_judge_not_bump` (the example's own versions,
routed per FI-6) and `test_fi7_a_matching_event_produces_one_work_item` (a patch-sized
fix, routed to `bump`). Whichever wording is approved, one of those two already asserts
it; no new test is needed.

Rudra's answer: pending

---

## PROP-015 · Time-boxed `.trivyignore` for the two `golang.org/x/net` CVEs syft hasn't bumped past yet
Status: approved
Raised: 2026-12-17 by session 516b1da7-8d4c-4e32-ba22-a41ef55330e4 during CHORE-syft-bump

Problem:
`images.yml`'s Trivy gate (`severity: CRITICAL,HIGH`, `ignore-unfixed: true`, `exit-code: 1`)
fails on the `twin` image because the pinned `ghcr.io/anchore/syft:v1.57.2` binary vendors
`golang.org/x/net` v0.62.0, which carries two fixable HIGH CVEs (CVE-2026-97044,
CVE-2026-97047; fixed upstream in x/net v0.64.0), plus six Go-stdlib CVEs fixed in
Go 1.26.12/1.27.5. Full investigation in `logs/work/2026-12-17_CHORE-syft-bump.md`.

Evidence (test, metric, doc link):
- `docker run --rm aquasec/trivy:latest image --severity CRITICAL,HIGH --ignore-unfixed
  --format table ghcr.io/anchore/syft:v1.57.2` (CI's exact flags) → 8 fixable HIGH findings
  (2 `golang.org/x/net`, 6 `stdlib`), 0 CRITICAL.
- The newest syft release, `v1.58.0` (2026-12-16), compiles against a patched Go toolchain
  that clears all 6 stdlib findings — `docker run … ghcr.io/anchore/syft:v1.58.0` → 2
  fixable HIGH findings, both `golang.org/x/net` v0.63.0, fixed 0.64.0:
  ```
  golang.org/x/net  CVE-2026-97044  HIGH  fixed  v0.63.0  0.64.0
  golang.org/x/net  CVE-2026-97047  HIGH  fixed  v0.63.0  0.64.0
  ```
- `curl https://raw.githubusercontent.com/anchore/syft/main/go.mod` (syft's own `main`
  branch, checked 2026-12-17): still `golang.org/x/net v0.63.0` — upstream has not bumped
  it anywhere yet, so no syft build, released or not, currently clears the gate.
- `GO-2026-7051` (`https://api.osv.dev/v1/vulns/GO-2026-7051`, aliased by both CVEs above)
  confirms the fix versions: `golang.org/x/net` fixed 0.64.0; `stdlib` fixed 1.26.12 / 1.27.5.

Proposed change:
1. **Bump the pin** in `services/twin/Dockerfile` to `v1.58.0` (clears the 6 stdlib
   findings outright; keeps the same digest-pin pattern already in the file):
   ```diff
   -# The same pattern the builder stage uses for uv. Resolved 2026-12-16:
   -#   docker manifest inspect ghcr.io/anchore/syft:v1.57.2
   -#     → sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a
   -#     (identical to `:latest`, so v1.57.2 is the current release)
   -#   image config Entrypoint → ["/syft"], which is where the binary lives.
   -COPY --from=ghcr.io/anchore/syft:v1.57.2@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a /syft /usr/local/bin/syft
   +# The same pattern the builder stage uses for uv. Resolved 2026-12-17 (PROP-015):
   +#   docker buildx imagetools inspect ghcr.io/anchore/syft:v1.58.0
   +#     → sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03
   +#   v1.58.0 clears the 6 Go-stdlib CVEs v1.57.2 carried; the remaining
   +#   golang.org/x/net CVE-2026-97044/97047 are upstream-unfixed as of this bump
   +#   (see `.trivyignore`, time-boxed to 2027-01-01 — logs/PROPOSALS.md PROP-015).
   +COPY --from=ghcr.io/anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03 /syft /usr/local/bin/syft
   ```
2. **New file** `services/twin/.trivyignore` — only the two named CVEs, each with its own
   `exp:` and a comment pointing at this proposal and the investigation log. No blanket or
   severity-wide ignore:
   ```
   # Time-boxed per PROP-015 (logs/PROPOSALS.md) — golang.org/x/net in the pinned syft
   # v1.58.0 binary is fixed upstream in x/net v0.64.0, but syft has not bumped it yet
   # (checked on syft's `main` branch 2026-12-17). Re-check before this date; if syft
   # still hasn't bumped x/net, renew only after confirming no newer fix exists.
   # Investigation: logs/work/2026-12-17_CHORE-syft-bump.md
   CVE-2026-97044 exp:2027-01-01
   CVE-2026-97047 exp:2027-01-01
   ```
3. **`images.yml` diff** (frozen workflow — this step needs separate written approval even
   after the PROP as a whole is approved, per RULEBOOK §3b). The `trivyignores` input on
   `aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25` (confirmed in the
   action's own `action.yaml` at that pinned SHA: "comma-separated list of relative paths
   within the repository to one or more `.trivyignore` files") is how the action picks the
   file up — it is matrix-scoped, so only the `twin` leg gets it:
   ```diff
        - uses: aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25 # v0.36.0
          with:
            scan-type: image
            image-ref: sudarshan/${{ matrix.service }}:${{ github.sha }}
            severity: CRITICAL,HIGH
            format: table
   +       # Time-boxed per PROP-015: the pinned syft binary in the twin image carries
   +       # two golang.org/x/net CVEs syft hasn't bumped past yet. Scoped to the twin
   +       # leg only — every other service gets no ignore file and still fails on any
   +       # fixable CRITICAL/HIGH. Review by 2027-01-01 (services/twin/.trivyignore).
   +       trivyignores: ${{ matrix.service == 'twin' && 'services/twin/.trivyignore' || '' }}
            ignore-unfixed: "true"
            exit-code: "1"
   ```

4. **`docs/ROADMAP.md` reminder** (also frozen, also needs its own approval) — one new
   unchecked line under Phase 1, so it surfaces in the normal `/start-task` reading before
   2027-01-01 rather than relying on anyone remembering a date in a Dockerfile comment:
   ```diff
    - [ ] P1-11 Measure real funnel rates on your sample repos; …
   +- [ ] P1-11b Before 2027-01-01: re-check for a syft release with `golang.org/x/net`
   +  ≥ 0.64.0; if one exists, bump the pin and delete both entries in
   +  `services/twin/.trivyignore` (and the `trivyignores` line in `images.yml` if no
   +  other service has since added one) (PROP-015).
   ```

Files / docs affected:
`services/twin/Dockerfile` (pin + digest), `services/twin/.trivyignore` (new),
`.github/workflows/images.yml` (frozen — separate approval), `docs/ROADMAP.md` (frozen —
separate approval).

Impact on other parts:
None behavioural — `syft`'s output format and CLI are unchanged between v1.57.2 and
v1.58.0 (checked against the already-recorded SBOM fixtures' assumptions in
`logs/work/2026-12-16_P1-7b.md`; no cataloger or location-property change is listed in
v1.58.0's release notes). The `trivyignores` input is scoped to the `twin` matrix leg by
a `matrix.service == 'twin'` condition, so no other service's scan gains an ignore file by
accident.

How it would be tested:
- `make check` (existing `tests/services/twin/test_image.py` or equivalent still green —
  no application code changes, only the base layer `COPY` source).
- Re-run `docker build --no-cache` on the twin image (ASK first, per RULEBOOK §3b) and
  Trivy with CI's exact flags plus `--ignorefile services/twin/.trivyignore`: expect 0
  fixable CRITICAL/HIGH.
- `tests/test_workflows.py` (already asserts the matrix service list and pinned action
  SHAs) extended with one case: the `twin` leg's step carries `trivyignores:
  services/twin/.trivyignore` and no other leg's step carries a `trivyignores` key at all.
- A new test on `.trivyignore` itself: both lines parse as `exp:2027-01-01`, and the file
  contains exactly two entries (guards against a later edit turning this into a blanket or
  severity-wide ignore without a reviewer noticing).

Rudra's answer: approved — all four parts exactly as written (2026-12-17).

---

## PROP-016 · Where does FI-4 get a vulnerable symbol name from?
Status: **decided 2026-12-23** — reachability stays unknown/unmeasured for now; the
funnel prioritises on deterministic signals instead (see Rudra's answer below)
Raised: 2026-12-18 by session 317e02b7-4806-4c97-9fd7-3d4143f949d8 during P1-11

Problem:
P1-11's real-pipeline measurement found `ASSUMED_REACHABLE` (ADR-006, 15%) cannot be
measured honestly from OSV alone on this sample: `subject.symbols` was empty for **all
342** in-range pairs measured, so `reachability_of`
(`services/filters/src/sudarshan_filters/reachability.py`) returns on its first branch
("the advisory names no symbol") and never reaches the call-site-matching branch —
every pair is `unknown` regardless of whether the repo's code actually calls the
vulnerable function. 64 of those 342 pairs **do** have a matching `call_site` row for
their package, so the *repo* side of FI-4 is working and the gap is entirely on the
*advisory* side: there is nothing to check the call sites against.

Evidence (exact SQL and counts): `logs/work/2026-12-17_P1-11.md` **§15**, specifically
§15.3 (the 342-pair base query), §15.4 (`0/342` pairs with any `subject.symbols` entry;
`64/342` with a matching `call_site` row, narrowed exactly as `matching.py::_site_matches`
does) and §15.5 (reachability by value and reason: `unknown` × "no symbols named in
advisory" = 342, `proven` = 0, `not_reachable` = 0). Reproduce with
`tests/_measure_p1_11.py`.
- `services/sensor_mesh/src/sudarshan_sensor_mesh/collectors/osv.py` maps OSV's schema
  into `PackageSubject.symbols` — **UNKNOWN** (not checked this session) whether OSV's
  `affected[].ecosystem_specific` or any sibling field ever carries symbol data for a
  real advisory, or whether GHSA's schema does and OSV's simply does not.
- Cost consequence, recorded in ADR-006's P1-11 note: with reachability permanently
  `unknown`, nearly every serious pair routes to `judge`, which is why Option C/D's
  measured figures ($238k / $119k per 1M) are an upper bound rather than an estimate.

Not proposed here: no collector change, no new source, no FI-4 change, no schema or
topic change. This stub only names the gap so Rudra can decide whether it deserves a
real PROP at all — e.g. a different source for symbol data, accepting that
`ASSUMED_REACHABLE` stays assumed indefinitely and saying so in ADR-006, or something
else — before any design work starts. **Phase 1's gate is blocked on this having a
decision** (`docs/ROADMAP.md` Phase 1 gate).

Measurement done, decision not yet made (2026-12-20): `tests/_measure_prop016.py`
(`logs/work/2026-12-20_PROP-016-measure.md`) measured whether an advisory's own
fix-commit/fix-PR diff can supply the symbol name OSV's `affected[].symbols` never
carries, on the same 342-pair sample. Fed into `reachability_of` as-is: 2/342 (0.58%)
would move to `proven`, 152/342 (44.4%) to `not_reachable`, 188/342 (55.0%) stay
`unknown`. That measurement is evidence for this decision, not the decision itself —
see below for what was and was not adopted from it.

Rudra's answer: **approved, decided 2026-12-23** — five points, none of which change
FI-4, `reachability.py`, a schema or a topic in this session:

1. **Never derive `not_reachable` from a fix-diff's silence.** The measurement's
   152/342 (44.4%) "would move to `not_reachable`" result is **not adopted**. Absence
   is not evidence: a fix-commit diff that never mentions the vulnerable function's name
   only shows that diff's own hunks didn't touch it under that name — it says nothing
   about whether the repo reaches that function through a public API whose internal
   helper the fix touched but the advisory never named. Internal helpers are reached via
   public callers, not named directly in fix diffs, and a hunk-name match cannot see
   that call chain. `reachability_of` keeps its existing contract: `not_reachable` comes
   only from a real call-site check against a named symbol, never from a diff's silence.
2. **Fix-diff symbols may only supply positive evidence (`proven`), and that evidence is
   deferred.** The only direction a fix-diff symbol is allowed to move a verdict, if
   this is ever built, is to `proven` — measured at 2/342 pairs, 0.58%. That yield does
   not justify building and operating a `api.osv.dev` → GitHub-diff →
   tree-sitter-definition-walk pipeline (a new network dependency, non-GitHub-host
   misses, JS arrow-function undercounting) for roughly 2 pairs per 342. Deferred, not
   rejected: revisit if a cheaper symbol source appears, or the yield differs on a
   larger or non-OSV sample.
3. **Reachability stays unknown for now; the funnel prioritises around it instead of
   resolving it.** `ASSUMED_REACHABLE` (ADR-006, 15%) is not replaced by a measured
   value this round. The funnel's priority order instead moves to signals that are
   deterministic and already measurable: dependency scope (direct vs. transitive),
   whether the vulnerable package is directly imported, advisory severity, CISA KEV
   presence (`kev_entry`, PROP-008) and EPSS score (`CanonicalEvent.epss`, PROP-010).
   The Impact Reasoner runs only on the **top-ranked slice** these deterministic
   signals produce — not on every pair that resolves `unknown` on reachability, which is
   what was driving the P1-11 upper-bound cost figures. Re-measurement of the funnel
   under this routing is P1-13 (`docs/ROADMAP.md`).
4. **True call-graph reachability is a later project**, not a Phase 1 task — resolving
   whether a repo's code actually reaches the vulnerable function, across module
   boundaries, needs its own spec and ADR work and is not scheduled.
5. **ADR-006's reachability assumption (15%) stays exactly as written**, now marked
   explicitly **unmeasured** rather than partially measured — see the ADR-006 note
   added this session.

Files / docs affected: `docs/DECISIONS.md` ADR-006 (note added), `docs/ROADMAP.md`
(Phase 1 gate sentence now says PROP-016 is decided; new task P1-13 re-measures the
funnel with the deterministic filters plus KEV/EPSS; a low-priority follow-up records
the JS arrow-function gap found in the measurement). No code, schema or topic change —
FI-4 and `reachability.py` are untouched by this decision.

---

## PROP-017 · The command journal's masking and the Gitleaks gate disagree about what a secret name looks like
Status: **approved with three amendments** 2026-12-18, applied the same day
Raised: 2026-12-18 by session bf48d148-f0e2-4f12-9964-0e6ce0b07d2b during CHORE-log-masking

Problem:
A credential-shaped value reached `logs/commands.jsonl` line 1781 and was caught by
Gitleaks (`generic-api-key`) before the push; Rudra replaced the line by hand with
`{"redacted":"line removed, credential-like value"}`. `scripts/log_tool_use.sh` is supposed
to make that impossible (RULEBOOK §3c, F0-7), and its 20 masking tests were green.

Root cause — two structural gaps, not one bad line (full investigation, with the shape
described and never quoted: `logs/work/2026-12-18_CHORE-log-masking.md` §5):

1. **Vocabulary.** `SECRET_WORD` is `KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL`. The
   rule that actually gates the push also treats `api`, `auth`, `access` and `creds` as
   secret-ish keywords. The hook cannot mask a name it does not consider secret-ish, so
   the masker is strictly weaker than the gate — and the gate is the one with teeth.
2. **Separator.** All three masked shapes are *shell* shapes (`NAME=v`, `--flag v`,
   `scheme://u:p@h`): `ASSIGNMENT` requires an unquoted name with `=` touching it. The
   leaked line was a **Python mapping entry** inside `uv run python -c "…"` — quote,
   colon, space, quoted value. `NAME = v` (Python spacing) is missed for the same reason.

The leaked value was a `repo.id` UUID from the local dev database, in a dict whose key is a
project name ending in the letters `api`; 36 chars, entropy ≈ 3.85. Sibling journal lines
carry the same kind of UUID as a bare `%s` parameter and were not flagged — **position, not
content, decided it**, which is exactly the situation masking exists for. Masking rather
than an ignore entry, because the next value in that position will not be a UUID.

Evidence:
- `logs/work/2026-12-18_CHORE-log-masking.md` §5.1 (the removed line is in no reachable or
  dangling blob), §5.2 (the one `Bash` call in the 14:21:27–14:21:47 window, from session
  `317e02b7-…` during P1-11, shape only), §5.3 (both gaps), §5.4 (blast radius).
- A structural scan of the committed journals (names and lengths only) finds the gap-2 shape
  already present and benign at `commands.jsonl` lines 464, 467 (×3) and 506 —
  `…_ENV_VAR = "<env var name>"`, entropy 3.59/3.82 — the same entropy-3.59
  `generic-api-key` class `tests/_support.py::fake_secret`'s docstring records from P1-1.
- **UNKNOWN (not verified this session):** the upstream `generic-api-key` regex, keyword
  list and entropy floor. The investigation used a reconstruction of them; it reproduces the
  shape and the recorded 3.59 entropy figure, but reading Gitleaks' default config needs
  internet or Docker (ASK). Verifying it before this lands is worth one approval.

Proposed change — one widened vocabulary and one widened separator in `mask()`
(`scripts/log_tool_use.sh:37-61`), nothing else:

```diff
-SECRET_WORD = r"(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL)"
+# Deliberately the same keyword list Gitleaks' generic rule uses. The masker and the
+# scanner have to agree on what a secret *name* looks like: anything the gate treats as
+# secret-ish and the hook does not is a leak waiting for the right punctuation
+# (PROP-017, 2026-12-18).
+SECRET_WORD = (
+    r"(?:ACCESS|API|AUTH|CREDENTIAL|CREDS|KEY|PASSWORD|PASSWD|SECRET|TOKEN)"
+)
 SECRET_NAME = r"[A-Za-z0-9_-]*" + SECRET_WORD + r"[A-Za-z0-9_-]*"
 QUOTED = r"\"[^\"]*\"|\x27[^\x27]*\x27"

-# NAME=value, including the --name=value form. The value may be empty (NAME=).
+# NAME=value (including --name=value), NAME = value, and "name": value. The optional
+# quote before the separator is what makes a Python/JSON mapping key match; `uv run
+# python -c "…"` puts a second language on the command line, where assignment is spaced
+# and mapping is a colon, and the shell-shaped rule saw neither. No filler is allowed
+# between the name and the separator, which is what keeps `https://api.github.com/x`
+# and `host:5432` readable. The value may be empty (NAME=).
 ASSIGNMENT = re.compile(
-    r"\b(" + SECRET_NAME + r")=(?:" + QUOTED + r"|\S*)", re.IGNORECASE
+    r"\b(" + SECRET_NAME + r")([\"\x27]?\s*[:=]\s*)(?:" + QUOTED + r"|\S*)",
+    re.IGNORECASE,
 )
@@
 def mask(text):
-    text = ASSIGNMENT.sub(lambda m: m.group(1) + "=***", text)
+    text = ASSIGNMENT.sub(lambda m: m.group(1) + m.group(2) + "***", text)
```

Cost, stated plainly (the file already says over-masking is deliberate):
- `AUTH` matches **`author`**: `git log --author=Rudra` becomes `--author=***`, and the
  journal loses who was asked for. This is the one real loss; say no to the `AUTH` keyword
  and I drop it, at the price of a keyword the gate still checks.
- A mapping entry whose key merely *contains* a keyword loses its value: the very dict that
  leaked becomes `'fastapi': ***`. Intended — that is the fix.
- Blast radius over the 1811 committed journal lines: **6 hits in 3 lines**, all benign
  (§5.4). Nothing else in the journal's history would have been masked.

Tests (in `tests/test_hooks.py`, GO zone, values built at run time via `fake_secret()` /
`uuid.uuid4()` so this repo still holds no credential-shaped literal):
the quoted-colon shape that leaked · the spaced-`=` shape · each newly added keyword in both
separators · `curl https://api.github.com/repos/x` and `host:5432` surviving untouched ·
the P1-1 and P1-9d cases re-run so the rewrite cannot weaken them · and
`test_the_repos_own_command_journal_carries_no_unmasked_secret`
(`tests/test_hooks.py:696`) rewritten to scan with the **gate's** shape (keyword ·
separator · 10–150 word chars · entropy ≥ 3.5) instead of only the shapes the hook masks,
so the next one of these fails at `make check` instead of at the push. That test also needs
two fixes while it is open: its assertion message interpolates `match.group(0)`, i.e. it
would print the secret it just found (name and length are enough), and it has to tolerate
the `{"redacted": …}` placeholder line.

Files / docs affected:
- `scripts/log_tool_use.sh` (frozen — this proposal exists for it)
- `tests/test_hooks.py` (GO), `logs/DECISIONS_LOG.md` (one line: vocabulary aligned with the
  gate rather than freely widened)
- No spec, ADR, schema, topic or workflow change. F0-7's behaviour is unchanged: the hook
  still appends to both journals and never blocks. The three already-committed benign lines
  (464 / 467 / 506) are left as history, as with the ENCORE rename.

Impact on other parts: none at runtime. `services/shield`'s CR-5 / GS-3 Gitleaks redaction
is a separate code path (P2-6) and is not touched; if the keyword-alignment argument holds
here, it is worth re-reading there too, but not in this task.

Rudra's answer: **approved 2026-12-18 with three amendments**, all applied in
CHORE-log-masking (`logs/work/2026-12-18_CHORE-log-masking.md`):

1. **Keep `auth`, but require a non-letter after it so `author` is not masked**
   (`auth`, `auth_*`, `authorization` yes). Implemented as
   `AUTHORIZATION|AUTH(?![A-Za-z])` inside `SECRET_WORD`: the long form is spelled out
   because the lookahead alone would reject it. `git log --author=Rudra` stays readable
   — `tests/test_hooks.py::test_f0_7_author_is_not_masked`, with
   `test_f0_7_the_auth_keyword_still_masks` holding the other half.
2. **Verify the upstream rule, read-only, from github.com / raw.githubusercontent.com
   only.** Done — see "Verification" below. UNKNOWN-1 is closed: the reconstruction used
   during the investigation was correct in keyword set, separators, value class and
   entropy floor.
3. **Fix the journal self-scan** so it covers the new shapes and never interpolates the
   matched text. `test_the_repos_own_command_journal_carries_no_unmasked_secret` now
   applies the upstream regex verbatim plus the 3.5 entropy floor, and its failure
   message prints the line number, the 24 characters of keyword context and the value's
   *length* only.

Verification (amendment 2), read 2026-12-18, read-only, no clone, no scan run:
- `https://raw.githubusercontent.com/gitleaks/gitleaks/master/config/gitleaks.toml`
  → `generic-api-key`: `entropy = 3.5`; keywords `access, api, auth, key, credential,
  creds, passwd, password, secret, token`; value class
  `[\w.=-]{10,150}|[a-z0-9][a-z0-9+/]{11,}={0,3}`; separators `= > :{1,3}= || : => ?= ,`
  with `[ \t\w.-]{0,20}` of filler allowed between the keyword and the separator.
- `.../cmd/generate/config/rules/generic.go` → the same list in source, with `api`
  case-sensitive as `(?-i:[Aa]pi|API)`. This hook keeps its own match case-insensitive,
  which is the stricter side of that difference.
- Version read: **master as of 2026-12-18**, latest release **v8.30.1**
  (`https://github.com/gitleaks/gitleaks/releases/latest`, 26 commits on master since).
  Not pinned to a commit SHA — GitHub does not expose one on the raw path.

**Our scan version is unpinned, and this is the caveat on the whole alignment argument.**
`.github/workflows/secret-scan.yml` pins the *action* by SHA
(`gitleaks/gitleaks-action@e0c47f4` = v3.0.0) but sets no `GITLEAKS_VERSION`, and that
action is a `node24` action, not a container: per its README the variable is "a particular
Gitleaks version … or `latest`", and unset means "a hard-coded version number" inside
`dist/index.js`, which this session did not resolve. So the rule set we are matched
against is whatever that pinned action embeds — not necessarily the v8.30.1 rules read
above — and it moves only when the action SHA is bumped. If the keyword list upstream
ever grows, this hook does not learn about it automatically; the alignment is a snapshot
taken on 2026-12-18, not a live guarantee.

Follow-up worth a decision, not raised as its own PROP: set `GITLEAKS_VERSION` explicitly
in the workflow so the gate's rule set is pinned the way every image and action in this
repo already is. That is a frozen-file change to `.github/workflows/secret-scan.yml` and
is deliberately **not** included here.

---

## PROP-018 · A malformed message read off a topic crash-loops the partition, and the frozen dead-letter payload cannot carry it
Status: **approved with two amendments** 2026-12-18, applied the same day in P1-11d; **implemented and verified 2026-12-19** — a real dead-letter row produced and read back against compose's Redpanda/Postgres, see `logs/work/2026-12-18_P1-11d.md` §14
Raised: 2026-12-18 by session fbe77a54-bb87-4709-9bb6-4636755c5f58 during P1-11d

Problem:
P1-11d gives `DedupWorker` (SM-5) and `FilterWorker` (FI-1 … FI-9) real consumer
processes. Both then meet a case neither spec covers: a message on a topic whose bytes
are not a valid payload.

What the code does today, read this session:
- `EventLogConsumer._decode`
  (`libs/sudarshan_common/src/sudarshan_common/eventlog.py:266-278`) raises
  `PayloadValidationError` for a missing or invalid payload. Nothing catches it: it
  propagates out of `process_next` → out of `run` → into the caller.
- The raise happens **before** `commit_message` (`eventlog.py:300-308`), so the offset is
  not committed. With `restart: unless-stopped` the container comes back, is handed the
  same bytes, and raises again: **one bad message stops its partition for ever** and
  every message behind it is never processed. This is the default outcome if P1-11d adds
  nothing.
- `eventlog.py:12-14` says the omission is deliberate, and names the owner: "**Dead-
  lettering.** A payload that fails validation raises. Routing it to `events.deadletter`
  is SM-4's policy decision, made by the Sensor Mesh in P1-1."

What the specs say, and the gap:
- `specs/01-sensor-mesh.md` §Edge cases: "Malformed payload → dead-letter with reason,
  collector continues", and §Topics declares `events.deadletter`, key `source:source_id`,
  value `{reason, payload_uri}`, 3 partitions, 90 days.
- P1-1 implemented exactly that **on the collector side**: `DeadLetter`
  (`services/sensor_mesh/src/sudarshan_sensor_mesh/ingest.py:53`), `DeadLetterSink`
  (`ingest.py:65-103`), `deadletter_key` (`keys.py:112`).
- **No spec line covers the consumer side**, for either worker. `specs/03-filters.md` has
  no dead-letter row at all. So doing anything here touches a frozen interface — hence
  this proposal rather than a decision in the task log.

Two concrete obstacles to simply reusing the collector path:
1. **The frozen value `{reason, payload_uri}` requires an object-store write.**
   `DeadLetterSink.dead_letter` calls `blobs.put_json(...)` to produce `payload_uri`.
   Neither worker otherwise touches the object store: `DedupWorker.__init__` takes
   `dedup, events, kev, epss, producer, reviews, epss_critical` and
   `FilterWorker.__init__` takes `twin, producer, matches, weights` — no `BlobStore` in
   either. Reusing it would hand both worker containers the object-store credentials for
   this one error path alone, against least privilege (the same argument that kept
   `SUDARSHAN_GITHUB_WEBHOOK_SECRET` off `twin-worker`). Rudra's P1-11d decision (1) asks
   for the payload **inline and size-capped** instead, which the frozen two-field value
   cannot hold.
2. **The frozen key `source:source_id` is unavailable.** A payload that failed validation
   is precisely one whose `source` and `source_id` could not be parsed. A key has to come
   from somewhere else.

Proposed change:

(a) **Extend the `events.deadletter` value** (spec 01 §Topics) from `{reason,
payload_uri}` to the following, all additions optional so every row P1-1's collector path
writes today stays valid and no collector code changes:

```
{reason, payload_uri?, payload?, payload_bytes?, truncated?, origin?}
```
- `reason` — unchanged, required.
- `payload_uri` — becomes **optional** (`str | None`). Collectors keep filling it;
  consumers leave it unset because they write no blob.
- `payload` — the message's bytes as text, decoded with `errors="replace"` and capped
  (see the cap below). `None` for collector rows.
- `payload_bytes` — the true size before the cap, so a reader can tell a 2 KiB payload
  from a truncated 4 MiB one.
- `truncated` — whether `payload` is shorter than `payload_bytes`.
- `origin` — `{topic, partition, offset, consumer_group}`. This is what makes the row
  actionable: without the offset, nobody can go back and look at the real message, which
  is the job `payload_uri` did for collectors.

(b) **Inline cap: 16 KiB of the original bytes.** Measured, not guessed — read-only `rpk`
against compose's broker today: `max.message.bytes = 1048576` (1 MiB). 16 KiB survives
JSON escaping with a wide margin even in the worst case (every byte escaped as `\uXXXX`
is 6×, i.e. 96 KiB, still a tenth of the limit), so a dead-letter message can never
itself be rejected by the broker — which would turn the error path into a second crash
loop. 16 KiB is also enough to see the head of any JSON payload (its keys, ids and the
point where it goes wrong), which is the diagnostic purpose.

(c) **Key rule for a consumer-written row:** the message's own Kafka key when it has one
(for `events.raw` that is `ecosystem:package`, still a useful grouping), else
`"{topic}:{partition}:{offset}"`. Spec 01's `source:source_id` stays the rule for
collector-written rows. Both are stated in §Topics.

(d) **Behaviour in both workers:** catch `PayloadValidationError` **only** — publish the
dead-letter row, **commit the offset**, count it, continue. Every other exception
(psycopg, broker, a bug inside `handle`) keeps the twin-worker treatment: log the
redacted traceback, wait, retry, never commit. Committing a real failure away would lose
events silently, which is worse than the crash loop this proposal removes.

(e) **Metric:** `sudarshan_mesh_deadletter_total{reason}` already exists in spec 01
§Metrics and already counts by reason (`DeadLetterSink.counts`); consumer rows reuse it
with a new reason value (`invalid_payload`), so no new metric name is needed. Filters has
no dead-letter metric in spec 03 §Metrics — **UNKNOWN-A**: add `sudarshan_filter_
deadletter_total{reason}` to spec 03 §Metrics, or let Filters' rows be counted under the
mesh's metric? Neither is exported until P4-4 either way.

(f) **Logging, per PROP-017's lesson:** the inline payload is untrusted text from an
upstream feed and is never written to stdout. The log line carries reason, topic,
partition, offset and `payload_bytes` — a length, never the bytes. The payload travels
on the dead-letter topic only, and is never fed to a prompt (RULEBOOK §3c; it is not
event text being reasoned about, it is a diagnostic artefact).

Files / docs affected:
- `specs/01-sensor-mesh.md` §Topics (the value row, and the key rule) — **frozen, this
  proposal exists for it**.
- `specs/03-filters.md` — only if UNKNOWN-A is answered "its own metric".
- `services/sensor_mesh/src/sudarshan_sensor_mesh/ingest.py` (`DeadLetter` gains the
  optional fields; `DeadLetterSink` unchanged in behaviour, one new method for the
  no-blob path), the two new `worker_main.py` modules (GO).
- No new topic, no new table, no new dependency, no schema file (`events.deadletter` has
  no JSON schema in `libs/sudarshan_common/schemas/`, which holds only `raw_report.json`
  and `canonical_event.json`).

Impact on other parts: additive only. Nothing consumes `events.deadletter` today (no
consumer group for it exists in the repo), so no reader can break on new optional fields.
P1-1's collector rows are byte-identical to what they write now.

How it would be tested (names carry the requirement ID, per RULEBOOK §4.1):
- `test_sm4_a_malformed_payload_is_dead_lettered_and_the_offset_is_committed` — the
  partition advances instead of crash-looping (the whole point).
- `test_sm4_a_malformed_payload_over_the_cap_is_truncated_and_says_so` — `truncated` true,
  `payload_bytes` the real size, `payload` ≤ 16 KiB.
- `test_sm4_a_dead_letter_row_never_exceeds_the_brokers_max_message_bytes` — the escaped
  JSON of a worst-case payload stays under 1 MiB.
- `test_sm4_a_payload_with_no_parseable_source_still_gets_a_key` — the
  `topic:partition:offset` fallback.
- `test_p1_11d_a_store_failure_is_retried_not_dead_lettered` — the "only
  `PayloadValidationError`" rule, i.e. no event is ever committed away on a Postgres
  error.
- `test_p1_11d_the_dead_letter_log_line_carries_a_length_not_the_payload` — PROP-017's
  rule applied here.
- `test_p1_1_collector_dead_letter_rows_are_unchanged` — the additive claim.
- Fixture payloads are built at run time (`fake_secret()` / `uuid4()`), never
  credential-shaped literals in the repo.

Follow-up worth a ROADMAP line, deliberately **not** fixed here (Rudra's P1-11d decision
5): `FilterWorker._withdrawn` (`services/filters/src/sudarshan_filters/worker.py:84`) is a
process-local `set`, so after a restart a replayed withdrawn event re-emits one
`work.withdraw`. FI-9's idempotence therefore does not survive a restart the way FI-8's
does (`match` is in Postgres; this set is not). Delivery's reserve → create → done keys
(ADR-005) absorb it today. Making it durable needs a new table, i.e. a frozen-schema
change and its own PROP.

Rudra's answer: **approved 2026-12-18 with two amendments**, both applied in P1-11d
(`logs/work/2026-12-18_P1-11d.md`):

1. **Invalid JSON *and* non-UTF-8 bytes must both count as `PayloadValidationError`, with
   a test each; never log payload bytes.** Verified before writing any code rather than
   assumed — `pydantic`'s `model_validate_json` raises `ValidationError` with
   `type='json_invalid'` for `b'{not json'`, for non-UTF-8 bytes (`b'\xff\xfe\x00bad'`)
   and for empty bytes, and `type='missing'` for well-formed JSON of the wrong shape:

   ```
   $ uv run python -c "…RawReport.model_validate_json(payload)…"
   invalid json           -> ValidationError json_invalid
   non-utf8               -> ValidationError json_invalid
   valid json wrong shape -> ValidationError missing
   empty                  -> ValidationError json_invalid
   ```

   So `_decode`'s existing `except ValidationError` already covers all four and no decode
   change was needed — but all four now have a named test so the next pydantic bump
   cannot silently turn a non-UTF-8 payload into a `UnicodeDecodeError` that escapes as an
   unhandled exception and restores the crash loop.
2. **`sudarshan_filter_deadletter_total{reason}`** — UNKNOWN-A answered: Filters gets its
   own counter in `specs/03-filters.md` §Metrics rather than borrowing spec 01's mesh
   counter, so the two parts' dead-letter rates stay separable in Grafana.

---

## PROP-019 · Nothing creates topics: `events.raw` is live with 1 partition and 7-day retention, where spec 01 declares 12 and 30 days
Status: **approved with two amendments** 2026-12-18, applied the same day in P1-11d; **implemented and verified 2026-12-19** — `topics-init` ran for real, found and fixed its own partition-counting bug, and every spec-declared topic (including `events.raw`) now sits at its declared partitions/retention, see `logs/work/2026-12-18_P1-11d.md` §14b
Raised: 2026-12-18 by session fbe77a54-bb87-4709-9bb6-4636755c5f58 during P1-11d

Problem:
Nothing in this repo creates a topic. Searched `*.py`, `*.yml`, `Makefile`, `*.sh` for
`rpk topic`, `AdminClient`, `NewTopic`, `create_topics`: the only hit is `rpk cluster
health` in redpanda's own compose healthcheck. `eventlog.py:9-11` states the omission
deliberately — "Only the five `specs/01-sensor-mesh.md` topics have partition counts and
retention; the `work.*` and `feedback.*` rows define neither. Inventing them would guess
at a frozen interface."

This is no longer theoretical. Measured today against compose's running broker with
read-only `rpk` (Rudra's P1-11d decision 2):

```
rpk cluster config get auto_create_topics_enabled   → true
rpk cluster config get default_topic_partitions     → 1
rpk cluster config get log_retention_ms             → 604800000   (7 days)
rpk topic list                                      → _schemas 1 1
                                                       events.raw 1 1
rpk topic describe events.raw -c                    → retention.ms 604800000  DEFAULT_CONFIG
rpk topic describe events.raw -p                    → LOG-START-OFFSET 3, HIGH-WATERMARK 3
rpk group list                                      → (none)
```

So:
- **`events.raw` already exists, auto-created, with 1 partition and 7-day retention.**
  Spec 01 §Topics declares **12 partitions and 30 days**. Nobody chose this; the broker
  did, the first time something produced to it.
- Its 3 records are already gone (log-start == high-watermark == 3): written, then
  deleted by the 7-day retention the spec did not ask for. Which run wrote them is
  **UNKNOWN** — P0-4's real-Redpanda round-trip test is the likeliest candidate, 12 days
  ago, which matches the trim.
- With 1 partition, **SM-3's whole point is untestable**: "keyed by subject so one
  package's reports stay ordered in one partition" is trivially true when there is only
  one partition, and the partitioning that FI-8's "a v1 can genuinely arrive after a v2"
  comment is written against never happens. A test that passes for this reason is proof
  of nothing.
- Auto-create also means a mistyped topic silently appears and the message vanishes into
  it — the exact failure the `Topic` StrEnum exists to prevent at the call site, but the
  enum cannot help a `rpk`/manual producer or a future part.

Proposed change, in three parts:

**(a) A one-shot `topics-init` compose service**, in the shape `objectstore-init` and
`db-schema` already use (depends on `redpanda: service_healthy`, `restart: "no"`, exits
0). It runs redpanda's own pinned image — `rpk` is already in it, so no new image and no
new dependency — and creates the **five topics spec 01 §Topics declares, with exactly the
numbers it declares**:

| Topic | `-p` | `-c retention.ms` | Source |
| --- | --- | --- | --- |
| `events.raw` | 12 | 2592000000 (30 d) | spec 01 §Topics |
| `events.canonical.critical` | 6 | 2592000000 (30 d) | spec 01 §Topics |
| `events.canonical.normal` | 12 | 2592000000 (30 d) | spec 01 §Topics |
| `events.deadletter` | 3 | 7776000000 (90 d) | spec 01 §Topics |
| `review.queue` | 3 | 7776000000 (90 d) | spec 01 §Topics |

Idempotent, so a restart is a no-op: `rpk topic create` on an existing topic reports
`TOPIC_ALREADY_EXISTS`. **UNKNOWN-B:** its exact exit code in this `rpk` version is not
verified yet — I will confirm it read-only before relying on it, and if it exits non-zero
the service filters that one condition explicitly rather than swallowing all errors (a
`|| true` here would hide a broker that is genuinely refusing).

**(b) `events.raw` needs more than a create — it already exists at 1 partition.**
`rpk topic create` will not change it. Two ways, and this one needs Rudra's choice,
because one is destructive:
- `rpk topic add-partitions events.raw --num 11` — non-destructive, but changes the
  key→partition mapping, so per-key ordering is broken for data already in the log. The
  log is **empty right now** (log-start == high-watermark), so today this costs nothing.
  ← my recommendation, and it should be done before the new workers first run.
- `rpk topic delete events.raw` then recreate at 12 — clean, and **destructive**; it is
  also a `delete`, which RULEBOOK §3b puts behind an explicit ask. Harmless only while
  the topic is empty.
Either way `retention.ms` is then set explicitly with `rpk topic alter-config`, since the
current value is `DEFAULT_CONFIG`, not a chosen one.

**(c) Defaults for the `work.*` topics — proposed here, not invented in code.** Spec 03
§Interfaces names `work.bump`, `work.judge`, `work.notice` and (FI-9) `work.withdraw` but
has no Topics table at all, so it declares neither partitions nor retention. Proposed
addition to `specs/03-filters.md` §Interfaces:

| Topic | Key | Value | Partitions | Retention | Reasoning |
| --- | --- | --- | --- | --- | --- |
| `work.bump` | `event_id` | `WorkItem` | 6 | 30 d | the bulk route ADR-006 wants most traffic on; 6 matches `events.canonical.critical`, the busiest topic feeding it |
| `work.judge` | `event_id` | `WorkItem` | 6 | 30 d | same order of volume as bump on P1-11's measured sample (97% of high/critical, though that figure is an upper bound — see ADR-006's P1-11 note) |
| `work.notice` | `event_id` | `WorkItem` | 3 | 30 d | v2/v3 non-code events only; nothing produces to it in v1 |
| `work.withdraw` | `event_id` | `WithdrawItem` | 3 | 30 d | one message per withdrawn event, far rarer than a match |

30 days on all four because a work item references a `CanonicalEvent` whose own topic
keeps 30 days: a work item outliving the event it points at is a dangling reference, and
one that dies first loses the suggestion while the event is still live. The keys are what
the code already produces (`worker.py:179` keys every work item by `str(event.event_id)`),
so this records existing behaviour rather than changing it.

**Explicitly out of scope:** `work.patch_candidate`, `work.patch_approved`, `work.tested`,
`work.failed` (specs 05/06) and `feedback.decision` (spec 09). Those belong to parts that
do not exist yet, and choosing their partitioning now would be the same guess this
proposal exists to avoid. `topics-init` creates only the nine topics above; the rest keep
auto-creating until their own part is built.

**Option deliberately not proposed: turning `auto_create_topics_enabled` off.** It would
turn a typo into a loud failure, which is what the `Topic` enum wants. But it only
becomes safe once every topic a running part produces to is created up front, and (c)
leaves five topics out. Worth revisiting when Phase 2 builds the Forge and Shield paths.

Files / docs affected:
- `specs/03-filters.md` §Interfaces — a new Topics table (**frozen, this proposal exists
  for it**).
- `docker-compose.yml` — the `topics-init` service (frozen, ASK; P1-9d's `db-schema` and
  P0-2's `objectstore-init` are the precedent).
- `tests/test_compose.py` (GO).
- No code change: `eventlog.py` keeps naming topics and creating none, which stays the
  right division once a one-shot owns creation — the same reason migrations live in
  `db-schema` and not in a worker's boot path.

Impact on other parts: every part that produces to a spec-01 topic gets the declared
partition count instead of 1, which is the first time SM-3's per-subject ordering and
FI-8's cross-partition reordering guard are exercised at all. No payload, no topic name
and no consumer group changes.

How it would be tested:
- `test_p1_11d_the_spec_01_topics_are_created_with_their_declared_partitions` — the
  compose-shape test reads the five rows out of `docker-compose.yml` and asserts them
  against spec 01's numbers, so a drift between the spec and the service fails
  `make check` offline.
- `test_p1_11d_topics_init_is_a_one_shot_that_waits_for_a_healthy_broker` — `restart:
  "no"`, `depends_on: redpanda: service_healthy`, and both new workers wait for it with
  `service_completed_successfully`.
- `test_p1_11d_topics_init_creates_no_topic_no_spec_declares` — the guard against this
  service quietly becoming the place where topics get invented.
- In compose (`make test-integration`, after a fresh rebuild): `rpk topic list` shows the
  declared partition counts, and re-running `topics-init` exits 0 a second time.

Rudra's answer: **approved 2026-12-18 with two amendments**, both applied in P1-11d
(`logs/work/2026-12-18_P1-11d.md` §5b):

1. **`events.raw`: `add-partitions` to 12 and `alter-config` the retention — NO delete.**
   The write was granted for `events.raw` only, on the local compose broker, with the
   before/after recorded. Done, and the before/after is in the task log:
   1 partition / `retention.ms 604800000 DEFAULT_CONFIG` → 12 partitions /
   `retention.ms 2592000000 DYNAMIC_TOPIC_CONFIG`, with partition 0 keeping its
   `LOG-START-OFFSET 3, HIGH-WATERMARK 3` and the eleven new partitions empty. No data
   existed to lose and none was deleted. (`add-partitions --num` *adds* that many rather
   than setting a total, per its own `--help`, so 1 → 12 is `--num 11`.)
2. **`topics-init` is declarative, not a create script:** create what is missing,
   `alter-config` the retention on what exists, only ever *increase* partitions, and fail
   loudly when a topic cannot be aligned. No `|| true` anywhere.

   UNKNOWN-B closed read-only first, with `--dry`, exactly as asked:

   ```
   $ rpk topic create --dry --if-not-exists -p 12 events.raw
   events.raw  OK (topic already exists)                      exit=0
   $ rpk topic create --dry -p 12 events.raw
   events.raw  TOPIC_ALREADY_EXISTS: Topic with this name…    exit=1
   $ rpk topic create --dry --if-not-exists -p 6 events.canonical.critical
   events.canonical.critical  OK                              exit=0
   ```

   So `--if-not-exists` is what makes "create missing" idempotent with a real exit code,
   and no error has to be swallowed to get there. `alter-config` needs `--no-confirm` to
   run unattended, and a partition count that is already at or above the declared number
   is left alone — `add-partitions` can only add, so a *decrease* is reported as a
   failure rather than attempted.

---

## PROP-020 · EO-1 needs MLflow on Postgres with object-store artifacts; compose runs SQLite on a local volume
Status: approved — 2026-12-24, in the P2-2 session; applied the same day in P2-1, with the official `-full` image instead of a Dockerfile of ours (Rudra approved the change)
Raised: 2026-12-23 by session 76b22def-3ca3-4a1e-9639-869008a58367 during P2-PROPS

Problem:
`specs/07-eval-ops.md` EO-1 requires "MLflow tracking server for **eval runs and the
prompt registry** (compose locally, Helm in cluster, **Postgres backend,
object-storage artifacts**)". Compose runs neither:

```yaml
      - --backend-store-uri=sqlite:////mlflow/mlflow.db
      - --default-artifact-root=/mlflow/artifacts
```

This is not an oversight — `docker-compose.yml:145-148` states the reason in-line and
names the owner:

> SQLite + a named volume, not Postgres + S3: this image ships neither `psycopg2` nor
> `boto3` (verified — see the P0-2 task log), and F0-3 only asks for MLflow in compose.
> EO-1's Postgres backend and object-store artifacts arrive with **P2-1**, which can add
> the two drivers in a thin image of its own.

P2-1 is the task that has to honour EO-1, so this is the moment that deferral comes due.
Three consequences, all of which matter from P2-2 on:

1. **The prompt registry and every eval run would live in a SQLite file on a container
   volume.** EO-6 (prompts versioned in MLflow), EO-7 (the CI eval gate compares against
   "the last release"), EO-8 (`@prod` alias) and EO-9 (`make prompt-rollback`) all read
   and write that store. A registry that is a single file in one container is not
   something a CI job on another machine can consult.
2. **Artifacts have nowhere shared to go.** EO-4's scorers and EO-12's nightly full eval
   produce artifacts; `--default-artifact-root=/mlflow/artifacts` puts them inside the
   container's own volume, while EO-1 asks for the object store that already runs
   (`objectstore`, and `objectstore-init` already creates the `sudarshan` bucket).
3. **The database already exists and is unused.** `deploy/postgres/init/01-extensions.sql`
   runs `CREATE DATABASE mlflow;` on first boot. Nothing has ever connected to it.

Evidence (test, metric, doc link):
- `specs/07-eval-ops.md` EO-1 — the requirement, naming both halves.
- `docker-compose.yml:143-161` — the SQLite/volume configuration and the comment above
  deferring the fix to P2-1.
- `deploy/postgres/init/01-extensions.sql` — `CREATE DATABASE mlflow;`, created F0-3,
  never used.
- `docker-compose.yml:100-139` — `objectstore` (RustFS, PROP-001) and `objectstore-init`,
  which already creates the `sudarshan` and `langfuse` buckets; the S3 endpoint EO-1 wants
  is already running and already bootstrapped.
- `tests/test_compose.py:36` (`mlflow` in `CORE_INFRA_SERVICES`) and `:327`
  (`"mlflow": "mlflow-data"`) — the existing shape this change would alter.
- **UNKNOWN (not verified this session, deliberately):** the exact driver package names
  and versions — `psycopg2-binary` vs `psycopg[binary]`, which `boto3` version, and
  whether MLflow v3.8.1 pins a driver range. Checking that needs Context7 or a network
  read, which this drafting task's scope excludes. The diffs below therefore show the
  *shape* with the version fields marked, and resolving them is the first step of the
  implementing task (RULEBOOK §4.2).

Proposed change (one of, Rudra picks):

**Option 1 — a thin image that adds the two drivers to the pinned upstream image
(recommended).** A new `deploy/mlflow/Dockerfile`, built by compose, keeping the
digest-pinned upstream image as its base and adding only the drivers:

```dockerfile
# deploy/mlflow/Dockerfile  (new file)
# syntax=docker/dockerfile:1
# EO-1 asks for a Postgres backend and object-store artifacts. The upstream image ships
# neither driver (verified in P0-2, recorded in docker-compose.yml). This adds exactly
# those two and nothing else, on top of the same pinned upstream tag compose already uses.
FROM ghcr.io/mlflow/mlflow:v3.8.1@sha256:<UNKNOWN — resolve with `docker buildx imagetools inspect` in the implementing task>

# Pins deliberately left as <UNKNOWN> here: PROP-020 is a draft, and RULEBOOK §4.2 wants
# every third-party version checked against the source, not written from memory.
RUN pip install --no-cache-dir \
      "psycopg2-binary==<UNKNOWN>" \
      "boto3==<UNKNOWN>"
```

and the compose change:

```diff
   mlflow:
-    image: ghcr.io/mlflow/mlflow:v3.8.1
-    # SQLite + a named volume, not Postgres + S3: this image ships neither `psycopg2` nor
-    # `boto3` (verified — see the P0-2 task log), and F0-3 only asks for MLflow in compose.
-    # EO-1's Postgres backend and object-store artifacts arrive with P2-1, which can add
-    # the two drivers in a thin image of its own.
+    # EO-1 (PROP-020): Postgres backend + object-store artifacts. The thin image adds the
+    # two drivers the upstream image does not ship; the base tag is unchanged.
+    build:
+      context: ./deploy/mlflow
+    image: sudarshan/mlflow:dev
+    depends_on:
+      postgres:
+        condition: service_healthy
+      objectstore-init:
+        condition: service_completed_successfully
     command:
       - mlflow
       - server
       - --host=0.0.0.0
       - --port=5000
-      - --backend-store-uri=sqlite:////mlflow/mlflow.db
-      - --default-artifact-root=/mlflow/artifacts
+      - --backend-store-uri=postgresql://<credentials-as-in-docker-compose.yml>@postgres:5432/mlflow
+      - --default-artifact-root=s3://sudarshan/mlflow
+    environment:
+      MLFLOW_S3_ENDPOINT_URL: http://objectstore:9000
+      AWS_ACCESS_KEY_ID: ${OBJECTSTORE_ACCESS_KEY:-sudarshandev}
+      AWS_SECRET_ACCESS_KEY: ${OBJECTSTORE_SECRET_KEY:-sudarshandevsecret}
     ports:
       - "5000:5000"
-    volumes:
-      - mlflow-data:/mlflow
     restart: unless-stopped
```

(and `mlflow-data` is then dropped from the top-level `volumes:` block, because nothing
mounts it any more — see "what could fail silently" below, this is the part with a
consequence.)

**Option 2 — keep the upstream image, install the drivers at container start.** An
`entrypoint` that runs `pip install` before `mlflow server`. Rejected as the
recommendation: it needs network on every boot, it defeats the digest pinning
`.claude/rules/k8s.md` and `docs/THREAT_MODEL.md` ask for, and it makes start-up fail in
a way that looks like an MLflow problem.

**Option 3 — Postgres backend now, object-store artifacts later.** Only `psycopg2` is
needed for the half that EO-6/7/8/9 actually depend on; artifacts could stay on the
volume. Smaller change, but it leaves EO-1 half-met with no task owning the rest, which
is exactly how this item got to P2-1 in the first place.

**Option 4 — do nothing in P2-1; record SQLite as the local-dev choice and amend EO-1.**
Honest, cheapest, and the only option that needs a spec edit rather than a compose edit.
Worth stating because EO-1's own words are "compose locally, **Helm in cluster**" — if
the Postgres/S3 requirement is really about the cluster, SQLite locally may have been
intended all along. Rudra is the only one who can say which reading is right.

Recommendation: **option 1**. It is the shape the compose comment itself proposed
("a thin image of its own"), it reuses infrastructure that is already running and already
bootstrapped, it keeps the digest pin, and it is the only option that leaves EO-1 fully
met locally.

Files / docs affected:
- `deploy/mlflow/Dockerfile` — **new** (and a new `deploy/mlflow/` directory).
- `docker-compose.yml` — the `mlflow` service block, and the `mlflow-data` entry in the
  top-level `volumes:` block. **Frozen** (RULEBOOK §3b).
- `tests/test_compose.py` — **two existing assertions change**:
  `test_f0_3_stateful_services_keep_their_data_in_named_volumes` (`:321-337`) asserts
  `mlflow` mounts `mlflow-data`; that stops being true and the mapping must be removed
  from `expected_volume`. A new assertion should replace it, pinning the Postgres backend
  and the `s3://` artifact root, so EO-1 cannot silently regress to SQLite.
- `.github/workflows/images.yml` — **UNKNOWN whether a built image must join the Trivy
  matrix.** The nine service images are scanned there; a tenth locally-built image is a
  new case that workflow does not currently cover. Frozen; worth Rudra's explicit call.
- No spec, ADR, topic, schema or model change under option 1 — EO-1's text already
  describes the target state; this makes compose match the spec, not the other way round
  (the PROP-005/006/007 precedent, inverted).

Impact on other parts:
Nothing at runtime in Phase 1. No Sudarshan service reads MLflow today —
`libs/sudarshan_common/tracing.py` ships the `off` backend only and refuses `langfuse`/
`langsmith`, naming P2-1. The change is felt entirely by Phase 2 tasks: P2-2 (golden set),
P2-3 (baseline), P2-11 (CI eval gate + prompt registry) and P2-12 (replay) all read and
write this store, and EO-9's `make prompt-rollback` depends on the alias living somewhere
durable.

What could fail silently:
- **The failure mode this whole proposal exists to prevent:** a P2-1 session starts the
  MLflow container, sees it healthy, and reports EO-1 done — while runs persist to a
  SQLite file nobody treats as a database of record. Nothing currently asserts the backend
  URI, so there is no test to go red.
- **Dropping `mlflow-data` has a real consequence, not a cosmetic one:** any eval run or
  registered prompt already written to the existing volume stays there and becomes
  invisible to the new Postgres-backed server. At the time of writing that is believed to
  be nothing (no code has ever connected to MLflow), but the implementing task must
  **check, not assume** — and `test_f0_3_stateful_services_keep_their_data_in_named_volumes`
  exists precisely to catch "a restart must not wipe … MLflow". It will fail on this
  change, and that failure is correct: it should be updated deliberately, with the
  reasoning recorded, never deleted to make the suite green.
- A wrong or missing `MLFLOW_S3_ENDPOINT_URL` sends artifact writes to real AWS instead of
  the local store: with no credentials that fails loudly, but with any ambient AWS
  credentials on the host it would **succeed** against a real bucket. Worth an explicit
  test that the endpoint is set.
- `${POSTGRES_PASSWORD:-sudarshan}` inside the backend URI puts a credential-shaped string
  in `docker-compose.yml`. PROP-017's masking work and the `generic-api-key` gate both
  care about this shape; the existing `langfuse` service already interpolates the same
  variables the same way (`docker-compose.yml:234`), so this follows precedent rather than
  setting one — but the implementing task should confirm the gate stays green rather than
  assume it.
- If the drivers are pinned to versions MLflow v3.8.1 does not support, the server fails
  at connect time with a driver error that reads like a database outage.

How it would be tested:
`tests/test_compose.py` (GO zone): the `mlflow` service builds from `deploy/mlflow`, its
`--backend-store-uri` names `postgresql://…@postgres:5432/mlflow` and **not** `sqlite:`,
its `--default-artifact-root` is the `s3://` bucket `objectstore-init` creates, it waits
on `postgres: service_healthy` and `objectstore-init: service_completed_successfully`, and
`MLFLOW_S3_ENDPOINT_URL` points at the local store. The Dockerfile pins its base by digest
(the same assertion the nine service images already carry). Proof of the real thing is
`docker compose up -d mlflow` reaching healthy, one `mlflow.log_metric` round-trip read
back through the API, and the artifact visible in the bucket — all of which need
`docker compose` (ASK, RULEBOOK §3b) in the implementing task.

Rudra's answer: **approved 2026-12-24**, option as recommended: MLflow on Postgres with object-storage artifacts. Rudra's words: "okk go hed" (2026-12-24 06:48 UTC, project chat), in reply to a message that named this
option and asked for approval. Design only: the diff of each frozen file is still shown first.

---

## PROP-021 · CR-9 names `reasoner_output.json`; the file does not exist, and the schema it must transcribe is ambiguous in two places
Status: approved — 2026-12-24, in the P2-2 session; not applied yet
Raised: 2026-12-23 by session 76b22def-3ca3-4a1e-9639-869008a58367 during P2-PROPS

Problem:
`specs/04-context-reasoner.md` CR-9 requires: "Output via the API's **structured outputs**
against `libs/sudarshan_common/schemas/reasoner_output.json` (schema in
`docs/ARCHITECTURE.md`)." That file does not exist —
`libs/sudarshan_common/schemas/` holds `canonical_event.json` and `raw_report.json` and
nothing else. P2-7 cannot call a model with structured outputs against a file that isn't
there, and P2-9 (GS-4) cannot validate against it either; both are blocked on the same
missing artifact.

`docs/ARCHITECTURE.md` §"Impact Reasoner output schema" does give the shape, and says the
gate "rejects anything that does not match this exactly (`additionalProperties: false`
everywhere)":

```json
{
  "relevant": true,
  "reachable": true,
  "severity": "high",
  "confidence": 0.82,
  "evidence": ["src/app/loader.py:12 calls yaml.load on user input"],
  "action": "suggest",
  "patch": { "files": [ { "path": "requirements.txt", "diff": "-pyyaml==5.3\n+pyyaml==6.0.1" } ] }
}
```

So the task looks like pure transcription. **It is not, in two places** — and these are
the reason this is a proposal rather than a one-line task:

**(a) `confidence` and `evidence`: one pair, or one pair per answer?** The example above
has a single top-level `confidence` and a single top-level `evidence` array. CR-9's own
sentence says "**Each answer** has `confidence` (0–1) and `evidence` that must cite
`file:line` present in the ContextPack". Spec 04's goal says the four questions are
answered "with file:line evidence and a confidence". Four answers each carrying their own
pair is a materially different schema from one pair for the whole response — and
`additionalProperties: false` means the difference is not additive: whichever is written
down, the other shape is **rejected by the gate**. CR-8's "stop early on any 'no'" also
reads more naturally against per-answer confidence (you need to know the confidence of the
"no" that stopped you), which is evidence for the CR-9 reading, not the example's.

**(b) `reachable` is a boolean in the example; FI-4 has three values.**
`docs/ARCHITECTURE.md` shows `"reachable": true`. Filters' FI-4 produces `proven` /
`not_reachable` / `unknown`, and spec 04's **own edge case** says "Empty call-site list →
`reachable=false` **or `unknown`**" — which a `boolean` cannot express. CR-7 further
depends on the distinction: "'Not relevant' with confidence ≥ 0.8 → stop, record, deliver
nothing (**or a low-priority note if reachability was `unknown`**)". A boolean `reachable`
makes that branch unreachable (no pun intended), and PROP-016's decision — that
reachability stays `unknown` for essentially every real advisory — makes `unknown` the
**common** case, not an edge one. Writing `"reachable": {"type": "boolean"}` verbatim
would freeze a schema that cannot represent the state the system is almost always in.

Everything else transcribes cleanly. Fields I can transcribe verbatim with no ambiguity:
`relevant` (boolean), `action` (const `"suggest"`, per GS-4 "`action` must be
`"suggest"`"), `patch.files[].path` (string), `patch.files[].diff` (string),
`evidence[]` items (string, free-text containing a `file:line` citation — GS-5 checks the
citation exists, it does not constrain the surrounding prose).

Fields I **cannot** transcribe verbatim, beyond (a) and (b):
- **`severity`'s allowed values.** The example shows `"high"`. `libs/sudarshan_common/
  models.py` has `Severity = low|medium|high|critical` (F0-8), and reusing it is the
  obvious reading — but `docs/ARCHITECTURE.md` does not say so, and spec 04 never
  enumerates them. UNKNOWN whether the Reasoner's severity is the same enum as the
  event's, or a separate judgement that could in principle carry other values.
- **Which fields are required vs. optional.** The example shows all seven present.
  Nothing says whether `patch` is omitted when `action` is a non-patch outcome, or
  present-and-empty — and GS-4 caps a patch at "200 lines, 5 files" without saying whether
  zero files is valid. With `additionalProperties: false` and a `required` list, this
  decides whether a triage-only answer (CR-7, questions 1–2, no patch) is schema-valid at
  all. **It almost certainly must be**, since CR-7 stops before any patch exists — but
  "almost certainly" is not a frozen interface.
- **`confidence`'s bounds in the schema.** CR-9 says "(0–1)"; whether that is
  `minimum: 0, maximum: 1` (inclusive) is not stated. Spec 04's edge case "Model returns
  `confidence` 1.0 with no evidence → **schema allows**, policy rejects" settles the upper
  bound as inclusive — a useful, decisive detail, and the only one of these I can resolve
  from the specs alone.

Proposed change (one of, Rudra picks):

**Option 1 — transcribe the example literally, ambiguities and all (not recommended).**
Write exactly the seven fields as shown, `reachable` as a boolean, one top-level
`confidence`/`evidence`. Fastest, and it is defensible as "the frozen doc's own words" —
but it contradicts CR-9's "each answer", makes CR-7's `unknown` branch and spec 04's own
edge case unrepresentable, and `additionalProperties: false` means every one of those is a
hard rejection rather than something a later task can add.

**Option 2 — transcribe, resolving each ambiguity toward the requirement text that depends
on it (recommended).** Specifically: `reachable` becomes
`{"enum": ["proven", "not_reachable", "unknown"]}` (or `[true, false, "unknown"]` — Rudra
picks the spelling), matching FI-4, spec 04's edge case and CR-7's branch; `confidence` and
`evidence` move to per-answer objects as CR-9's sentence requires, with the top-level
example read as shorthand; `severity` reuses the F0-8 `Severity` enum; `patch` becomes
optional so a CR-7 triage-only answer validates; `confidence` is `minimum: 0, maximum: 1`.
Each resolution is traceable to a requirement ID rather than to taste.

**Option 3 — transcribe the unambiguous five fields now, and raise (a) and (b) as their own
proposals before P2-7.** Smallest defensible step; costs an extra round trip and leaves
P2-7 still blocked, since `reachable` and `confidence` are not optional parts of the
output.

**Option 4 — amend `docs/ARCHITECTURE.md` so the example and CR-9 agree, then transcribe
mechanically.** This is arguably the *correct* order: the two frozen documents disagree, so
fix the disagreement at its source and let the schema follow. Costs a `docs/DECISIONS.md`-
adjacent edit to ARCHITECTURE.md (frozen) and is the slowest path, but it leaves no
"the schema says X, the architecture doc says Y" trap for a later reader.

Recommendation: **option 2**, with **option 4's ARCHITECTURE.md correction folded into the
same approval** so the example stops contradicting CR-9 the moment the schema is written.
Option 2 alone leaves the two docs disagreeing; option 4 alone is a doc edit with no
artifact at the end of it. Together they produce one schema and one consistent pair of
frozen documents. If Rudra prefers the minimum, option 3 is the honest fallback — but P2-7
stays blocked either way, so deferring does not buy progress.

Files / docs affected:
- `libs/sudarshan_common/schemas/reasoner_output.json` — **new**. Frozen by nature: once
  the gate validates against it, every producer and the Shield depend on it.
- `libs/sudarshan_common/src/sudarshan_common/models.py` — the Pydantic model the schema is
  exported *from*, following the existing convention (`canonical_event.json` and
  `raw_report.json` are both generated by `python -m sudarshan_common.models`, and
  `tests/test_models.py` asserts the exported JSON matches the model). GO zone, but it is
  where the frozen shape actually lives.
- `docs/ARCHITECTURE.md` §"Impact Reasoner output schema" — under option 2+4, the example
  gains the per-answer shape and the three-valued `reachable`. **Frozen** (RULEBOOK §3b).
- `specs/04-context-reasoner.md` CR-9 — **only if** Rudra resolves (a) toward the example
  instead of the requirement, in which case CR-9's "each answer" sentence is what changes.
  Frozen.
- Not affected: no topic, no table, no other model. `work.patch_candidate`'s payload
  (`{item_id, output, prompt_version, model, trace_id}`) is unchanged — `output` is the
  thing being defined, and its envelope is not.

Impact on other parts:
The Shield is the immediate consumer: GS-4 validates against this exact schema and GS-5
checks `evidence` citations against the ContextPack, so the per-answer-vs-top-level choice
in (a) directly changes what GS-5 iterates over. P2-9 and P2-7 both block on it. Downstream,
Fix Forge (spec 05) consumes gate-approved output and Delivery renders it, so the shape
reaches the review page too — but neither reads it until Phase 3.

What could fail silently:
- **The schema is the gate.** ADR-007 measured schema-only at 125,143 bad answers through
  versus 0 for schema+policy — the schema half only works if it is *exact*. A
  `reasoner_output.json` that is subtly wider than intended (a missing
  `additionalProperties: false` on a nested object, `patch.files` without
  `"items"`, no `required` list) validates malformed output as fine, and the 1M-case fuzz
  in `tests/design/_guard.py` would be measuring the wrong shape while reporting 0 through.
- **A boolean `reachable` (option 1) silently discards PROP-016's whole finding.** With
  reachability `unknown` for ~every real advisory, coercing that to `false` reads as
  "checked, not reachable" — the exact "absence is not evidence" error PROP-016 was decided
  to prevent, re-introduced one layer down and invisible, because `false` is schema-valid.
- **Per-answer vs. top-level `evidence` changes what GS-5 can check.** If the schema keeps
  one top-level array but the model is prompted for four answers, evidence for a *later*
  question can satisfy the citation check for an *earlier* one. The gate stays green and
  the "evidence-backed" guarantee quietly weakens.
- If `patch` is required but CR-7 triage stops before producing one, every triage answer
  fails schema validation and lands in `review.queue` (CR-16) — noisy rather than silent,
  but it would look like a model problem rather than a schema one.
- Exported-schema drift: if the JSON is hand-written instead of generated from the model,
  `tests/test_models.py`'s parity check does not cover it and the two can diverge. The
  existing convention exists for this reason and should be followed.

How it would be tested:
`tests/test_models.py` (GO): the exported `reasoner_output.json` matches the model, the
`required` list is what the proposal settles, and `additionalProperties: false` holds at
**every** level (spec 06's own edge case: "Valid JSON with a nested extra field → reject" —
a nested-extra-field case is the test that would have caught a shallow transcription).
Round-trip tests for each resolved ambiguity: a three-valued `reachable` including
`unknown`; a triage-only answer with no patch validating; `confidence` 0.0 and 1.0 inside
bounds and 1.01 outside; the ARCHITECTURE.md example itself parsing (a regression test
against the frozen doc). The gate-side tests belong to P2-9 under GS-4/GS-5.

Rudra's answer: **approved 2026-12-24**, option 2 with the `docs/ARCHITECTURE.md` correction of option 4: `confidence` and `evidence` per answer, `reachable` as `proven` / `not_reachable` / `unknown`. Rudra's words: "okk go hed" (2026-12-24 06:48 UTC, project chat), in reply to a message that named this
option and asked for approval. Design only: the diff of each frozen file is still shown first.

---

## PROP-022 · CR-3 fixes `decision_memory.embedding` at `vector(1024)`; CR-6 makes the dimension configuration
Status: approved — 2026-12-24, in the P2-2 session; not applied yet
Raised: 2026-12-23 by session 76b22def-3ca3-4a1e-9639-869008a58367 during P2-PROPS

Problem:
Two requirements in the same spec, four lines apart, disagree about whether the embedding
dimension is a constant or a setting:

- CR-3: "**Decision memory** (`decision_memory(repo_id, event_type, package, **embedding
  vector(1024)**, outcome, reason, created_at)`)" — a literal pgvector dimension in a
  declared table.
- CR-6: "Embeddings: chunk code by function (tree-sitter), embed on twin snapshot; **model
  and dimension in config**; re-embed only changed files."

A pgvector column's dimension is part of its type: `vector(1024)` and `vector(768)` are
different types, and a row of the wrong width is rejected at insert, not coerced. So
"configurable dimension" and "a table declared `vector(1024)`" cannot both hold unless the
config is pinned to 1024 — in which case it is not configuration, and CR-6's wording is
misleading to whoever reads it next.

This blocks P2-5 (which creates the table) and shapes P2-4 (which produces the vectors).
It is the same class of defect as PROP-010 (SM-2 storing a field the frozen model has no
room for) and PROP-013 (a declared table that cannot hold what the payload carries): a
spec requiring two things that cannot both be satisfied.

It also cannot be settled in isolation: **which model** is chosen decides which dimensions
are even available (1024 is a common output width — but UNKNOWN which model CR-6 intends,
and no spec names one). That question is this session's open UNKNOWN-1 (local or hosted),
and PROP-022 depends on its answer.

Evidence (test, metric, doc link):
- `specs/04-context-reasoner.md` CR-3 (`vector(1024)`) and CR-6 ("model and dimension in
  config") — the two requirements, verbatim.
- `deploy/postgres/init/01-extensions.sql` — `CREATE EXTENSION IF NOT EXISTS vector;` with
  the comment "the Context Engine stores embeddings here from P2-4 on". The extension is
  ready; no `decision_memory` table exists yet (`\dt` lists 13 tables, none of them it).
- No embedding model is named anywhere: `grep` for an embedding model or provider across
  `specs/`, `docs/` and `libs/` returns nothing. **UNKNOWN**, and it is UNKNOWN-1 in
  `logs/work/2026-12-23_P2-PROPS.md` §8.
- CR-3's consumer is Delivery feedback (FR-7.5 / EO-10), which does not exist until
  Phase 4 — so the table will be **empty throughout Phase 2** regardless of its width.

Proposed change (one of, Rudra picks):

**Option 1 — keep `vector(1024)` as the frozen truth; make CR-6's "dimension in config" a
*validated* setting rather than a free one (recommended).** The config key exists and is
read, but startup fails loudly if it does not match the column's declared width. The
dimension stays a constant in the schema (where pgvector needs it) and the config key
becomes a guard against a model swap nobody noticed, rather than a dial. Needs a one-clause
CR-6 reword ("dimension in config, validated against the `decision_memory` column") and no
schema change.

**Option 2 — make the dimension genuinely configurable and drop the literal from CR-3.**
The table is created by migration from the configured value; changing it means a migration
and a re-embed of everything. Honest to CR-6's wording, but it makes the *declared schema*
depend on runtime config, which nothing else in this repo does — and PROP-009/PROP-013 both
went the other way (pin the declared shape, keep the payload beside it).

**Option 3 — store the dimension per row and use pgvector's unsized `vector` type.** Lets
two models coexist (useful if v3's self-hosted triage model, CR-18, ever embeds
differently). Costs the index: pgvector's HNSW/IVFFlat indexes need a fixed dimension, so
similarity search over a mixed-width column degrades to a sequential scan — which is ADR-002's
index-vs-scan decision, re-lost on purpose. Not recommended.

**Option 4 — defer until UNKNOWN-1 is answered.** Strictly correct ordering: the model
decides the width. But P2-5 is blocked meanwhile, and the table is empty until Phase 4
anyway, so deferring costs little except the round trip.

Recommendation: **option 1**, *conditional on UNKNOWN-1*. It preserves the frozen number
CR-3 already states, it keeps pgvector indexable (ADR-002), it needs no schema change, and
it turns CR-6's sentence into something enforceable instead of something aspirational. If
the model Rudra picks for UNKNOWN-1 does not emit 1024 dimensions, then CR-3's literal is
the thing that has to change and this becomes option 2 — so **answer UNKNOWN-1 first**;
this recommendation is contingent on it, not independent of it.

Files / docs affected:
- `specs/04-context-reasoner.md` CR-6 (option 1: one clause) or CR-3 (option 2: the
  literal). **Frozen** (RULEBOOK §3b). Exactly one of the two changes; the point of the
  proposal is deciding which.
- `libs/sudarshan_common/sql/0NN_decision_memory.sql` — **new** migration creating the
  table, in the existing numbered-migration convention. Written by P2-5, not by this task.
- `services/context/src/sudarshan_context/` — the config key and (option 1) the startup
  validation. GO zone.
- `docs/ARCHITECTURE.md` §Core data model — **UNKNOWN whether `decision_memory` belongs
  there.** The table is listed in `docs/ARCHITECTURE.md:63` as `context` + `reasoner`'s
  store, but its columns are declared only in spec 04 CR-3. Worth Rudra confirming whether
  the column list is duplicated there, as `canonical_event`'s is.
- No topic, no payload, no ADR change under any option.

Impact on other parts:
Contained to the Context Engine. `decision_memory` is read by CR-1's third retrieval arm
and CR-3's "top 3 similar past decisions", and written by Delivery feedback (FR-7.5) in
Phase 4. No topic payload carries an embedding, so no other part sees the dimension at all.
CR-18's v3 self-hosted triage model is the one future item that could reopen this, which is
an argument for option 1's validation existing at all.

What could fail silently:
- **The headline risk is an empty table that looks like a working one.** `decision_memory`
  has no writer until Phase 4 (EO-10's nightly job), so throughout Phase 2 "top 3 similar
  past decisions" legitimately returns nothing — indistinguishable from a broken query, a
  wrong-width column that rejects every insert, or an index that is never used. Whatever is
  decided here, P2-5 needs a test that distinguishes "no rows" from "cannot store rows",
  because the system's own behaviour cannot.
- **A dimension mismatch between the embedder and the column is loud at insert and silent
  at retrieval.** Insert raises; but a *retrieval* that embeds a query at the wrong width
  and finds nothing looks exactly like "no similar decisions", and CR-1's RRF merge will
  happily return the other two arms' results with no indication an arm returned nothing.
  This is the specific failure option 1's startup validation is meant to make impossible.
- **Silent index loss (option 3, and option 2 after a width change).** A `vector` column
  with no usable index still answers every query — just by sequential scan. Correct results,
  quietly, until the table is large. ADR-002 measured index-vs-scan at >100x and decided on
  the index; losing it by schema choice would not show up as a failure, only as latency.
- A config key that is read but never compared (option 1 implemented without the
  validation) is worse than no key: it documents a flexibility that does not exist.

How it would be tested:
`tests/test_db_schema.py` (GO): the migration applies once, is recorded, and the column's
declared dimension matches the configured value — the assertion that makes option 1's
guarantee real rather than documentary. `tests/services/context/`: a round-trip insert and
top-3 retrieval against real Postgres + pgvector (integration, testcontainers per
`.claude/rules/python.md`); a wrong-width vector is **rejected**, not silently truncated;
and an empty table returns an empty result that the caller can tell apart from a failure.
Under option 1, a startup test that a mismatched config fails fast with a message naming
both numbers.

Rudra's answer: **approved 2026-12-24**, option 1: keep `vector(1024)`, on condition that the local embedding model that is picked emits 1024 dimensions. Rudra's words: "okk go hed" (2026-12-24 06:48 UTC, project chat), in reply to a message that named this
option and asked for approval. Design only: the diff of each frozen file is still shown first.

---

## PROP-023 · Two frozen documents name two different red-team folders, and neither exists
Status: approved — 2026-12-24, in the P2-2 session; not applied yet
Raised: 2026-12-23 by session 76b22def-3ca3-4a1e-9639-869008a58367 during P2-PROPS

Problem:
`specs/06-guardrail-shield.md` GS-11 says the red-team suite lives in
**`services/shield/tests/redteam/`**:

> GS-11 Red-team suite in `services/shield/tests/redteam/` runs in CI; each new rule adds
> ≥ 3 cases; the `redteam` subagent proposes new attacks monthly.

`docs/ROADMAP.md` P2-10 says **`redteam/`**:

> P2-10 Red-team suite v1 (GS-11) — also: move the GS-1 attack cases from
> `tests/services/shield/test_input_flags.py` into `redteam/` (P1-6 left them in place by
> agreement)

Spec 04's test plan cites the spec-06 spelling ("Red-team: cases in
`services/shield/tests/redteam/`"), so the vote is 2–1 on text — but **neither directory
exists**, and the third path in play is where the cases actually are today:
`tests/services/shield/test_input_flags.py`, which is real and passing.

This is small, but it is two frozen documents disagreeing about a path that CI is required
to run (GS-11 "runs in CI") and that a metric is defined against
(`sudarshan_shield_redteam_bypasses`, "must be 0"). Picking by coin flip in P2-10 would
leave one of the two docs permanently wrong.

There is also a real structural question underneath the naming one. This repo puts **all**
tests in a top-level `tests/` tree mirroring the source layout
(`tests/services/shield/`, `tests/services/filters/`, `tests/design/`), configured in
`pyproject.toml` and collected by one `pytest` run. `services/shield/tests/redteam/` would
be the **only** test directory inside a service package — which changes packaging (it ships
inside the service distribution unless excluded), collection (pytest must be told about it)
and the Docker build context. So spec 06's path is not merely a different name; it is a
different convention from the one every other test in the repo follows.

Evidence (test, metric, doc link):
- `specs/06-guardrail-shield.md` GS-11 and `specs/04-context-reasoner.md` §Test plan —
  both say `services/shield/tests/redteam/`.
- `docs/ROADMAP.md` P2-10 — says `redteam/`.
- `ls services/shield/tests` → *No such file or directory*; `ls redteam` → *No such file or
  directory*. Neither path exists.
- `ls tests/services/shield/` → `__init__.py`, `test_input_flags.py` — the GS-1 cases P1-6
  wrote, which P2-10 is supposed to move.
- `pyproject.toml` `[tool.pytest.ini_options]` and `tests/design/conftest.py` — the
  existing single-tree convention, including how `tests/design/` applies its `slow` marker
  by path (precedent for a sub-tree with its own collection behaviour).

Proposed change (one of, Rudra picks):

**Option 1 — `tests/redteam/`, and correct GS-11's path (recommended).** Follows the repo's
one-tests-tree convention, is collected by the existing `pytest` run with no packaging or
build-context consequences, sits alongside `tests/design/` as a peer sub-suite (which
already has its own marker convention, so the precedent for "a special sub-tree under
`tests/`" exists), and is closest to ROADMAP P2-10's spelling. Costs a one-path edit to
spec 06 GS-11 and spec 04's test plan.

**Option 2 — `services/shield/tests/redteam/` exactly as GS-11 says.** No spec edit; the
specs win by default, which is RULEBOOK §4.1's instinct. But it introduces the only
in-package test directory in the repo, needs pytest collection and packaging exclusions
that nothing else needs, and leaves ROADMAP P2-10 wrong instead.

**Option 3 — top-level `redteam/` exactly as P2-10 says.** Matches the ROADMAP and keeps
the suite visibly separate from ordinary tests (arguably right for something the
`redteam` subagent proposes monthly and that gates CI on its own metric). But it is outside
`tests/`, so it needs its own collection configuration, and it leaves **two** spec files
wrong rather than one.

**Option 4 — leave the GS-1 cases where they are and only add new output-side cases.**
Avoids the move entirely. Rejected as a recommendation: GS-11 requires a suite that "runs
in CI" as an identifiable thing with a bypass metric, and P1-6 left the cases in place "by
agreement" explicitly pending this task — deferring again just moves the same decision to
P2-10.

Recommendation: **option 1 (`tests/redteam/`)**, with the GS-11 and spec-04 paths corrected
in the same approval. It is the only option that leaves every frozen document consistent
*and* keeps the repo's single-tests-tree convention intact. The decision is cheap now and
expensive later: once CI, the subagent and the bypass metric all reference a path, moving it
touches all three.

Files / docs affected:
- `tests/redteam/` — **new** directory (option 1), with the GS-1 cases moved out of
  `tests/services/shield/test_input_flags.py`. **Moving a file is ASK-FIRST**
  (RULEBOOK §3b) and belongs to P2-10, not here.
- `specs/06-guardrail-shield.md` GS-11 — the path. **Frozen.**
- `specs/04-context-reasoner.md` §Test plan — the same path, second mention. **Frozen.**
- `docs/ROADMAP.md` P2-10 — the path, if option 1's spelling differs from `redteam/`.
  **Frozen.**
- `pyproject.toml` and/or a `tests/redteam/conftest.py` — **UNKNOWN whether the red-team
  suite needs its own marker.** GS-11 says it runs in CI; whether it runs inside every
  `make check` or only in a dedicated job is not stated, and `tests/design/`'s `slow`
  marker is the precedent for either answer. Frozen (`pyproject.toml`).
- `.github/workflows/` — GS-11's "runs in CI" needs a job or a step. **Frozen.**
- No code, topic, schema or ADR change.

Impact on other parts:
None at runtime — this is test layout. It touches P2-9 (each new gate rule adds ≥ 3 cases,
so the rules and the suite land together), P2-10 (which builds the suite), the
`sudarshan_shield_redteam_bypasses` metric, and the `redteam` subagent's monthly proposals.
GS-1's existing input-side cases keep their assertions; only their location changes.

What could fail silently:
- **A red-team suite that is not collected.** This is the whole reason the path matters:
  a directory pytest never discovers reports *no failures*, and `sudarshan_shield_redteam_bypasses`
  reads 0 — which is exactly the value the spec requires. "0 bypasses" and "0 cases run"
  are indistinguishable from the metric alone. Whatever path is chosen needs a test
  asserting the suite is **non-empty and collected**, which is the one assertion that
  cannot be satisfied by an absent suite. `tests/design/conftest.py`'s own docstring records
  the near-miss precedent: a marker applied too broadly left `make check` running nothing
  and exiting 5.
- **The move loses coverage quietly.** If P2-10 copies rather than moves, the GS-1 cases run
  twice and nobody notices; if it moves but drops a case, the suite still passes with fewer
  cases. The case count should be asserted, not eyeballed.
- **Option 2's packaging side effect:** a `tests/` directory inside `services/shield/` ships
  in the service distribution unless excluded, putting attack fixtures in a runtime image.
  Harmless but untidy, and invisible until someone inspects the image.
- GS-11 requires "each new rule adds ≥ 3 cases". Nothing enforces a ratio automatically; a
  rule added with zero cases passes CI. Worth a test that every rule id in
  `services/shield/rules.yaml` (GS-10, "rules are data … each with a test") appears in the
  suite — the cross-layer-consistency pattern PROP-004 already established for the hooks.

How it would be tested:
A collection test asserting the red-team suite is discovered and non-empty, and that every
rule id in `rules.yaml` has ≥ 3 cases (GS-10 + GS-11 together). The existing GS-1 assertions
move unchanged, so `make check` passing with the same count before and after is the proof the
move lost nothing. The suite's own content — spec 06's edge cases (nested extra field, `../`
traversal, Cyrillic homoglyph `.gіthub`, test-file-only evidence, single low-trust source) —
is P2-9/P2-10's work, not this proposal's.

Rudra's answer: **approved 2026-12-24**, option 1: `tests/redteam/`. Rudra's words: "okk go hed" (2026-12-24 06:48 UTC, project chat), in reply to a message that named this
option and asked for approval. Design only: the diff of each frozen file is still shown first.

## PROP-024 · The twin cannot read TypeScript: spec 02 names only JavaScript, and no TypeScript grammar is installed
Status: approved — 2026-12-24, in the FIX-dt5-new-calls session; applied the same day
Raised: 2026-12-24 by session a147ba56-098c-4daf-9fb4-875bf5d5d046 during FIX-dt5-new-calls

Problem:
`_SUFFIX_EXTRACTORS` in `services/twin/src/sudarshan_twin/call_sites.py` has no `.ts`, `.tsx`,
`.mts` or `.cts`, so TypeScript files are never opened. A pure TypeScript repo gets no call
sites, so FI-4 answers `unknown`: safe, but it can never be `proven`. A repo that mixes both
languages is worse: a harmless call in a `.js` file plus a vulnerable call in a `.ts` file
gives `not_reachable`, which tells Rudra the repo was checked and is clear.

Two frozen items stand in the way:
- Spec 02 §Scope, v1: "Python + JS call sites via tree-sitter". TypeScript is not named in v1
  or v2.
- A new dependency. Only `tree-sitter-python` and `tree-sitter-javascript` are installed.

Evidence (test, metric, doc link):
- n8n (TypeScript, `new NodeVM`) gave no call sites during golden set batch 2 (P2-2).
- Reading `.ts` with the JavaScript grammar already installed is not a safe shortcut. Run
  2026-12-24 on tree-sitter-javascript 0.25.0: `load<Config>(a)` parses as two comparisons,
  with `has_error` False, and the call is lost without any sign. Type annotations such as
  `const x: string = load(a)` do recover, so this would look as if it worked. Output in
  `logs/work/2026-12-24_FIX-dt5-new-calls.md` §5.

Proposed change:
1. Spec 02 §Scope, v1: "Python + JS/TypeScript call sites via tree-sitter".
2. Add `tree-sitter-typescript` to `services/twin/pyproject.toml`, pinned exactly like the
   other grammars.
3. Reuse the JavaScript extractor with a different parser per suffix: `.ts`, `.mts`, `.cts` on
   the TypeScript grammar, `.tsx` on the TSX one.

UNKNOWN until the package can be looked up (internet, RULEBOOK §3b): the version to pin,
whether it works with `tree-sitter==0.25.0`, and its exact API and node names. Nothing about
the package here has been checked.

Files / docs affected:
- `specs/02-digital-twin.md`, `services/twin/pyproject.toml`, `uv.lock`. **Frozen or ask-first.**
- `services/twin/src/sudarshan_twin/{call_sites,call_sites_javascript}.py` and their tests.
- The twin image has to be rebuilt.

Impact on other parts:
No topic, table or payload changes. More `call_site` rows. FI-4 can answer `proven` for
TypeScript repos, and see PROP-025 for the wrong `not_reachable` answers that more rows can
bring. Scans of large TypeScript repos will take longer, inside the same 120 s budget.

How it would be tested:
`test_dt5_ts_*`: a `.ts` file with type annotations, `load<T>(a)`, `new NodeVM(...)`,
`import type` giving no row, TypeScript's `import x = require("m")`, a `.tsx` file with JSX,
and one test per suffix. Then a rerun on n8n at the commit its golden case pins.

Looked up after approval: `tree-sitter-typescript` 0.23.2 (MIT, latest on PyPI, 2024-11-11). It
loads on `tree-sitter==0.25.0` and exposes `language_typescript()` and `language_tsx()`.

Rudra's answer: **approved 2026-12-24**. Rudra's word: "yes", in reply to "Do you approve looking
up and adding `tree-sitter-typescript`, and changing the v1 line in spec 02 to include
TypeScript?". The code went into the same task, since that task had asked for it. The n8n rerun
is still to do. PROP-025 was not part of this approval.

## PROP-025 · FI-4 can answer `not_reachable` when the flawed code is used through an object or a default import
Status: approved (option 1, without the table change) — 2026-12-24; applied the same day
Raised: 2026-12-24 by session a147ba56-098c-4daf-9fb4-875bf5d5d046 during FIX-dt5-new-calls

Problem:
FI-4 answers `not_reachable` as soon as the twin has found any call of the package and none
of them matches the advisory's symbol. The twin misses two common ways to reach that symbol:
- **A method on an object.** `const v = new NodeVM(); v.run(x)` stores `vm2.NodeVM` only. An
  advisory naming `NodeVM.run` gets `not_reachable`.
- **A default import.** `import WebSocket from "ws"; new WebSocket(u)` stores the symbol `ws`.
  An advisory naming `WebSocket` gets `not_reachable`.

This was already true for plain calls (`const app = express(); app.use(x)`).
FIX-dt5-new-calls makes it reach further: a repo whose only use is a `new` had no call sites
and got `unknown`; it now has one, so in these two cases it gets `not_reachable`.

Evidence (test, metric, doc link):
Run 2026-12-24 (`logs/work/2026-12-24_FIX-dt5-new-calls.md` §5):

| Repo code | Advisory names | Before the fix | After |
| --- | --- | --- | --- |
| harmless call + `new ws.Server` | `ws.Server` | `not_reachable` (wrong) | `proven` |
| `new NodeVM()` | `NodeVM` | `unknown` | `proven` |
| `new NodeVM()`, then `v.run(x)` | `NodeVM.run` | `unknown` | `not_reachable` (wrong) |
| `new WebSocket(u)`, default import | `WebSocket` | `unknown` | `not_reachable` (wrong) |
| `express()`, then `app.use(x)` | `express.use` | `not_reachable` (wrong) | same |

No effect on live advisories is expected today: PROP-016 found no symbol name in any of
11,445 events, and without a symbol FI-4 always answers `unknown`. It matters once symbols
arrive.

Proposed change (pick one):
1. **Recommended:** answer `unknown` when no symbol matches but the package's object may have
   been used in a way the twin cannot follow: a found `new`, or a call of the package itself.
   Needs a way to tell those rows apart, which `call_site` does not have today, so it is
   likely a schema change too.
2. Follow objects inside a file in the twin (`const v = new NodeVM()` makes `v.run` the symbol
   `vm2.NodeVM.run`). More `proven` answers, no schema change, but objects passed between
   files stay missed, and default imports are not solved.
3. Keep FI-4 as it is and accept the risk while advisories name no symbols.

Files / docs affected:
- Option 1: `specs/03-filters.md` FI-4, `docs/ARCHITECTURE.md` (`call_site`), a new numbered SQL
  file, twin and filters code. **Frozen or ask-first.**
- Option 2: `specs/02-digital-twin.md` DT-5, `call_sites_javascript.py`, `call_sites_python.py`.

Impact on other parts:
Ranking (FI-5) puts `not_reachable` last, so each wrong answer hides a repo that needs the fix.
Option 1 gives more `unknown` answers, which means more for Rudra to read but none hidden.

How it would be tested:
The five rows above as tests in `tests/services/filters/test_reachability.py`, with no row
allowed to give `not_reachable`.

Rudra's answer: **approved 2026-12-24**, option 1. Rudra's words: "YES" to option 1, then "DONE" to
the exact FI-4 text, in a message that asked Rudra to run the branch command only if they approved
it. No schema change was needed: the package itself and a class can both be recognised from the
symbol already stored. What stays wrong is in PROP-026.

## PROP-026 · Three uses the twin does not record can still give a wrong `not_reachable`
Status: open
Raised: 2026-12-24 by session a147ba56-098c-4daf-9fb4-875bf5d5d046 during PROP-025

Problem:
After PROP-025, FI-4 can still answer `not_reachable` for a repo that uses the flawed code:
1. A lowercase function that returns an object: `const c = axios.create(); c.get(u)`.
2. A function passed or copied without being called: `xs.map(yaml.load)`, `const l = yaml.load`.
3. A class that is only extended: `class A extends VM {}`.

Cases 2 and 3 only go wrong when the repo also has another, harmless call of the package. With no
call at all, FI-4 answers `unknown`.

Evidence (test, metric, doc link):
Run 2026-12-24 on small files; output in `logs/work/2026-12-24_PROP-025.md` §5. How often real
repos do this is UNKNOWN. As with PROP-025, no live effect is expected while advisories name no
symbols (PROP-016: 0 of 11,445 events).

Proposed change:
- Cases 2 and 3: DT-5 also records a *reference* to an imported name, not only a call.
  **Recommended**, once advisories carry symbols. FI-4 would then match it as usual, but the word
  "call site" in spec 02 and in the draft PR text would no longer be exact.
- Case 1: follow the object inside one file (`c = axios.create()`), or accept it. There is no
  naming convention to recognise it by.

Files / docs affected:
`specs/02-digital-twin.md` DT-5 (**frozen**), `call_sites_javascript.py`, `call_sites_python.py`
and their tests. No table change.

Impact on other parts:
More `call_site` rows, and possibly more `proven` answers that rest on a reference, not a call.

How it would be tested:
The three cases above, for JavaScript, TypeScript and Python, from source text to FI-4's answer.

Rudra's answer:

## PROP-027 · The Context Engine has no place to read a repo's code from
Status: approved, option C (2026-12-26); the text for the four frozen documents approved 2026-12-26 10:02 UTC and applied
Raised: 2026-12-25 by session 767023bf-2ffb-4228-b060-bd81341bb023 during P2-4

Problem:
P2-4 part 1 is handed the files of a repo by its caller. In production there is no such caller: the twin
deletes its clone after each snapshot, and spec 04 (CR-1, "ripgrep over the snapshot") does not say where
the snapshot is. Storing only the lines that matter does not work, because an advisory arrives after the
scan, and nobody knows before it which lines matter.

Evidence (test, metric, doc link):
Measured 2026-12-25 on the 40 golden repos, only the files that the engine can use (code, settings,
manifests), text only:

| | Middle repo | 90% are below | Largest | All 40 |
| --- | --- | --- | --- | --- |
| Characters | 2.1 million | 18.3 million | 71.3 million | 243 million |
| Files | 290 | 3,320 | 5,580 | 38,827 |
| Compressed | 0.4 MB | 3.1 MB | 14.2 MB | 48 MB |

Cleaning out secrets, which DT-11 asks for before anything is stored:
- File by file with the Shield as it is: 174 files in 30 s, about 0.17 s for each file. At that rate the
  repo with 5,580 files needs about 16 minutes. Spec 02 wants the twin up to date within 2 minutes of a push.
- One Gitleaks run over all the text of a repo: 2.1 million characters in 2.1 s, 26.9 million (the 5,580
  files) in 27.6 s. **Corrected 2026-12-26: that run had none of the Shield's protections** (canaries, five
  file names, blank lead, decoding), so it is not a usable number. With all of them, 27.0 million
  characters in 2,520 files took 63 s, the careful redaction of the flagged files included.
- UNKNOWN: the time for the repo with 71 million characters. At the same rate it is about 170 s, which is
  over the 2 minutes of spec 02. Not run.

What exists: `BlobStore` can only write (`put_json`). `repo.last_commit` already says which commit the
twin's rows belong to. No code that removes a repo from the twin was found.

Options:
- A. Pieces of code in Postgres. One place for text and vectors, but a new table, and private code in the
  database and in all its backups. This was the recommendation in the P2-4 plan; the numbers above and the
  missing table in C changed it.
- B. Clone again for each item. Nothing is stored, but the engine then needs a GitHub token, every item
  waits for a clone, and an outage of GitHub stops the reasoning.
- C. **Recommended.** One cleaned, compressed copy of each repo in the object storage that we already run.

Proposed change (option C):
1. While the twin has the clone, it collects the usable files, removes secrets, and writes
   `code/{repo_id}/{commit}.json.gz`. The files that were left out are listed in it with the reason.
2. Secrets: one Gitleaks run for the whole repo finds the files that need care, together with the Shield's own
   checks for keys. Only those files go through the careful redaction. If the scan fails, nothing is stored.
3. Order: write the object, then the twin's rows with `last_commit`, then delete older copies. The copy
   before the newest one is kept, for an item that is being worked on.
4. The engine reads the copy of `repo.last_commit`. If it is missing, the pack holds the facts and says that
   the code was not read. It never guesses.
5. `BlobStore` gets `put_bytes`, `get_bytes` and `delete`.
6. Removing a repo removes its copies. That needs a way to remove a repo, which the twin does not have yet.
7. **Public repos only**, until the copies have a bucket and credentials of their own. Today every service
   shares one bucket, so each of them could read the code of a private repo.

No new table, topic, message or third-party package.

Files / docs affected:
- Frozen: `specs/02-digital-twin.md` (the object, the order, the removal), `specs/04-context-reasoner.md` (CR-1:
  where the snapshot is), `docs/ARCHITECTURE.md` (what object storage holds), `docs/THREAT_MODEL.md` (stored
  code as something to protect).
- `services/twin/pyproject.toml` and `uv.lock`: the twin would use `sudarshan-shield`, a package of this repo.
  The twin's image needs the Gitleaks program, pinned as elsewhere.
- Code: `blobstore.py`, the twin's `snapshot.py`, a scan of many files in the Shield, a reader in the engine.

Impact on other parts:
- Twin: a snapshot takes longer, by about 5 s for the middle repo and a minute for one with 27 million
  characters (corrected 2026-12-26).
- Shield: one new function. GS-3 and `redact` stay as they are.
- Part 3 (vectors): Postgres can then hold a file name and line numbers beside each vector, and no code.
- Fix Forge keeps its own clone (FF-4).

How it would be tested:
- A repo with fake secrets, a key across several lines and an encoded one: none of them is in the object.
- The careful way and the fast way give the same result on the same files.
- A failed scan or a failed write leaves the old copy and the old rows. The same commit twice changes nothing.
- Integration, against the local object storage: write, read, replace, delete.
- The engine without a copy says so, and never answers that a call is absent.
- Time for the largest golden repo, against the 2 minutes of spec 02.

Decisions asked of Rudra:
1. Option C, A or B?
2. With C: may cleaned copies of **public** repos be stored now, and private ones only after point 7?

Rudra's answer: **C: cleaned copy in our storage** (decision card, 2026-12-26 09:47 UTC). The card said: "One
copy per public repo, secrets removed first. Changes the twin's packages and image. You see the edits to 4
frozen docs before they're applied."

Does one scan for many files keep what P2-6 guarantees? (checked 2026-12-26, real Gitleaks 8.30.1)

| Guarantee | Kept by |
| --- | --- |
| Proof that each text was read | A canary before, between and after the files, under all five names |
| Files that look binary | The same blank lead, plus the canaries |
| Rules that need a file name | The same five names |
| Size limit | A group stays under it; longer files are cut into overlapping pieces |
| Cut keys, manifests, encoded values | The same checks on the whole file; the file is left out |
| A failed scan is never "clean" | It raises, and there is nothing to store |
| The repo cannot configure the scanner | Same flags, environment and private folder |

A code review on the same day found nine problems in the first version. Three could store a secret: a short
overlap, a secret in a file name, and a value that stands alone in a second file. All are fixed. The engine also scans again when
it reads, so a stored copy is never the last check.

How a repo is known to be public: the twin asks GitHub for the branch list **without a token**. GitHub answers
only for a public repo. No answer, or any error, means no copy is stored and existing copies are deleted.

### Known limits of the scan for a whole repo
1. A secret that is spread over more than 4,000 characters, and is not a key, can be missed in a file longer
   than about 45,000 bytes.
2. A value that is only a secret because of the name beside it is removed from the other files too, but only
   when it has 10 or more characters. A shorter one can be an everyday word.
3. Time: 27.0 million characters take 58 s here, **with about 10 processor cores busy** (588 s of processor
   time). The largest golden repo (71 million) needs about 155 s at that rate, over the 2 minutes of spec 02.
   A machine with 2 cores would need about 5 minutes for the 27 million. Both are estimates, not run.

How to meet the 2 minutes (not built, for Rudra to decide):
- **Recommended: scan only what changed.** The previous copy is already clean, so a file with the same content
  as before is taken from it. A normal push changes few files. The copy then also needs the hash of each
  original file and the version of the scanner; a new version means a full scan. Hashes only of files that had
  no secret, because the hash of a short file with a secret could help to guess it.
- The first snapshot of a very large repo stays slow. For that, an exception in spec 02: the first copy may take
  longer, and until it exists the engine says that the code was not read.
- Parallel scans do not help: Gitleaks already uses all cores.

### Text for the frozen documents (applied 2026-12-26)
Rudra chose "Approve all four" on the decision card (2026-12-26 10:02 UTC). Applied word for word.

1. `specs/02-digital-twin.md`, after the line on SBOMs, and a new requirement after DT-11. Why: the twin
   writes the copy, so its spec must say what is in it and when it goes away.
```diff
 SBOMs stored in object storage at `sbom/{repo_id}/{commit}.cdx.json`.
+Code of public repos stored in object storage at `code/{repo_id}/{commit}.json.gz` (DT-12, PROP-027).
```
```diff
 - DT-11 Secrets never stored: snippets that Gitleaks flags are replaced by `<redacted>` before any row or object write.
+- DT-12 Code copy: the text files the Context Engine can use, without secrets, written before the rows are replaced. Files left out are listed with the reason. If the secret scan fails, no copy is written. Only for repos that GitHub shows without a token; for any other repo, existing copies are deleted. Kept: the newest copy and the one before.
```
2. `specs/04-context-reasoner.md`, CR-1. Why: "the snapshot" gets a place.
```diff
-(2) keyword match of advisory symbols/functions in the repo (ripgrep over the snapshot)
+(2) keyword match of advisory symbols/functions in the repo's code copy for `repo.last_commit` (DT-12); without a copy the pack says that the code was not read
```
3. `docs/ARCHITECTURE.md`, the object storage row. Why: it lists what is stored there.
```diff
-| Object storage | MinIO locally; S3 / GCS in cloud | Raw payloads, SBOMs, contexts, sandbox logs, eval artifacts | v1 |
+| Object storage | MinIO locally; S3 / GCS in cloud | Raw payloads, SBOMs, code copies of public repos, contexts, sandbox logs, eval artifacts | v1 |
```
4. `docs/THREAT_MODEL.md`, a new row in the STRIDE table after "Information disclosure". Why: stored code is
   something new to protect.
```diff
+| **I**nformation disclosure | A stored code copy holds a secret or private code | Secret scan before the write, nothing stored if it fails; public repos only, until copies have a bucket and credentials of their own; old copies deleted |
```
