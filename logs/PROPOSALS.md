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
