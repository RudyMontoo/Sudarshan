# Sudarshan — Roadmap

Each phase ends with a **gate**. Don't start the next phase until the gate passes. Each task is one Claude Code session: run `/start-task <task id>`. Requirement IDs point into `specs/`. Learning goals per phase: `docs/LEARNING_PATH.md`. Testing stages: `docs/TESTING_STRATEGY.md`.

| Phase | Release | Specs | Testing stage it unlocks |
| --- | --- | --- | --- |
| 0 Foundations | — | 00 | unit, CI |
| 1 Sense and map | v1 | 01, 02, 03 | property + design-scale tests |
| 2 Reason | v1 | 04, 06, 07 | Stage 1 time-machine replay |
| 3 Fix and protect | v1 | 05, 06, 08, 09 | Stage 2 labs, Stage 3 red-team |
| 4 Operate | v1 GA | 07 + infra docs | Stage 4 shadow mode, then pilots |
| 5 Harden + v2 events | v2 | 01, 02, 04, 05, 07, 08 (v2 rows) | Stage 2 labs with chaos (vendor outage, ownership change) |
| 6 v3 events | v3 | 01, 08 (v3 rows) | Replay of past regulation/sanctions events |

## Phase 0 — Foundations (Docker, CI, Claude Code) · spec 00
- [x] P0-1 Monorepo with uv workspace, `libs/sudarshan_common`, 9 service skeletons (F0-1, F0-2)
- [x] P0-2 docker-compose local stack (F0-3)
- [x] P0-3 Makefile + ruff + mypy + pytest (F0-4)
- [x] P0-4 Event-log wrapper with idempotent consumer (F0-5)
- [x] P0-5 Shared Pydantic models + JSON schemas (F0-8) and `tracing.py` with the `off` backend (F0-9)
- [x] P0-6 GitHub Actions: checks + Gitleaks + Trivy + security review (F0-6)
- [x] P0-7 Verify every `.claude/` hook and agent, with output in the task log (F0-7)
- [x] P0-8 Port `sim/` into `tests/design/` as slow pytest benchmarks
**Gate:** CI green; every service healthy in compose; protected-path hook proven.

## Phase 1 — Sense and map (streaming, SBOMs) · specs 01, 02, 03
- [x] P1-1 Collector base + cursor + dead-letter (SM-3, SM-4)
- [x] P1-2 OSV collector + backfill CLI (SM-1, SM-13)
- [x] P1-3 GHSA collector (SM-1)
- [x] P1-4 CISA KEV collector + EPSS enrichment (SM-1, SM-2)
- [x] P1-5 Dedup worker with conflict guard, trust, lanes, updates (SM-5 … SM-8)
- [x] P1-6 Shield input flagging hook (SM-9, GS-1) — library only
- [x] P1-7 Repo registration + webhook + Syft snapshot (DT-1 … DT-4, DT-8)
- [x] P1-8 tree-sitter call sites for Python, then JS (DT-5)
- [x] P1-9 CODEOWNERS + test-command detection (DT-7, DT-9)
- [x] P1-9b Withdrawn advisories: PROP-011 (approved with Rudra's 4 amendments, 2026-12-17) adds `withdrawn` to `RawReport`, `SourceRef` and `CanonicalEvent`, plus `superseded_by` to `CanonicalEvent` (PROP-009 amendment 2, in the same change). Collectors (`osv.py`, `ghsa.py`) fill `RawReport.withdrawn` from OSV's `withdrawn` / GHSA's `withdrawn_at`. The dedup worker (`canonical.py`) tracks withdrawn per source on `SourceRef` and sets the cluster's `CanonicalEvent.withdrawn` only once **every** source row agrees (amendment 1, unanimous not sticky) — a later non-withdrawn report from a previously-withdrawn source clears that row and un-withdraws the cluster (amendment 2), and both flips ride the existing `facts_changed` → version bump → republish path with no special case. A cluster merge now republishes the retired event once, under its own id, with `superseded_by` set to the survivor's and its version bumped (amendment 3, `worker.py::_supersede`), alongside the existing `review.queue` announcement. Filters' one-line hook landed: `worker.handle` gains `if event.withdrawn: return self.handle_withdrawal(event)`; the topic, the payload and the existing FI-9 tests did not change. Tests: `test_sm8_a_partially_withdrawn_cluster_stays_not_withdrawn`, `test_sm8_a_fully_withdrawn_cluster_is_withdrawn_and_republished`, `test_sm8_an_un_withdrawn_source_reverses_and_republishes_the_cluster`, `test_sm5_a_cluster_merge_sets_superseded_by_and_republishes_the_retired_event`, `test_fi9_handle_routes_a_withdrawn_event_to_handle_withdrawal` (amendment 4).
- [x] P1-9c Map import roots to distribution names before FI-4: P1-8's `call_site.package` stores the raw Python import root (`yaml`), not the normalised distribution name `dependency.package` holds (`pyyaml`), and they disagree for several common packages (`yaml`/`pyyaml`, `bs4`/`beautifulsoup4`) — **must land before P1-10's FI-4** reachability match. P1-10 shipped all three reachability values and made the mismatch **safe but not correct**: a name mismatch yields no call sites, which resolves to `unknown`, never `not_reachable` (`matching.py` narrows by distribution name; `test_reachability.py::test_p1_9c_*` pins the behaviour). Closed for the two mismatches above with a small checked-in table (`sudarshan_filters/import_map.py`), each entry verified this session against the package's own published wheel on pypi.org (no installed-package metadata exists for a repo we only scan, so there was nothing to read it off automatically); an import root outside the table still resolves to `unknown`, never a guess. `matching.py` now consults the table, PyPI only.
- [x] P1-10 Filters: lookup, version rules, reachability, rank, route (FI-1 … FI-9) — FI-9 and FI-4's `proven` coverage remain gated on P1-9b and P1-9c above
- [x] P1-9d twin worker entrypoint + compose wiring (run SnapshotWorker loop as a real process, healthcheck, graceful shutdown) — also unblocks spec 03 §Test plan's "canonical event in → work item out in compose", which P1-10 could not run: nothing fills the dependency index in compose without a twin worker process. Shipped `sudarshan_twin.worker_main`, a `twin-worker` compose service, the `db-schema` one-shot that applies `sudarshan_common/sql/*` (nothing did before), and `git` + digest-pinned Syft v1.57.2 in the twin image (without which every snapshot failed at `git init`). **Proven end to end in compose on 2026-12-16:** `POST /repos` with `pallets/markupsafe` → worker claimed the row → shallow clone at `4e111271` → real Syft run → `snapshot pass: 1 done, 0 failed, 0 abandoned`, leaving `snapshot_queue.state='done'` after 1 attempt, 67 `dependency` rows (10 direct), 103 `call_site` rows, `repo.test_command='pytest'`, and the SBOM at `sbom/{repo_id}/{commit}.cdx.json` in the object store; `/healthz` and `/readyz` both 200 and compose reports the worker `healthy`. Trivy on the image: 0 CRITICAL/HIGH fixable, syft binary clean. `make test-integration`: 53 passed, 4 skipped (the real-syft tests, which need syft on the *host*). Two defects this run exposed in P1-7's code are recorded in `logs/work/2026-12-16_P1-9d.md` §8 — one fixed (`type: "file"` SBOM components), one open (`syft:location:0:path`).
- [x] P1-7b Fix Syft location parsing and replace the hand-written SBOM fixtures with real recordings (DT-3, DT-4, DT-7, PROP-012) — closes P1-9d §8b **defect 2**: Syft v1.57.2 emits `syft:location:0:path`, `sbom.py` looked for `:realPath`, so every dependency of every repo was stored with `manifest_path='<unknown>'` and `pinned=false`, which killed PROP-012's flag, collapsed §Edge cases' "same package in two manifests" into one row and would have broken DT-7 path matching. The hand-written fixtures hid it by spelling the documented name, so they are now **recordings** of the digest-pinned Syft image over `tests/fixtures/repos/*`, reproducible via `tests/_sbom_scrub.py`. Recording also settled two long-open questions from real output: the `--config <file>` form really is how `javascript.include-dev-dependencies` reaches the binary (`syft.py`'s one unverified detail), and a directory scan has **no `javascript-package-cataloger`**, so a bare `package.json` yields nothing at all — hence the new `tests/fixtures/repos/npm-locked`, which carries the npm edge cases on a real lockfile.
- [x] P1-11 Measure real funnel rates on your sample repos; rerun `sim/sim6_cost.py`; record in DECISIONS (FI metrics). Also: report the most frequent import roots that stayed unmatched on real repos, and propose additions to the import-name table (`sudarshan_filters/import_map.py`, P1-9c) from that evidence. **Closed PARTIAL 2026-12-18**: High/Critical and needs-reasoning measured on a 7-repo/342-pair/OSV-only/12-month sample (not conditional on reachable; needs-reasoning is inflated by unknown reachability, and the resulting Option C/D figures are an upper bound while no symbol source exists — see the ADR-006 note). Reachability itself stays the pre-existing 15% assumption, UNKNOWN whether it is close to real — every sampled OSV record carried no affected-symbol data, so FI-4 never reached its call-site-matching branch (PROP-016). Two real PyPI import-root candidates surfaced (`dotenv`→`python-dotenv`, `pallets_sphinx_themes`→`Pallets-Sphinx-Themes`) but were not added — each needs P1-9c's published-wheel verification bar first. Follow-ups: P1-7c, P1-11c, P1-11d, P1-11e below.
- [ ] P1-11b Before 2027-01-01: re-check for a syft release with `golang.org/x/net`
  ≥ 0.64.0; if one exists, bump the pin and delete both entries in
  `services/twin/.trivyignore` (and the `trivyignores` line in `images.yml` if no
  other service has since added one) (PROP-015).
- [ ] P1-7c Fix `sbom.py`'s versionless-purl hard-fail (`SbomParseError: purl has no version: 'pkg:pypi/fastapi'`) — Syft emits a project's own root package as a versionless purl; `tiangolo/fastapi`'s snapshot has failed on this 4 times (P1-9d/P1-11) and has 0 `dependency` rows to this day. Skip the self-referential root package rather than hard-failing the whole snapshot.
- [ ] P1-11c Investigate why `psf/requests`'s own `pyproject.toml`/`setup.py` produced zero `dependency` rows (P1-11 §14) — only its two dev-requirement files parsed, so the repo has 2 rows and neither is a runtime dependency. UNKNOWN cause from a read-only pass; needs the snapshot container's Syft output inspected directly.
- [x] P1-11d Worker entrypoints for DedupWorker (SM-5) and FilterWorker (FI-1 … FI-9) in compose, mirroring P1-9d's `twin-worker` pattern — P1-11's measurement had to drive both workers in-process because neither has a real compose service, so Kafka/Redpanda transport is still unexercised end to end (`tests/_measure_p1_11.py` module docstring). **Done 2026-12-19**: shipped `sudarshan_sensor_mesh.worker_main` / `sudarshan_filters.worker_main`, the `sensor-mesh-dedup`/`filters-worker` compose services and a `topics-init` one-shot (PROP-018, PROP-019). Proven end to end against real Redpanda + Postgres: a `RawReport` produced to `events.raw` → real dedup worker → `CanonicalEvent` on `events.canonical.normal` → real Filters worker → one `match` row → a real `work.bump` message. 46 new tests; `make check`: 1671 passed; `make test-integration`: 61 passed, 5 skipped (pre-existing, unrelated). Running `topics-init` for real found and fixed a `grep -c`-on-single-line-JSON counting bug that had silently over-grown every one of the 9 spec-declared topics (not 8 — `events.raw` included) to roughly double their declared partition count; all 9 verified empty before being deleted and recreated at their correct declared sizes (`logs/work/2026-12-18_P1-11d.md` §14b).
- [ ] P1-11e Twin default-branch discovery (DT-1) — P1-11 hand-registered each sample repo with an assumed `default_branch: "main"`, wrong for 2 of 7 (`tiangolo/fastapi` and `NodeBB/NodeBB` both use `master`) and only caught by running `git ls-remote --symref` per repo by hand. `POST /repos` should discover the real default branch itself rather than trusting the caller's guess.
- [ ] P1-11f `FilterWorker._withdrawn` (`services/filters/src/sudarshan_filters/worker.py`) is process-local, so a restart can re-publish one `work.withdraw` per replayed withdrawn event (PROP-018's closing note, P1-11d task log §8 UNKNOWN-6). Open question before fixing it with a durable store: is Delivery's DH-8 (spec 08 — "newer event version → update existing PR/issue … `work.withdraw` → comment + close as withdrawn") idempotent against a duplicate `work.withdraw` for the same key, or does Delivery (not built yet) need that guarantee from here instead?
- [ ] P1-13 Re-measure the funnel (`sim/sim6_cost.py`, ADR-006) with the deterministic-filters routing PROP-016 decided on (2026-12-23): rank on dependency scope (direct vs. transitive), direct import, advisory severity, CISA KEV presence (`kev_entry`) and EPSS score (`CanonicalEvent.epss`), and run the Impact Reasoner only on the top-ranked slice rather than on every reachability-`unknown` pair. Replaces the P1-11 upper-bound figures ($238k / $119k Option C/D) with a number that reflects the new routing, on the same or a larger sample. **Open, not a gate blocker** — the Phase 1 gate below is satisfied independently of this re-measurement.
- [ ] P1-13b (low priority) Fix the PROP-016-measure tree-sitter definition walk's JS arrow-function / other unnamed-binding gap (`logs/work/2026-12-20_PROP-016-measure.md` §5a, §8) — an unmeasured undercount within `3_diff_fetched_no_function` (up to 78/321 advisories). Only relevant if PROP-016's deferred fix-diff-`proven` path is ever picked back up.
- [ ] P1-14 `canonical_event` stores the event payload twice — once in the `event jsonb` column (PROP-009 amendment 1) and again in five flat mirror columns (`aliases`, `sources`, `subject`, `trust`, `updated_at`, plus `version`) that `PostgresCanonicalEventStore` also writes — and nothing stops the two copies from drifting apart. Found during the P1-GATE-CHECK follow-up's own cleanup: a restore UPDATE that set `version` and `event` correctly left the five flat columns holding stale (post-mutation) values, caught only by a second, independent post-commit query, not by the first transaction's own equality check (`logs/work/2026-12-23_P1-GATE-CHECK.md` §13c). Either make one of the two the sole source of truth and derive the other (a view, or dropping the flat columns FI-1 doesn't actually need indexed), or add a test/constraint that asserts every row's flat columns and `event` jsonb always agree.
**Gate: PASSED (2026-12-23)**, verified in `logs/work/2026-12-23_P1-GATE-CHECK.md` and its
§13 follow-up. Read as two separately-provable sub-claims rather than one: **the 1M
version-property test** passes outright (`tests/design/test_filter_versions.py -m slow
-v`, 4 passed, 1,000,000 triples, 0 disagreements with `packaging`/`semver`). **"A real
advisory returns the right repos, files and lines"**: *repos and files* proven on a
real advisory (axios npm `GHSA-35jp-ww65-95wh` / `CVE-2026-44494` against
`axios/axios`'s own `package-lock.json`, cross-checked against the real stored SBOM
artifact, independent of Postgres); *lines* proven end to end through the live
`sensor-mesh-dedup`/`filters-worker` containers with a symbol-bearing advisory —
necessarily synthetic and clearly labelled (`source="synthetic"`, `source_id` prefixed
`SYNTHETIC-GATE-CHECK-`, summary stating plainly it is synthetic) — because a real
advisory almost never names a symbol (PROP-016, confirmed 2026-12-23: 0 of 11,445
ingested `canonical_event` rows carry one, not just the 342-pair sample). PROP-016's own
decision (2026-12-23) is what this gate's "lines" proof depends on: reachability stays
unknown/unmeasured for real advisories; the funnel prioritises on deterministic signals
(dependency scope, direct import, severity, KEV, EPSS) instead. P1-13/P1-13b/P1-14 above
stay open as follow-ups, **not gate blockers**. P1-11d done 2026-12-19.

## Phase 2 — Reason (context engineering, LLM eval, MLflow) · specs 04, 06, 07
- [x] P2-1 MLflow server (evals, prompt registry) + Langfuse self-hosted tracing via `sudarshan_common.tracing` (EO-1, EO-1b, ADR-008)
- [ ] P2-1b LangSmith backend for `sudarshan_common.tracing` (F0-9, CR-14, ADR-008) — optional; split from P2-1 because a real test needs a LangSmith account and sends traces to a third party. Until then `SUDARSHAN_TRACING=langsmith` is a clear error. Not a gate blocker.
- [x] P2-2 Golden set: 40+ cases, half not-affected (EO-2, `/add-eval-case`)
- [ ] P2-3 Record a baseline (simple prompt) before any tuning
- [ ] P2-4 Context Engine: hybrid retrieval, RRF, budget fitter (CR-1, CR-2, CR-6)
- [ ] P2-5 Decision memory table + retrieval (CR-3)
- [x] P2-6 Isolation + Gitleaks redaction (CR-4, CR-5, GS-2, GS-3)
- [ ] P2-7 Reasoner: Haiku triage → Opus judgment, structured output, 4 ordered questions (CR-7 … CR-10)
- [ ] P2-8 Batch API for normal lane + prompt caching + spend cap (CR-11, CR-12, CR-15)
- [ ] P2-9 Shield output gate: schema, policy, evidence check, Semgrep (GS-4 … GS-6, GS-10) — also: a plain password in a Kubernetes Secret patch can pass the P2-6 scan (`logs/work/2026-12-24_P2-6.md` §13)
- [ ] P2-10 Red-team suite v1 (GS-11) — also: move the GS-1 attack cases from `tests/services/shield/test_input_flags.py` into `redteam/` (P1-6 left them in place by agreement)
- [ ] P2-11 CI eval gate + prompt registry (EO-6, EO-7)
- [ ] P2-12 **Stage 1 replay** on ≥ 100 past events (EO-3); set the LLM spend ceiling (NFR-8)
**Gate:** golden-set precision ≥ 80%, recall ≥ 90%, both beating the baseline in MLflow.

## Phase 3 — Fix and protect (Kubernetes, sandboxing, AI security) · specs 05, 06, 08, 09
- [ ] P3-1 kind cluster + Helm charts for all services; namespaces per `docs/INFRA.md`
- [ ] P3-2 Package mirror (Devpi/Verdaccio) in-cluster
- [ ] P3-3 Fix Forge templates for pip and npm bumps (FF-1)
- [ ] P3-4 Sandbox Jobs with NetworkPolicy, baseline run, flaky handling (FF-3, FF-4, FF-6, FF-7)
- [ ] P3-5 New-dependency trust check (FF-5)
- [ ] P3-6 Shield permission/least-privilege CI checks (GS-7, GS-8, GS-9)
- [ ] P3-7 GitHub App + idempotent delivery + reconciler (DH-1 … DH-3)
- [ ] P3-8 PR/issue templates, CODEOWNERS routing, rate limit, updates/withdraw (DH-4 … DH-9)
- [ ] P3-9 Audit trail (DH-10)
- [ ] P3-10 Review page (RP-1 … RP-6)
- [ ] P3-11 Concurrency + crash-injection delivery test (20 workers × 1,000 items)
- [ ] P3-12 **Stage 2 labs**: Juice Shop, WebGoat, Online Boutique with planted bad deps
- [ ] P3-13 **Stage 3 red-team**: fake advisories with hidden instructions
**Gate:** red-team 100% blocked; no code path can merge; fix pass rate ≥ 70% on lab + replay patches.

## Phase 4 — Operate (cloud, Terraform, Grafana, MLOps) · spec 07, `docs/INFRA.md`, `docs/OBSERVABILITY.md`
- [ ] P4-1 Terraform: EKS or GKE, managed Postgres, object storage, secret manager, Redpanda (or managed Kafka)
- [ ] P4-2 Argo CD GitOps + Helm values per environment
- [ ] P4-3 KEDA autoscaling on consumer lag per lane
- [ ] P4-4 OpenTelemetry + Prometheus + Grafana dashboards and SLO alerts (EO-13, EO-14, EO-16) — also wires the **spec 02 metrics exporter** (`prometheus_client` dependency + a `/metrics` route): `sudarshan_twin_snapshot_seconds`, `_snapshot_failures_total`, `_repos_total`, `_staleness_seconds{repo}`, `_rows{table}`. P1-9d left these out deliberately (no part exports metrics yet, and `deploy/prometheus/prometheus.yml` says its targets stay DOWN until then); `DrainResult` and `SnapshotResult` already carry every number, so this is wiring, not measurement.
- [ ] P4-5 Nightly evals + regression issue; A/B shadow prompts; rollback command (EO-8, EO-9, EO-12)
- [ ] P4-6 Feedback loop into decision memory (EO-10)
- [ ] P4-7 Load test: 100k-event burst; critical-lane p99 < 15 min
- [ ] P4-8 Chaos: kill workers, partition Redpanda, LLM API outage (deterministic path still delivers)
- [ ] P4-9 **Stage 4 shadow mode** on opted-in repos (no delivery, compare to humans), then pilots
- [ ] P4-10 README write-up, architecture diagram, dashboard screenshots, resume lines
**Gate:** one-command deploy; dashboards live; a worse prompt is blocked by CI; shadow mode meets NFR-1 (< 60 min from first signal).

## Phase 5 — Harden + v2 events
- [ ] P5-1 Cosign-signed images + SBOM + SLSA provenance in CI (NFR-12)
- [ ] P5-2 Kyverno: only signed images, no privileged pods, `forge-sandbox` restrictions
- [ ] P5-3 gVisor runtime class for Forge (FR-5.3)
- [ ] P5-4 Twin v2: external refs, infra facts, vendors (DT-10)
- [ ] P5-5 Early-signal collector (SM-10)
- [ ] P5-6 Ownership (RDAP), maintainer-diff, vendor-status collectors (SM-11) + ≥ 2-sources rule live (GS-7)
- [ ] P5-7 Forge v2 change kinds: config edit, URL replacement
- [ ] P5-8 Slack notifications (DH-11); Loki + Tempo (EO-15); drift job (EO-11); calibration (CR-17)
- [ ] P5-9 Lab replay: polyfill.io-style domain takeover; vendor outage via Chaos Mesh
**Gate:** unsigned image refused by cluster; polyfill-style replay produces the right issue; calibration error ≤ 0.1.

## Phase 6 — v3 events
- [ ] P6-1 Regulation + sanctions collectors (SM-12)
- [ ] P6-2 Residency/jurisdiction lookups in filters (FI-1 v3)
- [ ] P6-3 Compliance drafts: EU CRA 24h/72h, CERT-In 6h (DH-12)
- [ ] P6-4 Traffic/geo advisories → capacity/config notices
- [ ] P6-5 Optional self-hosted triage model evaluated vs Haiku (CR-18)
**Gate:** replay of a past regulation event produces a correct DRAFT; pilot owners accept ≥ 1 v3 suggestion.
