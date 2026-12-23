# ENCORE — Architecture Decision Records

Each decision was tested on 1,000,000 simulated cases (code in `sim/`, fixed seeds, run `sim/run_all.sh`). Rejected options are kept so the trade-off is clear.

## ADR-001 Dedup with alias union-find, content fingerprint and a conflict guard
- **Context:** the same vulnerability arrives from many sources with different ID subsets; 5% of reports have no ID.
- **Options and results (1M reports, 156,902 real vulns):**
  - A, primary ID only: 134,368 duplicates left.
  - B, union all aliases + fingerprint: 0 duplicates, 304 vulns wrongly merged.
  - C, aliases only; fingerprint attaches ID-less reports: 5,111 duplicates.
  - **D, B + refuse unions that join two different CVE/GHSA/OSV ids: 41 duplicates, 54 wrong merges, 552 refused unions to review, ~294k reports/s.**
- **Decision:** D. Remaining wrong merges share package and affected range, so they touch the same repos.
- **Revisit when:** real data shows a different ID-less share or fingerprint collisions.

## ADR-002 Inverted index from package to repos
- A, scan 1.8M edges per event: 1.0 ms/event, ~17 min per 1M. **B, index: 0.29 µs/event, 0.3 s per 1M, identical answers on a 1,000-event check.**
- **Decision:** B, as a Postgres index on `dependency(ecosystem, package)`.

## ADR-003 Use the ecosystem's own version rules
- A, string compare: 30.4% wrong, 202,486 vulnerable cases called safe. B, int tuples: 343 wrong. **C, `packaging.version.Version` cached: 0 wrong, 1.6 s per 1M.**
- **Decision:** C for PyPI; the `semver` rules for npm. Never compare versions as strings. Note: C uses the reference rules, so 0 is expected; the finding is that homemade parsers fail.

## ADR-004 Priority lanes
- 1M events in 60 min, capacity 200/s. A, FIFO: critical p99 wait 23 min. **B, critical lane first: critical p99 wait 0 min; normal unchanged.**
- **Decision:** B. Separate Redpanda topics per lane; consumers drain critical first.

## ADR-005 Idempotent delivery
- A, just create: 30,116 duplicate PRs. B, check then create: 10,074 duplicates from races. **C, reserve key with unique insert → create → mark done; reconciler finishes stuck keys: 0 duplicates, 0 lost.**
- **Decision:** C. Key = hash(event_id, repo_id, fix). The PR carries the key as a label so the reconciler can find it.
- **Caveat:** test 5 models faults in code, not real concurrent workers. Add a real concurrency test in Phase 3.

## ADR-006 LLM is the last resort
- Per 1M raw reports: A, Opus per pair $7.96M; B, filters then Opus $179k; **C, filters + Haiku triage + Opus only when a bump isn't enough $22k; D, C + Batch API $11k.**
- **Decision:** C, with D for non-urgent work. Plain bumps use templates and no LLM.
- **Assumed:** reachability 15%, High/Critical 45%, needs reasoning 10%, 6,000 input / 800 output tokens per call. Measure in Phase 1 and rerun `sim/sim6_cost.py`.
- **P1-11 partial measurement (2026-12-18)** — sample: **7 repos, 342 in-range pairs, OSV-only, 12 months (2025-12-17 → 2026-12-18)**. High/Critical measured 59.94% (205/342, was assumed 45%); needs-reasoning measured 97.07% of high/crit (199/205, was assumed 10%) — **not conditional on reachable**, since `measure_cost`'s arithmetic defines both shares over `in_range`, not over a `reachable` count. **The needs-reasoning share is inflated by unknown reachability:** every in-range pair in this sample came back FI-4 `unknown` (no advisory named a vulnerable symbol, so `reachability_of` never reached its call-site-matching branch), and an unresolved reachability routes toward `judge` rather than `bump`, pushing needs-reasoning up independent of any real complexity in the fix. **Reachability (assumed 15%) stays UNKNOWN**: this sample cannot measure it at all — the 0/342 result reflects OSV's symbol-population rate here, not real-world reachability (PROP-016). Re-running Option C/D with only the two measurable shares plugged in, reachability held at the existing 15% assumption, gives Option C $238k and Option D $119k per 1M raw reports. **Treat those two figures as an upper bound that holds only while no symbol source exists for FI-4 — not a revised estimate**: they are what the funnel costs when reachability can never be resolved and nearly every serious pair therefore reaches Opus; a real symbol source would re-split `judge` from `bump` and move them down by an amount this sample cannot predict. **Nothing above is overwritten by this note** — the `Assumed:` values, the cost table and the Decision all stand as written, and `tests/design/_cost.py`'s constants are unchanged. Evidence and exact SQL: `logs/work/2026-12-17_P1-11.md` §14–§15, `tests/_measure_p1_11.py`, `tests/_measure_p1_11_cost.py`.
- **PROP-016 decided (2026-12-23).** A fix-commit/fix-PR diff's symbol may only supply *positive* evidence for FI-4 (`proven`, measured at 2/342 pairs = 0.58%, `logs/work/2026-12-20_PROP-016-measure.md`) and that path is **deferred** — too low a yield to justify the pipeline it would need. Absence of a diff-named symbol is explicitly **not** treated as `not_reachable` evidence: internal helpers are reached via public callers a fix diff never names, so a hunk-name match proves nothing about reachability. Reachability stays the pre-existing 15% assumption, now marked **unmeasured** (not partially measured). **This removes the assumption the P1-11 note's $238k / $119k Option C/D figures depended on** — that note's upper bound assumed every reachability-`unknown` pair (nearly all of them) reaches the judge. Going forward, the funnel instead prioritises on deterministic, already-measurable signals (dependency scope, direct import, advisory severity, CISA KEV, EPSS) and runs the Reasoner only on the top-ranked slice, not on every unresolved pair — so $238k/$119k are **not** Sudarshan's expected cost; they describe a routing this decision replaces. A real figure needs P1-13's re-measurement under the new routing. True call-graph reachability remains a later, unscheduled project. See `logs/PROPOSALS.md` PROP-016.

## ADR-007 Output gate = schema + policy
- A, any JSON: 438,166 bad answers through. B, schema only: 125,143 through (CI-file edits, added `curl`/`eval`). **C, schema + policy: 0 bad through, 0 good blocked, 44 µs each.**
- **Decision:** C. Plus defence in depth: the GitHub App has no merge or admin scope.
- **Caveat:** faults came from a fixed list; keep adding red-team cases.


## ADR-008 — LLM tracing: Langfuse self-hosted (LangSmith optional)

> Renamed since this ADR was written: the env var is `SUDARSHAN_TRACING` and the wrapper is `libs/sudarshan_common/tracing.py` (ADR-010). The text below is kept as written; the decision itself is unchanged.

**Problem:** every Claude call must be traceable (inputs, outputs, tokens, cost, latency, prompt version) for debugging and audit, at zero cost for a solo learner.

**Options checked (5 Dec 2026):**
| Option | Cost | Limits | Self-host |
| --- | --- | --- | --- |
| Langfuse | Free (MIT open source) | No usage limits when self-hosted | Yes: Docker Compose, Helm, Terraform; SDKs built on OpenTelemetry |
| LangSmith Developer | $0, 1 seat | 5k base traces / month, then pay as you go; base traces kept 14 days | Enterprise plan only |
| MLflow tracing | Free | — | Yes (already in stack) |

**Decision:** Langfuse self-hosted is the default tracing backend (runs in `docker compose` next to MLflow). LangSmith can be switched on with `ENCORE_TRACING=langsmith` if Rudra wants its UI. MLflow stays for eval runs and the prompt registry (EO-2 … EO-9). All code calls one wrapper, `libs/encore_common/tracing.py`, never a vendor SDK directly, so the backend can change without touching services.

**Interface:**
```python
@contextmanager
def llm_span(name: str, *, model: str, prompt_version: str, item_id: str, lane: str) -> Iterator[Span]: ...
# Span.set_usage(input_tokens, output_tokens, cache_read_tokens, cost_usd); Span.set_output(obj); Span.trace_id -> str
```

**Test:** unit tests run with `ENCORE_TRACING=off` (no network); one integration test sends a span to local Langfuse and reads it back by id.

**Sources:** langfuse.com/compare/langsmith, langchain.com/langsmith-pricing.

---

## ADR-010 — The product is named Sudarshan (renamed from ENCORE)

**Status:** accepted, 6 Dec 2026 (PROP-002, approved by Rudra).

**Problem:** the working name "ENCORE" said nothing about what the system does. A name that
carries the idea makes the product easier to explain, to document and to put on a resume.

**Decision:** the product is **Sudarshan** — "good vision", the name of Vishnu's protective
discus: it watches, and it protects. The rename covers prose, Python distributions
(`sudarshan-*`) and modules (`sudarshan_*`), `SUDARSHAN_*` environment variables, Docker
image/project/network/user names, and the database, bucket and metric-job names that embed
the product name.

**Explicitly unchanged:** the frozen workflow and its order, the 8 parts and their folders,
topics and payloads, table schemas, the Reasoner output schema, the tech stack, requirement
IDs, targets, gates and phase order — and ADR-001 … ADR-009 themselves. This ADR renames the
product; it decides nothing about the design.

**History is not rewritten:** `logs/CHANGELOG.md` entries, task logs under `logs/work/`, the
hook journals (`logs/edits.jsonl`, `logs/commands.jsonl`) and ADR-001 … ADR-009 keep saying
ENCORE, because they are the record of what was true when they were written. A `grep` for
`encore` is therefore expected to return history, and nothing else.

**Test:** the full check suite passes unchanged in meaning after the rename (119 tests at the
time of the rename), the compose stack starts and every service answers `/healthz` with its
own name, and `grep -rni encore` returns only the history above.
