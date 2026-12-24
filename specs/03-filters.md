# Spec 03 — Deterministic filters (Phase 1–2)

Implements FR-3.1 … FR-3.5. Decisions: ADR-002, ADR-003, ADR-006 ("LLM last").

## Goal
Turn each canonical event into the smallest set of `(event, repo)` work items, ranked and routed, **without any LLM**. Most events must stop here.

## Interfaces
- Consumes `events.canonical.critical` (always first) and `events.canonical.normal`.
- Produces `work.bump` (template fix, no LLM), `work.judge` (needs the Reasoner), `work.notice` (v2/v3 non-code events: outage, ownership, regulation → straight to Delivery as an issue draft after Shield).

### Topics (Redpanda) — PROP-019, approved 2026-12-18
Partitions and retention were undeclared until P1-11d needed a process to create them; `libs/sudarshan_common/eventlog.py` refused to invent them. Keys record what the worker already produces (`str(event.event_id)`).

| Topic | Key | Value | Partitions (start) | Retention |
| --- | --- | --- | --- | --- |
| `work.bump` | canonical id | `WorkItem` | 6 | 30 days |
| `work.judge` | canonical id | `WorkItem` | 6 | 30 days |
| `work.notice` | canonical id | `WorkItem` | 3 | 30 days |
| `work.withdraw` | canonical id | `WithdrawItem` | 3 | 30 days |

30 days on all four, matching `events.canonical.*`: a work item references a `CanonicalEvent`, so one that outlives its event is a dangling reference and one that dies first loses the suggestion while the event is still live. `work.bump`/`work.judge` get 6 to match the critical lane that feeds them; `work.notice` is v2/v3-only and `work.withdraw` is one message per withdrawn event, both far rarer.

A message on either consumed topic that fails payload validation is dead-lettered to `events.deadletter` in the consumer shape (spec 01 §Dead-letter value, PROP-018), its offset committed so the partition advances; every other failure is retried uncommitted.
- Stores `match(event_id, event_version, repo_id, manifests text[], installed text[], reachability text, rank real, route text, item jsonb NOT NULL, PRIMARY KEY(event_id, event_version, repo_id))`.
  `item` holds the work item exactly as published (PROP-013, approved 2026-12-15): FI-8 makes this row the record a replay is answered from, and the declared columns cannot hold `lane`, `fixed`, `bump_kind`, `call_sites[]` or FI-3's `pinned`. Re-deriving them would re-read a twin that DT-2 rewrites on every push, so the same key could republish a different item.

Work item payload:
```json
{"event_id":"…","event_version":2,"repo_id":"…","lane":"critical","rank":0.93,
 "route":"bump","manifests":["requirements.txt"],"installed":["5.3"],"fixed":"6.0.1",
 "bump_kind":"major","reachability":"proven","call_sites":[{"file":"app/loader.py","line":12,"symbol":"yaml.load"}]}
```

## Requirements
- FI-1 Lookup by event type: package → `dependency` index; domain → `external_ref`; vendor → `vendor_use`; region/jurisdiction → `infra_fact` + `repo.residency` (v2/v3).
- FI-2 Version check with ecosystem rules (ADR-003): `packaging.specifiers`/`Version` for PyPI, `semver` (node-semver semantics) for npm. **Never** string compare. Pre-releases follow each ecosystem's rules.
- FI-3 Unpinned dependency (range only) → treat as affected if any allowed version is affected; mark `pinned=false`.
- FI-4 Reachability: `proven` (call site uses a symbol named in the advisory), `not_reachable` (advisory names symbols, none used), `unknown` (advisory names no symbol, language unsupported, or none matched but a found call is of the package itself or of a class (last part of the symbol starts with a capital letter), because the twin does not follow the object it returns). `not_reachable` is still delivered as a low-priority issue, never dropped silently.
- FI-5 Rank score = weights over: on KEV (1.0), `epss` (the raw probability on the canonical event — PROP-010, approved 2026-12-15: there is no `epss_percentile` field, and SM-7 / ADR-004 / `docs/EVENT_MODEL.md` §Lanes already route on the raw value), severity, reachability (`proven` > `unknown` > `not_reachable`), runtime vs dev scope, trust. Weights in config (`SUDARSHAN_FILTER_WEIGHT_*`); recorded per item.
- FI-6 Route: fixed version exists and bump is patch/minor and reachability ≠ needs-code-change → `work.bump`. Major bump, no fix, or advisory needs a code change → `work.judge`. Non-code event types → `work.notice`.
- FI-7 Group per `(event, repo)`: one item lists all affected manifests.
- FI-8 Idempotent on `(event_id, event_version, repo_id)`; a newer event version supersedes older items.
- FI-9 Withdrawn event → emit `work.withdraw` so Delivery closes/updates open suggestions.

## Metrics
Funnel: `sudarshan_filter_events_in_total`, `…_index_hits_total`, `…_version_affected_total`, `…_reachable_total{reachability}`, `…_routed_total{route}`; `sudarshan_filter_latency_seconds{lane}`. These feed real rates into `sim/sim6_cost.py`.
`sudarshan_filter_deadletter_total{reason}` (PROP-018 amendment 2, approved 2026-12-18): Filters counts its own dead-lettered messages rather than borrowing spec 01's `sudarshan_mesh_deadletter_total`, so the two parts' rates stay separable.

## Edge cases
- Installed == `introduced` (affected); installed == `fixed` (not affected).
- Multiple ranges `[1.0,1.2.5) ∪ [2.0,2.1.3)`.
- No `fixed` version → `work.judge`.
- Pre-release `2.0.0rc1` against `[1.0, 2.0.0)`.
- PyPI epoch `1!1.0` vs `2.0`.
- npm `^0.x` caret semantics.
- Transitive-only dependency → route `judge` (fix may need a parent bump or override).

## Test plan
Hypothesis property tests: 1,000,000 generated `(version, range)` triples agree 100% with `packaging` / `semver` (port of `sim/sim3_versions.py`). Table tests for every edge case. Integration: canonical event in → work item out in compose.

## Done when
The 1M property test passes, funnel metrics appear in Grafana, and replaying a real day routes ≥ 60% of matches to `work.bump` or drops them without the LLM (record the real number in `docs/DECISIONS.md`).
