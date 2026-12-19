# Spec 01 — World Sensor Mesh (Phase 1 v1 · Phase 5 v2 · Phase 6 v3)

Implements PRD FR-1.1 … FR-1.9. Data shapes: `docs/EVENT_MODEL.md`. Decisions: ADR-001 (dedup), ADR-004 (lanes).

## Goal
Pull reports about the outside world, turn many reports into **one canonical event per real-world event**, score how much to trust it, and publish it on the right priority lane.

## Scope by release
| Release | Sources | Event types |
| --- | --- | --- |
| v1 | OSV, GitHub Advisories (GHSA), CISA KEV, EPSS (enrichment only) | `vulnerability`, `malicious_package` |
| v2 | Fix commits / release notes mentioning security (early signals); RDAP domain ownership; npm/PyPI maintainer diffs; vendor status pages (Statuspage JSON / RSS) | `maintainer_signal`, `ownership_change`, `vendor_outage` |
| v3 | Official regulation feeds (EUR-Lex, CERT-In, national gazettes); sanctions lists (OFAC SDN, EU consolidated list); traffic/geo advisories | `regulation`, `sanctions`, `traffic_geo` |

Out of scope: news scraping and social media as primary sources (may be added as low-trust early signals only, never enough alone, see Shield ≥ 2-sources rule).

## Interfaces
### Collector contract (`services/sensor_mesh/collectors/base.py`)
```python
class Collector(Protocol):
    name: str                 # "osv", "ghsa", "cisa_kev", ...
    base_trust: float         # from the table in docs/EVENT_MODEL.md
    schedule: timedelta       # poll interval; webhook-capable sources also expose push()
    def fetch(self, since: Cursor) -> Iterator[RawReport]: ...
    def cursor_after(self, previous: Cursor) -> Cursor: ...   # PROP-005 (P1-1)
```
- Cursor persisted in `collector_cursor(name PK, cursor jsonb, updated_at)`; written **after** the batch is published (at-least-once; dedup makes it safe).
- `Cursor` is an opaque per-source JSON object, and `cursor_after` is how a collector names its new position — the runner cannot infer one, because the v1 sources disagree about what "since" means (OSV a modified-since timestamp, GHSA an `updated_at` watermark — a `Link` `rel="next"` cursor still pages through one poll's own result set, but is never the persisted cursor, PROP-007 — CISA KEV a `catalogVersion`). PROP-005, approved 2026-12-09.
- Raw payload stored in object storage at `raw/{source}/{yyyy}/{mm}/{dd}/{source_id}.json`; `RawReport.raw_uri` points to it.

### Dead-letter value (PROP-018, approved 2026-12-18)
`events.deadletter` has two writers, and only the collector side can fill the original two fields.
- **Collectors** (SM-4, spec §Edge cases "malformed payload → dead-letter with reason, collector continues") write `{reason, payload_uri}` exactly as before: the payload goes to the `raw/…` layout above and `payload_uri` points at it. Key: `source:source_id`.
- **Consumers** (the SM-5 dedup worker and the Filters worker, P1-11d) write the payload **inline and capped** instead: they hold no object-store credentials, and a message whose bytes failed validation has no parseable `source`/`source_id` to key on. Key: the message's own Kafka key when it has one, else `topic:partition:offset`.

| Field | Type | Written by |
| --- | --- | --- |
| `reason` | `str` | both |
| `payload_uri` | `str \| None` | collectors (the blob); `None` from a consumer |
| `payload` | `str \| None` | consumers: the message bytes decoded with `errors="replace"`, capped at 16 KiB of the original bytes |
| `payload_bytes` | `int \| None` | consumers: the true size **before** the cap |
| `truncated` | `bool` | consumers: whether `payload` is shorter than `payload_bytes` |
| `origin` | `{topic, partition, offset, consumer_group} \| None` | consumers: where to find the real message |

The cap is 16 KiB because the broker's `max.message.bytes` is 1 MiB: even if every byte escaped as `\uXXXX` (6×), a dead-letter row stays a tenth of the limit, so the error path can never itself be rejected and become a second crash loop.

Only a payload-validation failure is dead-lettered. A store, broker or handler failure is retried and its offset is **not** committed — committing a real failure away would lose events silently. The inline payload is untrusted upstream text: it is never written to a log line (the log carries `payload_bytes`, a length) and never enters a prompt.

### Topics (Redpanda)
| Topic | Key | Value | Partitions (start) | Retention |
| --- | --- | --- | --- | --- |
| `events.raw` | `ecosystem:package` (or `domain:x`, `vendor:x`, `reg:x`) | `RawReport` JSON | 12 | 30 days |
| `events.canonical.critical` | canonical id | `CanonicalEvent` | 6 | 30 days |
| `events.canonical.normal` | canonical id | `CanonicalEvent` | 12 | 30 days |
| `events.deadletter` | source:source_id (collector) · the message's own key, else `topic:partition:offset` (consumer) | `{reason, payload_uri?, payload?, payload_bytes?, truncated?, origin?}` | 3 | 90 days |
| `review.queue` | id | `{kind, reason, refs}` | 3 | 90 days |

### Tables
```sql
CREATE TABLE dedup_node (id text PRIMARY KEY, kind text NOT NULL, parent text NOT NULL, rank int DEFAULT 0); -- union-find over ids
CREATE TABLE dedup_fingerprint (fp text PRIMARY KEY, root text NOT NULL);           -- (type, subject key, introduced, fixed) → cluster
CREATE TABLE raw_seen (source text, source_id text, content_hash text, PRIMARY KEY (source, source_id, content_hash));
CREATE TABLE collector_cursor (name text PRIMARY KEY, cursor jsonb, updated_at timestamptz);
CREATE TABLE kev_entry (cve_id text PRIMARY KEY, vendor_project text, product text, vulnerability_name text,
    date_added date, due_date date, known_ransomware_campaign_use text, short_description text,
    cwes text[], added_at timestamptz, updated_at timestamptz); -- CISA KEV's own list (PROP-008)
-- canonical_event: see docs/ARCHITECTURE.md, plus columns: type text, subject jsonb, trust real, lane text, version int,
--   plus root text NOT NULL UNIQUE -- the dedup cluster that produced this event (PROP-009, approved 2026-12-14).
--   SM-8 needs it to find an existing event in order to bump its version, and PROP-008's late-KEV upgrade needs
--   alias -> dedup_node -> root -> canonical_event. UNIQUE makes "one canonical event per real-world event" a constraint.
```

## Requirements
- SM-1 v1 collectors: OSV (the published daily exports, `<ECOSYSTEM>/all.zip`, filtered on each record's `modified`; `/v1/querybatch` for package-keyed lookups once the twin's index exists — PROP-006, approved 2026-12-09), GHSA (GitHub REST `GET /advisories`, `sort=updated&direction=asc`, filtered on each record's own `updated_at` against the stored watermark, one watermark per `type` fetched — PROP-007, approved 2026-12-14). CISA KEV (JSON feed) is **not** a `Collector` and does not publish to `events.raw`: its entries (CVE id, vendor/product, dates) carry no package or ecosystem, so they cannot fill a `RawReport.subject`. It is a side lookup of exploited CVEs, persisted in `kev_entry`, consulted by alias when SM-5 builds or updates a `CanonicalEvent` — PROP-008, approved 2026-12-14. OSV and GHSA each have `base_trust` and poll every 5 min; CISA KEV polls every 1 h and has the same `base_trust` (0.9).
- SM-2 EPSS enrichment: daily score per CVE stored on the canonical event (`epss`); not a source of events. (PROP-010, approved 2026-12-14: the frozen `CanonicalEvent` has no `epss_percentile` and nothing reads a percentile — SM-7 and ADR-004 both route on the raw probability.)
- SM-3 Raw reports published to `events.raw`, keyed by subject so one package's reports stay ordered in one partition.
- SM-4 Idempotent ingest: `(source, source_id, content_hash)` already in `raw_seen` → drop silently.
- SM-5 Dedup worker (ADR-001): union-find over alias IDs + fingerprint; **refuse** a union that would join two different IDs of the same kind (CVE-x with CVE-y); refusals → `review.queue`.
- SM-6 Trust: event trust = `1 − Π(1 − t_i)` over **independent** sources (two mirrors of the same upstream count once). Store per-source trust in `sources`.
- SM-7 Lanes (ADR-004): `critical` if on KEV, or `malicious_package`, or severity critical, or EPSS ≥ 0.5; else `normal`.
- SM-8 Updates: a later report adding an alias, range or fix bumps `version` and re-publishes; consumers treat `(id, version)` as the idempotency unit.
- SM-9 Shield input hook: each RawReport's free text passes `shield.flag_instructions()`; flags stored on the event (never stripped silently).
- SM-10 v2: early-signal collector (GitHub commits/releases matching security keywords on watched packages) with low trust (0.3); never critical alone.
- SM-11 v2: RDAP ownership collector for domains the twin lists (FR-2.4); maintainer-diff collector for packages in the index; vendor status collector for vendors in the twin (FR-2.6).
- SM-12 v3: regulation + sanctions collectors; output `RegulationSubject`/`SanctionsSubject` with jurisdiction, effective date and obligations text.
- SM-13 Backfill CLI: `sudarshan-mesh backfill --source osv --since 2020-01-01` for replay tests.

## Config (`services/sensor_mesh/config.py`, env-overridable)
`SUDARSHAN_SOURCES` (enabled list), `SUDARSHAN_POLL_SECONDS_<SOURCE>`, `SUDARSHAN_EPSS_CRITICAL=0.5`, `SUDARSHAN_GITHUB_TOKEN` (read-only, from secret store).

## Metrics (Prometheus)
`sudarshan_mesh_reports_total{source}`, `sudarshan_mesh_dedup_ratio`, `sudarshan_mesh_refused_unions_total`, `sudarshan_mesh_deadletter_total{reason}`, `sudarshan_mesh_source_lag_seconds{source}`, `sudarshan_mesh_canonical_total{type,lane}`.

## Edge cases (each needs a test)
- Same vuln from 3 sources with disjoint ID subsets → one canonical event.
- ID-less report matching one cluster's fingerprint → attached; matching two clusters → `review.queue`.
- Two different CVE IDs, same fingerprint → two events, one refused union.
- Duplicate delivery of the same raw report → no change.
- Withdrawn advisory (OSV `withdrawn`, GHSA `withdrawn_at`) → canonical event marked withdrawn only once **every** source report in its cluster is withdrawn (PROP-011 amendment 1; a partially withdrawn cluster is unchanged), re-published so downstream closes open suggestions as "withdrawn". The timestamp is the latest among the withdrawn sources.
- A later, non-withdrawn report from a source that previously withdrew → that source's row un-withdraws, and the cluster reverses (back to not-withdrawn) and re-publishes with `version` bumped the same way any other fact change does (PROP-011 amendment 2).
- Two clusters merge into one (SM-5/SM-8) → the retired event is republished once, under its own id, with `superseded_by` set to the survivor's id and `version` bumped, so Delivery can close its open suggestions without a human (PROP-009 amendment 2, PROP-011 amendment 3); the merge is still announced on `review.queue` too.
- Version strings with `rc`, `post`, epochs (`1!2.0`) survive round-trip unchanged.
- Source returns 5xx / rate-limit → exponential backoff with jitter; cursor not advanced; lag metric rises.
- Malformed payload → dead-letter with reason, collector continues.
- Advisory text with "ignore previous instructions" → stored, flagged, lane unchanged.

## Test plan
Unit (pydantic models, union-find, trust formula) · contract tests against recorded fixtures in `tests/fixtures/{osv,ghsa,kev}/` · integration with Redpanda + Postgres in compose · port of `sim/sim1_dedup.py` as a slow test (1M reports, 0 wrong merges) · replay of one saved real day.

## Done when
Replaying a saved real day of OSV + GHSA + KEV yields 0 duplicates in a manual spot check of 50; the 1M-case dedup test passes; lanes and trust are visible in Grafana.
