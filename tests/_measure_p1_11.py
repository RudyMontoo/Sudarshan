"""P1-11: measure ADR-006's real funnel rates on the 7 sample repos already
registered in compose.

Not a test (no `test_` prefix, mirrors `tests/_sbom_scrub.py`'s convention) — a one-off
measurement driver. Drives the real `DedupWorker` (SM-5) and `FilterWorker` (FI-1…FI-9)
in-process, against:
  * the real OSV collector (`sudarshan_sensor_mesh.collectors.osv`), which makes real
    HTTPS network calls to osv.dev to download each ecosystem's zip dump — the same
    network dependency `sudarshan-mesh backfill --source osv` has — over the last 12
    months (2025-12-17 → today), OSV-only: no GHSA, no CISA KEV, no token;
  * the real Postgres rows for the 7 sample repos already snapshotted in compose.

This run writes to the local dev Postgres (`canonical_event`, `dedup_node`,
`dedup_fingerprint`, `match`) — the same database `docker compose up`'s `postgres`
service owns, not a throwaway one. Nothing here is reverted after the run.

What is NOT exercised, and why the report below says so plainly:
  * Kafka/Redpanda transport — neither worker's own process exists in compose (see
    logs/work/2026-12-17_P1-11.md §7), so `.publish()` is captured in-process instead
    of produced to a topic. These are funnel rates, not an end-to-end pipeline test.
  * The object store — raw-report blobs go to an in-memory stub, not RustFS; nothing
    downstream of this script reads them, so there is nothing to lose.
  * EPSS enrichment and CISA KEV — out of scope for this session (OSV-only); every
    event's `epss` stays `None` and `exploited` stays `False`, exactly as an honestly
    under-enriched real event would, not faked to look complete.

Run from the host (`uv run python tests/_measure_p1_11.py`): Postgres resolves via
`sudarshan_common.db`'s own dev-default (same user/password default
`docker-compose.yml`'s `*postgres-credentials` anchor writes in the file already
committed to this repo, not a `.env` secret), reachable because compose publishes its
port to the host. No S3 or Kafka credential of any kind is read, so this script never
touches `.env`.

`match`'s columns are read exactly as `libs/sudarshan_common/src/sudarshan_common/sql/
012_match.sql` declares them (verified against that file this session, not assumed):
`event_id, event_version, repo_id, manifests, installed, reachability, rank, route,
item`. `canonical_event.severity` likewise matches `005_canonical_event.sql`.
"""

from __future__ import annotations

import time
from collections import Counter
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sudarshan_common.db import connect
from sudarshan_common.eventlog import Topic
from sudarshan_common.models import CanonicalEvent, RawReport
from sudarshan_filters.import_map import distributions_for_import_root
from sudarshan_filters.reachability import CallSite
from sudarshan_filters.rows import Dependency
from sudarshan_filters.stores import PostgresMatchStore
from sudarshan_filters.worker import FilterWorker
from sudarshan_sensor_mesh.config import SensorMeshConfig
from sudarshan_sensor_mesh.ingest import DeadLetterSink
from sudarshan_sensor_mesh.registry import COLLECTORS, SINCE_CURSORS
from sudarshan_sensor_mesh.stores import (
    PostgresCanonicalEventStore,
    PostgresDedupStore,
    PostgresKevStore,
)
from sudarshan_sensor_mesh.worker import DedupWorker
from sudarshan_twin.stores import PostgresCallSiteStore, PostgresDependencyStore

SINCE = datetime(2025, 12, 17, tzinfo=UTC)

SAMPLE_REPO_URLS = (
    "https://github.com/pallets/flask",
    "https://github.com/psf/requests",
    "https://github.com/tiangolo/fastapi",
    "https://github.com/axios/axios",
    "https://github.com/pallets/markupsafe",
    "https://github.com/paperless-ngx/paperless-ngx",
    "https://github.com/NodeBB/NodeBB",
)


class _NullBlobStore:
    """`BlobStore` stub: no RustFS call, no credential needed. See module docstring."""

    def put_json(self, key: str, payload: object) -> str:
        return f"stub://{key}"


class _NullProducerLike:
    """`ProducerLike` stub for dead letters and `review.queue` — not needed for the
    funnel; see module docstring on why Kafka is not exercised."""

    def produce(
        self, topic: str, value: bytes | None = None, key: bytes | None = None
    ) -> None:
        return None

    def flush(self, timeout: float = -1) -> int:
        return 0

    def poll(self, timeout: float = -1) -> int:
        return 0


class _CapturingProducer:
    """`ProducerLike` that decodes and keeps the highest-version canonical event per
    `event_id` that `DedupWorker` would have published, instead of producing to
    Kafka — FI-8: "a newer event version supersedes older items", so an older
    version published earlier in this same run must not also be sent to Filters."""

    def __init__(self) -> None:
        self.latest: dict[UUID, CanonicalEvent] = {}

    def produce(
        self, topic: str, value: bytes | None = None, key: bytes | None = None
    ) -> None:
        if topic not in (
            str(Topic.events_canonical_critical),
            str(Topic.events_canonical_normal),
        ):
            return
        assert value is not None
        event = CanonicalEvent.model_validate_json(value)
        current = self.latest.get(event.event_id)
        if current is None or event.version > current.version:
            self.latest[event.event_id] = event

    def flush(self, timeout: float = -1) -> int:
        return 0

    def poll(self, timeout: float = -1) -> int:
        return 0


class _NoEpss:
    """`EpssLookupLike` stub: OSV-only this session, no EPSS enrichment (see module
    docstring)."""

    def score_for(self, cve_id: str) -> Any:
        return None


class _NullWorkProducer:
    """`WorkProducer` stub for `FilterWorker` — `work.bump`/`judge`/`notice` are not
    produced to Kafka for the same reason as above; `match` rows (the real funnel
    record) are still written to real Postgres via `PostgresMatchStore`."""

    def publish(self, topic: Topic, key: str, value: object) -> None:
        return None


class _TwinLookupFromDb:
    """Adapter from the twin's real Postgres stores to filters' `TwinLookup` Protocol.

    `sudarshan_filters` deliberately does not import `sudarshan_twin` (rows.py's own
    docstring: "the two are separate services that talk through the ... database,
    never by direct call") — that boundary is for the *services*, not for this
    one-off measurement script, which already reads both services' tables directly
    to build the report below.
    """

    def __init__(
        self, deps: PostgresDependencyStore, call_sites: PostgresCallSiteStore
    ) -> None:
        self._deps = deps
        self._call_sites = call_sites

    def repos_for_package(self, ecosystem: str, package: str) -> list[UUID]:
        return self._deps.repos_for_package(ecosystem, package)

    def dependencies_for(self, repo_id: UUID) -> list[Dependency]:
        return [
            Dependency(
                ecosystem=row.ecosystem,
                package=row.package,
                version=row.version,
                manifest_path=row.manifest_path,
                direct=row.direct,
                scope=row.scope,
                purl=row.purl,
                pinned=row.pinned,
                vendored=row.vendored,
            )
            for row in self._deps.for_repo(repo_id)
        ]

    def call_sites_for(self, repo_id: UUID, package: str) -> list[CallSite]:
        return [
            CallSite(
                package=row.package, symbol=row.symbol, file=row.file, line=row.line
            )
            for row in self._call_sites.for_repo(repo_id, package=package)
        ]


def _wrap(producer_like: Any) -> Any:
    from sudarshan_common.eventlog import EventLogProducer

    return EventLogProducer(producer_like)


def _rate(numerator: int, denominator: int) -> str:
    """ADR-006's three downstream rates, each printed as what it actually is: a count
    over a count, never a bare ratio that hides a zero denominator as `0.0`."""
    if denominator == 0:
        return f"{numerator}/{denominator} = UNKNOWN (no denominator)"
    return f"{numerator}/{denominator} = {numerator / denominator:.4f}"


def _in_range_packages(conn: Any) -> set[tuple[str, str]]:
    """`(ecosystem, package)` pairs from `dependency` for the 7 sample repos.

    Exact-match set, same comparison `matching.py::_matches_subject` makes
    (`row.ecosystem == subject.ecosystem and row.package == subject.name`) — no
    normalisation beyond what DT-4 already wrote into `dependency.package`.
    """
    rows = conn.execute(
        """
        select distinct d.ecosystem, d.package
        from dependency d
        join repo r on r.id = d.repo_id
        where r.url = any(%s)
        """,
        (list(SAMPLE_REPO_URLS),),
    ).fetchall()
    return {(ecosystem, package) for ecosystem, package in rows}


def _is_in_range(report: RawReport, in_range: set[tuple[str, str]]) -> bool:
    subject = report.subject
    return subject.kind == "package" and (subject.ecosystem, subject.name) in in_range


def main() -> None:
    conn = connect()
    config = SensorMeshConfig.from_env()

    blobs = _NullBlobStore()
    deadletter_sink = DeadLetterSink(producer=_wrap(_NullProducerLike()), blobs=blobs)
    collector = COLLECTORS["osv"](
        blobs=blobs,
        deadletter=deadletter_sink,
        # Scoped to the two ecosystems the 7 sample repos actually use, not
        # `config.osv_ecosystems`'s full default (PyPI, npm, Debian, Alpine, Maven,
        # Go): the first run downloaded all six real OSV dumps, including Debian's
        # and Alpine's, which are large and tell us nothing about this sample.
        ecosystems=("PyPI", "npm"),
        token=None,
    )
    cursor = SINCE_CURSORS["osv"](SINCE)

    canonical_producer = _CapturingProducer()
    dedup = DedupWorker(
        dedup=PostgresDedupStore(conn),
        events=PostgresCanonicalEventStore(conn),
        kev=PostgresKevStore(conn),
        epss=_NoEpss(),
        producer=_wrap(canonical_producer),
        reviews=_wrap(_NullProducerLike()),
        epss_critical=config.epss_critical,
    )

    # Prefilter: only records whose affected package is one the 7 sample repos
    # actually depend on get sent into DedupWorker/FilterWorker. `scanned_count` below
    # is therefore a top-of-funnel *scan* count (cheap, no DB write per record), not a
    # dedup count — every downstream rate in this report is conditional on
    # `kept_count`, the in-range subset, not on `scanned_count`.
    in_range_packages = _in_range_packages(conn)
    print(
        f"prefilter: {len(in_range_packages)} distinct (ecosystem, package) pairs "
        f"from `dependency` across the 7 sample repos; only OSV records matching one "
        f"of these are sent to DedupWorker/FilterWorker. scanned != kept below."
    )

    scanned_count = 0
    kept_count = 0
    handle_stats: Counter[str] = Counter()
    start = time.monotonic()
    for report in collector.fetch(cursor):
        scanned_count += 1
        if _is_in_range(report, in_range_packages):
            kept_count += 1
            stats = dedup.handle(report)
            handle_stats["published"] += int(stats.published)
            handle_stats["created"] += int(stats.created)
            handle_stats["unchanged"] += int(stats.unchanged)
            handle_stats["refusals"] += stats.refusals
            handle_stats["ambiguous"] += int(stats.ambiguous)
        if scanned_count % 1000 == 0:
            elapsed = time.monotonic() - start
            print(
                f"progress: scanned={scanned_count} kept={kept_count} "
                f"elapsed={elapsed:.1f}s",
                flush=True,
            )

    twin_lookup = _TwinLookupFromDb(
        PostgresDependencyStore(conn), PostgresCallSiteStore(conn)
    )
    filters = FilterWorker(
        twin=twin_lookup,
        producer=_NullWorkProducer(),
        matches=PostgresMatchStore(conn),
    )
    for event in canonical_producer.latest.values():
        filters.handle(event)

    print(
        f"raw OSV records scanned (since {SINCE.date()}, measured, top-of-funnel, "
        f"NOT dedup'd — cheap scan pass over every record before the prefilter): "
        f"{scanned_count}"
    )
    print(
        f"raw OSV records kept (matched the 7 sample repos' in-range packages, "
        f"sent into DedupWorker/FilterWorker, measured): {kept_count}"
    )
    print(
        f"dedup handle() outcomes (measured, on kept records only): "
        f"{dict(handle_stats)}"
    )
    print(
        f"unique canonical events (highest version per event_id, measured): "
        f"{len(canonical_producer.latest)}"
    )
    print(f"filters counters, spec 03 §Metrics (measured): {dict(filters.counts)}")

    rows = conn.execute(
        """
        select r.url,
               count(m.*) as in_range_pairs,
               count(*) filter (where m.reachability = 'proven') as reachable,
               count(*) filter (
                   where m.reachability = 'unknown'
               ) as unknown_reachability,
               count(*) filter (
                   where (m.item ->> 'pinned')::boolean = false
               ) as possibly_affected,
               count(*) filter (
                   where m.reachability = 'proven'
                     and ce.severity in ('high', 'critical')
               ) as reachable_high_crit,
               count(*) filter (
                   where m.reachability = 'proven'
                     and ce.severity in ('high', 'critical')
                     and m.route = 'judge'
               ) as needs_reasoning
        from repo r
        left join match m on m.repo_id = r.id
        left join canonical_event ce on ce.id = m.event_id
        where r.url = any(%s)
        group by r.url
        order by r.url
        """,
        (list(SAMPLE_REPO_URLS),),
    ).fetchall()

    print("\nper-repo match funnel (measured, indicative — small sample):")
    totals: Counter[str] = Counter()
    for url, in_range, reachable, unknown, possibly, high_crit, needs in rows:
        print(
            f"  {url}: in_range={in_range} reachable={reachable} "
            f"unknown_reachability={unknown} possibly_affected={possibly} "
            f"high_crit={high_crit} needs_reasoning={needs}"
        )
        totals["in_range"] += in_range
        totals["reachable"] += reachable
        totals["unknown_reachability"] += unknown
        totals["possibly_affected"] += possibly
        totals["high_crit"] += high_crit
        totals["needs_reasoning"] += needs

    print("\nTOTAL (measured, indicative — small sample):")
    print(f"  in_range_pairs           = {totals['in_range']}")
    print(f"  unknown_reachability     = {totals['unknown_reachability']}")
    print(f"  possibly_affected        = {totals['possibly_affected']}")
    print(
        "  ASSUMED_REACHABLE replacement (reachable / in_range_pairs): "
        + _rate(totals["reachable"], totals["in_range"])
    )
    print(
        "  ASSUMED_HIGH_CRIT replacement (high_crit / reachable): "
        + _rate(totals["high_crit"], totals["reachable"])
    )
    print(
        "  ASSUMED_NEEDS_REASONING replacement (needs_reasoning / high_crit): "
        + _rate(totals["needs_reasoning"], totals["high_crit"])
    )

    # ROADMAP P1-11's other half: which import roots stayed unmatched on real repos.
    dep_rows = conn.execute(
        """
        select r.url, d.ecosystem, d.package, count(*) as dep_count
        from repo r join dependency d on d.repo_id = r.id
        where r.url = any(%s)
        group by r.url, d.ecosystem, d.package
        """,
        (list(SAMPLE_REPO_URLS),),
    ).fetchall()
    cs_rows = conn.execute(
        """
        select r.url, cs.package, count(*) as cs_count
        from repo r join call_site cs on cs.repo_id = r.id
        where r.url = any(%s)
        group by r.url, cs.package
        """,
        (list(SAMPLE_REPO_URLS),),
    ).fetchall()

    print("\nper-repo dependency / call-site counts (measured):")
    dep_counts: Counter[str] = Counter()
    pypi_packages_by_repo: dict[str, set[str]] = {}
    for url, ecosystem, package, count in dep_rows:
        dep_counts[url] += count
        if ecosystem == "pypi":
            pypi_packages_by_repo.setdefault(url, set()).add(package)
    cs_counts: Counter[str] = Counter()
    cs_packages_by_repo: dict[str, set[str]] = {}
    for url, package, count in cs_rows:
        cs_counts[url] += count
        cs_packages_by_repo.setdefault(url, set()).add(package)
    for url in SAMPLE_REPO_URLS:
        print(
            f"  {url}: dependency_rows={dep_counts.get(url, 0)} "
            f"call_site_rows={cs_counts.get(url, 0)}"
        )

    unmatched_roots: Counter[str] = Counter()
    for url, call_site_packages in cs_packages_by_repo.items():
        dep_packages = pypi_packages_by_repo.get(url, set())
        for root in call_site_packages:
            if root in dep_packages:
                continue
            if distributions_for_import_root(root) & dep_packages:
                continue
            unmatched_roots[root] += 1
    print("\ntop unmatched import roots across the sample (measured):")
    if not unmatched_roots:
        print(
            "  (none — every call-site import root matched a real dependency, "
            "directly or via import_map.py)"
        )
    for root, count in unmatched_roots.most_common(20):
        print(f"  {root}: {count} repo(s)")


if __name__ == "__main__":
    main()
