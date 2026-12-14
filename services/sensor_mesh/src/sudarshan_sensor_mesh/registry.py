"""Which collectors exist, by the name `SUDARSHAN_SOURCES` uses (SM-1).

`config.DEFAULT_SOURCES` lists the three v1 sources the spec names; this lists the ones
that can actually be built today. The sets were deliberately different while GHSA and
CISA KEV were still unbuilt (P1-3, P1-4) — and SM-13's `--source` offers *this* one, so
the CLI cannot advertise a collector that does not exist.

It lives in its own module rather than in `collectors/__init__.py` to keep the import
graph a tree: `collectors.osv` imports `ingest` (for `DeadLetterSink`), and `ingest`
imports `collectors.base`, so a registry inside the package's `__init__` would make
importing `collectors.base` run `collectors.osv` first.

`SINCE_CURSORS` is the other thing a backfill needs and the spec's `Cursor` being opaque
per-source means the CLI cannot build one itself: SM-13's `--since` has to become
*some* source's cursor shape, and only that source's own module knows it (OSV's
`modified_since`, GHSA's two per-type `*_updated_since` watermarks — PROP-007). Without
this, `cli.py` would have had to import one collector's cursor key by name for every
source it supports, which is exactly the bug this task found and fixed: `backfill
--source ghsa` seeding OSV's `modified_since`, a key `GhsaCollector` never reads.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Protocol

from sudarshan_common.blobstore import BlobStore

from sudarshan_sensor_mesh.collectors.base import Collector, Cursor
from sudarshan_sensor_mesh.collectors.ghsa import CURSOR_KEYS as GHSA_CURSOR_KEYS
from sudarshan_sensor_mesh.collectors.ghsa import GhsaCollector
from sudarshan_sensor_mesh.collectors.osv import CURSOR_KEY as OSV_CURSOR_KEY
from sudarshan_sensor_mesh.collectors.osv import OsvCollector
from sudarshan_sensor_mesh.github import AdvisoriesSource, http_advisories_source
from sudarshan_sensor_mesh.ingest import DeadLetterSink
from sudarshan_sensor_mesh.sources import ZipSource, http_zip_source


class CollectorBuilder(Protocol):
    """Builds one collector from the things every collector needs.

    `ecosystems` and `token` are each read by exactly one collector today and ignored
    by the other, rather than each getting its own builder shape — `cli.py` calls
    whichever builder `--source` names without knowing which one that is, so the shared
    shape has to carry every source-specific extra any collector needs. `now` is
    optional so production gets the real clock and a test can hand in a fake one.
    `source` is deliberately **not** here: `ZipSource` and `AdvisoriesSource` are
    unrelated types, and no generic caller constructs one, only each collector's own
    tests — `build_osv`/`build_ghsa` each keep their own precisely-typed `source` kwarg
    instead.
    """

    def __call__(
        self,
        *,
        blobs: BlobStore,
        deadletter: DeadLetterSink,
        ecosystems: Sequence[str] | None = None,
        token: str | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> Collector: ...


def build_osv(
    *,
    blobs: BlobStore,
    deadletter: DeadLetterSink,
    source: ZipSource | None = None,
    ecosystems: Sequence[str] | None = None,
    token: str | None = None,  # unused: OSV's dump needs no auth.
    now: Callable[[], datetime] | None = None,
) -> Collector:
    """SM-1's OSV collector, over the published dump (PROP-006)."""
    del token
    if now is None:
        # `OsvCollector`'s own default is the real clock; passing `None` through would
        # make it the collector's job to know what "no clock given" means.
        return OsvCollector(
            source=source if source is not None else http_zip_source(),
            blobs=blobs,
            deadletter=deadletter,
            ecosystems=ecosystems,
        )
    return OsvCollector(
        source=source if source is not None else http_zip_source(),
        blobs=blobs,
        deadletter=deadletter,
        ecosystems=ecosystems,
        now=now,
    )


def build_ghsa(
    *,
    blobs: BlobStore,
    deadletter: DeadLetterSink,
    source: AdvisoriesSource | None = None,
    ecosystems: Sequence[str] | None = None,  # unused: GHSA's ecosystems are fixed.
    token: str | None = None,
    now: Callable[[], datetime] | None = None,
) -> Collector:
    """SM-1's GHSA collector, over `GET /advisories` (PROP-007)."""
    del ecosystems
    resolved_source = (
        source if source is not None else http_advisories_source(token=token)
    )
    if now is None:
        return GhsaCollector(source=resolved_source, blobs=blobs, deadletter=deadletter)
    return GhsaCollector(
        source=resolved_source, blobs=blobs, deadletter=deadletter, now=now
    )


COLLECTORS: dict[str, CollectorBuilder] = {"osv": build_osv, "ghsa": build_ghsa}

# SM-13's `--since` has to become *some* source's cursor shape; only that source's own
# module knows it, because `Cursor` is opaque per-source (P1-1, PROP-005/006/007).
SINCE_CURSORS: dict[str, Callable[[datetime], Cursor]] = {
    "osv": lambda since: {OSV_CURSOR_KEY: since.isoformat()},
    "ghsa": lambda since: {key: since.isoformat() for key in GHSA_CURSOR_KEYS.values()},
}
