"""Which collectors exist, by the name `SUDARSHAN_SOURCES` uses (SM-1).

`config.DEFAULT_SOURCES` lists the three v1 sources the spec names; this lists the ones
that can actually be built today. The two are deliberately different sets — GHSA arrives
in P1-3 and CISA KEV in P1-4 — and SM-13's `--source` offers *this* one, so the CLI
cannot advertise a collector that does not exist.

It lives in its own module rather than in `collectors/__init__.py` to keep the import
graph a tree: `collectors.osv` imports `ingest` (for `DeadLetterSink`), and `ingest`
imports `collectors.base`, so a registry inside the package's `__init__` would make
importing `collectors.base` run `collectors.osv` first.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Protocol

from sudarshan_common.blobstore import BlobStore

from sudarshan_sensor_mesh.collectors.base import Collector
from sudarshan_sensor_mesh.collectors.osv import OsvCollector
from sudarshan_sensor_mesh.ingest import DeadLetterSink
from sudarshan_sensor_mesh.sources import ZipSource, http_zip_source


class CollectorBuilder(Protocol):
    """Builds one collector from the things every collector needs.

    `source` and `now` are optional so production gets the real HTTP source and the real
    clock, and a test can hand in a fake of each without the collector having a second,
    test-only construction path.
    """

    def __call__(
        self,
        *,
        blobs: BlobStore,
        deadletter: DeadLetterSink,
        source: ZipSource | None = None,
        ecosystems: Sequence[str] | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> Collector: ...


def build_osv(
    *,
    blobs: BlobStore,
    deadletter: DeadLetterSink,
    source: ZipSource | None = None,
    ecosystems: Sequence[str] | None = None,
    now: Callable[[], datetime] | None = None,
) -> Collector:
    """SM-1's OSV collector, over the published dump (PROP-006)."""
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


COLLECTORS: dict[str, CollectorBuilder] = {"osv": build_osv}
