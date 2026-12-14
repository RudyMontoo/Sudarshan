"""SM-13: `sudarshan-mesh backfill --source osv --since 2020-01-01`.

The command is written verbatim in spec 01, so that is the command.

What a backfill *is*, given P1-1: rewind the cursor and run the normal ingest path
until a pass brings nothing new. It gets no publish path of its own on purpose. If a
replay went down a different route than production, then the "replay of one saved real
day" in §Test plan would prove nothing about production, which is the only reason that
replay exists. SM-4 is what makes rewinding safe: a report already in `raw_seen` is
dropped rather than published twice.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from datetime import UTC, datetime

from sudarshan_common.blobstore import s3_blob_store
from sudarshan_common.db import connect
from sudarshan_common.eventlog import EventLogProducer, confluent_producer
from sudarshan_common.models import RawReport

from sudarshan_sensor_mesh.collectors.base import Collector
from sudarshan_sensor_mesh.collectors.osv import CURSOR_KEY
from sudarshan_sensor_mesh.config import SensorMeshConfig
from sudarshan_sensor_mesh.ingest import (
    DeadLetter,
    DeadLetterSink,
    IngestRunner,
    IngestStats,
    Outcome,
)
from sudarshan_sensor_mesh.registry import COLLECTORS
from sudarshan_sensor_mesh.stores import (
    CursorStore,
    PostgresCursorStore,
    PostgresRawSeenStore,
)

# A backfill of a whole source is bounded work, but the bound should not be "until the
# process is killed": a collector whose cursor somehow fails to advance would otherwise
# re-download the same dump for ever.
MAX_RUNS = 1000


def _since(value: str) -> datetime:
    """`--since` as an aware UTC timestamp.

    A naive timestamp cannot be compared with OSV's UTC `modified`, and reading it in
    local time would make the same command replay different windows on two machines.
    """
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"{value!r} is not an ISO-8601 date or timestamp (e.g. 2020-01-01)"
        ) from None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sudarshan-mesh",
        description="1 Sensor Mesh: collector operations.",
    )
    subcommands = parser.add_subparsers(dest="command")
    backfill = subcommands.add_parser(
        "backfill", help="Re-ingest a source from a past point in time (SM-13)."
    )
    # The choices come from the registry, not from `config.DEFAULT_SOURCES`: the spec
    # names three v1 sources, and only the built ones can be run.
    backfill.add_argument("--source", required=True, choices=sorted(COLLECTORS))
    backfill.add_argument("--since", required=True, type=_since)
    return parser


def run_backfill(
    *,
    collector: Collector,
    runner: IngestRunner,
    cursors: CursorStore,
    since: datetime,
    max_runs: int = MAX_RUNS,
) -> list[IngestStats]:
    """Rewind `collector`'s cursor to `since` and ingest until nothing new arrives."""
    cursors.save(collector.name, {CURSOR_KEY: since.isoformat()})

    runs: list[IngestStats] = []
    for _ in range(max_runs):
        stats = runner.run_once(collector)
        runs.append(stats)
        if stats.outcome is not Outcome.ok:
            # The cursor did not advance, so running again would just hammer a source
            # that is already failing. P1-1's backoff owns the retry, not this loop.
            break
        if stats.published == 0:
            break
    return runs


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 2

    config = SensorMeshConfig.from_env()
    blobs = s3_blob_store()
    connection = connect()
    sink = DeadLetterSink(
        producer=EventLogProducer[DeadLetter](confluent_producer()),
        blobs=blobs,
    )
    runner = IngestRunner(
        producer=EventLogProducer[RawReport](confluent_producer()),
        cursors=PostgresCursorStore(connection),
        raw_seen=PostgresRawSeenStore(connection),
        deadletter=sink,
    )
    cursors = PostgresCursorStore(connection)
    collector = COLLECTORS[args.source](
        blobs=blobs,
        deadletter=sink,
        ecosystems=config.osv_ecosystems,
    )

    runs = run_backfill(
        collector=collector, runner=runner, cursors=cursors, since=args.since
    )
    for stats in runs:
        print(
            f"{stats.source}: {stats.outcome} "
            f"reports={stats.reports} published={stats.published} "
            f"duplicates={stats.duplicates} dead_letters={stats.dead_letters}"
        )
    return 0 if runs and runs[-1].outcome is Outcome.ok else 1
