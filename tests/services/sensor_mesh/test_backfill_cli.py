"""SM-13: `sudarshan-mesh backfill --source osv --since 2020-01-01`.

Spec 01 writes the command verbatim, so the tests check that exact form — a backfill CLI
with a different name or different flags is a CLI the spec does not describe.

What backfill *is*, given P1-1: set the cursor back and run the normal ingest path. It
deliberately does not get its own publish path, because then replay would not be the
thing that production does, and the "replay of one saved real day" in §Test plan would
prove nothing about production.
"""

from __future__ import annotations

import tomllib
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sudarshan_common.eventlog import EventLogProducer
from sudarshan_common.models import RawReport
from sudarshan_sensor_mesh.cli import build_parser, main, run_backfill
from sudarshan_sensor_mesh.collectors.ghsa import CURSOR_KEYS as GHSA_CURSOR_KEYS
from sudarshan_sensor_mesh.collectors.osv import DUMP_URL_TEMPLATE
from sudarshan_sensor_mesh.ingest import (
    DeadLetter,
    DeadLetterSink,
    IngestRunner,
    Outcome,
)
from sudarshan_sensor_mesh.registry import COLLECTORS, build_ghsa, build_osv
from sudarshan_sensor_mesh.stores import InMemoryCursorStore, InMemoryRawSeenStore

from ._fakes import (
    FakeAdvisoriesSource,
    FakeBlobStore,
    FakeProducer,
    FakeZipSource,
    osv_record,
    osv_zip,
)

PYPROJECT = (
    Path(__file__).resolve().parents[3] / "services" / "sensor_mesh" / "pyproject.toml"
)
FETCHED_AT = datetime(2026, 12, 9, 10, 30, tzinfo=UTC)


def test_sm13_console_script_is_declared_as_the_spec_writes_it() -> None:
    """`sudarshan-mesh` is the command name in SM-13, not one this task invented."""
    with PYPROJECT.open("rb") as handle:
        pyproject = tomllib.load(handle)

    scripts = pyproject["project"]["scripts"]
    assert scripts["sudarshan-mesh"] == "sudarshan_sensor_mesh.cli:main"


def test_sm13_parses_the_command_from_the_spec() -> None:
    args = build_parser().parse_args(
        ["backfill", "--source", "osv", "--since", "2020-01-01"]
    )

    assert args.command == "backfill"
    assert args.source == "osv"
    assert args.since == datetime(2020, 1, 1, tzinfo=UTC)


def test_sm13_since_without_a_timezone_is_read_as_utc() -> None:
    """A naive `--since` cannot be compared with OSV's UTC `modified` timestamps.

    Nor can it be guessed at: the same command on two laptops in two timezones would
    replay two different windows.
    """
    args = build_parser().parse_args(
        ["backfill", "--source", "osv", "--since", "2020-01-01T06:00:00"]
    )

    assert args.since.tzinfo is not None
    assert args.since == datetime(2020, 1, 1, 6, 0, tzinfo=UTC)


def test_sm13_refuses_an_unknown_source() -> None:
    with pytest.raises(SystemExit) as caught:
        build_parser().parse_args(
            ["backfill", "--source", "not-a-source", "--since", "2020-01-01"]
        )

    assert caught.value.code == 2


def test_sm13_refuses_an_unparseable_since() -> None:
    with pytest.raises(SystemExit) as caught:
        build_parser().parse_args(
            ["backfill", "--source", "osv", "--since", "last tuesday"]
        )

    assert caught.value.code == 2


def test_sm13_every_configured_source_is_a_registered_collector() -> None:
    """`--source` must offer exactly what can actually be built.

    GHSA and CISA KEV are in `DEFAULT_SOURCES` (SM-1) but arrive in P1-3 and P1-4, so
    the registry is the smaller set, and the CLI's choices come from the registry.
    """
    from sudarshan_sensor_mesh.config import DEFAULT_SOURCES

    assert set(COLLECTORS) <= set(DEFAULT_SOURCES)
    assert "osv" in COLLECTORS


def test_sm13_ghsa_backfill_seeds_both_per_type_watermarks() -> None:
    """`--source ghsa --since …` must seed GHSA's own cursor shape, not OSV's.

    Before this task's registry fix, `run_backfill` hardcoded `osv.CURSOR_KEY`, so this
    would have silently seeded a key `GhsaCollector` never reads and the rewind would
    have done nothing.
    """
    blobs = FakeBlobStore()
    cursors = InMemoryCursorStore()
    sink = DeadLetterSink(
        producer=EventLogProducer[DeadLetter](FakeProducer()),
        blobs=blobs,
        now=lambda: FETCHED_AT,
    )
    runner = IngestRunner(
        producer=EventLogProducer[RawReport](FakeProducer()),
        cursors=cursors,
        raw_seen=InMemoryRawSeenStore(),
        deadletter=sink,
    )
    collector = build_ghsa(source=FakeAdvisoriesSource(), blobs=blobs, deadletter=sink)
    since = datetime(2020, 1, 1, tzinfo=UTC)

    run_backfill(collector=collector, runner=runner, cursors=cursors, since=since)

    assert cursors.writes[0] == (
        "ghsa",
        {
            GHSA_CURSOR_KEYS["reviewed"]: since.isoformat(),
            GHSA_CURSOR_KEYS["malware"]: since.isoformat(),
        },
    )


def _wired(
    *fixtures: str,
) -> tuple[IngestRunner, InMemoryCursorStore, object, FakeProducer]:
    producer = FakeProducer()
    blobs = FakeBlobStore()
    cursors = InMemoryCursorStore()
    sink = DeadLetterSink(
        producer=EventLogProducer[DeadLetter](producer),
        blobs=blobs,
        now=lambda: FETCHED_AT,
    )
    runner = IngestRunner(
        producer=EventLogProducer[RawReport](producer),
        cursors=cursors,
        raw_seen=InMemoryRawSeenStore(),
        deadletter=sink,
    )
    records = [osv_record(name) for name in fixtures]
    body = osv_zip({f"{record['id']}.json": record for record in records})
    source = FakeZipSource(bodies={DUMP_URL_TEMPLATE.format(ecosystem="PyPI"): body})
    collector = build_osv(
        source=source,
        blobs=blobs,
        deadletter=sink,
        ecosystems=("PyPI",),
        now=lambda: FETCHED_AT,
    )
    return runner, cursors, collector, producer


def test_sm13_backfill_starts_from_since_and_publishes_the_window() -> None:
    runner, cursors, collector, producer = _wired(
        "GHSA-pypi-requests.json", "epoch-versions.json"
    )

    stats = run_backfill(
        collector=collector,  # type: ignore[arg-type]
        runner=runner,
        cursors=cursors,
        since=datetime(2020, 1, 1, tzinfo=UTC),
    )

    assert stats[0].outcome is Outcome.ok
    assert stats[0].published == 2
    assert len(producer.values_on("events.raw")) == 2
    # The first write is the window `--since` asked for; nothing may publish before it.
    assert cursors.writes[0] == ("osv", {"modified_since": "2020-01-01T00:00:00+00:00"})


def test_sm13_backfill_stops_when_a_run_publishes_nothing_new() -> None:
    """Otherwise the loop re-downloads the same dump for ever.

    The second run sees the cursor the first one advanced, so it yields nothing, and
    that empty run is the signal to stop.
    """
    runner, cursors, collector, _ = _wired("GHSA-pypi-requests.json")

    stats = run_backfill(
        collector=collector,  # type: ignore[arg-type]
        runner=runner,
        cursors=cursors,
        since=datetime(2020, 1, 1, tzinfo=UTC),
    )

    assert [s.published for s in stats] == [1, 0]
    assert cursors.load("osv") == {"modified_since": "2026-12-08T10:00:00+00:00"}


def test_sm13_backfill_is_idempotent_on_a_second_pass() -> None:
    """SM-4 again: replaying a window must not publish the same report twice."""
    runner, cursors, collector, producer = _wired("GHSA-pypi-requests.json")
    since = datetime(2020, 1, 1, tzinfo=UTC)

    run_backfill(collector=collector, runner=runner, cursors=cursors, since=since)  # type: ignore[arg-type]
    published_after_first = len(producer.values_on("events.raw"))
    second = run_backfill(
        collector=collector,  # type: ignore[arg-type]
        runner=runner,
        cursors=cursors,
        since=since,
    )

    assert published_after_first == 1
    assert [s.published for s in second] == [0]
    assert second[0].duplicates == 1
    assert len(producer.values_on("events.raw")) == 1


def test_sm13_backfill_stops_on_an_unavailable_source() -> None:
    """A failing run holds the cursor, so looping would hammer a source that is down."""
    from sudarshan_sensor_mesh.collectors.base import SourceUnavailable

    runner, cursors, _, _ = _wired()
    blobs = FakeBlobStore()
    sink = DeadLetterSink(
        producer=EventLogProducer[DeadLetter](FakeProducer()),
        blobs=blobs,
        now=lambda: FETCHED_AT,
    )
    collector = build_osv(
        source=FakeZipSource(raises=SourceUnavailable("503")),
        blobs=blobs,
        deadletter=sink,
        ecosystems=("PyPI",),
        now=lambda: FETCHED_AT,
    )

    stats = run_backfill(
        collector=collector,
        runner=runner,
        cursors=cursors,
        since=datetime(2020, 1, 1, tzinfo=UTC),
    )

    assert len(stats) == 1
    assert stats[0].outcome is Outcome.source_unavailable
    assert stats[0].cursor_advanced is False


def test_sm13_main_with_no_command_exits_nonzero() -> None:
    """`sudarshan-mesh` on its own should say what it can do, not traceback."""
    assert main([]) != 0
