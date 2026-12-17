"""Fakes for the Filters tests.

Same shape as `tests/services/sensor_mesh/_fakes.py`: small builders with safe
defaults, so each test states only the field it is about and a reader can tell the
subject of the test from its arguments.

Nothing here fakes the unit under test (RULEBOOK §4.7). The version rules, the
reachability rules, the rank and the routing all run for real; only the twin's rows,
the event-log producer and the clock are stand-ins.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sudarshan_common.eventlog import Topic
from sudarshan_common.models import (
    CanonicalEvent,
    EventType,
    PackageSubject,
    Severity,
    SourceRef,
    Subject,
    VersionRange,
)
from sudarshan_filters.reachability import CallSite
from sudarshan_filters.rows import Dependency


def dependency(
    *,
    ecosystem: str = "pypi",
    package: str = "pyyaml",
    version: str = "5.3",
    manifest_path: str = "requirements.txt",
    direct: bool = True,
    scope: str = "runtime",
    purl: str = "",
    pinned: bool = True,
    vendored: bool = False,
) -> Dependency:
    """One `dependency` row as the twin would have written it (spec 02 §Tables)."""
    return Dependency(
        ecosystem=ecosystem,
        package=package,
        version=version,
        manifest_path=manifest_path,
        direct=direct,
        scope=scope,
        purl=purl or f"pkg:{ecosystem}/{package}@{version}",
        pinned=pinned,
        vendored=vendored,
    )


def call_site(
    symbol: str,
    *,
    package: str = "yaml",
    file: str = "app/loader.py",
    line: int = 12,
) -> CallSite:
    return CallSite(package=package, symbol=symbol, file=file, line=line)


def package_subject(
    *,
    ecosystem: str = "pypi",
    name: str = "pyyaml",
    ranges: list[VersionRange] | None = None,
    symbols: list[str] | None = None,
) -> PackageSubject:
    return PackageSubject(
        kind="package",
        ecosystem=ecosystem,  # type: ignore[arg-type]
        name=name,
        ranges=ranges
        if ranges is not None
        else [VersionRange(introduced="5.0", fixed="6.0.1")],
        symbols=symbols or [],
    )


def event(
    *,
    event_id: UUID | None = None,
    version: int = 1,
    event_type: EventType = EventType.vulnerability,
    subject: Subject | None = None,
    aliases: list[str] | None = None,
    severity: Severity | None = Severity.high,
    epss: float | None = None,
    exploited: bool = False,
    trust: float = 0.9,
    lane: str = "normal",
    withdrawn: datetime | None = None,
) -> CanonicalEvent:
    """A `CanonicalEvent` as the dedup worker publishes it (spec 01, SM-5 … SM-8)."""
    now = datetime(2026, 12, 15, 9, 0, tzinfo=UTC)
    return CanonicalEvent(
        event_id=event_id or uuid4(),
        version=version,
        event_type=event_type,
        subject=subject if subject is not None else package_subject(),
        aliases=aliases if aliases is not None else ["CVE-2026-1"],
        severity=severity,
        epss=epss,
        exploited=exploited,
        trust=trust,
        sources=[
            SourceRef(source="osv", source_id="PYSEC-2026-1", url=None, trust=0.9)
        ],
        lane=lane,  # type: ignore[arg-type]
        first_seen_at=now,
        updated_at=now,
        withdrawn=withdrawn,
    )


@dataclass
class FakeProducer:
    """Records what was published, per topic, in order.

    The real `TypedProducer` is a Protocol over confluent-kafka (F0-5), so a recording
    stand-in is a drop-in and the tests stay offline.
    """

    published: list[tuple[Topic, str, object]] = field(default_factory=list)
    flushed: int = 0

    def publish(self, topic: Topic, key: str, value: object) -> None:
        self.published.append((topic, key, value))

    def flush(self, timeout: float | None = None) -> int:
        self.flushed += 1
        return 0

    def topics(self) -> list[Topic]:
        return [topic for topic, _, _ in self.published]

    def on(self, topic: Topic) -> list[object]:
        return [value for published, _, value in self.published if published == topic]
