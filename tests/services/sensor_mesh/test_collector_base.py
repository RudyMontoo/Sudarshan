"""The collector contract (spec 01 §Interfaces) and its two failure exceptions.

The last tests here pin the code to the spec text: PROP-005 added `cursor_after` to
both, and the point of approving it as a proposal rather than a quiet divergence is that
they stay in step.
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from sudarshan_sensor_mesh.collectors.base import (
    Collector,
    MalformedPayload,
    SourceUnavailable,
)

from ._fakes import FakeCollector

SPEC = Path(__file__).resolve().parents[3] / "specs" / "01-sensor-mesh.md"

if TYPE_CHECKING:  # pragma: no cover - a type-level assertion, never executed

    def _p1_1_the_fake_satisfies_the_protocol(fake: FakeCollector) -> None:
        """If the Protocol gains a member, the fake stops type-checking."""
        _collector: Collector = fake


def test_the_protocol_has_the_four_members_the_spec_declares() -> None:
    collector = FakeCollector()
    assert isinstance(collector.name, str)
    assert isinstance(collector.base_trust, float)
    assert isinstance(collector.schedule, timedelta)
    assert callable(collector.fetch)
    assert callable(collector.cursor_after)


def test_a_collector_is_recognised_at_runtime() -> None:
    """`runtime_checkable`, so a registry can reject a half-built collector."""
    assert isinstance(FakeCollector(), Collector)
    assert not isinstance(object(), Collector)


def test_source_unavailable_carries_no_retry_after_by_default() -> None:
    """Most 5xx responses say nothing about when to come back."""
    exc = SourceUnavailable("503 from OSV")
    assert exc.retry_after is None
    assert "503" in str(exc)


def test_source_unavailable_carries_the_sources_own_retry_after() -> None:
    assert SourceUnavailable("429", retry_after=30.0).retry_after == 30.0


def test_malformed_payload_keeps_the_reason_the_id_and_the_evidence() -> None:
    """All three are needed: the dead letter is `{reason, payload_uri}` keyed by id."""
    exc = MalformedPayload("not JSON", source_id="page-2", payload="<html>502</html>")
    assert exc.reason == "not JSON"
    assert exc.source_id == "page-2"
    assert exc.payload == "<html>502</html>"
    assert str(exc) == "not JSON"


@pytest.mark.parametrize(
    "member",
    [
        "name: str",
        "base_trust: float",
        "schedule: timedelta",
        "def fetch(",
        "def cursor_after(",
    ],
)
def test_the_spec_and_the_code_declare_the_same_protocol(member: str) -> None:
    """Spec 01 §Interfaces is the source of truth; PROP-005 changed both together."""
    spec_text = SPEC.read_text(encoding="utf-8")
    assert member in spec_text, f"spec 01 no longer declares {member!r}"


def test_the_spec_records_that_cursor_after_came_from_prop_005() -> None:
    """A spec edit without its proposal is the thing RULEBOOK §7 exists to prevent."""
    spec_text = SPEC.read_text(encoding="utf-8")
    proposals = (SPEC.parent.parent / "logs" / "PROPOSALS.md").read_text(
        encoding="utf-8"
    )
    assert "PROP-005" in spec_text
    assert "## PROP-005" in proposals
    assert "Status: approved" in proposals.split("## PROP-005")[1].split("\n")[1]
