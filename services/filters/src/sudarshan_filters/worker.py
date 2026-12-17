"""The Filters worker — FI-1 … FI-9, no LLM anywhere in it (ADR-006).

Consumes `events.canonical.critical` and `events.canonical.normal`, produces
`work.bump` / `work.judge` / `work.notice` / `work.withdraw`, and records every
decision in `match` (FI-8).

**Critical first, always.** ADR-004 measured FIFO at a 23-minute p99 wait for critical
events and lane-first at 0 minutes, and spec 03 §Interfaces says the critical topic is
consumed "always first". `run_once` therefore drains critical to exhaustion before it
looks at normal — not interleaved, not round-robin.

**Metrics are returned, not exported.** `prometheus_client` is not a dependency yet;
P4-4 wires the export. The counters are named exactly as spec 03 §Metrics writes them
so that wiring is a rename-free change, and so P1-11 can read real funnel rates off
them. Same shape as `services/twin/snapshot.py`, which says so in its own docstring.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from typing import Protocol
from uuid import UUID

from sudarshan_common.eventlog import Topic
from sudarshan_common.models import CanonicalEvent, PackageSubject

from sudarshan_filters.items import WithdrawItem, WorkItem
from sudarshan_filters.lookup import (
    SubjectNotSupportedInV1,
    affected_repos,
)
from sudarshan_filters.matching import Match, match_repo
from sudarshan_filters.rank import Weights
from sudarshan_filters.reachability import CallSite
from sudarshan_filters.rows import Dependency
from sudarshan_filters.stores import MatchRow, MatchStore

#: spec 03 §Metrics, minus the `sudarshan_filter_` prefix and `_total` suffix that
#: P4-4's exporter adds. Pre-seeded so a funnel stage that fired zero times still
#: appears as 0 rather than vanishing from the dict.
COUNTERS = ("events_in", "index_hits", "version_affected", "reachable", "routed")


class TwinLookup(Protocol):
    """The whole Digital Twin surface Filters reads: `dependency` + `call_site`.

    Structural, for the reason `lookup.py` gives: the two services talk through the
    database and the event log, never by direct call.
    """

    def repos_for_package(self, ecosystem: str, package: str) -> list[UUID]: ...
    def dependencies_for(self, repo_id: UUID) -> list[Dependency]: ...
    def call_sites_for(self, repo_id: UUID, package: str) -> list[CallSite]: ...


class WorkProducer(Protocol):
    """The slice of F0-5's `TypedProducer` this worker uses."""

    def publish(self, topic: Topic, key: str, value: object) -> None: ...


class FilterWorker:
    """One pass of the Filters stage.

    Takes its collaborators rather than building them, so every test below runs with
    in-memory stores and a recording producer and no network (`.claude/rules/
    python.md`).
    """

    def __init__(
        self,
        *,
        twin: TwinLookup,
        producer: WorkProducer,
        matches: MatchStore,
        weights: Weights | None = None,
    ) -> None:
        self._twin = twin
        self._producer = producer
        self._matches = matches
        self._weights = weights or Weights()
        self.counts: Counter[str] = Counter({name: 0 for name in COUNTERS})
        self._withdrawn: set[tuple[UUID, int]] = set()

    # ------------------------------------------------------------------ FI-8 key

    @staticmethod
    def key_for(*, event_id: UUID, event_version: int, repo_id: UUID) -> str:
        """FI-8's idempotency key, and Rudra's condition (3): the version is in it.

        Without `event_version` a late-KEV upgrade (P1-4 §8a) — the same event and
        repo at a higher version, now known-exploited — would be swallowed as a
        duplicate of the match we already made, and the critical-lane re-route would
        never reach Delivery.
        """
        return f"{event_id}:{event_version}:{repo_id}"

    # -------------------------------------------------------------- the main path

    def run_once(
        self,
        *,
        critical: Sequence[CanonicalEvent] = (),
        normal: Sequence[CanonicalEvent] = (),
    ) -> None:
        """ADR-004: drain the critical lane to exhaustion, then the normal lane."""
        for event in critical:
            self.handle(event)
        for event in normal:
            self.handle(event)

    def handle(self, event: CanonicalEvent) -> None:
        """FI-1 … FI-9 for one canonical event."""
        self.counts["events_in"] += 1

        if event.withdrawn:
            return self.handle_withdrawal(event)

        try:
            repo_ids = affected_repos(event.subject, self._twin)
        except SubjectNotSupportedInV1 as exc:
            # Task log §7 decision 6: a v2/v3 subject in v1 means a collector shipped
            # ahead of its phase. Visible on `review.queue`, never swallowed — and not
            # on `work.notice`, which no v1 consumer reads.
            self._publish(
                Topic.review_queue,
                str(event.event_id),
                {
                    "kind": "subject_not_supported",
                    "event_id": str(event.event_id),
                    "event_version": event.version,
                    "detail": str(exc),
                },
            )
            return

        if not repo_ids:
            # The common, cheap case ADR-006 depends on: most advisories name a
            # package nobody here depends on, and they stop at the index.
            return

        subject = event.subject
        assert isinstance(subject, PackageSubject)  # guaranteed by affected_repos

        for repo_id in repo_ids:
            self.counts["index_hits"] += 1

            if self._is_superseded(event, repo_id):
                continue

            match = match_repo(
                repo_id=repo_id,
                subject=subject,
                event_type=event.event_type,
                dependencies=self._dependencies(repo_id),
                call_sites=self._call_sites(repo_id, subject.name),
                severity=event.severity,
                epss=event.epss,
                exploited=event.exploited,
                trust=event.trust,
                weights=self._weights,
            )
            if match is None:
                # The version rules cleared this repo. The only way out of the funnel.
                continue

            self.counts["version_affected"] += 1
            self.counts["reachable"] += 1
            self.counts["routed"] += 1

            item = WorkItem.build(
                event_id=event.event_id,
                event_version=event.version,
                lane=event.lane,
                match=match,
            )
            self._record(event, match, item)
            self._publish(match.route.topic, str(event.event_id), item)

    def _is_superseded(self, event: CanonicalEvent, repo_id: UUID) -> bool:
        """FI-8: skip a replay, and skip a version older than one already handled.

        Two distinct cases, and the second is not an optimisation: Redpanda orders
        messages per partition, not across them, so a v1 can genuinely arrive after a
        v2. Letting it through would overwrite the newer answer with a stale one.
        """
        if self._matches.seen(
            event_id=event.event_id, event_version=event.version, repo_id=repo_id
        ):
            return True
        highest = self._matches.highest_version(event.event_id)
        return highest is not None and event.version < highest

    def _record(self, event: CanonicalEvent, match: Match, item: WorkItem) -> None:
        self._matches.save(
            MatchRow(
                event_id=event.event_id,
                event_version=event.version,
                repo_id=match.repo_id,
                manifests=match.manifests,
                installed=match.installed,
                reachability=match.reachability.verdict.value,
                rank=match.rank,
                route=match.route.value,
                item=item.model_dump(mode="json"),
            )
        )

    # -------------------------------------------------------------------- FI-9

    def handle_withdrawal(self, event: CanonicalEvent) -> None:
        """FI-9: "Withdrawn event → emit `work.withdraw` so Delivery closes/updates
        open suggestions."

        `handle` routes here once `event.withdrawn` is set (PROP-011, ROADMAP P1-9b:
        unanimous across the cluster's sources, not sticky — see
        `sudarshan_sensor_mesh.canonical`'s module docstring). An un-withdraw clears
        the flag and republishes with a bumped version, so it simply falls through to
        `handle`'s ordinary path again next time — no separate branch needed for it.
        """
        token = (event.event_id, event.version)
        if token in self._withdrawn:
            # At-least-once delivery: Delivery must not be told twice to close the
            # same suggestions.
            return
        self._withdrawn.add(token)
        self._publish(
            Topic.work_withdraw,
            str(event.event_id),
            WithdrawItem(event_id=event.event_id, event_version=event.version),
        )

    # ------------------------------------------------------------------ plumbing

    def _dependencies(self, repo_id: UUID) -> list[Dependency]:
        return list(self._twin.dependencies_for(repo_id))

    def _call_sites(self, repo_id: UUID, package: str) -> list[CallSite]:
        return list(self._twin.call_sites_for(repo_id, package))

    def _publish(self, topic: Topic, key: str, value: object) -> None:
        publish = self._producer.publish
        publish(topic, key, value)
