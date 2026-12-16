"""DT-2 — the snapshot worker: drain `snapshot_queue`, one claim at a time.

Separate from the API process on purpose. A snapshot is minutes of clone-and-scan, and
the webhook has to answer GitHub in seconds (PROP-012); putting the two in one request
would mean a delivery timeout and, because GitHub does not retry on its own, a repo that
silently never gets snapshotted.

Failure handling is deliberately plain: a snapshot that raises is marked `failed` and
left alone. `attempts` counts how often a row has been claimed, so a poison push — a
repo
that is too large, or a commit that no longer exists — stops after `max_attempts`
instead
of being retried forever at the front of the queue.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from sudarshan_twin.clone import RepoCloner
from sudarshan_twin.snapshot import SbomBlobStore, SnapshotResult, take_snapshot
from sudarshan_twin.stores import (
    CallSiteStore,
    DependencyStore,
    OwnerStore,
    RepoStore,
    SnapshotQueueStore,
)
from sudarshan_twin.syft import SyftRunner

logger = logging.getLogger(__name__)

DEFAULT_MAX_ATTEMPTS = 3


@dataclass(frozen=True)
class DrainResult:
    """What one pass over the queue did.

    Maps to spec 02 §Metrics: `succeeded` + `failed` are
    `sudarshan_twin_snapshot_failures_total`'s two sides, and each `SnapshotResult`
    carries the `sudarshan_twin_snapshot_seconds` sample.
    """

    succeeded: int = 0
    failed: int = 0
    abandoned: int = 0
    results: tuple[SnapshotResult, ...] = ()


class SnapshotWorker:
    """Claims queued snapshots and runs them."""

    def __init__(
        self,
        *,
        repos: RepoStore,
        dependencies: DependencyStore,
        call_sites: CallSiteStore,
        owners: OwnerStore,
        queue: SnapshotQueueStore,
        cloner: RepoCloner,
        syft: SyftRunner,
        blobs: SbomBlobStore,
        workspace: Path | None = None,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        on_progress: Callable[[], None] | None = None,
    ) -> None:
        self._repos = repos
        self._dependencies = dependencies
        self._call_sites = call_sites
        self._owners = owners
        self._queue = queue
        self._cloner = cloner
        self._syft = syft
        self._blobs = blobs
        self._workspace = workspace
        self._max_attempts = max_attempts
        # P1-9d: called as each row is claimed, so the process around this worker can
        # say "still alive" *during* a pass. One pass can be an hour of slow repos, and
        # a liveness signal that only fires between passes cannot tell that apart from
        # a wedged loop. Optional, because nothing but `worker_main` has an opinion.
        self._on_progress = on_progress

    def run_once(self) -> DrainResult:
        """Drain every queued row. Returns the counts.

        Claims are taken one at a time rather than in a batch: `claim` marks the row
        `running` as it hands it over, so a crash mid-snapshot leaves exactly one row
        unfinished instead of a whole batch in limbo.

        The pass opens by recovering rows left `running` by the previous one — a crash,
        or a snapshot that raised. That is also what bounds the loop: a failing row
        stays
        `running` for the rest of this pass, so it cannot be re-claimed here and spend
        every one of its `attempts` in a single burst.
        """
        succeeded = failed = abandoned = 0
        results: list[SnapshotResult] = []
        recovered = self._queue.requeue_stale()
        if recovered:
            logger.info(
                "requeued %d snapshot(s) left running by a previous pass", recovered
            )

        while (claimed := self._queue.claim()) is not None:
            if self._on_progress is not None:
                self._on_progress()

            if claimed.attempts > self._max_attempts:
                # Poison row: it has been tried enough. `failed` is terminal, so it will
                # not be claimed again, and the next push for the repo starts fresh.
                logger.warning(
                    "abandoning snapshot after %d attempts: repo=%s commit=%s",
                    claimed.attempts,
                    claimed.repo_id,
                    claimed.commit,
                )
                self._queue.finish(
                    claimed.repo_id, commit=claimed.commit, state="failed"
                )
                abandoned += 1
                continue

            try:
                result = take_snapshot(
                    repo_id=claimed.repo_id,
                    commit=claimed.commit,
                    repo_store=self._repos,
                    dependency_store=self._dependencies,
                    call_site_store=self._call_sites,
                    owner_store=self._owners,
                    cloner=self._cloner,
                    syft=self._syft,
                    blobs=self._blobs,
                    workspace=self._workspace,
                )
            except Exception:
                # Re-raised nowhere: one bad repo must not stop the queue. The row is
                # deliberately **left `running`** — `requeue_stale` at the top of the
                # next pass is what retries it, which keeps this pass from re-claiming
                # it and burning every attempt at once. `exception()` keeps the
                # traceback
                # in the log; never swallowed silently (`.claude/rules/python.md`).
                logger.exception(
                    "snapshot failed: repo=%s commit=%s attempt=%d",
                    claimed.repo_id,
                    claimed.commit,
                    claimed.attempts,
                )
                failed += 1
                continue

            self._queue.finish(claimed.repo_id, commit=claimed.commit, state="done")
            results.append(result)
            succeeded += 1

        return DrainResult(
            succeeded=succeeded,
            failed=failed,
            abandoned=abandoned,
            results=tuple(results),
        )
