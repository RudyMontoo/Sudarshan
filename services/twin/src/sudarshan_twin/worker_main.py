"""P1-9d — DT-2's snapshot job as a process: `python -m sudarshan_twin.worker_main`.

`SnapshotWorker.run_once()` (P1-7) is one pass over `snapshot_queue`. Until now nothing
called it: compose ran one `twin` container serving the API, so a registered repo was
enqueued by `POST /repos` and then sat there. This module is the loop around that pass,
and the three things that only exist once there is a process.

**Idle polling, and nothing else.** `run_once` already owns failure: a snapshot that
raises is left `running` and recovered by the *next* pass's `requeue_stale`, and a row
past `max_attempts` is abandoned as `failed`. Adding a second backoff here would
duplicate retry logic that is already tested in `test_worker.py`. The loop adds exactly
one thing — a 5 s wait when a pass claimed nothing. The one case `run_once` does **not**
cover is a failure of the queue store itself (an unreachable Postgres raises out of
`claim()`, which nothing inside catches), so that is caught here, logged, and followed
by the same wait: without it the loop would spin at full CPU writing thousands of log
lines a second.

**Liveness that means the loop.** The health server runs in a thread, so it would answer
200 just as happily while the drain loop sat wedged in a `git fetch` that outlived its
timeout. `/healthz` therefore reports the `Heartbeat`: a monotonic timestamp the loop
updates after each completed pass *and* as each row is claimed. The beat deliberately
happens only after a pass that did **not** raise, so an unreachable Postgres also shows
up as a stale heartbeat — one mechanism for both halves of Rudra's condition, instead of
`/healthz` growing a database probe of its own. `/readyz` keeps the API's meaning.

**Graceful shutdown.** SIGTERM and SIGINT set the stop event; the loop checks it between
iterations. An in-flight snapshot therefore finishes instead of leaving its row
`running`, which would cost it one of its three attempts for nothing. The idle wait is
`Event.wait`, not `time.sleep`, so a signal during an idle interval is acted on at once
rather than up to five seconds later.

Migrations are **not** this process's job: compose's one-shot `db-schema` service runs
`python -m sudarshan_common.db` to completion before either twin container starts
(Rudra, 2026-12-16). A worker that migrated on boot would re-run DDL on every restart
and race a second replica for the same `schema_version` row.
"""

from __future__ import annotations

import logging
import signal
import threading
import time
import traceback
from collections.abc import Callable
from dataclasses import dataclass
from types import FrameType
from typing import Protocol
from urllib.parse import urlsplit

import uvicorn
from fastapi import FastAPI
from sudarshan_common.blobstore import s3_blob_store
from sudarshan_common.db import connect, postgres_dsn
from sudarshan_common.service import create_app

from sudarshan_twin.app import postgres_is_reachable
from sudarshan_twin.clone import GitCloner, scrub
from sudarshan_twin.config import TwinConfig
from sudarshan_twin.stores import (
    PostgresCallSiteStore,
    PostgresDependencyStore,
    PostgresOwnerStore,
    PostgresRepoStore,
    PostgresSnapshotQueueStore,
)
from sudarshan_twin.syft import SubprocessSyftRunner
from sudarshan_twin.worker import DrainResult, SnapshotWorker

logger = logging.getLogger(__name__)

SERVICE_NAME = "twin-worker"
HEALTH_PORT = 8000

STOP_SIGNALS: tuple[signal.Signals, ...] = (signal.SIGTERM, signal.SIGINT)


class Drainable(Protocol):
    """The one method the loop needs; `SnapshotWorker` satisfies it."""

    def run_once(self) -> DrainResult: ...


class Heartbeat:
    """When the drain loop last made progress.

    Monotonic on purpose: a wall clock that steps backwards (NTP, a laptop waking up)
    would make a healthy worker look stalled, or worse, a stalled one look healthy.
    """

    def __init__(
        self,
        *,
        budget_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._budget = budget_seconds
        self._clock = clock
        # Starts unset, not "now": a process that came up and never reached `run_once`
        # — a bad DSN, a store that hangs on connect — is not alive either.
        self._last: float | None = None

    def beat(self) -> None:
        self._last = self._clock()

    def age(self) -> float:
        """Seconds since the last beat; `inf` before the first one."""
        if self._last is None:
            return float("inf")
        return self._clock() - self._last

    def is_alive(self) -> bool:
        return self.age() <= self._budget


def secret_scrubber(*, github_token: str | None, dsn: str) -> Callable[[str], str]:
    """A redactor for every secret this process holds (DT-11).

    Two of them: the GitHub token (already scrubbed out of git's own output by
    `clone.py`, but a store traceback is a different code path) and the password inside
    `SUDARSHAN_POSTGRES_DSN`, which psycopg quotes back in some connection errors.
    """
    secrets = [github_token, urlsplit(dsn).password]

    def redact(text: str) -> str:
        for secret in secrets:
            text = scrub(text, secret)
        return text

    return redact


@dataclass(frozen=True)
class LoopStats:
    """What a run of the loop did. Returned for tests and for the shutdown log line."""

    passes: int = 0
    snapshots: int = 0
    errors: int = 0


def run_loop(
    *,
    worker: Drainable,
    heartbeat: Heartbeat,
    stop_event: threading.Event,
    poll_seconds: float,
    redact: Callable[[str], str],
    sleep: Callable[[float], bool] | None = None,
) -> LoopStats:
    """Drain the queue until `stop_event` is set.

    `sleep` defaults to `stop_event.wait`, which is what makes an idle worker react to
    SIGTERM immediately instead of after the poll interval.

    `redact` has no default on purpose: the one thing this loop logs that it did not
    write itself is a traceback from the store, and psycopg's connection errors can
    carry the DSN. A default of "no redaction" is a silent fallback that would hold
    until the first production incident (DT-11, `.claude/rules/python.md`).
    """
    wait = stop_event.wait if sleep is None else sleep
    passes = snapshots = errors = 0

    while not stop_event.is_set():
        try:
            result = worker.run_once()
        except Exception:
            # Not `run_once`'s own failures — it handles those per row — but a failure
            # of the queue store itself. Never swallowed (.claude/rules/python.md), and
            # never `logger.exception`: that formats the traceback *after* this code
            # runs, so there is no point at which the DSN could be redacted out of it.
            # Formatting it here and scrubbing the text keeps both the traceback and
            # DT-11.
            errors += 1
            passes += 1
            logger.error(
                "snapshot pass failed; retrying in %.1fs\n%s",
                poll_seconds,
                redact(traceback.format_exc()),
            )
            wait(poll_seconds)
            continue

        passes += 1
        snapshots += result.succeeded
        heartbeat.beat()

        if result.succeeded or result.failed or result.abandoned:
            logger.info(
                "snapshot pass: %d done, %d failed, %d abandoned",
                result.succeeded,
                result.failed,
                result.abandoned,
            )
            continue  # more may have arrived while this pass ran

        wait(poll_seconds)

    return LoopStats(passes=passes, snapshots=snapshots, errors=errors)


def build_health_app(
    heartbeat: Heartbeat, *, readiness: Callable[[], bool] = postgres_is_reachable
) -> FastAPI:
    """`/healthz` for the loop, `/readyz` for Postgres (the API's meaning)."""
    return create_app(SERVICE_NAME, readiness=readiness, liveness=heartbeat.is_alive)


def serve_health(app: FastAPI, *, port: int = HEALTH_PORT) -> threading.Thread:
    """Run the health app in a daemon thread, leaving the main thread to the loop.

    A daemon thread so a stopped loop cannot be kept alive by its own healthcheck
    server: once `main` returns, the process exits.
    """
    server = uvicorn.Server(
        uvicorn.Config(app, host="0.0.0.0", port=port, log_level="warning")  # noqa: S104
    )
    thread = threading.Thread(target=server.run, name="twin-worker-health", daemon=True)
    thread.start()
    return thread


def install_signal_handlers(
    stop_event: threading.Event,
) -> dict[signal.Signals, Callable[[int, FrameType | None], None] | int | None]:
    """SIGTERM/SIGINT → set the stop event. Returns the handlers they replaced."""
    previous: dict[
        signal.Signals, Callable[[int, FrameType | None], None] | int | None
    ] = {}

    def handle(number: int, frame: FrameType | None) -> None:
        logger.info(
            "received %s; finishing the current snapshot", signal.Signals(number).name
        )
        stop_event.set()

    for number in STOP_SIGNALS:
        previous[number] = signal.getsignal(number)
        signal.signal(number, handle)
    return previous


def main() -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )
    config = TwinConfig.from_env()
    stop_event = threading.Event()
    install_signal_handlers(stop_event)

    heartbeat = Heartbeat(budget_seconds=config.worker_heartbeat_seconds)
    serve_health(build_health_app(heartbeat))

    connection = connect()
    worker = SnapshotWorker(
        repos=PostgresRepoStore(connection),
        dependencies=PostgresDependencyStore(connection),
        call_sites=PostgresCallSiteStore(connection),
        owners=PostgresOwnerStore(connection),
        queue=PostgresSnapshotQueueStore(connection),
        cloner=GitCloner(
            token=config.github_token,
            timeout_seconds=config.snapshot_timeout_seconds,
            max_bytes=config.snapshot_max_bytes,
        ),
        syft=SubprocessSyftRunner(
            syft_path=config.syft_path,
            timeout_seconds=config.snapshot_timeout_seconds,
        ),
        blobs=s3_blob_store(),
        max_attempts=config.snapshot_max_attempts,
        on_progress=heartbeat.beat,
    )

    logger.info(
        "twin worker starting: poll=%.1fs liveness budget=%.0fs max attempts=%d",
        config.snapshot_poll_seconds,
        config.worker_heartbeat_seconds,
        config.snapshot_max_attempts,
    )
    try:
        stats = run_loop(
            worker=worker,
            heartbeat=heartbeat,
            stop_event=stop_event,
            poll_seconds=config.snapshot_poll_seconds,
            redact=secret_scrubber(
                github_token=config.github_token, dsn=postgres_dsn()
            ),
        )
    finally:
        connection.close()

    logger.info(
        "twin worker stopped after %d pass(es): %d snapshot(s), %d store error(s)",
        stats.passes,
        stats.snapshots,
        stats.errors,
    )
    return 0


if __name__ == "__main__":  # pragma: no cover - the container's command
    raise SystemExit(main())
