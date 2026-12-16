"""P1-9d — the twin worker as a real process: loop, liveness, graceful shutdown.

DT-2 says "snapshot job per push". P1-7 built the job (`SnapshotWorker.run_once`); this
is the process that calls it, and the things that only exist once there is a process:
an idle poll interval, a stop signal, and a `/healthz` that answers for the *loop*
rather than for the HTTP thread that serves it.

No real signals, no real sleeping and no Postgres here: the loop takes its sleeper and
the heartbeat takes its clock, which is the same seam `syft.py` uses for `subprocess`.
"""

from __future__ import annotations

import inspect
import logging
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sudarshan_twin import worker_main
from sudarshan_twin.stores import (
    InMemoryCallSiteStore,
    InMemoryDependencyStore,
    InMemoryOwnerStore,
    InMemoryRepoStore,
    InMemorySnapshotQueueStore,
)
from sudarshan_twin.worker import DrainResult, SnapshotWorker
from sudarshan_twin.worker_main import (
    Heartbeat,
    build_health_app,
    install_signal_handlers,
    run_loop,
    secret_scrubber,
)

from tests._support import fake_secret
from tests.services.twin.test_worker import FakeBlobStore, FakeCloner, FakeSyft


def no_redaction(text: str) -> str:
    """`run_loop`'s `redact` for the tests that are not about secrets.

    Spelled out per call rather than defaulted in `worker_main`: a default of "do not
    redact" is exactly the silent fallback DT-11 cannot afford.
    """
    return text


def compose_dsn_carrying(password: str) -> str:
    """The DSN the worker really gets in compose, carrying `password`.

    Assembled by the code under test rather than written out as
    `f"postgresql://user:{password}@host/db"`, because that f-string is a committed
    `user:password@host` shape and a scanner cannot tell a test from production — the
    same reason `db.py` builds the laptop default from parts and `blobstore.py`
    assembles its variable names from `_ENV_PREFIX` (PR #6). The resolved string is
    identical, and `tests/test_db_schema.py` pins what `default_postgres_dsn` returns.
    """
    from sudarshan_common.db import (
        POSTGRES_HOST_ENV_VAR,
        POSTGRES_PASSWORD_ENV_VAR,
        default_postgres_dsn,
    )

    return default_postgres_dsn(
        {POSTGRES_PASSWORD_ENV_VAR: password, POSTGRES_HOST_ENV_VAR: "postgres"}
    )


class RecordingSleeper:
    """Stands in for `stop_event.wait`: records the interval, never actually waits."""

    def __init__(self) -> None:
        self.intervals: list[float] = []

    def __call__(self, seconds: float) -> bool:
        self.intervals.append(seconds)
        return False


class StubWorker:
    """A `run_once` whose outcome each pass is scripted.

    `passes` is what makes every test terminate: the loop has no iteration cap of its
    own — stopping is the stop event's job, exactly as it is in the container.
    """

    def __init__(
        self,
        *,
        results: list[DrainResult | Exception],
        stop_event: threading.Event,
    ) -> None:
        self._results = results
        self._stop_event = stop_event
        self.passes = 0

    def run_once(self) -> DrainResult:
        outcome = self._results[min(self.passes, len(self._results) - 1)]
        self.passes += 1
        if self.passes >= len(self._results):
            self._stop_event.set()
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def real_worker(
    *, queue: InMemorySnapshotQueueStore, repos: InMemoryRepoStore, workspace: Path
) -> SnapshotWorker:
    return SnapshotWorker(
        repos=repos,
        dependencies=InMemoryDependencyStore(),
        call_sites=InMemoryCallSiteStore(),
        owners=InMemoryOwnerStore(),
        queue=queue,
        cloner=FakeCloner(),
        syft=FakeSyft(),
        blobs=FakeBlobStore(),
        workspace=workspace,
    )


# --------------------------------------------------------------------- the drain loop


def test_dt2_the_loop_drains_the_queue_until_it_is_stopped(tmp_path: Path) -> None:
    """The whole point of P1-9d: a queued push becomes a snapshot with no API call."""
    repos = InMemoryRepoStore()
    queue = InMemorySnapshotQueueStore()
    repo_id = repos.register(url="https://github.com/o/r", default_branch="main").id
    queue.enqueue(repo_id, commit="a" * 40, committed_at=None)

    stop_event = threading.Event()
    worker = real_worker(queue=queue, repos=repos, workspace=tmp_path)

    def sleeper(seconds: float) -> bool:
        stop_event.set()  # the queue is empty now; one idle pass is enough
        return True

    stats = run_loop(
        worker=worker,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
        sleep=sleeper,
    )

    assert queue.state_of(repo_id, "a" * 40) == "done"
    assert stats.snapshots == 1


def test_p1_9d_the_loop_sleeps_only_when_the_pass_claimed_nothing() -> None:
    """Back-to-back work must not wait 5 s between two queued pushes (spec 02 §Done
    when: a push updates the twin within 2 minutes)."""
    stop_event = threading.Event()
    sleeper = RecordingSleeper()
    worker = StubWorker(
        results=[DrainResult(succeeded=1), DrainResult(succeeded=1), DrainResult()],
        stop_event=stop_event,
    )

    run_loop(
        worker=worker,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
        sleep=sleeper,
    )

    assert worker.passes == 3
    assert sleeper.intervals == [5.0], "only the empty pass should sleep"


def test_p1_9d_an_idle_sleep_is_interrupted_by_a_stop() -> None:
    """`stop_event.wait`, not `time.sleep`: SIGTERM during an idle interval must not
    wait the interval out. A poll interval of an hour makes the difference obvious."""
    stop_event = threading.Event()
    stop_event.set()
    worker = StubWorker(results=[DrainResult(), DrainResult()], stop_event=stop_event)

    started = time.monotonic()
    run_loop(
        worker=worker,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=3600.0,
        redact=no_redaction,
    )

    assert time.monotonic() - started < 5.0


def test_p1_9d_a_raising_store_does_not_hot_loop(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Nothing inside `run_once` catches a *store* failure, so a dead Postgres raises
    out of it. Without a sleep on that path the loop would spin at full CPU and fill
    the log at thousands of lines a second (Rudra's condition, 2026-12-16)."""
    stop_event = threading.Event()
    sleeper = RecordingSleeper()
    boom = RuntimeError("connection refused")
    worker = StubWorker(results=[boom, boom, boom, boom], stop_event=stop_event)

    with caplog.at_level(logging.ERROR):
        stats = run_loop(
            worker=worker,
            heartbeat=Heartbeat(budget_seconds=60.0),
            stop_event=stop_event,
            poll_seconds=5.0,
            redact=no_redaction,
            sleep=sleeper,
        )

    assert worker.passes == 4
    assert sleeper.intervals == [5.0, 5.0, 5.0, 5.0], "every failed pass must back off"
    assert stats.errors == 4
    assert "connection refused" in caplog.text


def test_dt11_a_crash_logs_no_secret(caplog: pytest.LogCaptureFixture) -> None:
    """DT-11 and RULEBOOK §9: the DSN carries a password and the environment carries a
    GitHub token, so a traceback out of psycopg must not put either in the log.

    This is why `run_loop` formats the traceback itself instead of calling
    `logger.exception`: `exception()` renders it inside the logging machinery, after
    the last point at which this process could have redacted anything.
    """
    password = fake_secret("postgres-password")
    token = fake_secret("github-token")
    stop_event = threading.Event()
    worker = StubWorker(
        results=[
            RuntimeError(
                f'connection to server failed: password="{password}" authentication'
            )
        ],
        stop_event=stop_event,
    )

    with caplog.at_level(logging.DEBUG):
        run_loop(
            worker=worker,
            heartbeat=Heartbeat(budget_seconds=60.0),
            stop_event=stop_event,
            poll_seconds=5.0,
            redact=secret_scrubber(
                github_token=token,
                dsn=compose_dsn_carrying(password),
            ),
            sleep=RecordingSleeper(),
        )

    assert password not in caplog.text
    assert "connection to server failed" in caplog.text, (
        "redaction must not cost the operator the error itself"
    )


def test_dt11_the_scrubber_covers_both_the_dsn_password_and_the_token() -> None:
    password = fake_secret("postgres-password")
    token = fake_secret("github-token")
    redact = secret_scrubber(
        github_token=token,
        dsn=compose_dsn_carrying(password),
    )

    cleaned = redact(f"url=https://x-access-token:{token}@github.com pw={password}")

    assert password not in cleaned and token not in cleaned


def test_dt11_a_dsn_without_a_password_is_not_a_scrubber_that_redacts_everything() -> (
    None
):
    """`scrub` on an empty needle would rewrite every character; `clone.py` already
    guards that, and this pins it for the DSN path too."""
    redact = secret_scrubber(
        github_token=None, dsn="postgresql://sudarshan@postgres:5432/sudarshan"
    )

    assert redact("nothing secret here") == "nothing secret here"


def test_p1_9d_the_worker_never_applies_the_schema() -> None:
    """Rudra, 2026-12-16: the one-shot `db-schema` compose service owns migrations.

    A worker that migrated on boot would re-run DDL on every restart and race a second
    replica for the same `schema_version` row.
    """
    source = inspect.getsource(worker_main)
    assert "apply_schema" not in source
    assert "schema_files" not in source


# ------------------------------------------------------------------ graceful shutdown


@pytest.mark.parametrize("signal_name", ["SIGTERM", "SIGINT"])
def test_p1_9d_a_stop_signal_sets_the_stop_event(signal_name: str) -> None:
    """Both signals compose can send: SIGTERM on `docker compose stop`, SIGINT on a
    Ctrl-C in the foreground. The handler only flips a flag — doing the shutdown inside
    a signal handler would interrupt whatever `git` call was in flight."""
    import signal as signal_module

    stop_event = threading.Event()
    previous = install_signal_handlers(stop_event)
    try:
        number = getattr(signal_module, signal_name)
        handler = signal_module.getsignal(number)
        assert callable(handler)

        handler(number, None)

        assert stop_event.is_set()
    finally:
        for restored, handler in previous.items():
            signal_module.signal(restored, handler)


def test_p1_9d_a_snapshot_in_flight_when_the_signal_arrives_still_finishes(
    tmp_path: Path,
) -> None:
    """The guarantee graceful shutdown actually buys: a row claimed before the signal
    ends `done`. Killed half way it would stay `running`, which costs it one of its
    three attempts and delays it to the next process's `requeue_stale`."""
    repos = InMemoryRepoStore()
    queue = InMemorySnapshotQueueStore()
    repo_id = repos.register(url="https://github.com/o/r", default_branch="main").id
    queue.enqueue(repo_id, commit="a" * 40, committed_at=None)
    stop_event = threading.Event()

    class SignalledMidClone(FakeCloner):
        def clone(self, *, url: str, commit: str, into: Path) -> Any:
            stop_event.set()  # SIGTERM lands here, inside the snapshot
            return super().clone(url=url, commit=commit, into=into)

    worker = SnapshotWorker(
        repos=repos,
        dependencies=InMemoryDependencyStore(),
        call_sites=InMemoryCallSiteStore(),
        owners=InMemoryOwnerStore(),
        queue=queue,
        cloner=SignalledMidClone(),
        syft=FakeSyft(),
        blobs=FakeBlobStore(),
        workspace=tmp_path,
    )

    stats = run_loop(
        worker=worker,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
        sleep=RecordingSleeper(),
    )

    assert queue.state_of(repo_id, "a" * 40) == "done"
    assert stats.passes == 1, "the loop stopped after the pass it was in"


def test_p1_9d_a_stop_before_the_first_pass_leaves_the_queue_untouched() -> None:
    """The other side of the same rule: a signal during start-up exits without claiming
    anything, so no row spends an attempt on a process that is going away."""
    stop_event = threading.Event()
    stop_event.set()
    worker = StubWorker(results=[DrainResult()], stop_event=stop_event)

    stats = run_loop(
        worker=worker,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
        sleep=RecordingSleeper(),
    )

    assert worker.passes == 0 and stats.passes == 0


# ------------------------------------------------------------------------- liveness


def test_p1_9d_healthz_is_ok_while_the_loop_beats() -> None:
    clock = _Clock()
    heartbeat = Heartbeat(budget_seconds=60.0, clock=clock)
    heartbeat.beat()
    clock.advance(59.0)

    with TestClient(build_health_app(heartbeat, readiness=lambda: True)) as client:
        response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_p1_9d_healthz_is_unhealthy_when_the_loop_has_stalled() -> None:
    """Rudra's condition: `/healthz` must fail when the drain loop stops ticking, not
    only when the HTTP thread dies. A wedged `git fetch` past its timeout, or a
    Postgres that never answers, both show up here and nowhere else."""
    clock = _Clock()
    heartbeat = Heartbeat(budget_seconds=60.0, clock=clock)
    heartbeat.beat()
    clock.advance(61.0)

    with TestClient(build_health_app(heartbeat, readiness=lambda: True)) as client:
        response = client.get("/healthz")

    assert response.status_code == 503
    assert response.json()["status"] == "stalled"


def test_p1_9d_healthz_is_unhealthy_before_the_first_pass_completes() -> None:
    """A process that came up but never reached `run_once` is not alive either."""
    clock = _Clock()
    heartbeat = Heartbeat(budget_seconds=60.0, clock=clock)
    clock.advance(61.0)

    with TestClient(build_health_app(heartbeat, readiness=lambda: True)) as client:
        assert client.get("/healthz").status_code == 503


def test_p1_9d_a_failed_pass_does_not_beat() -> None:
    """One mechanism for both halves of Rudra's note: the beat happens only after a
    pass that did not raise, so an unreachable Postgres makes the heartbeat go stale
    instead of `/healthz` needing a database probe of its own."""
    clock = _Clock()
    heartbeat = Heartbeat(budget_seconds=60.0, clock=clock)
    stop_event = threading.Event()
    worker = StubWorker(
        results=[RuntimeError("connection refused")], stop_event=stop_event
    )

    run_loop(
        worker=worker,
        heartbeat=heartbeat,
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
        sleep=RecordingSleeper(),
    )

    clock.advance(61.0)
    assert not heartbeat.is_alive()


def test_p1_9d_a_long_snapshot_still_beats(tmp_path: Path) -> None:
    """A backlog of slow repos must not look wedged: one snapshot may legitimately take
    the full 600 s clone timeout (spec 02 §Edge cases), so the loop beats per claimed
    row as well as per pass."""
    clock = _Clock()
    heartbeat = Heartbeat(budget_seconds=60.0, clock=clock)
    repos = InMemoryRepoStore()
    queue = InMemorySnapshotQueueStore()
    repo_id = repos.register(url="https://github.com/o/r", default_branch="main").id

    beats: list[float] = []

    class SlowCloner(FakeCloner):
        def clone(self, *, url: str, commit: str, into: Path) -> Any:
            clock.advance(40.0)  # each snapshot takes most of the budget
            beats.append(heartbeat.age())
            return super().clone(url=url, commit=commit, into=into)

    worker = SnapshotWorker(
        repos=repos,
        dependencies=InMemoryDependencyStore(),
        call_sites=InMemoryCallSiteStore(),
        owners=InMemoryOwnerStore(),
        queue=queue,
        cloner=SlowCloner(),
        syft=FakeSyft(),
        blobs=FakeBlobStore(),
        workspace=tmp_path,
        on_progress=heartbeat.beat,
    )
    for index in range(3):
        queue.enqueue(repo_id, commit=str(index) * 40, committed_at=None)

    worker.run_once()

    assert len(beats) == 3
    assert max(beats) <= 60.0, (
        "three 40 s snapshots in one pass went over the liveness budget: the per-row "
        "beat is not firing"
    )


def test_p1_9d_readyz_reports_postgres_not_the_loop() -> None:
    """`/readyz` keeps the API's meaning (app.py): the database, not the loop."""
    heartbeat = Heartbeat(budget_seconds=60.0)
    heartbeat.beat()

    with TestClient(build_health_app(heartbeat, readiness=lambda: False)) as client:
        assert client.get("/readyz").status_code == 503
        assert client.get("/healthz").status_code == 200


def test_p1_9d_the_health_app_names_the_worker_not_the_api() -> None:
    """Two containers answer on :8000 from the same image; a health response that does
    not say which one is answering makes a misrouted probe impossible to debug."""
    heartbeat = Heartbeat(budget_seconds=60.0)
    heartbeat.beat()

    with TestClient(build_health_app(heartbeat, readiness=lambda: True)) as client:
        assert client.get("/healthz").json()["service"] == "twin-worker"


class _Clock:
    """A monotonic clock the test moves by hand."""

    def __init__(self) -> None:
        self._now = 1000.0

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now += seconds


def test_p1_9d_queue_rows_are_claimed_one_at_a_time(tmp_path: Path) -> None:
    """Rudra's concurrency card: one snapshot at a time. `claim()` already serialises,
    so a second replica needs no code change — but this process starts no threads of
    its own beyond the health server."""
    stop_event = threading.Event()
    worker = StubWorker(results=[DrainResult()], stop_event=stop_event)
    before = threading.active_count()

    run_loop(
        worker=worker,
        heartbeat=Heartbeat(budget_seconds=60.0),
        stop_event=stop_event,
        poll_seconds=5.0,
        redact=no_redaction,
        sleep=RecordingSleeper(),
    )

    assert threading.active_count() == before
