"""DT-2 — the snapshot worker drains the queue without one bad repo stopping it."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from sudarshan_twin.clone import Checkout, CloneFailed, CloneTooLarge
from sudarshan_twin.stores import (
    InMemoryCallSiteStore,
    InMemoryDependencyStore,
    InMemoryOwnerStore,
    InMemoryRepoStore,
    InMemorySnapshotQueueStore,
)
from sudarshan_twin.worker import SnapshotWorker

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "sbom"
SBOM: dict[str, Any] = json.loads(
    (FIXTURES / "python-basic.cdx.json").read_text(encoding="utf-8")
)


class FakeCloner:
    def __init__(self, *, fail_for: set[str] | None = None) -> None:
        self.fail_for = fail_for or set()
        self.calls: list[str] = []

    def clone(self, *, url: str, commit: str, into: Path) -> Checkout:
        self.calls.append(commit)
        if commit in self.fail_for:
            raise CloneFailed("no such commit")
        into.mkdir(parents=True, exist_ok=True)
        return Checkout(path=into, commit=commit)


class FakeSyft:
    def run(self, directory: Path, *, include_dev: bool = False) -> dict[str, Any]:
        return SBOM


class FakeBlobStore:
    def __init__(self) -> None:
        self.written: list[str] = []

    def put_json(self, key: str, payload: object) -> str:
        self.written.append(key)
        return f"s3://sudarshan/{key}"


def build(
    *,
    cloner: Any = None,
    max_attempts: int = 3,
    workspace: Path | None = None,
    on_progress: Callable[[], None] | None = None,
) -> tuple[SnapshotWorker, InMemoryRepoStore, InMemorySnapshotQueueStore, Any]:
    repos = InMemoryRepoStore()
    queue = InMemorySnapshotQueueStore()
    dependencies = InMemoryDependencyStore()
    worker = SnapshotWorker(
        repos=repos,
        dependencies=dependencies,
        call_sites=InMemoryCallSiteStore(),
        owners=InMemoryOwnerStore(),
        queue=queue,
        cloner=cloner or FakeCloner(),
        syft=FakeSyft(),
        blobs=FakeBlobStore(),
        workspace=workspace,
        max_attempts=max_attempts,
        on_progress=on_progress,
    )
    return worker, repos, queue, dependencies


def register(repos: InMemoryRepoStore, url: str = "https://github.com/o/r") -> UUID:
    return repos.register(url=url, default_branch="main").id


def test_dt2_the_worker_snapshots_a_queued_push(tmp_path: Path) -> None:
    worker, repos, queue, dependencies = build(workspace=tmp_path)
    repo_id = register(repos)
    queue.enqueue(repo_id, commit="a" * 40, committed_at=None)

    result = worker.run_once()

    assert result.succeeded == 1
    assert queue.state_of(repo_id, "a" * 40) == "done"
    assert dependencies.for_repo(repo_id)


def test_an_empty_queue_is_a_no_op() -> None:
    worker, _, _, _ = build()
    assert worker.run_once().succeeded == 0


def test_the_worker_drains_every_queued_row(tmp_path: Path) -> None:
    worker, repos, queue, _ = build(workspace=tmp_path)
    repo_id = register(repos)
    queue.enqueue(repo_id, commit="a" * 40, committed_at=None)
    queue.enqueue(repo_id, commit="b" * 40, committed_at=None)

    assert worker.run_once().succeeded == 2


def test_one_failing_repo_does_not_stop_the_queue(tmp_path: Path) -> None:
    """The point of the worker: a repo that cannot be cloned must not block every other
    repo's snapshot behind it."""
    worker, repos, queue, dependencies = build(
        cloner=FakeCloner(fail_for={"bad"}), workspace=tmp_path
    )
    repo_id = register(repos)
    queue.enqueue(repo_id, commit="bad", committed_at=None)
    queue.enqueue(repo_id, commit="good", committed_at=None)

    result = worker.run_once()

    assert result.failed == 1
    assert result.succeeded == 1
    assert dependencies.for_repo(repo_id)


def test_a_failed_snapshot_goes_back_on_the_queue_for_the_next_pass(
    tmp_path: Path,
) -> None:
    """A failure leaves the row `running` for the rest of the pass — so this pass cannot
    re-claim it — and the *next* pass recovers it at the top."""
    worker, repos, queue, _ = build(
        cloner=FakeCloner(fail_for={"bad"}), workspace=tmp_path
    )
    repo_id = register(repos)
    queue.enqueue(repo_id, commit="bad", committed_at=None)

    worker.run_once()
    assert queue.state_of(repo_id, "bad") == "running"

    worker.run_once()  # the next pass requeues it and tries again
    assert queue.state_of(repo_id, "bad") == "running"


def test_a_crashed_pass_leaves_nothing_stranded(tmp_path: Path) -> None:
    """The same recovery covers a worker killed mid-snapshot: the row it had claimed is
    `running` with nobody working on it, and the next pass picks it up."""
    worker, repos, queue, dependencies = build(workspace=tmp_path)
    repo_id = register(repos)
    queue.enqueue(repo_id, commit="a" * 40, committed_at=None)
    queue.claim()  # claimed, then the process "dies"

    assert worker.run_once().succeeded == 1
    assert dependencies.for_repo(repo_id)


def test_a_poison_row_is_abandoned_after_max_attempts(tmp_path: Path) -> None:
    """§Edge cases' huge repo is the real case: it will fail every time, and retrying it
    forever would keep a worker busy and the queue head blocked."""
    worker, repos, queue, _ = build(
        cloner=FakeCloner(fail_for={"bad"}), max_attempts=2, workspace=tmp_path
    )
    repo_id = register(repos)
    queue.enqueue(repo_id, commit="bad", committed_at=None)

    worker.run_once()  # attempt 1 → queued
    worker.run_once()  # attempt 2 → queued
    result = worker.run_once()  # attempt 3 → over the cap, abandoned

    assert result.abandoned == 1
    assert queue.state_of(repo_id, "bad") == "failed"
    assert worker.run_once().succeeded == 0  # terminal: never claimed again


def test_a_repo_over_the_size_cap_fails_without_taking_the_worker_down(
    tmp_path: Path,
) -> None:
    class TooBig:
        def clone(self, *, url: str, commit: str, into: Path) -> Path:
            raise CloneTooLarge("2 GB")

    worker, repos, queue, _ = build(cloner=TooBig(), workspace=tmp_path)
    repo_id = register(repos)
    queue.enqueue(repo_id, commit="a" * 40, committed_at=None)

    result = worker.run_once()

    assert result.failed == 1


def test_an_unregistered_repo_in_the_queue_is_a_failure_not_a_crash(
    tmp_path: Path,
) -> None:
    """A repo row can be deleted while its snapshot sits in the queue."""
    worker, _, queue, _ = build(workspace=tmp_path)
    queue.enqueue(UUID(int=99), commit="a" * 40, committed_at=None)

    assert worker.run_once().failed == 1


def test_the_results_carry_each_snapshots_numbers(tmp_path: Path) -> None:
    worker, repos, queue, _ = build(workspace=tmp_path)
    repo_id = register(repos)
    queue.enqueue(repo_id, commit="a" * 40, committed_at=None)

    result = worker.run_once()

    assert len(result.results) == 1
    # python-basic records as three pypi libraries plus one `type: "file"` component
    # (P1-7b); the file component is not a dependency and is not counted.
    assert result.results[0].dependencies == 3
    assert result.results[0].repo_id == repo_id


def test_the_worker_does_not_loop_forever_on_a_requeued_row(tmp_path: Path) -> None:
    """A row put back as `queued` inside `run_once` must not be re-claimed by that same
    pass, or a permanently failing repo spins the loop until the process dies."""
    worker, repos, queue, _ = build(
        cloner=FakeCloner(fail_for={"bad"}), max_attempts=99, workspace=tmp_path
    )
    repo_id = register(repos)
    queue.enqueue(repo_id, commit="bad", committed_at=None)

    result = worker.run_once()

    assert result.failed == 1


@pytest.mark.parametrize("state", ["done", "failed"])
def test_a_finished_row_is_never_claimed_again(state: str, tmp_path: Path) -> None:
    worker, repos, queue, _ = build(workspace=tmp_path)
    repo_id = register(repos)
    queue.enqueue(repo_id, commit="a" * 40, committed_at=None)
    queue.claim()
    queue.finish(repo_id, commit="a" * 40, state=state)  # type: ignore[arg-type]

    assert worker.run_once().succeeded == 0


# ------------------------------------------- P1-9d · the liveness hook the loop needs


def test_p1_9d_on_progress_fires_per_claimed_row(tmp_path: Path) -> None:
    """`worker_main`'s heartbeat hangs off this: one pass can be many slow snapshots,
    so liveness cannot be reported only between passes."""
    beats: list[None] = []
    worker, repos, queue, _ = build(
        workspace=tmp_path, on_progress=lambda: beats.append(None)
    )
    repo_id = register(repos)
    queue.enqueue(repo_id, commit="a" * 40, committed_at=None)
    queue.enqueue(repo_id, commit="b" * 40, committed_at=None)

    worker.run_once()

    assert len(beats) >= 2


def test_p1_9d_a_worker_without_on_progress_behaves_exactly_as_before(
    tmp_path: Path,
) -> None:
    """P1-7's constructor call sites (api.py, the 14 tests above) pass no hook."""
    worker, repos, queue, _ = build(workspace=tmp_path)
    repo_id = register(repos)
    queue.enqueue(repo_id, commit="a" * 40, committed_at=None)

    assert worker.run_once().succeeded == 1
