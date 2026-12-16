"""DT-2 and DT-8 — the snapshot job end to end, with every external edge faked.

clone, syft and object storage are all Protocols, so this exercises the real
orchestration against no network, no git and no binary.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from sudarshan_twin.clone import Checkout, CloneFailed, CloneTooLarge
from sudarshan_twin.snapshot import SnapshotResult, take_snapshot
from sudarshan_twin.stores import (
    InMemoryCallSiteStore,
    InMemoryDependencyStore,
    InMemoryOwnerStore,
    InMemoryRepoStore,
)

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "sbom"


def sbom(name: str) -> dict[str, Any]:
    data = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


class FakeCloner:
    def __init__(self, *, error: Exception | None = None) -> None:
        self.calls: list[tuple[str, str]] = []
        self._error = error

    def clone(self, *, url: str, commit: str, into: Path) -> Checkout:
        self.calls.append((url, commit))
        if self._error is not None:
            raise self._error
        into.mkdir(parents=True, exist_ok=True)
        return Checkout(path=into, commit=commit)


class FakeSyft:
    def __init__(self, runtime: dict[str, Any], full: dict[str, Any] | None = None):
        self.runtime = runtime
        self.full = full
        self.calls: list[bool] = []

    def run(self, directory: Path, *, include_dev: bool = False) -> dict[str, Any]:
        self.calls.append(include_dev)
        if include_dev:
            return self.full if self.full is not None else self.runtime
        return self.runtime


class FakeClonerWithFiles:
    """A `FakeCloner` that also writes repo-relative files into the checkout, so
    DT-7/DT-9's root-file detectors have something on disk to find."""

    def __init__(self, files: dict[str, str]) -> None:
        self._files = files

    def clone(self, *, url: str, commit: str, into: Path) -> Checkout:
        into.mkdir(parents=True, exist_ok=True)
        for relative, content in self._files.items():
            path = into / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return Checkout(path=into, commit=commit)


class FakeBlobStore:
    def __init__(self) -> None:
        self.written: dict[str, bytes] = {}

    def put_json(self, key: str, payload: object) -> str:
        self.written[key] = json.dumps(payload).encode()
        return f"s3://sudarshan/{key}"


@pytest.fixture
def repo_store() -> InMemoryRepoStore:
    return InMemoryRepoStore()


@pytest.fixture
def dependency_store() -> InMemoryDependencyStore:
    return InMemoryDependencyStore()


@pytest.fixture
def call_site_store() -> InMemoryCallSiteStore:
    return InMemoryCallSiteStore()


@pytest.fixture
def owner_store() -> InMemoryOwnerStore:
    return InMemoryOwnerStore()


def register(store: InMemoryRepoStore, **kwargs: Any) -> UUID:
    return store.register(
        url="https://github.com/o/r", default_branch="main", **kwargs
    ).id


def run_snapshot(
    *,
    repo_store: InMemoryRepoStore,
    dependency_store: InMemoryDependencyStore,
    repo_id: UUID,
    call_site_store: InMemoryCallSiteStore | None = None,
    owner_store: InMemoryOwnerStore | None = None,
    commit: str = "a" * 40,
    cloner: Any = None,
    syft: Any = None,
    blobs: Any = None,
    workspace: Path | None = None,
) -> SnapshotResult:
    return take_snapshot(
        repo_id=repo_id,
        commit=commit,
        repo_store=repo_store,
        dependency_store=dependency_store,
        call_site_store=call_site_store or InMemoryCallSiteStore(),
        owner_store=owner_store or InMemoryOwnerStore(),
        cloner=cloner or FakeCloner(),
        syft=syft or FakeSyft(sbom("python-basic.cdx.json")),
        blobs=blobs or FakeBlobStore(),
        workspace=workspace,
    )


# ------------------------------------------------------------------------ DT-2


def test_dt2_a_snapshot_stores_a_row_per_dependency(
    repo_store: InMemoryRepoStore, dependency_store: InMemoryDependencyStore
) -> None:
    repo_id = register(repo_store)
    result = run_snapshot(
        repo_store=repo_store, dependency_store=dependency_store, repo_id=repo_id
    )

    rows = dependency_store.for_repo(repo_id)
    # Exactly what `syft` v1.57.2 catalogues in `tests/fixtures/repos/python-basic`
    # (P1-7b replaced the hand-written fixture, which also claimed `urllib3` and `six`).
    assert {r.package for r in rows} == {"pyyaml", "requests", "zope-interface"}
    assert result.dependencies == len(rows)


def test_dt2_the_clone_is_at_the_commit_the_queue_asked_for(
    repo_store: InMemoryRepoStore, dependency_store: InMemoryDependencyStore
) -> None:
    repo_id = register(repo_store)
    cloner = FakeCloner()

    run_snapshot(
        repo_store=repo_store,
        dependency_store=dependency_store,
        repo_id=repo_id,
        commit="b" * 40,
        cloner=cloner,
    )

    assert cloner.calls == [("https://github.com/o/r", "b" * 40)]


def test_dt2_the_snapshot_records_the_commit_on_the_repo(
    repo_store: InMemoryRepoStore, dependency_store: InMemoryDependencyStore
) -> None:
    repo_id = register(repo_store)
    run_snapshot(
        repo_store=repo_store,
        dependency_store=dependency_store,
        repo_id=repo_id,
        commit="c" * 40,
    )

    repo = repo_store.get(repo_id)
    assert repo is not None
    assert repo.last_commit == "c" * 40
    assert repo.last_snapshot_at is not None


def test_dt2_the_sbom_is_stored_in_object_storage_under_the_spec_key(
    repo_store: InMemoryRepoStore, dependency_store: InMemoryDependencyStore
) -> None:
    """spec 02 §Tables: "SBOMs stored in object storage at
    `sbom/{repo_id}/{commit}.cdx.json`"."""
    repo_id = register(repo_store)
    blobs = FakeBlobStore()

    run_snapshot(
        repo_store=repo_store,
        dependency_store=dependency_store,
        repo_id=repo_id,
        commit="d" * 40,
        blobs=blobs,
    )

    assert list(blobs.written) == [f"sbom/{repo_id}/{'d' * 40}.cdx.json"]


def test_dt3_syft_is_run_twice_so_scope_can_be_known(
    repo_store: InMemoryRepoStore, dependency_store: InMemoryDependencyStore
) -> None:
    """Task log §3a.1: Syft never labels dev dependencies, so the scope is the
    difference
    between a default scan and an `include-dev-dependencies` scan.

    Both SBOMs are recordings of `tests/fixtures/repos/npm-locked` (P1-7b): the default
    run and the `--config` run, which is also what verified that flag form.
    """
    repo_id = register(repo_store)
    syft = FakeSyft(sbom("npm-locked.cdx.json"), sbom("npm-locked.dev.cdx.json"))

    run_snapshot(
        repo_store=repo_store,
        dependency_store=dependency_store,
        repo_id=repo_id,
        syft=syft,
    )

    assert syft.calls == [False, True]
    rows = {r.package: r for r in dependency_store.for_repo(repo_id)}
    assert rows["eslint"].scope == "dev"
    assert rows["@babel/core"].scope == "runtime"


# ------------------------------------------------------------------------ DT-8


def test_dt8_the_same_commit_twice_changes_nothing(
    repo_store: InMemoryRepoStore, dependency_store: InMemoryDependencyStore
) -> None:
    """DT-8, through the whole job rather than just the store."""
    repo_id = register(repo_store)

    run_snapshot(
        repo_store=repo_store, dependency_store=dependency_store, repo_id=repo_id
    )
    first = sorted(dependency_store.for_repo(repo_id), key=lambda r: r.key)
    run_snapshot(
        repo_store=repo_store, dependency_store=dependency_store, repo_id=repo_id
    )
    second = sorted(dependency_store.for_repo(repo_id), key=lambda r: r.key)

    assert first == second


def test_dt8_a_dependency_removed_upstream_loses_its_rows(
    repo_store: InMemoryRepoStore, dependency_store: InMemoryDependencyStore
) -> None:
    repo_id = register(repo_store)
    run_snapshot(
        repo_store=repo_store, dependency_store=dependency_store, repo_id=repo_id
    )

    shrunk = sbom("python-basic.cdx.json")
    shrunk["components"] = [
        c for c in shrunk["components"] if "pyyaml" not in str(c.get("purl"))
    ]
    run_snapshot(
        repo_store=repo_store,
        dependency_store=dependency_store,
        repo_id=repo_id,
        syft=FakeSyft(shrunk),
    )

    assert "pyyaml" not in {r.package for r in dependency_store.for_repo(repo_id)}


# ------------------------------------------------------------- failures and edges


def test_an_unregistered_repo_is_refused(
    repo_store: InMemoryRepoStore, dependency_store: InMemoryDependencyStore
) -> None:
    with pytest.raises(LookupError, match="not registered"):
        run_snapshot(
            repo_store=repo_store,
            dependency_store=dependency_store,
            repo_id=uuid4(),
        )


def test_a_huge_repo_does_not_wipe_the_rows_it_already_had(
    repo_store: InMemoryRepoStore, dependency_store: InMemoryDependencyStore
) -> None:
    """§Edge cases: "Huge repo (> 1 GB) → snapshot times out at 10 min, marked stale".

    "Marked stale" has to mean *keep the old answer*: a failed snapshot that emptied the
    table would turn every real match into "this repo depends on nothing".
    """
    repo_id = register(repo_store)
    run_snapshot(
        repo_store=repo_store, dependency_store=dependency_store, repo_id=repo_id
    )
    before = dependency_store.for_repo(repo_id)

    with pytest.raises(CloneTooLarge):
        run_snapshot(
            repo_store=repo_store,
            dependency_store=dependency_store,
            repo_id=repo_id,
            cloner=FakeCloner(error=CloneTooLarge("2 GB")),
        )

    assert dependency_store.for_repo(repo_id) == before


def test_a_failed_clone_does_not_advance_the_repos_commit(
    repo_store: InMemoryRepoStore, dependency_store: InMemoryDependencyStore
) -> None:
    """`last_commit` is "what the rows describe". Advancing it on a failure would make a
    stale twin look fresh, and `sudarshan_twin_staleness_seconds` would report a lie."""
    repo_id = register(repo_store)
    with pytest.raises(CloneFailed):
        run_snapshot(
            repo_store=repo_store,
            dependency_store=dependency_store,
            repo_id=repo_id,
            cloner=FakeCloner(error=CloneFailed("boom")),
        )

    repo = repo_store.get(repo_id)
    assert repo is not None
    assert repo.last_commit is None


def test_the_clone_directory_is_removed_afterwards(
    repo_store: InMemoryRepoStore,
    dependency_store: InMemoryDependencyStore,
    tmp_path: Path,
) -> None:
    """A repo per push would otherwise fill the disk, and the checkout is untrusted
    content we have no reason to keep once the SBOM is stored."""
    repo_id = register(repo_store)
    workspace = tmp_path / "work"

    run_snapshot(
        repo_store=repo_store,
        dependency_store=dependency_store,
        repo_id=repo_id,
        workspace=workspace,
    )

    assert not workspace.exists() or not any(workspace.iterdir())


def test_the_clone_directory_is_removed_even_when_syft_fails(
    repo_store: InMemoryRepoStore,
    dependency_store: InMemoryDependencyStore,
    tmp_path: Path,
) -> None:
    class Exploding:
        def run(self, directory: Path, *, include_dev: bool = False) -> dict[str, Any]:
            raise RuntimeError("syft exploded")

    repo_id = register(repo_store)
    workspace = tmp_path / "work"

    with pytest.raises(RuntimeError):
        run_snapshot(
            repo_store=repo_store,
            dependency_store=dependency_store,
            repo_id=repo_id,
            syft=Exploding(),
            workspace=workspace,
        )

    assert not workspace.exists() or not any(workspace.iterdir())


def test_the_result_carries_the_counts_the_metrics_need(
    repo_store: InMemoryRepoStore, dependency_store: InMemoryDependencyStore
) -> None:
    """spec 02 §Metrics names `sudarshan_twin_snapshot_seconds` and
    `sudarshan_twin_rows{table}`; the result object is what an exporter reads (the
    Sensor Mesh's precedent — no `prometheus_client` in the repo yet)."""
    repo_id = register(repo_store)
    result = run_snapshot(
        repo_store=repo_store, dependency_store=dependency_store, repo_id=repo_id
    )

    assert result.dependencies == len(dependency_store.for_repo(repo_id))
    assert result.dependencies == 3  # the recorded python-basic SBOM (P1-7b)
    assert result.seconds >= 0.0
    assert result.commit == "a" * 40
    assert result.sbom_uri.endswith(".cdx.json")


def test_a_repo_with_no_dependencies_is_a_successful_snapshot(
    repo_store: InMemoryRepoStore, dependency_store: InMemoryDependencyStore
) -> None:
    repo_id = register(repo_store)
    result = run_snapshot(
        repo_store=repo_store,
        dependency_store=dependency_store,
        repo_id=repo_id,
        syft=FakeSyft({"bomFormat": "CycloneDX", "components": []}),
    )

    assert result.dependencies == 0
    assert dependency_store.for_repo(repo_id) == []
    repo = repo_store.get(repo_id)
    assert repo is not None and repo.last_commit is not None


def test_the_snapshot_time_is_recorded_as_an_aware_utc_datetime(
    repo_store: InMemoryRepoStore, dependency_store: InMemoryDependencyStore
) -> None:
    """A naive timestamp in `last_snapshot_at` makes staleness arithmetic wrong by
    whatever the host's offset happens to be."""
    repo_id = register(repo_store)
    run_snapshot(
        repo_store=repo_store, dependency_store=dependency_store, repo_id=repo_id
    )

    repo = repo_store.get(repo_id)
    assert repo is not None and repo.last_snapshot_at is not None
    assert repo.last_snapshot_at.tzinfo is not None
    assert repo.last_snapshot_at.utcoffset() == datetime.now(UTC).utcoffset()


# ------------------------------------------------------------------------ DT-7


def test_dt7_a_snapshot_replaces_owner_rows(
    repo_store: InMemoryRepoStore,
    dependency_store: InMemoryDependencyStore,
    owner_store: InMemoryOwnerStore,
) -> None:
    repo_id = register(repo_store)

    result = run_snapshot(
        repo_store=repo_store,
        dependency_store=dependency_store,
        owner_store=owner_store,
        repo_id=repo_id,
        cloner=FakeClonerWithFiles({"CODEOWNERS": "*.py @org/py-team\n"}),
    )

    assert result.owners == 1
    rows = owner_store.for_repo(repo_id)
    assert [(r.path_glob, r.owners) for r in rows] == [("*.py", ("@org/py-team",))]


def test_dt7_no_codeowners_file_is_a_successful_snapshot_with_no_owners(
    repo_store: InMemoryRepoStore,
    dependency_store: InMemoryDependencyStore,
    owner_store: InMemoryOwnerStore,
) -> None:
    repo_id = register(repo_store)

    result = run_snapshot(
        repo_store=repo_store,
        dependency_store=dependency_store,
        owner_store=owner_store,
        repo_id=repo_id,
    )

    assert result.owners == 0
    assert owner_store.for_repo(repo_id) == []


# ------------------------------------------------------------------------ DT-9


def test_dt9_a_snapshot_detects_and_stores_a_test_command_when_unset(
    repo_store: InMemoryRepoStore,
    dependency_store: InMemoryDependencyStore,
) -> None:
    repo_id = register(repo_store)

    run_snapshot(
        repo_store=repo_store,
        dependency_store=dependency_store,
        repo_id=repo_id,
        cloner=FakeClonerWithFiles({"Makefile": "test:\n\tpytest\n"}),
    )

    repo = repo_store.get(repo_id)
    assert repo is not None
    assert repo.test_command == "make test"


def test_dt9_a_snapshot_never_overwrites_an_overridden_test_command(
    repo_store: InMemoryRepoStore,
    dependency_store: InMemoryDependencyStore,
) -> None:
    repo_id = register(repo_store, test_command="tox")

    run_snapshot(
        repo_store=repo_store,
        dependency_store=dependency_store,
        repo_id=repo_id,
        cloner=FakeClonerWithFiles({"Makefile": "test:\n\tpytest\n"}),
    )

    repo = repo_store.get(repo_id)
    assert repo is not None
    assert repo.test_command == "tox"


def test_dt9_no_signal_leaves_the_previously_detected_command_alone(
    repo_store: InMemoryRepoStore,
    dependency_store: InMemoryDependencyStore,
) -> None:
    """A repo whose test setup this run cannot see (e.g. the Makefile was removed)
    keeps its last known answer rather than losing it."""
    repo_id = register(repo_store)
    run_snapshot(
        repo_store=repo_store,
        dependency_store=dependency_store,
        repo_id=repo_id,
        commit="a" * 40,
        cloner=FakeClonerWithFiles({"Makefile": "test:\n\tpytest\n"}),
    )

    run_snapshot(
        repo_store=repo_store,
        dependency_store=dependency_store,
        repo_id=repo_id,
        commit="b" * 40,
    )

    repo = repo_store.get(repo_id)
    assert repo is not None
    assert repo.test_command == "make test"
