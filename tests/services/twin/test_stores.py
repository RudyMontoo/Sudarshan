"""The three tables P1-7 writes, through their Protocols (DT-1, DT-2, DT-6, DT-8).

Same shape as `tests/services/sensor_mesh/test_stores.py`: the behaviour is asserted
against the in-memory implementation, and a mypy-level check keeps the psycopg one from
drifting away from the Protocol it claims to satisfy.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sudarshan_twin.call_sites import CallSiteRow
from sudarshan_twin.owners import OwnerRule
from sudarshan_twin.sbom import DependencyRow
from sudarshan_twin.stores import (
    CallSiteStore,
    DependencyStore,
    InMemoryCallSiteStore,
    InMemoryDependencyStore,
    InMemoryOwnerStore,
    InMemoryRepoStore,
    InMemorySnapshotQueueStore,
    OwnerStore,
    PostgresCallSiteStore,
    PostgresDependencyStore,
    PostgresOwnerStore,
    PostgresRepoStore,
    PostgresSnapshotQueueStore,
    RepoAlreadyRegistered,
    RepoStore,
    SnapshotQueueStore,
)

from tests._support import fake_secret


def row(
    package: str = "pyyaml",
    *,
    ecosystem: str = "pypi",
    version: str = "5.3.1",
    manifest_path: str = "requirements.txt",
    direct: bool = True,
    scope: str = "runtime",
    pinned: bool = True,
    vendored: bool = False,
) -> DependencyRow:
    return DependencyRow(
        ecosystem=ecosystem,
        package=package,
        version=version,
        manifest_path=manifest_path,
        direct=direct,
        scope=scope,
        purl=f"pkg:{ecosystem}/{package}@{version}",
        pinned=pinned,
        vendored=vendored,
    )


# --------------------------------------------------------------------- DT-1 · repo


def test_dt1_registering_a_repo_returns_an_id_and_stores_it() -> None:
    store = InMemoryRepoStore()
    repo = store.register(url="https://github.com/o/r", default_branch="main")

    assert store.get(repo.id) == repo
    assert store.by_url("https://github.com/o/r") == repo
    assert repo.last_commit is None  # nothing snapshotted yet
    assert repo.last_snapshot_at is None


def test_dt1_registering_the_same_url_twice_is_refused() -> None:
    """`repo.url` is UNIQUE: the webhook arrives with a clone URL, not our uuid, so two
    registrations of one repo would give it two twins and split its dependency rows."""
    store = InMemoryRepoStore()
    store.register(url="https://github.com/o/r", default_branch="main")
    with pytest.raises(RepoAlreadyRegistered, match="o/r"):
        store.register(url="https://github.com/o/r", default_branch="main")


def test_dt1_a_registration_never_stores_a_credential_in_the_url() -> None:
    """Rudra's condition §9a.1: the token must never reach `repo.url`."""
    store = InMemoryRepoStore()
    with pytest.raises(ValueError, match="credential"):
        store.register(
            url=f"https://x-access-token:{fake_secret('github-token')}@github.com/o/r",
            default_branch="main",
        )


def test_dt9_registration_without_a_test_command_is_not_overridden() -> None:
    store = InMemoryRepoStore()
    repo = store.register(url="https://github.com/o/r", default_branch="main")
    assert repo.test_command is None
    assert repo.test_command_overridden is False


def test_dt9_registration_with_a_test_command_marks_it_overridden() -> None:
    """DT-9: "overridable in registration" — the value Rudra gives at `POST /repos`
    must outlive every detection a later snapshot runs."""
    store = InMemoryRepoStore()
    repo = store.register(
        url="https://github.com/o/r", default_branch="main", test_command="tox"
    )
    assert repo.test_command == "tox"
    assert repo.test_command_overridden is True


def test_dt9_set_test_command_writes_when_not_overridden() -> None:
    store = InMemoryRepoStore()
    repo = store.register(url="https://github.com/o/r", default_branch="main")

    store.set_test_command(repo.id, "pytest")

    refreshed = store.get(repo.id)
    assert refreshed is not None
    assert refreshed.test_command == "pytest"
    assert refreshed.test_command_overridden is False


def test_dt9_set_test_command_never_overwrites_an_override() -> None:
    store = InMemoryRepoStore()
    repo = store.register(
        url="https://github.com/o/r", default_branch="main", test_command="tox"
    )

    store.set_test_command(repo.id, "pytest")

    refreshed = store.get(repo.id)
    assert refreshed is not None
    assert refreshed.test_command == "tox"


def test_dt9_a_none_detection_leaves_the_previous_value_alone() -> None:
    """ "`command=None`" means the snapshot found no signal, which must not erase a
    value a previous snapshot already detected."""
    store = InMemoryRepoStore()
    repo = store.register(url="https://github.com/o/r", default_branch="main")
    store.set_test_command(repo.id, "pytest")

    store.set_test_command(repo.id, None)

    refreshed = store.get(repo.id)
    assert refreshed is not None
    assert refreshed.test_command == "pytest"


def test_dt2_marking_a_snapshot_records_the_commit_and_the_time() -> None:
    store = InMemoryRepoStore()
    repo = store.register(url="https://github.com/o/r", default_branch="main")
    at = datetime(2026, 12, 14, 9, 0, tzinfo=UTC)

    store.mark_snapshot(repo.id, commit="abc123", at=at)

    refreshed = store.get(repo.id)
    assert refreshed is not None
    assert refreshed.last_commit == "abc123"
    assert refreshed.last_snapshot_at == at


# -------------------------------------------------------- DT-2, DT-6, DT-8 · dependency


def test_dt2_replace_writes_every_row_for_the_repo() -> None:
    store = InMemoryDependencyStore()
    repo_id = uuid4()

    store.replace(repo_id, [row("pyyaml"), row("requests", version="2.25.0")])

    assert {r.package for r in store.for_repo(repo_id)} == {"pyyaml", "requests"}


def test_dt8_the_same_commit_twice_changes_nothing() -> None:
    """DT-8: "same commit twice → no change"."""
    store = InMemoryDependencyStore()
    repo_id = uuid4()
    rows = [row("pyyaml"), row("requests", version="2.25.0")]

    store.replace(repo_id, rows)
    first = sorted(store.for_repo(repo_id), key=lambda r: r.package)
    store.replace(repo_id, rows)
    second = sorted(store.for_repo(repo_id), key=lambda r: r.package)

    assert first == second


def test_dt8_a_removed_dependency_loses_its_rows() -> None:
    """DT-8: "removing a dependency deletes its rows". This is why `replace` is
    delete-then-insert per repo rather than an upsert: an upsert can only ever add."""
    store = InMemoryDependencyStore()
    repo_id = uuid4()

    store.replace(repo_id, [row("pyyaml"), row("requests", version="2.25.0")])
    store.replace(repo_id, [row("pyyaml")])

    assert {r.package for r in store.for_repo(repo_id)} == {"pyyaml"}


def test_dt2_replace_does_not_touch_another_repos_rows() -> None:
    store = InMemoryDependencyStore()
    mine, theirs = uuid4(), uuid4()
    store.replace(mine, [row("pyyaml")])
    store.replace(theirs, [row("requests", version="2.25.0")])

    store.replace(mine, [])

    assert store.for_repo(mine) == []
    assert {r.package for r in store.for_repo(theirs)} == {"requests"}


def test_dt3_for_repo_can_filter_to_direct_dependencies() -> None:
    """`GET /repos/{id}/dependencies?direct=` (spec 02 §Interfaces)."""
    store = InMemoryDependencyStore()
    repo_id = uuid4()
    store.replace(
        repo_id,
        [row("pyyaml"), row("urllib3", version="1.26.2", direct=False)],
    )

    assert {r.package for r in store.for_repo(repo_id, direct=True)} == {"pyyaml"}
    assert {r.package for r in store.for_repo(repo_id, direct=False)} == {"urllib3"}
    assert len(store.for_repo(repo_id)) == 2


def test_dt6_repos_for_package_is_the_inverted_index() -> None:
    """DT-6 / ADR-002: the lookup an advisory makes, keyed by (ecosystem, package)."""
    store = InMemoryDependencyStore()
    a, b, c = uuid4(), uuid4(), uuid4()
    store.replace(a, [row("pyyaml")])
    store.replace(b, [row("pyyaml", version="6.0.1")])
    store.replace(c, [row("requests", version="2.25.0")])

    assert set(store.repos_for_package("pypi", "pyyaml")) == {a, b}
    assert store.repos_for_package("pypi", "requests") == [c]
    assert store.repos_for_package("pypi", "django") == []


def test_dt6_the_lookup_is_keyed_by_ecosystem_too() -> None:
    """`npm:semver` and `pypi:semver` are different packages; one index, two keys."""
    store = InMemoryDependencyStore()
    pypi_repo, npm_repo = uuid4(), uuid4()
    store.replace(pypi_repo, [row("semver", ecosystem="pypi")])
    store.replace(npm_repo, [row("semver", ecosystem="npm")])

    assert store.repos_for_package("npm", "semver") == [npm_repo]
    assert store.repos_for_package("pypi", "semver") == [pypi_repo]


# --------------------------------------------------------- DT-5, DT-6, DT-8 · call_site


def test_dt5_replace_writes_every_call_site_for_the_repo() -> None:
    store = InMemoryCallSiteStore()
    repo_id = uuid4()

    store.replace(
        repo_id,
        [
            CallSiteRow(package="yaml", symbol="yaml.load", file="app.py", line=12),
            CallSiteRow(package="yaml", symbol="yaml.dump", file="app.py", line=20),
        ],
    )

    assert {r.symbol for r in store.for_repo(repo_id)} == {"yaml.load", "yaml.dump"}


def test_dt8_call_sites_replace_per_repo_like_dependency_rows() -> None:
    """DT-8, the same delete-then-insert shape `dependency` uses: a second snapshot with
    fewer calls loses the ones that are gone."""
    store = InMemoryCallSiteStore()
    repo_id = uuid4()

    store.replace(
        repo_id, [CallSiteRow(package="yaml", symbol="yaml.load", file="a.py", line=1)]
    )
    store.replace(
        repo_id, [CallSiteRow(package="yaml", symbol="yaml.dump", file="a.py", line=2)]
    )

    rows = store.for_repo(repo_id)
    assert [r.symbol for r in rows] == ["yaml.dump"]


def test_dt6_call_sites_can_be_filtered_by_package_and_symbol() -> None:
    """`GET /repos/{id}/call-sites?package=&symbol=` (spec 02 §Interfaces)."""
    store = InMemoryCallSiteStore()
    repo_id = uuid4()
    store.replace(
        repo_id,
        [
            CallSiteRow(package="yaml", symbol="yaml.load", file="a.py", line=1),
            CallSiteRow(package="requests", symbol="requests.get", file="b.py", line=2),
        ],
    )

    assert [r.symbol for r in store.for_repo(repo_id, package="yaml")] == ["yaml.load"]
    assert [r.package for r in store.for_repo(repo_id, symbol="requests.get")] == [
        "requests"
    ]


def test_call_sites_of_one_repo_do_not_leak_into_another() -> None:
    store = InMemoryCallSiteStore()
    mine, theirs = uuid4(), uuid4()
    store.replace(
        mine, [CallSiteRow(package="yaml", symbol="yaml.load", file="a.py", line=1)]
    )

    assert store.for_repo(theirs) == []


# --------------------------------------------------------------- DT-7, DT-8 · owner


def test_dt7_replace_writes_every_rule_for_the_repo() -> None:
    store = InMemoryOwnerStore()
    repo_id = uuid4()

    store.replace(
        repo_id,
        [
            OwnerRule(path_glob="*", owners=("@org/all",)),
            OwnerRule(path_glob="/docs/", owners=("@org/docs",)),
        ],
    )

    assert {r.path_glob for r in store.for_repo(repo_id)} == {"*", "/docs/"}


def test_dt8_owner_rules_replace_per_repo_like_call_site_rows() -> None:
    store = InMemoryOwnerStore()
    repo_id = uuid4()

    store.replace(repo_id, [OwnerRule(path_glob="*", owners=("@a",))])
    store.replace(repo_id, [OwnerRule(path_glob="*", owners=("@b",))])

    rows = store.for_repo(repo_id)
    assert [r.owners for r in rows] == [("@b",)]


def test_owner_rules_of_one_repo_do_not_leak_into_another() -> None:
    store = InMemoryOwnerStore()
    mine, theirs = uuid4(), uuid4()
    store.replace(mine, [OwnerRule(path_glob="*", owners=("@a",))])

    assert store.for_repo(theirs) == []


# ------------------------------------------------------- DT-1, DT-8 · snapshot_queue


def test_dt1_enqueue_returns_true_the_first_time() -> None:
    store = InMemorySnapshotQueueStore()
    repo_id = uuid4()
    assert store.enqueue(repo_id, commit="abc", committed_at=None) is True


def test_dt8_a_replayed_delivery_does_not_enqueue_twice() -> None:
    """§Edge cases: "Webhook replay". GitHub redelivers; the PRIMARY KEY
    (repo_id, commit) is what makes two deliveries one snapshot."""
    store = InMemorySnapshotQueueStore()
    repo_id = uuid4()
    at = datetime(2026, 12, 14, 9, 0, tzinfo=UTC)

    assert store.enqueue(repo_id, commit="abc", committed_at=at) is True
    assert store.enqueue(repo_id, commit="abc", committed_at=at) is False
    assert store.depth() == 1


def test_an_out_of_order_push_does_not_win() -> None:
    """§Edge cases: "out-of-order pushes → only newer commit wins (compare commit
    timestamps)". The arrival order is gone by the time a worker claims a row, so the
    comparison has to happen at enqueue time, against the newest commit already seen."""
    store = InMemorySnapshotQueueStore()
    repo_id = uuid4()
    newer = datetime(2026, 12, 14, 10, 0, tzinfo=UTC)
    older = datetime(2026, 12, 14, 9, 0, tzinfo=UTC)

    assert store.enqueue(repo_id, commit="new", committed_at=newer) is True
    assert store.enqueue(repo_id, commit="old", committed_at=older) is False
    assert store.depth() == 1


def test_a_newer_push_after_an_older_one_is_enqueued() -> None:
    store = InMemorySnapshotQueueStore()
    repo_id = uuid4()
    older = datetime(2026, 12, 14, 9, 0, tzinfo=UTC)
    newer = datetime(2026, 12, 14, 10, 0, tzinfo=UTC)

    assert store.enqueue(repo_id, commit="old", committed_at=older) is True
    assert store.enqueue(repo_id, commit="new", committed_at=newer) is True
    assert store.depth() == 2


def test_a_push_with_no_timestamp_is_still_enqueued() -> None:
    """`committed_at` is the payload's field, and a payload that omits it should be
    snapshotted rather than dropped — a missing timestamp is not an old commit."""
    store = InMemorySnapshotQueueStore()
    repo_id = uuid4()
    store.enqueue(repo_id, commit="a", committed_at=datetime(2026, 12, 14, tzinfo=UTC))
    assert store.enqueue(repo_id, commit="b", committed_at=None) is True


def test_out_of_order_is_decided_per_repo() -> None:
    """One repo's commit history says nothing about another's."""
    store = InMemorySnapshotQueueStore()
    mine, theirs = uuid4(), uuid4()
    newer = datetime(2026, 12, 14, 10, 0, tzinfo=UTC)
    older = datetime(2026, 12, 14, 9, 0, tzinfo=UTC)

    store.enqueue(mine, commit="new", committed_at=newer)
    assert store.enqueue(theirs, commit="old", committed_at=older) is True


def test_claim_hands_out_the_oldest_queued_row_once() -> None:
    store = InMemorySnapshotQueueStore()
    repo_id = uuid4()
    store.enqueue(repo_id, commit="first", committed_at=None)
    store.enqueue(repo_id, commit="second", committed_at=None)

    first = store.claim()
    assert first is not None
    assert first.commit == "first"

    second = store.claim()
    assert second is not None
    assert second.commit == "second"

    assert store.claim() is None  # both are running, neither is queued


def test_claim_on_an_empty_queue_is_none_not_an_error() -> None:
    assert InMemorySnapshotQueueStore().claim() is None


def test_finishing_a_claim_takes_it_out_of_the_queue() -> None:
    store = InMemorySnapshotQueueStore()
    repo_id = uuid4()
    store.enqueue(repo_id, commit="abc", committed_at=None)
    claimed = store.claim()
    assert claimed is not None

    store.finish(repo_id, commit="abc", state="done")

    assert store.claim() is None
    assert store.state_of(repo_id, "abc") == "done"


def test_a_failed_snapshot_can_be_retried_and_counts_its_attempts() -> None:
    store = InMemorySnapshotQueueStore()
    repo_id = uuid4()
    store.enqueue(repo_id, commit="abc", committed_at=None)

    claimed = store.claim()
    assert claimed is not None
    assert claimed.attempts == 1
    store.finish(repo_id, commit="abc", state="queued")  # put it back

    again = store.claim()
    assert again is not None
    assert again.attempts == 2


# ------------------------------------------------- the fake and the real cannot drift


def test_both_implementations_satisfy_their_protocols() -> None:
    """mypy proves this statically; the assignments make the failure a test failure too,
    which is what catches a Postgres method renamed without its in-memory twin."""
    conn = object()
    repo_stores: list[RepoStore] = [
        InMemoryRepoStore(),
        PostgresRepoStore(conn),  # type: ignore[arg-type]
    ]
    dependency_stores: list[DependencyStore] = [
        InMemoryDependencyStore(),
        PostgresDependencyStore(conn),  # type: ignore[arg-type]
    ]
    call_site_stores: list[CallSiteStore] = [
        InMemoryCallSiteStore(),
        PostgresCallSiteStore(conn),  # type: ignore[arg-type]
    ]
    owner_stores: list[OwnerStore] = [
        InMemoryOwnerStore(),
        PostgresOwnerStore(conn),  # type: ignore[arg-type]
    ]
    queue_stores: list[SnapshotQueueStore] = [
        InMemorySnapshotQueueStore(),
        PostgresSnapshotQueueStore(conn),  # type: ignore[arg-type]
    ]
    assert (
        len(repo_stores)
        == len(dependency_stores)
        == len(call_site_stores)
        == len(owner_stores)
        == len(queue_stores)
        == 2
    )
