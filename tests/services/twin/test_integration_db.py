"""P1-7 against the real stack: Postgres from `docker compose`.

Marked `integration`, so `make check` never runs it. Run with `make test-integration`
after `docker compose up -d` — same shape as
`tests/services/sensor_mesh/test_integration.py`.

What this covers that the unit tests (against `InMemory*Store`) structurally cannot:

* the DDL in `006_repo.sql`, `007_dependency.sql`, `008_snapshot_queue.sql` is valid
  Postgres and creates the tables PROP-012 and spec 02 §Tables describe;
* `snapshot_queue`'s primary key really is `(repo_id, commit)` — the constraint DT-8's
  "webhook replay" edge case leans on, which an in-memory dict can only imitate;
* `take_snapshot`'s DT-2 promise — "upsert rows in one transaction (delete-then-insert
  per repo)" — holds against a real transaction: a run that fails partway through the
  inserts leaves the previous snapshot's rows exactly where they were, which only a real
  ROLLBACK can prove (`InMemoryDependencyStore.replace` has no partial-failure mode to
  roll back from).
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from sudarshan_common.db import apply_schema, connect, postgres_dsn
from sudarshan_twin.clone import Checkout
from sudarshan_twin.sbom import DependencyRow
from sudarshan_twin.snapshot import take_snapshot
from sudarshan_twin.stores import (
    PostgresDependencyStore,
    PostgresRepoStore,
    PostgresSnapshotQueueStore,
)

pytestmark = pytest.mark.integration

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "sbom"


def sbom(name: str) -> dict[str, Any]:
    data = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


@pytest.fixture(scope="module")
def conn() -> Iterator[Any]:
    """A connection to compose's Postgres, with the schema applied."""
    try:
        connection = connect()
    except Exception as exc:  # pragma: no cover - depends on the laptop
        pytest.skip(f"Postgres not reachable at {postgres_dsn()}: {exc}")
    try:
        apply_schema(connection)
        yield connection
    finally:
        connection.close()


@pytest.fixture
def unique() -> str:
    """A per-test suffix, so reruns do not collide in a persistent database."""
    return uuid.uuid4().hex[:12]


@pytest.fixture(autouse=True)
def _reset_transaction(conn: Any) -> Iterator[None]:
    """The module-scoped `conn` outlives every test; an exception that reaches here
    without a store-level rollback (the thing `test_dt2_a_failed_replace_rolls_back…`
    exists to prove `replace` does for itself) would otherwise leave Postgres in
    `InFailedSqlTransaction` for every test that runs after it."""
    yield
    conn.rollback()


def register(conn: Any, unique: str) -> UUID:
    return (
        PostgresRepoStore(conn)
        .register(url=f"https://github.com/o/twin-{unique}", default_branch="main")
        .id
    )


# ----------------------------------------------------------------------- the DDL


def test_dt1_the_shipped_ddl_creates_the_twin_tables(conn: Any) -> None:
    rows = conn.execute(
        "SELECT table_name FROM information_schema.tables "
        "WHERE table_schema = 'public' AND table_name = ANY(%s)",
        (["repo", "owner", "dependency", "snapshot_queue"],),
    ).fetchall()
    assert sorted(row[0] for row in rows) == [
        "dependency",
        "owner",
        "repo",
        "snapshot_queue",
    ]


def test_the_dependency_primary_key_is_the_four_columns_the_spec_names(
    conn: Any,
) -> None:
    """007's own comment: "the manifest is part of the identity, so the two rows do
    not collide" (§Edge cases, "same package in two manifests")."""
    rows = conn.execute(
        """
        SELECT a.attname
        FROM pg_index i
        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
        WHERE i.indrelid = 'dependency'::regclass AND i.indisprimary
        ORDER BY a.attname
        """
    ).fetchall()
    assert [row[0] for row in rows] == [
        "ecosystem",
        "manifest_path",
        "package",
        "repo_id",
    ]


def test_the_snapshot_queue_primary_key_is_repo_id_and_commit(conn: Any) -> None:
    """PROP-012's whole point for this table: DT-8's "webhook replay" edge case becomes
    a constraint, not a convention — asserted against the real catalogue, not the file.
    """
    rows = conn.execute(
        """
        SELECT a.attname
        FROM pg_index i
        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
        WHERE i.indrelid = 'snapshot_queue'::regclass AND i.indisprimary
        ORDER BY a.attname
        """
    ).fetchall()
    assert [row[0] for row in rows] == ["commit", "repo_id"]


def test_a_queued_webhook_replay_is_rejected_by_the_real_constraint(
    conn: Any, unique: str
) -> None:
    """Two deliveries of the same push, racing or not, cannot become two snapshots:
    the second `enqueue` hits `ON CONFLICT (repo_id, commit) DO NOTHING` and reports
    `False`, which the in-memory store can only simulate with a dict key check."""
    repo_id = register(conn, unique)
    queue = PostgresSnapshotQueueStore(conn)

    first = queue.enqueue(repo_id, commit="a" * 40, committed_at=None)
    replay = queue.enqueue(repo_id, commit="a" * 40, committed_at=None)

    assert first is True
    assert replay is False


# ---------------------------------------------------- DT-2 / DT-8: one transaction


def test_dt2_take_snapshot_writes_rows_through_a_real_transaction(
    conn: Any, unique: str
) -> None:
    repo_id = register(conn, unique)
    dependencies = PostgresDependencyStore(conn)

    class FakeCloner:
        def clone(self, *, url: str, commit: str, into: Path) -> Checkout:
            into.mkdir(parents=True, exist_ok=True)
            return Checkout(path=into, commit=commit)

    class FakeSyft:
        def __init__(self, document: dict[str, Any]) -> None:
            self._document = document

        def run(self, directory: Path, *, include_dev: bool = False) -> dict[str, Any]:
            return self._document

    class FakeBlobStore:
        def put_json(self, key: str, payload: object) -> str:
            return f"s3://sudarshan/{key}"

    commit = "a" * 40
    result = take_snapshot(
        repo_id=repo_id,
        commit=commit,
        repo_store=PostgresRepoStore(conn),
        dependency_store=dependencies,
        cloner=FakeCloner(),
        syft=FakeSyft(sbom("python-basic.cdx.json")),
        blobs=FakeBlobStore(),
    )

    rows = dependencies.for_repo(repo_id)
    assert rows
    assert result.dependencies == len(rows)

    repo = PostgresRepoStore(conn).get(repo_id)
    assert repo is not None
    assert repo.last_commit == commit


def test_dt8_the_same_commit_snapshotted_twice_changes_nothing(
    conn: Any, unique: str
) -> None:
    repo_id = register(conn, unique)
    dependencies = PostgresDependencyStore(conn)
    document = sbom("python-basic.cdx.json")

    class FakeCloner:
        def clone(self, *, url: str, commit: str, into: Path) -> Checkout:
            into.mkdir(parents=True, exist_ok=True)
            return Checkout(path=into, commit=commit)

    class FakeSyft:
        def run(self, directory: Path, *, include_dev: bool = False) -> dict[str, Any]:
            return document

    class FakeBlobStore:
        def put_json(self, key: str, payload: object) -> str:
            return f"s3://sudarshan/{key}"

    kwargs: dict[str, Any] = dict(
        repo_id=repo_id,
        commit="a" * 40,
        repo_store=PostgresRepoStore(conn),
        dependency_store=dependencies,
        cloner=FakeCloner(),
        syft=FakeSyft(),
        blobs=FakeBlobStore(),
    )
    take_snapshot(**kwargs)
    first = sorted(
        (row.ecosystem, row.package, row.version, row.manifest_path)
        for row in dependencies.for_repo(repo_id)
    )

    take_snapshot(**kwargs)
    second = sorted(
        (row.ecosystem, row.package, row.version, row.manifest_path)
        for row in dependencies.for_repo(repo_id)
    )

    assert first == second


def test_dt2_a_failed_replace_rolls_back_the_delete_too(conn: Any, unique: str) -> None:
    """DT-2's "upsert rows in one transaction (delete-then-insert)" is the only safe
    shape precisely because a half-applied DELETE is worse than no-op: Filters would
    read an emptied `dependency` table as "this repo depends on nothing" and silently
    turn every true match into a miss (`snapshot.py`'s own docstring).

    `InMemoryDependencyStore.replace` has nothing to violate, so this is provable only
    against a real unique constraint: two rows that collide on the frozen primary key
    make the second INSERT raise, and the previous snapshot's row must still be there
    afterwards — not deleted, not half-written.
    """
    repo_id = register(conn, unique)
    dependencies = PostgresDependencyStore(conn)

    previous = DependencyRow(
        ecosystem="pypi",
        package="pyyaml",
        version="5.3.1",
        manifest_path="requirements.txt",
        direct=True,
        scope="runtime",
        purl="pkg:pypi/pyyaml@5.3.1",
        pinned=True,
        vendored=False,
    )
    dependencies.replace(repo_id, [previous])

    colliding = DependencyRow(
        ecosystem="pypi",
        package="requests",
        version="2.31.0",
        manifest_path="requirements.txt",
        direct=True,
        scope="runtime",
        purl="pkg:pypi/requests@2.31.0",
        pinned=True,
        vendored=False,
    )
    # Same (repo_id, ecosystem, package, manifest_path) as `colliding`, different
    # version: the primary key does not include `version` (task log §8 Q6), so the
    # second INSERT hits the constraint.
    duplicate_key = DependencyRow(
        ecosystem="pypi",
        package="requests",
        version="2.30.0",
        manifest_path="requirements.txt",
        direct=True,
        scope="runtime",
        purl="pkg:pypi/requests@2.30.0",
        pinned=True,
        vendored=False,
    )

    import psycopg

    with pytest.raises(psycopg.errors.UniqueViolation):
        dependencies.replace(repo_id, [colliding, duplicate_key])

    rows = dependencies.for_repo(repo_id)
    assert [(r.ecosystem, r.package, r.version) for r in rows] == [
        ("pypi", "pyyaml", "5.3.1")
    ]
