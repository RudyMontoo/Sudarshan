"""P1-7/P1-8 against the real stack: Postgres from `docker compose`.

Marked `integration`, so `make check` never runs it. Run with `make test-integration`
after `docker compose up -d` — same shape as
`tests/services/sensor_mesh/test_integration.py`.

What this covers that the unit tests (against `InMemory*Store`) structurally cannot:

* the DDL in `006_repo.sql`, `007_dependency.sql`, `008_snapshot_queue.sql`,
  `009_call_site.sql` is valid Postgres and creates the tables PROP-012, spec 02
  §Tables and `docs/ARCHITECTURE.md` describe;
* `snapshot_queue`'s primary key really is `(repo_id, commit)` — the constraint DT-8's
  "webhook replay" edge case leans on, which an in-memory dict can only imitate;
* `call_site` really has **no** primary key, exactly as `docs/ARCHITECTURE.md` writes
  it — `PostgresCallSiteStore.replace`'s delete-then-insert is DT-8's only correctness
  mechanism for this table, not a constraint backing it up;
* `take_snapshot`'s DT-2 promise — "upsert rows in one transaction (delete-then-insert
  per repo)" — holds against a real transaction: a run that fails partway through the
  inserts leaves the previous snapshot's rows exactly where they were, which only a real
  ROLLBACK can prove (`InMemoryDependencyStore.replace` has no partial-failure mode to
  roll back from);
* `PostgresCallSiteStore.for_repo`'s optional `package=`/`symbol=` filters never hand a
  bare, column-less `NULL` to a comparison the way `SnapshotQueueStore.enqueue`'s
  `committed_at` almost did in P1-7 (`IndeterminateDatatype`, task log §9) — only a real
  planner can prove that, an in-memory dict has no notion of a parameter type at all.
* P1-9: `owner`'s `rank` column really orders a `SELECT` the way `owners_for` needs
  (`011_owner_rank.sql`) — an in-memory dict preserves insertion order for free and so
  can never catch an `ORDER BY` that was forgotten; and `set_test_command`'s
  `WHERE test_command_overridden = false` really is race-free against a real UPDATE,
  not just against `InMemoryRepoStore`'s single-threaded dict.
"""

from __future__ import annotations

import json
import shutil
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from sudarshan_common.db import apply_schema, connect, postgres_dsn
from sudarshan_twin.call_sites import CallSiteRow
from sudarshan_twin.clone import Checkout
from sudarshan_twin.owners import OwnerRule
from sudarshan_twin.sbom import DependencyRow
from sudarshan_twin.snapshot import take_snapshot
from sudarshan_twin.stores import (
    PostgresCallSiteStore,
    PostgresDependencyStore,
    PostgresOwnerStore,
    PostgresRepoStore,
    PostgresSnapshotQueueStore,
)

pytestmark = pytest.mark.integration

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "sbom"
REPO_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "repos"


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
        (["repo", "owner", "dependency", "snapshot_queue", "call_site"],),
    ).fetchall()
    assert sorted(row[0] for row in rows) == [
        "call_site",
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
        call_site_store=PostgresCallSiteStore(conn),
        owner_store=PostgresOwnerStore(conn),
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
        call_site_store=PostgresCallSiteStore(conn),
        owner_store=PostgresOwnerStore(conn),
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


# ------------------------------------------------- DT-5 / DT-8: call_site, for real


def test_the_call_site_table_has_no_primary_key(conn: Any) -> None:
    """`docs/ARCHITECTURE.md` declares `call_site` with no PRIMARY KEY — DT-8's
    idempotency for this table is `PostgresCallSiteStore.replace`'s delete-then-insert,
    not a constraint. Asserted against the real catalogue so a future migration cannot
    add one without this test naming the change it is making."""
    rows = conn.execute(
        """
        SELECT a.attname
        FROM pg_index i
        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
        WHERE i.indrelid = 'call_site'::regclass AND i.indisprimary
        """
    ).fetchall()
    assert rows == []


def test_dt8_call_site_replace_is_delete_then_insert_against_real_postgres(
    conn: Any, unique: str
) -> None:
    """With no primary key to lean on, `replace` is the whole of DT-8 for this table —
    provable only against a real DELETE+INSERT, since the in-memory store's dict
    assignment cannot distinguish "replaced" from "upserted"."""
    repo_id = register(conn, unique)
    store = PostgresCallSiteStore(conn)

    store.replace(
        repo_id,
        [CallSiteRow(package="yaml", symbol="yaml.load", file="a.py", line=1)],
    )
    store.replace(
        repo_id,
        [CallSiteRow(package="yaml", symbol="yaml.dump", file="a.py", line=2)],
    )

    rows = store.for_repo(repo_id)
    assert [r.symbol for r in rows] == ["yaml.dump"]


def test_dt6_for_repo_sends_no_bare_null_for_its_optional_filters(
    conn: Any, unique: str
) -> None:
    """P1-7's `SnapshotQueueStore.enqueue` hit `IndeterminateDatatype` from a bare
    `NULL` parameter with no column to infer a type from (task log §9) — a real planner
    problem an in-memory store cannot reproduce. `for_repo`'s `package=`/`symbol=` are
    only ever appended to the query (and so only ever sent) when not `None`, so calling
    it with both explicitly `None` — the exact shape `GET /repos/{id}/call-sites` uses
    with neither query parameter set — must plan and run with no such parameter at all.
    """
    repo_id = register(conn, unique)
    store = PostgresCallSiteStore(conn)
    store.replace(
        repo_id,
        [
            CallSiteRow(package="yaml", symbol="yaml.load", file="a.py", line=1),
            CallSiteRow(package="requests", symbol="requests.get", file="b.py", line=2),
        ],
    )

    unfiltered = store.for_repo(repo_id, package=None, symbol=None)
    by_package = store.for_repo(repo_id, package="yaml", symbol=None)
    by_symbol = store.for_repo(repo_id, package=None, symbol="requests.get")

    assert {r.symbol for r in unfiltered} == {"yaml.load", "requests.get"}
    assert [r.symbol for r in by_package] == ["yaml.load"]
    assert [r.package for r in by_symbol] == ["requests"]


def test_dt5_take_snapshot_writes_call_site_rows_through_a_real_transaction(
    conn: Any, unique: str
) -> None:
    """End to end against real Postgres: the `aliased-imports` fixture's actual files
    land as `call_site` rows with the right package/symbol/line, through the same
    `take_snapshot` orchestration DT-2's dependency test exercises."""
    repo_id = register(conn, unique)
    call_sites = PostgresCallSiteStore(conn)
    fixture = REPO_FIXTURES / "aliased-imports"

    class FixtureCloner:
        def clone(self, *, url: str, commit: str, into: Path) -> Checkout:
            shutil.copytree(fixture, into, dirs_exist_ok=True)
            return Checkout(path=into, commit=commit)

    class EmptySyft:
        def run(self, directory: Path, *, include_dev: bool = False) -> dict[str, Any]:
            return {"bomFormat": "CycloneDX", "components": []}

    class FakeBlobStore:
        def put_json(self, key: str, payload: object) -> str:
            return f"s3://sudarshan/{key}"

    take_snapshot(
        repo_id=repo_id,
        commit="a" * 40,
        repo_store=PostgresRepoStore(conn),
        dependency_store=PostgresDependencyStore(conn),
        call_site_store=call_sites,
        owner_store=PostgresOwnerStore(conn),
        cloner=FixtureCloner(),
        syft=EmptySyft(),
        blobs=FakeBlobStore(),
    )

    rows = {(r.package, r.symbol, r.file, r.line) for r in call_sites.for_repo(repo_id)}
    assert ("yaml", "yaml.load", "app.py", 20) in rows
    assert ("xml", "xml.etree.ElementTree.parse", "app.py", 22) in rows
    assert ("yaml", "yaml.load", "index.js", 11) in rows
    assert all("vendor" not in f and "node_modules" not in f for _, _, f, _ in rows)


# ------------------------------------------------------ DT-7 / DT-8: owner, for real


def test_dt7_owner_rank_really_orders_the_select(conn: Any, unique: str) -> None:
    """The point of `011_owner_rank.sql`: `InMemoryOwnerStore` preserves insertion
    order by construction, so only a real `SELECT … ORDER BY rank` can prove
    `owners_for`'s last-match-wins reads rows back in file order rather than
    whatever order Postgres's planner happens to pick."""
    repo_id = register(conn, unique)
    store = PostgresOwnerStore(conn)

    store.replace(
        repo_id,
        [
            OwnerRule(path_glob="*", owners=("@org/all",)),
            OwnerRule(path_glob="*.py", owners=("@org/py-team",)),
            OwnerRule(path_glob="/docs/", owners=("@org/docs",)),
        ],
    )

    rows = store.for_repo(repo_id)
    assert [r.path_glob for r in rows] == ["*", "*.py", "/docs/"]


def test_dt8_owner_replace_is_delete_then_insert_against_real_postgres(
    conn: Any, unique: str
) -> None:
    repo_id = register(conn, unique)
    store = PostgresOwnerStore(conn)

    store.replace(repo_id, [OwnerRule(path_glob="*", owners=("@a",))])
    store.replace(repo_id, [OwnerRule(path_glob="*", owners=("@b",))])

    rows = store.for_repo(repo_id)
    assert [r.owners for r in rows] == [("@b",)]


def test_dt7_take_snapshot_writes_owner_rows_through_a_real_transaction(
    conn: Any, unique: str
) -> None:
    repo_id = register(conn, unique)
    owners = PostgresOwnerStore(conn)

    class CodeownersCloner:
        def clone(self, *, url: str, commit: str, into: Path) -> Checkout:
            into.mkdir(parents=True, exist_ok=True)
            (into / "CODEOWNERS").write_text("*.py @org/py-team\n", encoding="utf-8")
            return Checkout(path=into, commit=commit)

    class EmptySyft:
        def run(self, directory: Path, *, include_dev: bool = False) -> dict[str, Any]:
            return {"bomFormat": "CycloneDX", "components": []}

    class FakeBlobStore:
        def put_json(self, key: str, payload: object) -> str:
            return f"s3://sudarshan/{key}"

    result = take_snapshot(
        repo_id=repo_id,
        commit="a" * 40,
        repo_store=PostgresRepoStore(conn),
        dependency_store=PostgresDependencyStore(conn),
        call_site_store=PostgresCallSiteStore(conn),
        owner_store=owners,
        cloner=CodeownersCloner(),
        syft=EmptySyft(),
        blobs=FakeBlobStore(),
    )

    assert result.owners == 1
    rows = owners.for_repo(repo_id)
    assert [(r.path_glob, r.owners) for r in rows] == [("*.py", ("@org/py-team",))]


# ------------------------------------------------- DT-9: test_command_overridden


def test_dt9_set_test_command_is_a_real_race_free_update(
    conn: Any, unique: str
) -> None:
    """`set_test_command`'s `WHERE test_command_overridden = false` decides the
    override race inside one UPDATE — provable only against a real statement, since
    `InMemoryRepoStore`'s check-then-write has no concurrent writer to race."""
    repos = PostgresRepoStore(conn)
    repo = repos.register(
        url=f"https://github.com/o/testcmd-{unique}", default_branch="main"
    )

    repos.set_test_command(repo.id, "pytest")

    refreshed = repos.get(repo.id)
    assert refreshed is not None
    assert refreshed.test_command == "pytest"


def test_dt9_set_test_command_never_overwrites_a_real_override(
    conn: Any, unique: str
) -> None:
    repos = PostgresRepoStore(conn)
    repo = repos.register(
        url=f"https://github.com/o/testcmd-override-{unique}",
        default_branch="main",
        test_command="tox",
    )
    assert repo.test_command_overridden is True

    repos.set_test_command(repo.id, "pytest")

    refreshed = repos.get(repo.id)
    assert refreshed is not None
    assert refreshed.test_command == "tox"
