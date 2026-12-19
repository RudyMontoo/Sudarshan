"""FI-8 against real Postgres — `match`, `item jsonb`, and the replay path. Also
P1-11d's `PostgresTwinLookup` against the real `dependency`/`call_site` tables.

Marked `integration`, so `make check` never runs it (the gate stays offline). Run it
with `make test-integration` after `docker compose up -d`. Each test skips itself with a
reason when the stack is not reachable, the same shape as
`tests/services/sensor_mesh/test_integration.py` and `tests/services/twin/
test_integration_db.py`.

These exist because `InMemoryMatchStore` and `StaticTwin` cannot fail the ways Postgres
can. The unit tests prove the *logic* of FI-1 … FI-9; only this file proves that
`012_match.sql` is valid DDL, that `ON CONFLICT (event_id, event_version, repo_id)`
names a constraint that actually exists, that a `jsonb` column really does return the
payload it was given, that `max(event_version)` over no rows is handled rather than
crashing, and — for `PostgresTwinLookup` — that `dependency_by_package` and
`call_site_by_package` are real indexes and that the one nullable column of the nine
(`purl`) round-trips the way `Dependency.purl: str` needs it to. None of that is a bug
an in-memory dict or a `StaticTwin` stub can reproduce.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any
from uuid import uuid4

import pytest
from sudarshan_common.db import apply_schema, connect, postgres_dsn
from sudarshan_filters.stores import MatchRow, PostgresMatchStore, PostgresTwinLookup

pytestmark = pytest.mark.integration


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
def store(conn: Any) -> PostgresMatchStore:
    return PostgresMatchStore(conn)


def row(
    *,
    event_id: uuid.UUID,
    event_version: int = 1,
    repo_id: uuid.UUID,
    route: str = "bump",
    rank: float = 0.93,
    item: dict[str, Any] | None = None,
) -> MatchRow:
    return MatchRow(
        event_id=event_id,
        event_version=event_version,
        repo_id=repo_id,
        manifests=("requirements.txt",),
        installed=("5.3",),
        reachability="proven",
        rank=rank,
        route=route,
        item=item if item is not None else {"route": route, "rank": rank},
    )


# ------------------------------------------------------------------- the DDL


def test_the_shipped_ddl_creates_match_with_the_declared_primary_key(
    conn: Any,
) -> None:
    """PROP-013 / spec 03 §Interfaces: the columns, and the PK FI-8 relies on.

    `match` and `rank` were checked against PostgreSQL 16's keyword appendix before
    being written unquoted (task log §3); this is that check executed rather than read.
    """
    columns = dict(
        conn.execute(
            "SELECT column_name, data_type FROM information_schema.columns "
            "WHERE table_name = 'match'"
        ).fetchall()
    )
    assert columns == {
        "event_id": "uuid",
        "event_version": "integer",
        "repo_id": "uuid",
        "manifests": "ARRAY",
        "installed": "ARRAY",
        "reachability": "text",
        "rank": "real",
        "route": "text",
        "item": "jsonb",
    }

    key = conn.execute(
        "SELECT a.attname FROM pg_index i "
        "JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey) "
        "WHERE i.indrelid = 'match'::regclass AND i.indisprimary "
        "ORDER BY a.attname"
    ).fetchall()
    assert [name for (name,) in key] == ["event_id", "event_version", "repo_id"]


def test_the_shipped_ddl_creates_both_indexes(conn: Any) -> None:
    """FI-8's highest-version lookup and the review page's ordering."""
    names = {
        name
        for (name,) in conn.execute(
            "SELECT indexname FROM pg_indexes WHERE tablename = 'match'"
        ).fetchall()
    }
    assert {"match_by_event", "match_by_route_rank"} <= names


# -------------------------------------------------------------- item jsonb


def test_prop_013_the_item_jsonb_round_trips_the_whole_work_item(
    store: PostgresMatchStore,
) -> None:
    """The reason the column exists: a replay is answered from this value.

    Includes every shape the real `WorkItem` carries — nested objects in a list, a
    float, a bool, and the `None`s that `fixed` / `bump_kind` legitimately take.
    """
    event_id, repo_id = uuid4(), uuid4()
    item = {
        "event_id": str(event_id),
        "event_version": 1,
        "repo_id": str(repo_id),
        "lane": "critical",
        "rank": 0.9312,
        "route": "judge",
        "manifests": ["requirements.txt", "svc/api/requirements.txt"],
        "installed": ["5.3", "5.4"],
        "fixed": None,
        "bump_kind": None,
        "reachability": "proven",
        "call_sites": [{"file": "app/loader.py", "line": 12, "symbol": "yaml.load"}],
        "pinned": False,
        "rank_breakdown": {"kev": 1.0, "epss": 0.42, "trust": 0.9},
    }

    store.save(row(event_id=event_id, repo_id=repo_id, route="judge", item=item))

    stored = store.live_for(event_id)
    assert stored is not None
    assert stored.item == item, "jsonb must return exactly what it was given"


def test_prop_013_nulls_inside_the_item_stay_null_not_the_string_none(
    store: PostgresMatchStore,
) -> None:
    """`json.dumps(None)` is `null`; `str(None)` is `"None"`. Only one of those
    survives a round trip as a null, and Forge reads `fixed` to decide what to bump."""
    event_id, repo_id = uuid4(), uuid4()
    store.save(
        row(
            event_id=event_id,
            repo_id=repo_id,
            item={"fixed": None, "bump_kind": None, "call_sites": []},
        )
    )

    stored = store.live_for(event_id)
    assert stored is not None
    assert stored.item["fixed"] is None
    assert stored.item["bump_kind"] is None
    assert stored.item["call_sites"] == []


def test_the_text_arrays_round_trip_as_lists(store: PostgresMatchStore) -> None:
    """`manifests` and `installed` are `text[]`, and FI-7 puts several in each."""
    event_id, repo_id = uuid4(), uuid4()
    store.save(
        MatchRow(
            event_id=event_id,
            event_version=1,
            repo_id=repo_id,
            manifests=("a/requirements.txt", "b/requirements.txt"),
            installed=("5.3", "5.4"),
            reachability="unknown",
            rank=0.5,
            route="judge",
            item={},
        )
    )

    stored = store.live_for(event_id)
    assert stored is not None
    assert stored.manifests == ("a/requirements.txt", "b/requirements.txt")
    assert stored.installed == ("5.3", "5.4")


def test_an_empty_manifest_array_round_trips_rather_than_becoming_null(
    store: PostgresMatchStore,
) -> None:
    """The column is `NOT NULL DEFAULT '{}'`, so an empty tuple must stay an empty
    tuple rather than arriving back as NULL."""
    event_id, repo_id = uuid4(), uuid4()
    store.save(
        MatchRow(
            event_id=event_id,
            event_version=1,
            repo_id=repo_id,
            manifests=(),
            installed=(),
            reachability="unknown",
            rank=0.1,
            route="notice",
            item={},
        )
    )

    stored = store.live_for(event_id)
    assert stored is not None
    assert stored.manifests == ()
    assert stored.installed == ()


# ------------------------------------------- FI-8: the key, and the replay path


def test_fi8_the_primary_key_includes_event_version_in_the_database(
    store: PostgresMatchStore, conn: Any
) -> None:
    """Rudra's condition (3), enforced by Postgres rather than by the worker.

    Two versions of one event for one repo are two rows. If `event_version` were left
    out of the key, the second `INSERT … ON CONFLICT` would overwrite the first and the
    P1-4 §8a late-KEV upgrade would be invisible in the table.
    """
    event_id, repo_id = uuid4(), uuid4()
    store.save(row(event_id=event_id, event_version=1, repo_id=repo_id))
    store.save(row(event_id=event_id, event_version=2, repo_id=repo_id))

    (count,) = conn.execute(
        "SELECT count(*) FROM match WHERE event_id = %s", (event_id,)
    ).fetchall()[0]
    assert count == 2

    assert store.seen(event_id=event_id, event_version=1, repo_id=repo_id)
    assert store.seen(event_id=event_id, event_version=2, repo_id=repo_id)
    assert not store.seen(event_id=event_id, event_version=3, repo_id=repo_id)


def test_fi8_replaying_the_same_key_updates_in_place_and_does_not_raise(
    store: PostgresMatchStore, conn: Any
) -> None:
    """`ON CONFLICT (event_id, event_version, repo_id) DO UPDATE` — the clause that
    makes at-least-once delivery (F0-5) safe.

    This is the test that would have caught a conflict target naming a constraint that
    does not exist: Postgres raises `InvalidColumnReference` at execution time, which no
    in-memory store can reproduce.
    """
    event_id, repo_id = uuid4(), uuid4()
    store.save(row(event_id=event_id, repo_id=repo_id, rank=0.5, route="judge"))
    store.save(row(event_id=event_id, repo_id=repo_id, rank=0.9, route="bump"))

    (count,) = conn.execute(
        "SELECT count(*) FROM match WHERE event_id = %s", (event_id,)
    ).fetchall()[0]
    assert count == 1, "a replay must update in place, not insert a second row"

    stored = store.live_for(event_id)
    assert stored is not None
    assert stored.route == "bump"
    assert stored.rank == pytest.approx(0.9, abs=1e-6)


def test_fi8_a_replay_overwrites_the_item_too(store: PostgresMatchStore) -> None:
    """`item` is in the DO UPDATE set. If it were not, a corrected match would keep
    publishing the stale payload it was first stored with."""
    event_id, repo_id = uuid4(), uuid4()
    store.save(row(event_id=event_id, repo_id=repo_id, item={"v": "first"}))
    store.save(row(event_id=event_id, repo_id=repo_id, item={"v": "second"}))

    stored = store.live_for(event_id)
    assert stored is not None
    assert stored.item == {"v": "second"}


def test_fi8_live_for_returns_the_highest_version(store: PostgresMatchStore) -> None:
    """FI-8: "a newer event version supersedes older items". Saved out of order on
    purpose — `ORDER BY event_version DESC` must do the work, not insertion order."""
    event_id, repo_id = uuid4(), uuid4()
    store.save(row(event_id=event_id, event_version=3, repo_id=repo_id, route="notice"))
    store.save(row(event_id=event_id, event_version=1, repo_id=repo_id, route="bump"))
    store.save(row(event_id=event_id, event_version=2, repo_id=repo_id, route="judge"))

    stored = store.live_for(event_id)
    assert stored is not None
    assert stored.event_version == 3
    assert stored.route == "notice"


# --------------------------------------------------- NULL handling (Rudra's ask)


def test_highest_version_of_an_unknown_event_is_none_not_a_crash(
    store: PostgresMatchStore,
) -> None:
    """`SELECT max(event_version) … WHERE event_id = <unknown>` returns **one row
    containing NULL**, not zero rows.

    That asymmetry is the trap: `fetchall()` is truthy, so a `if not found: return None`
    guard alone passes through to `int(None)` and raises `TypeError`. The store checks
    `found[0][0] is None` as well, and this is the only test that can prove it —
    `InMemoryMatchStore` returns `None` from a dict lookup and never sees a NULL.
    """
    assert store.highest_version(uuid4()) is None


def test_live_for_an_unknown_event_is_none(store: PostgresMatchStore) -> None:
    """The genuinely-empty case, for contrast with the NULL case above: this one really
    does return zero rows."""
    assert store.live_for(uuid4()) is None


def test_seen_is_false_for_an_unknown_key(store: PostgresMatchStore) -> None:
    assert not store.seen(event_id=uuid4(), event_version=1, repo_id=uuid4())


def test_highest_version_ignores_other_events(store: PostgresMatchStore) -> None:
    """`max()` is scoped by the WHERE clause; a missing predicate would silently return
    the highest version in the whole table."""
    mine, other = uuid4(), uuid4()
    repo_id = uuid4()
    store.save(row(event_id=mine, event_version=2, repo_id=repo_id))
    store.save(row(event_id=other, event_version=99, repo_id=repo_id))

    assert store.highest_version(mine) == 2


def test_the_rank_column_is_real_so_it_round_trips_as_a_float(
    store: PostgresMatchStore,
) -> None:
    """`real` is single precision: 0.9312 does not survive exactly, and a test that
    asserted equality would fail for the wrong reason. FI-5 only needs ordering, so
    single precision is adequate — this records that it is a deliberate tolerance."""
    event_id, repo_id = uuid4(), uuid4()
    store.save(row(event_id=event_id, repo_id=repo_id, rank=0.9312))

    stored = store.live_for(event_id)
    assert stored is not None
    assert stored.rank == pytest.approx(0.9312, abs=1e-6)


# -------------------------------------------------------------- PostgresTwinLookup


@pytest.fixture
def repo_id(conn: Any) -> Iterator[uuid.UUID]:
    """One throwaway `repo` row. `ON DELETE CASCADE` takes its dependency/call_site
    rows with it, so the fixture only has to clean up the one table it inserted into."""
    new_id = uuid4()
    conn.execute(
        "INSERT INTO repo (id, url, default_branch) VALUES (%s, %s, 'main')",
        (new_id, f"https://github.com/o/{new_id}"),
    )
    conn.commit()
    try:
        yield new_id
    finally:
        conn.execute("DELETE FROM repo WHERE id = %s", (new_id,))
        conn.commit()


@pytest.fixture
def lookup(conn: Any) -> PostgresTwinLookup:
    return PostgresTwinLookup(conn)


def insert_dependency(
    conn: Any,
    *,
    repo_id: uuid.UUID,
    ecosystem: str = "pypi",
    package: str = "pyyaml",
    version: str = "5.3",
    manifest_path: str = "requirements.txt",
    direct: bool = True,
    scope: str = "runtime",
    purl: str | None = None,
    pinned: bool = True,
    vendored: bool = False,
) -> None:
    conn.execute(
        "INSERT INTO dependency (repo_id, ecosystem, package, version, manifest_path, "
        "direct, scope, purl, pinned, vendored) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (
            repo_id,
            ecosystem,
            package,
            version,
            manifest_path,
            direct,
            scope,
            purl,
            pinned,
            vendored,
        ),
    )
    conn.commit()


def insert_call_site(
    conn: Any,
    *,
    repo_id: uuid.UUID,
    package: str = "yaml",
    symbol: str = "yaml.load",
    file: str = "app/loader.py",
    line: int = 12,
) -> None:
    conn.execute(
        "INSERT INTO call_site (repo_id, package, symbol, file, line) "
        "VALUES (%s, %s, %s, %s, %s)",
        (repo_id, package, symbol, file, line),
    )
    conn.commit()


def test_fi1_repos_for_package_uses_the_inverted_index_on_real_rows(
    conn: Any, lookup: PostgresTwinLookup, repo_id: uuid.UUID
) -> None:
    """ADR-002 / DT-6: the `dependency_by_package` index exists and answers the query
    `PostgresTwinLookup.repos_for_package` runs against it."""
    insert_dependency(conn, repo_id=repo_id, ecosystem="pypi", package="pyyaml")

    found = lookup.repos_for_package("pypi", "pyyaml")

    assert repo_id in found
    assert lookup.repos_for_package("pypi", "nonexistent-package") == []


def test_fi1_two_manifests_naming_the_same_package_is_one_repo_not_two(
    conn: Any, lookup: PostgresTwinLookup, repo_id: uuid.UUID
) -> None:
    """`dependency`'s primary key includes `manifest_path`, so two rows for one repo
    must still collapse to one entry — the `DISTINCT` in `repos_for_package`."""
    insert_dependency(
        conn, repo_id=repo_id, package="pyyaml", manifest_path="requirements.txt"
    )
    insert_dependency(
        conn, repo_id=repo_id, package="pyyaml", manifest_path="requirements-dev.txt"
    )

    found = lookup.repos_for_package("pypi", "pyyaml")

    assert found.count(repo_id) == 1


def test_fi3_an_unpinned_row_round_trips_its_pinned_flag(
    conn: Any, lookup: PostgresTwinLookup, repo_id: uuid.UUID
) -> None:
    """FI-3's "possibly affected" branch reads `pinned`; it must come back exactly as
    written, not defaulted back to `True` by the SQL."""
    insert_dependency(conn, repo_id=repo_id, package="pyyaml", pinned=False)

    (dependency,) = lookup.dependencies_for(repo_id)

    assert dependency.pinned is False


def test_fi3_a_null_purl_round_trips_as_empty_string_not_none(
    conn: Any, lookup: PostgresTwinLookup, repo_id: uuid.UUID
) -> None:
    """`purl` is the one nullable column of the nine; `Dependency.purl` is `str`, so a
    NULL row must come back `""`, not raise a validation error."""
    insert_dependency(conn, repo_id=repo_id, package="pyyaml", purl=None)

    (dependency,) = lookup.dependencies_for(repo_id)

    assert dependency.purl == ""


def test_fi3_a_vendored_dependency_round_trips(
    conn: Any, lookup: PostgresTwinLookup, repo_id: uuid.UUID
) -> None:
    insert_dependency(conn, repo_id=repo_id, package="pyyaml", vendored=True)

    (dependency,) = lookup.dependencies_for(repo_id)

    assert dependency.vendored is True


def test_fi3_a_repo_with_no_dependencies_gets_an_empty_list_not_an_error(
    lookup: PostgresTwinLookup, repo_id: uuid.UUID
) -> None:
    assert lookup.dependencies_for(repo_id) == []


def test_fi4_call_sites_for_filters_by_package(
    conn: Any, lookup: PostgresTwinLookup, repo_id: uuid.UUID
) -> None:
    """`call_site_by_package`'s index: filtered by `(repo_id, package)`, and a call
    site for a *different* package must not leak into the result."""
    insert_call_site(conn, repo_id=repo_id, package="yaml", symbol="yaml.load")
    insert_call_site(conn, repo_id=repo_id, package="requests", symbol="requests.get")

    found = lookup.call_sites_for(repo_id, "yaml")

    assert [call_site.symbol for call_site in found] == ["yaml.load"]


def test_fi4_a_repo_with_no_call_sites_gets_an_empty_list_not_an_error(
    lookup: PostgresTwinLookup, repo_id: uuid.UUID
) -> None:
    assert lookup.call_sites_for(repo_id, "yaml") == []
