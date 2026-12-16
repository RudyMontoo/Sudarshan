"""The numbered forward-only schema applier in `sudarshan_common.db`.

Rudra's instruction (P1-1): numbered files plus a `schema_version` table, so a later
`ALTER TABLE` ships as a new file — `CREATE TABLE IF NOT EXISTS` alone cannot change a
table that already exists.

No Postgres here: `apply_schema` talks to a narrow `SchemaConnection` Protocol, and
these tests drive a fake that records the SQL it was handed. The real psycopg connection
is pinned to the same Protocol by the type-level assertion, and
`tests/services/sensor_mesh/test_integration.py` runs the whole thing against compose.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from sudarshan_common.db import (
    POSTGRES_DSN_ENV_VAR,
    POSTGRES_HOST_ENV_VAR,
    SCHEMA_DIR,
    SchemaError,
    SchemaFile,
    apply_schema,
    default_postgres_dsn,
    postgres_dsn,
    postgres_is_configured,
    schema_files,
)

if TYPE_CHECKING:  # pragma: no cover - a type-level assertion, never executed
    from psycopg import Connection
    from sudarshan_common.db import SchemaConnection

    def _p1_1_a_real_connection_satisfies_the_protocol(real: Connection[Any]) -> None:
        _conn: SchemaConnection = real


class FakeResult:
    def __init__(self, rows: list[tuple[Any, ...]]) -> None:
        self._rows = rows

    def fetchall(self) -> list[Any]:
        return list(self._rows)


class FakeConnection:
    """Satisfies `SchemaConnection`; records every statement, rolls nothing back.

    `schema_version` is modelled as a list so that "already applied" behaves the way the
    real table does across two `apply_schema` calls on one connection.
    """

    def __init__(self, applied: list[SchemaFile] | None = None) -> None:
        self.executed: list[tuple[str, Any]] = []
        self.applied: list[SchemaFile] = list(applied or [])
        self.commits = 0

    def execute(self, query: Any, params: Any = None) -> FakeResult:
        text = str(query)
        lowered = text.lower()
        self.executed.append((" ".join(text.split()), params))
        if "insert into schema_version" in lowered and params is not None:
            self.applied.append(
                SchemaFile(
                    number=0, filename=params[0], path=Path(), checksum=params[1]
                )
            )
            return FakeResult([])
        if "from schema_version" in lowered:
            return FakeResult([(f.filename, f.checksum) for f in self.applied])
        return FakeResult([])

    def commit(self) -> None:
        self.commits += 1

    def rollback(self) -> None:
        return None

    def statements(self) -> list[str]:
        return [sql for sql, _ in self.executed]


def write(directory: Path, name: str, body: str) -> Path:
    path = directory / name
    path.write_text(body, encoding="utf-8")
    return path


# ------------------------------------------------------------- discovering the files


def test_files_are_ordered_by_number_not_by_name() -> None:
    """`10_x.sql` after `9_x.sql`: a string sort gets this wrong, which is the bug."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        write(directory, "009_nine.sql", "select 9;")
        write(directory, "010_ten.sql", "select 10;")
        write(directory, "002_two.sql", "select 2;")

        assert [f.number for f in schema_files(directory)] == [2, 9, 10]


def test_non_sql_files_are_ignored() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        write(directory, "001_one.sql", "select 1;")
        write(directory, "README.md", "not sql")
        write(directory, ".001_one.sql.swp", "vim")

        assert [f.filename for f in schema_files(directory)] == ["001_one.sql"]


def test_a_duplicate_number_is_an_error() -> None:
    """Two tasks both claiming 003 must fail loudly, not let one quietly win."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        write(directory, "003_mesh.sql", "select 1;")
        write(directory, "003_twin.sql", "select 2;")

        with pytest.raises(SchemaError, match="003"):
            schema_files(directory)


def test_a_file_without_a_leading_number_is_an_error() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        write(directory, "collector_cursor.sql", "select 1;")

        with pytest.raises(SchemaError, match="NNN_"):
            schema_files(directory)


def test_a_gap_in_the_numbering_is_allowed() -> None:
    """Gaps are harmless — a dropped migration leaves one. Duplicates are the hazard."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        write(directory, "001_one.sql", "select 1;")
        write(directory, "007_seven.sql", "select 7;")

        assert [f.number for f in schema_files(directory)] == [1, 7]


def test_the_checksum_is_over_the_file_contents() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        write(directory, "001_one.sql", "select 1;")
        (first,) = schema_files(directory)
        write(directory, "001_one.sql", "select 2;")
        (second,) = schema_files(directory)

        assert first.checksum != second.checksum
        assert len(first.checksum) == 64


# ----------------------------------------------------------------- applying the files


def test_the_schema_version_table_is_created_first() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        conn = FakeConnection()
        apply_schema(conn, Path(tmp))

        assert (
            "create table if not exists schema_version" in conn.statements()[0].lower()
        )


def test_each_pending_file_is_applied_in_order_and_recorded() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        write(directory, "001_one.sql", "create table one ();")
        write(directory, "002_two.sql", "create table two ();")
        conn = FakeConnection()

        applied = apply_schema(conn, directory)

        assert applied == ["001_one.sql", "002_two.sql"]
        body = [s for s in conn.statements() if s.startswith("create table ")]
        assert body == ["create table one ();", "create table two ();"]
        assert conn.commits == 3, (
            "one commit for schema_version itself, then one per file — each file "
            "commits on its own, so a failure half way leaves the earlier ones applied"
        )


def test_an_already_applied_file_is_skipped() -> None:
    """Re-running is a no-op: this is what makes `make db-schema` safe to repeat."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        write(directory, "001_one.sql", "create table one ();")
        conn = FakeConnection()

        first = apply_schema(conn, directory)
        statements_after_first = len(conn.statements())
        second = apply_schema(conn, directory)

        assert first == ["001_one.sql"]
        assert second == []
        assert "create table one ();" not in conn.statements()[statements_after_first:]


def test_an_edited_applied_file_is_an_error() -> None:
    """The whole reason for the checksum: edit 002 and every fresh database diverges.

    The fix is a new numbered file, which is the point Rudra made.
    """
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        write(directory, "001_one.sql", "create table one ();")
        conn = FakeConnection()
        apply_schema(conn, directory)

        write(directory, "001_one.sql", "create table one (id int);")

        with pytest.raises(SchemaError, match="checksum"):
            apply_schema(conn, directory)


def test_a_recorded_file_that_has_vanished_is_an_error() -> None:
    """A row with no file means someone deleted applied history."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        conn = FakeConnection(
            applied=[
                SchemaFile(
                    number=1, filename="001_gone.sql", path=Path(), checksum="x" * 64
                )
            ]
        )

        with pytest.raises(SchemaError, match="001_gone.sql"):
            apply_schema(conn, directory)


def test_a_new_numbered_file_applies_on_top_of_an_applied_one() -> None:
    """The ALTER TABLE path: 003 ships the change, 002 stays exactly as it shipped."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        write(directory, "002_raw_seen.sql", "create table raw_seen ();")
        conn = FakeConnection()
        apply_schema(conn, directory)

        write(
            directory, "003_raw_seen_add_column.sql", "alter table raw_seen add c int;"
        )
        applied = apply_schema(conn, directory)

        assert applied == ["003_raw_seen_add_column.sql"]
        assert "alter table raw_seen add c int;" in conn.statements()


# -------------------------------------------------- the repo's own schema directory


def test_the_repo_schema_directory_is_valid() -> None:
    """The files this task ships must satisfy the applier's own rules."""
    files = schema_files(SCHEMA_DIR)
    assert [f.filename for f in files] == [
        "001_collector_cursor.sql",
        "002_raw_seen.sql",
        "003_kev_entry.sql",
        "004_dedup.sql",
        "005_canonical_event.sql",
        "006_repo.sql",
        "007_dependency.sql",
        "008_snapshot_queue.sql",
        "009_call_site.sql",
        "010_test_command_overridden.sql",
        "011_owner_rank.sql",
        "012_match.sql",
    ]


def test_the_schema_directory_travels_with_the_installed_package() -> None:
    """The SQL must live *inside* the package, not under `deploy/`.

    A service image is built with `uv sync --no-editable` and receives only
    `/app/.venv` (P0-6), so a migration under `deploy/` would simply not be there when
    a container tried to apply it. Verified for real once in P1-1 by inspecting the
    built wheel — `sudarshan_common/sql/001_collector_cursor.sql` and `002_raw_seen.sql`
    are both in it — and kept true by this test.
    """
    import sudarshan_common

    assert SCHEMA_DIR.parent == Path(sudarshan_common.__file__).parent
    assert SCHEMA_DIR.name == "sql"


def test_the_shipped_ddl_matches_the_tables_spec_01_declares() -> None:
    """Spec 01 §Tables writes both tables out; the DDL is copied, not invented."""
    text = "\n".join(
        f.path.read_text(encoding="utf-8").lower() for f in schema_files(SCHEMA_DIR)
    )
    assert "create table if not exists collector_cursor" in text
    assert "create table if not exists raw_seen" in text


def test_dt1_the_shipped_ddl_matches_the_tables_spec_02_declares() -> None:
    """Spec 02 §Tables writes the twin's tables out; the DDL is copied, not invented.

    `snapshot_queue` and `dependency`'s `pinned`/`vendored` are PROP-012 (approved
    2026-12-14), which is why they are in spec 02 to be copied from.
    """
    text = "\n".join(
        f.path.read_text(encoding="utf-8").lower() for f in schema_files(SCHEMA_DIR)
    )
    for table in ("repo", "owner", "dependency", "snapshot_queue"):
        assert f"create table if not exists {table}" in text
    # ADR-002 / DT-6: the inverted index is the whole point of the dependency table.
    assert "create index if not exists dependency_by_package" in text
    assert "on dependency (ecosystem, package)" in text
    # PROP-012's two columns, with the safe defaults the proposal promised.
    assert "pinned        boolean not null default true" in text
    assert "vendored      boolean not null default false" in text
    # DT-8's replay guard is a constraint, not a convention.
    assert "primary key (repo_id, commit)" in text
    assert "create table if not exists kev_entry" in text
    assert "primary key (source, source_id, content_hash)" in text
    for column in ("name text primary key", "cursor jsonb", "updated_at timestamptz"):
        assert column in text, column
    assert "cve_id                         text primary key" in text
    # P1-5 (SM-5 … SM-8): the dedup tables and `canonical_event`.
    assert "create table if not exists dedup_node" in text
    assert "create table if not exists dedup_fingerprint" in text
    assert "create table if not exists canonical_event" in text
    squashed = " ".join(text.split())
    for column in (
        "fp text primary key",
        "id text primary key",
        "kind text not null",
        "parent text not null",
        "rank int not null default 0",
    ):
        assert column in squashed, column


def test_dt9_test_command_overridden_column_exists() -> None:
    """P1-9: the column that lets `set_test_command` refresh a detected value every
    snapshot without ever clobbering an explicit registration override (task log
    §9). Additive, not in spec 02's own table text — asked and approved by Rudra."""
    squashed = " ".join(
        " ".join(f.path.read_text(encoding="utf-8").lower().split())
        for f in schema_files(SCHEMA_DIR)
        if f.filename == "010_test_command_overridden.sql"
    )
    assert "alter table repo" in squashed
    assert "add column if not exists test_command_overridden" in squashed
    assert "boolean not null default false" in squashed


def test_dt7_owner_rank_column_exists() -> None:
    """P1-9: the column `owners_for`'s last-match-wins reads back by, since
    `owner`'s primary key `(repo_id, path_glob)` carries no order of its own (task
    log §9). Additive, not in spec 02's own table text — asked and approved by
    Rudra."""
    squashed = " ".join(
        " ".join(f.path.read_text(encoding="utf-8").lower().split())
        for f in schema_files(SCHEMA_DIR)
        if f.filename == "011_owner_rank.sql"
    )
    assert "alter table owner" in squashed
    assert "add column if not exists rank integer not null default 0" in squashed


def test_prop_009_canonical_event_is_keyed_by_its_dedup_cluster() -> None:
    """PROP-009 (approved 2026-12-14): `root` maps a cluster to its event.

    UNIQUE is the load-bearing half — SM-5's goal is "one canonical event per real-world
    event", and without the constraint two workers racing on one cluster would simply
    insert two events.
    """
    text = "\n".join(
        f.path.read_text(encoding="utf-8").lower() for f in schema_files(SCHEMA_DIR)
    )
    assert "root text not null unique" in " ".join(text.split())


def test_prop_009_canonical_event_can_hold_every_frozen_field() -> None:
    """A round trip through `canonical_event` must not drop a `CanonicalEvent` field.

    The declared flat columns have nowhere to put `epss` (SM-2) or `first_seen_at`
    (NFR-1's clock), which is why the published payload is stored once as `event jsonb`
    and read back from there. If that column ever goes, this test says so.
    """
    text = "\n".join(
        f.path.read_text(encoding="utf-8").lower() for f in schema_files(SCHEMA_DIR)
    )
    assert "event jsonb not null" in " ".join(text.split())


# ------------------------------------------------- P1-9d · reaching Postgres in compose
# The laptop default host is `localhost`, which inside a container is the container. One
# variable fixes that without committing a `postgresql://user:password@host/db` literal
# to `docker-compose.yml` (see the note on the constants in `db.py`).


def test_p1_9d_the_postgres_host_can_come_from_the_environment() -> None:
    dsn = default_postgres_dsn({POSTGRES_HOST_ENV_VAR: "postgres"})

    assert "@postgres:5432/sudarshan" in dsn


def test_p1_9d_the_laptop_default_host_is_unchanged() -> None:
    """Nine services and every existing test rely on it."""
    assert "@localhost:5432/sudarshan" in default_postgres_dsn({})


def test_p1_9d_an_explicit_dsn_still_wins_over_the_host_variable() -> None:
    """A managed Postgres with its own port, database and sslmode sets the whole DSN;
    the host variable must not quietly override it."""
    explicit = "postgresql://someone@db.example:6432/other"

    assert (
        postgres_dsn(
            {POSTGRES_DSN_ENV_VAR: explicit, POSTGRES_HOST_ENV_VAR: "postgres"}
        )
        == explicit
    )


def test_p1_9d_a_host_only_environment_counts_as_configured() -> None:
    """The end-to-end run caught this: compose set `SUDARSHAN_POSTGRES_HOST` and the
    twin API still came up with no DT-1 routes, because `app.py` gated them on
    `SUDARSHAN_POSTGRES_DSN` alone. "Is a database configured" is one question and
    belongs in one place."""
    assert postgres_is_configured({POSTGRES_HOST_ENV_VAR: "postgres"})
    assert postgres_is_configured({POSTGRES_DSN_ENV_VAR: "postgresql://x@y/z"})


def test_p1_9d_an_empty_environment_is_not_configured() -> None:
    """A unit-test process has only a laptop default to talk to, and answering 503 or
    mounting routes that cannot write is worse than staying quiet (see `app.py`)."""
    assert not postgres_is_configured({})
    assert not postgres_is_configured({POSTGRES_HOST_ENV_VAR: ""})
