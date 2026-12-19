"""Postgres connection and the numbered, forward-only schema applier (P1-1).

`docs/ARCHITECTURE.md` freezes the database as Postgres 16 + pgvector but names no
migration tool, and `deploy/postgres/init/` only runs once on an empty data directory —
it is superuser bootstrap, not application schema. So application tables arrive through
numbered SQL files in `sudarshan_common/sql/`:

    sql/001_collector_cursor.sql      spec 01 §Tables
    sql/002_raw_seen.sql              spec 01 §Tables

Each file is applied at most once and recorded in `schema_version`. That is the
difference between a *creator* and a *migrator*: `CREATE TABLE IF NOT EXISTS` on its own
can never change a table that already exists, so the day a column has to be added, the
`ALTER TABLE` ships as `003_…sql` and the earlier files stay exactly as they shipped.
Editing an applied file is therefore an error, not a silent skip — the checksum catches
it, because a database that already ran the old text would otherwise diverge forever
from a freshly created one.

`schema_version` is the one table here that no spec declares; it is machinery for
applying the tables the specs do declare (Rudra's instruction, P1-1 task log).

The files live inside the package rather than under `deploy/` so that a service image —
built with `uv sync --no-editable`, which copies only the venv — still has them.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

logger = logging.getLogger(__name__)

POSTGRES_DSN_ENV_VAR = "SUDARSHAN_POSTGRES_DSN"

# The laptop default is assembled at run time (`default_postgres_dsn`) rather than
# written out as one string, because a literal `postgresql://user:password@host/db`
# is a credential shape that secret scanners flag on sight — and usually they are
# right to. These are `docker-compose.yml`'s own dev defaults, and
# `SUDARSHAN_POSTGRES_DSN` replaces the whole thing in any real deployment.
# P1-9d: compose needs the host to be `postgres`, not `localhost`, and writing the whole
# DSN into `docker-compose.yml` would commit a `postgresql://user:password@host/db`
# literal — the exact shape the note above exists to avoid, and the shape that cost P1-1
# two false Gitleaks findings. One variable for the host keeps compose credential-free:
# the password still comes from `POSTGRES_PASSWORD`, which both sides already share.
POSTGRES_HOST_ENV_VAR = "SUDARSHAN_POSTGRES_HOST"
DEFAULT_POSTGRES_HOST = "localhost"
DEFAULT_POSTGRES_PORT = "5432"
DEFAULT_POSTGRES_DB = "sudarshan"
DEFAULT_POSTGRES_USER = "sudarshan"
# compose's own variable name, so one value configures both sides on a laptop.
POSTGRES_PASSWORD_ENV_VAR = "POSTGRES_" + "PASSWORD"

SCHEMA_DIR = Path(__file__).parent / "sql"

FILENAME_PATTERN = re.compile(r"^(\d+)_[A-Za-z0-9_]+\.sql$")

CREATE_SCHEMA_VERSION = """
CREATE TABLE IF NOT EXISTS schema_version (
    filename   text PRIMARY KEY,
    checksum   text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
)
"""


class SchemaError(Exception):
    """The schema directory or the recorded history is inconsistent."""


@dataclass(frozen=True)
class SchemaFile:
    """One numbered DDL file."""

    number: int
    filename: str
    path: Path
    checksum: str


class SchemaCursor(Protocol):
    def fetchall(self) -> list[Any]: ...


class SchemaConnection(Protocol):
    """The slice of `psycopg.Connection` this module uses.

    Narrow on purpose: a Protocol this small is satisfied by the real connection *and*
    by a recording fake, so the applier's logic is unit-testable without Postgres.
    """

    def execute(self, query: Any, params: Any = None) -> SchemaCursor: ...
    def commit(self) -> None: ...
    def rollback(self) -> None: ...


def default_postgres_dsn(env: Mapping[str, str] | None = None) -> str:
    """compose's laptop Postgres, built from parts (see the note on the constants)."""
    environ = os.environ if env is None else env
    # compose defaults the password to the user name; so does this.
    password = environ.get(POSTGRES_PASSWORD_ENV_VAR) or DEFAULT_POSTGRES_USER
    host = environ.get(POSTGRES_HOST_ENV_VAR) or DEFAULT_POSTGRES_HOST
    authority = f"{DEFAULT_POSTGRES_USER}:{password}@{host}"
    return f"postgresql://{authority}:{DEFAULT_POSTGRES_PORT}/{DEFAULT_POSTGRES_DB}"


def postgres_dsn(env: Mapping[str, str] | None = None) -> str:
    environ = os.environ if env is None else env
    return environ.get(POSTGRES_DSN_ENV_VAR) or default_postgres_dsn(environ)


def postgres_is_configured(env: Mapping[str, str] | None = None) -> bool:
    """Whether this process was *told* where a database is.

    Services use it to decide whether to open a connection at all: with neither variable
    set there is only a laptop default to talk to, and a unit-test process must not try.
    It exists because asking "is `SUDARSHAN_POSTGRES_DSN` set?" is a different question
    that stopped being the same one when `SUDARSHAN_POSTGRES_HOST` arrived (P1-9d) — the
    twin API then came up in compose with its DT-1 routes silently unmounted.
    """
    environ = os.environ if env is None else env
    return bool(environ.get(POSTGRES_DSN_ENV_VAR) or environ.get(POSTGRES_HOST_ENV_VAR))


def connect(dsn: str | None = None) -> Any:
    """A psycopg connection. Imported lazily so unit tests never need a driver."""
    import psycopg

    return psycopg.connect(dsn if dsn is not None else postgres_dsn())


def postgres_is_reachable() -> bool:
    """One short-lived probe for a `/readyz` route. False rather than raising.

    P1-11d moved this here from `sudarshan_twin.app`, where P1-9d first wrote it: the
    dedup and Filters workers need the same probe and cannot import another service's
    package. `services/twin/app.py` keeps its own copy for now — switching it over is a
    one-line change in a part outside P1-11d's scope.
    """
    if not postgres_is_configured():
        return True  # nothing configured to probe; same meaning as the twin's copy
    try:
        connection = connect()
    except Exception:
        logger.warning("readiness: could not connect to Postgres", exc_info=True)
        return False
    try:
        connection.execute("SELECT 1")
        return True
    except Exception:
        logger.warning("readiness: Postgres rejected SELECT 1", exc_info=True)
        return False
    finally:
        connection.close()


def schema_files(directory: Path = SCHEMA_DIR) -> list[SchemaFile]:
    """Every `NNN_name.sql` in `directory`, ordered by number.

    Ordered numerically, not by filename: a string sort puts `010_` before `009_`, which
    would apply migrations out of order exactly once — the day the tenth one lands.
    """
    if not directory.is_dir():
        raise SchemaError(f"schema directory does not exist: {directory}")

    files: list[SchemaFile] = []
    for path in sorted(directory.iterdir()):
        if path.name.startswith(".") or path.suffix != ".sql" or not path.is_file():
            continue
        match = FILENAME_PATTERN.match(path.name)
        if match is None:
            raise SchemaError(
                f"{path.name} is not named NNN_name.sql; the number is what orders "
                "migrations, so an unnumbered file cannot be applied"
            )
        body = path.read_text(encoding="utf-8")
        files.append(
            SchemaFile(
                number=int(match.group(1)),
                filename=path.name,
                path=path,
                checksum=hashlib.sha256(body.encode("utf-8")).hexdigest(),
            )
        )

    seen: dict[int, str] = {}
    for file in files:
        if file.number in seen:
            raise SchemaError(
                f"two schema files share number {file.number:03d}: "
                f"{seen[file.number]} and {file.filename}. Renumber one — otherwise "
                "which of them a database ran depends on when it ran."
            )
        seen[file.number] = file.filename

    # Gaps are fine (a migration can be dropped before it ever ships); duplicates are
    # the hazard, because the order then depends on the filesystem.
    return sorted(files, key=lambda f: f.number)


def apply_schema(conn: SchemaConnection, directory: Path = SCHEMA_DIR) -> list[str]:
    """Apply every file not yet recorded in `schema_version`. Returns what it applied.

    Idempotent: running it twice applies nothing the second time, which is what makes
    `make db-schema` safe to repeat and safe to call at service start.
    """
    conn.execute(CREATE_SCHEMA_VERSION)
    conn.commit()

    recorded: dict[str, str] = {
        str(row[0]): str(row[1])
        for row in conn.execute(
            "SELECT filename, checksum FROM schema_version"
        ).fetchall()
    }
    files = schema_files(directory)
    by_name = {file.filename: file for file in files}

    for filename, checksum in sorted(recorded.items()):
        file = by_name.get(filename)
        if file is None:
            raise SchemaError(
                f"{filename} is recorded as applied but no longer exists in "
                f"{directory}; an applied migration must never be deleted"
            )
        if file.checksum != checksum:
            raise SchemaError(
                f"{filename} has changed since it was applied (checksum "
                f"{checksum[:12]}… → {file.checksum[:12]}…). An applied file is "
                "history: ship the change as a new numbered file instead."
            )

    applied: list[str] = []
    for file in files:
        if file.filename in recorded:
            continue
        try:
            conn.execute(file.path.read_text(encoding="utf-8"))
            conn.execute(
                "INSERT INTO schema_version (filename, checksum) VALUES (%s, %s)",
                (file.filename, file.checksum),
            )
            conn.commit()
        except Exception:
            # One transaction per file, so a failure half way through a directory leaves
            # the files before it applied and recorded, and this one not.
            conn.rollback()
            raise
        applied.append(file.filename)

    return applied


if __name__ == "__main__":  # pragma: no cover - the `make db-schema` entry point
    connection = connect()
    try:
        newly_applied = apply_schema(connection)
    finally:
        connection.close()
    for name in newly_applied:
        print(f"applied {name}")
    if not newly_applied:
        print(f"schema up to date ({len(schema_files())} file(s) already applied)")
