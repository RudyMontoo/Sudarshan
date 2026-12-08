"""The two tables P1-1 owns: `collector_cursor` (cursors) and `raw_seen` (SM-4).

Each is a Protocol with two implementations — in-memory for unit tests, psycopg for the
real thing. The Protocol is the point: the ingest runner is then testable without
Postgres, and drift between the fake and the real store is a mypy error (see
`tests/services/sensor_mesh/test_stores.py`).
"""

from __future__ import annotations

from typing import Protocol

from sudarshan_common.db import SchemaConnection

from sudarshan_sensor_mesh.collectors.base import Cursor

JSON_SCALARS = (str, int, float, bool, type(None))


def check_json_safe(value: object, *, field: str = "cursor") -> None:
    """Refuse anything the `jsonb` column cannot hold, at the call site.

    A `datetime` in a cursor is the likely mistake, and psycopg would raise about it
    deep inside a `save` at 3 a.m. with no clue which collector did it.
    """
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(
                    f"{field} keys must be strings, got {type(key).__name__}"
                )
            check_json_safe(item, field=field)
        return
    if isinstance(value, list | tuple):
        for item in value:
            check_json_safe(item, field=field)
        return
    if not isinstance(value, JSON_SCALARS):
        raise TypeError(
            f"{field} must be JSON (the column is jsonb); "
            f"{type(value).__name__} is not — serialise it yourself"
        )


class CursorStore(Protocol):
    """`collector_cursor(name PK, cursor jsonb, updated_at)` (spec 01 §Tables)."""

    def load(self, name: str) -> Cursor | None: ...
    def save(self, name: str, cursor: Cursor) -> None: ...


class RawSeenStore(Protocol):
    """`raw_seen(source, source_id, content_hash)` (spec 01 §Tables, SM-4)."""

    def seen(self, source: str, source_id: str, content_hash: str) -> bool: ...
    def mark(self, source: str, source_id: str, content_hash: str) -> None: ...


class InMemoryCursorStore:
    """`CursorStore` for unit tests."""

    def __init__(self) -> None:
        self.cursors: dict[str, Cursor] = {}
        self.writes: list[tuple[str, Cursor]] = []

    def load(self, name: str) -> Cursor | None:
        stored = self.cursors.get(name)
        # A copy: a collector that edits what it was handed must not rewrite the row.
        return None if stored is None else dict(stored)

    def save(self, name: str, cursor: Cursor) -> None:
        check_json_safe(cursor)
        self.cursors[name] = dict(cursor)
        self.writes.append((name, dict(cursor)))


class InMemoryRawSeenStore:
    """`RawSeenStore` for unit tests."""

    def __init__(self) -> None:
        self._rows: set[tuple[str, str, str]] = set()

    def seen(self, source: str, source_id: str, content_hash: str) -> bool:
        return (source, source_id, content_hash) in self._rows

    def mark(self, source: str, source_id: str, content_hash: str) -> None:
        self._rows.add((source, source_id, content_hash))

    def size(self) -> int:
        return len(self._rows)


class PostgresCursorStore:
    """`CursorStore` over `collector_cursor`."""

    def __init__(self, conn: SchemaConnection) -> None:
        self._conn = conn

    def load(self, name: str) -> Cursor | None:
        rows = self._conn.execute(
            "SELECT cursor FROM collector_cursor WHERE name = %s", (name,)
        ).fetchall()
        if not rows:
            return None
        stored = rows[0][0]
        # A NULL `cursor` column is a row that exists with no position yet.
        return {} if stored is None else dict(stored)

    def save(self, name: str, cursor: Cursor) -> None:
        check_json_safe(cursor)
        from psycopg.types.json import Jsonb

        self._conn.execute(
            "INSERT INTO collector_cursor (name, cursor, updated_at) "
            "VALUES (%s, %s, now()) "
            "ON CONFLICT (name) DO UPDATE "
            "SET cursor = EXCLUDED.cursor, updated_at = EXCLUDED.updated_at",
            (name, Jsonb(cursor)),
        )
        # Committed here: an uncommitted cursor is the same bug as an unwritten one.
        self._conn.commit()


class PostgresRawSeenStore:
    """`RawSeenStore` over `raw_seen`."""

    def __init__(self, conn: SchemaConnection) -> None:
        self._conn = conn

    def seen(self, source: str, source_id: str, content_hash: str) -> bool:
        rows = self._conn.execute(
            "SELECT 1 FROM raw_seen "
            "WHERE source = %s AND source_id = %s AND content_hash = %s",
            (source, source_id, content_hash),
        ).fetchall()
        return bool(rows)

    def mark(self, source: str, source_id: str, content_hash: str) -> None:
        # ON CONFLICT DO NOTHING, not a check-then-insert: two collector processes can
        # publish the same report at once, and the PK is the only real arbiter.
        self._conn.execute(
            "INSERT INTO raw_seen (source, source_id, content_hash) "
            "VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
            (source, source_id, content_hash),
        )
        self._conn.commit()
