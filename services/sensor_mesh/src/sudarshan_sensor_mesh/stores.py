"""The two tables P1-1 owns: `collector_cursor` (cursors) and `raw_seen` (SM-4).

Each is a Protocol with two implementations — in-memory for unit tests, psycopg for the
real thing. The Protocol is the point: the ingest runner is then testable without
Postgres, and drift between the fake and the real store is a mypy error (see
`tests/services/sensor_mesh/test_stores.py`).
"""

from __future__ import annotations

from datetime import date
from typing import Protocol

from pydantic import BaseModel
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


class KevEntry(BaseModel):
    """One `kev_entry` row (spec 01 §Tables, PROP-008): CISA KEV's own list.

    Lives here, not `sudarshan_common.models`, because it is not part of the frozen
    event model (F0-8) — CISA KEV is not a `Collector` and this is never a `RawReport`.
    Defined in `stores.py` rather than `collectors/cisa_kev.py` so that module can stay
    above `ingest`/`stores` in the import graph the way `osv.py`/`ghsa.py` already do
    (`registry.py`'s docstring), without `stores.py` reaching back up to import it.
    """

    cve_id: str
    vendor_project: str
    product: str
    vulnerability_name: str
    date_added: date
    due_date: date
    known_ransomware_campaign_use: str
    short_description: str
    cwes: list[str] = []


class KevStore(Protocol):
    """`kev_entry(cve_id PK, …)` (spec 01 §Tables, PROP-008).

    Consulted by alias (`cve_id`), not by content hash like `RawSeenStore` — CISA KEV
    has no `content_hash` concept, only "is this CVE currently listed".
    """

    def upsert(self, entry: KevEntry) -> None: ...
    def get(self, cve_id: str) -> KevEntry | None: ...


class InMemoryKevStore:
    """`KevStore` for unit tests."""

    def __init__(self) -> None:
        self._rows: dict[str, KevEntry] = {}

    def upsert(self, entry: KevEntry) -> None:
        self._rows[entry.cve_id] = entry

    def get(self, cve_id: str) -> KevEntry | None:
        return self._rows.get(cve_id)


class PostgresKevStore:
    """`KevStore` over `kev_entry`.

    `added_at` is set once, by the column's own `DEFAULT now()`, and this statement
    never touches it again; `updated_at` moves on every upsert, including a re-poll that
    changes nothing else — so P1-5 can tell "first seen" from "last confirmed still
    listed" (Rudra's instruction, P1-4 task log §7).
    """

    def __init__(self, conn: SchemaConnection) -> None:
        self._conn = conn

    def upsert(self, entry: KevEntry) -> None:
        self._conn.execute(
            "INSERT INTO kev_entry (cve_id, vendor_project, product, "
            "vulnerability_name, date_added, due_date, known_ransomware_campaign_use, "
            "short_description, cwes, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, now()) "
            "ON CONFLICT (cve_id) DO UPDATE SET "
            "vendor_project = EXCLUDED.vendor_project, "
            "product = EXCLUDED.product, "
            "vulnerability_name = EXCLUDED.vulnerability_name, "
            "date_added = EXCLUDED.date_added, "
            "due_date = EXCLUDED.due_date, "
            "known_ransomware_campaign_use = EXCLUDED.known_ransomware_campaign_use, "
            "short_description = EXCLUDED.short_description, "
            "cwes = EXCLUDED.cwes, "
            "updated_at = EXCLUDED.updated_at",
            (
                entry.cve_id,
                entry.vendor_project,
                entry.product,
                entry.vulnerability_name,
                entry.date_added,
                entry.due_date,
                entry.known_ransomware_campaign_use,
                entry.short_description,
                entry.cwes,
            ),
        )
        self._conn.commit()

    def get(self, cve_id: str) -> KevEntry | None:
        rows = self._conn.execute(
            "SELECT cve_id, vendor_project, product, vulnerability_name, date_added, "
            "due_date, known_ransomware_campaign_use, short_description, cwes "
            "FROM kev_entry WHERE cve_id = %s",
            (cve_id,),
        ).fetchall()
        if not rows:
            return None
        row = rows[0]
        return KevEntry(
            cve_id=row[0],
            vendor_project=row[1],
            product=row[2],
            vulnerability_name=row[3],
            date_added=row[4],
            due_date=row[5],
            known_ransomware_campaign_use=row[6],
            short_description=row[7],
            cwes=list(row[8] or []),
        )
