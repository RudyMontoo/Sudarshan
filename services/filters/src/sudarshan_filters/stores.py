"""`match` — FI-8's idempotency record.

spec 03 §Interfaces: `match(event_id, event_version, repo_id, manifests text[],
installed text[], reachability text, rank real, route text, PRIMARY KEY(event_id,
event_version, repo_id))`, plus `item jsonb NOT NULL` (PROP-013, approved this session).

The extra column exists because the declared eight cannot hold what the work-item
payload carries — `lane`, `fixed`, `bump_kind`, `call_sites[]` and FI-3's `pinned` have
no column — and FI-8 makes this table the record a replay is answered from. Re-deriving
the payload instead would read the twin again, and the twin moves between snapshots, so
the same `(event_id, event_version, repo_id)` could republish a *different* item. That
is worse than a schema change: it is idempotency that looks correct and is not. Same
reasoning, and same resolution, as PROP-009 amendment 1 on `canonical_event.event`.

Protocol plus two implementations is the Sensor Mesh and twin shape, for the same
reason: the worker is testable without Postgres, and a psycopg method that drifts from
its in-memory twin is a mypy error rather than a 3 a.m. surprise.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Protocol
from uuid import UUID

from sudarshan_common.db import SchemaConnection

from sudarshan_filters.reachability import CallSite
from sudarshan_filters.rows import Dependency


@dataclass(frozen=True)
class MatchRow:
    """One row of `match`."""

    event_id: UUID
    event_version: int
    repo_id: UUID
    manifests: tuple[str, ...]
    installed: tuple[str, ...]
    reachability: str
    rank: float
    route: str
    item: dict[str, Any]  # the work item exactly as published (PROP-013)


class MatchStore(Protocol):
    """`match(...)` (spec 03 §Interfaces + PROP-013)."""

    def seen(self, *, event_id: UUID, event_version: int, repo_id: UUID) -> bool:
        """Has this exact `(event, version, repo)` already been published?

        The version is part of the question, not a detail: a late-KEV upgrade
        (P1-4 §8a) is the same event and repo at a higher version and **must** be
        published again.
        """
        ...

    def save(self, row: MatchRow) -> None: ...

    def live_for(self, event_id: UUID) -> MatchRow | None:
        """The highest-version row for this event, i.e. the one that is current.

        FI-8: "a newer event version supersedes older items."
        """
        ...

    def highest_version(self, event_id: UUID) -> int | None: ...


class InMemoryMatchStore:
    """`MatchStore` for unit tests."""

    def __init__(self) -> None:
        self._rows: dict[tuple[UUID, int, UUID], MatchRow] = {}

    def seen(self, *, event_id: UUID, event_version: int, repo_id: UUID) -> bool:
        return (event_id, event_version, repo_id) in self._rows

    def save(self, row: MatchRow) -> None:
        self._rows[(row.event_id, row.event_version, row.repo_id)] = row

    def live_for(self, event_id: UUID) -> MatchRow | None:
        candidates = [r for r in self._rows.values() if r.event_id == event_id]
        if not candidates:
            return None
        return max(candidates, key=lambda r: r.event_version)

    def highest_version(self, event_id: UUID) -> int | None:
        row = self.live_for(event_id)
        return row.event_version if row else None

    def all(self) -> list[MatchRow]:
        return list(self._rows.values())


class PostgresMatchStore:
    """`MatchStore` over the real table.

    Uses `SchemaConnection.execute(...) -> SchemaCursor.fetchall()`, the same narrow
    Protocol the twin's and the Sensor Mesh's Postgres stores use, so this is testable
    against a recording fake as well as real Postgres.
    """

    COLUMNS = (
        "event_id, event_version, repo_id, manifests, installed, "
        "reachability, rank, route, item"
    )

    def __init__(self, conn: SchemaConnection) -> None:
        self._conn = conn

    def seen(self, *, event_id: UUID, event_version: int, repo_id: UUID) -> bool:
        found = self._conn.execute(
            "SELECT 1 FROM match "
            "WHERE event_id = %s AND event_version = %s AND repo_id = %s",
            (event_id, event_version, repo_id),
        ).fetchall()
        return bool(found)

    def save(self, row: MatchRow) -> None:
        try:
            # ON CONFLICT on the declared primary key: a replay rewrites the identical
            # row rather than raising, which is what makes at-least-once delivery
            # (F0-5) safe here.
            self._conn.execute(
                f"INSERT INTO match ({self.COLUMNS}) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (event_id, event_version, repo_id) DO UPDATE SET "
                "manifests = EXCLUDED.manifests, installed = EXCLUDED.installed, "
                "reachability = EXCLUDED.reachability, rank = EXCLUDED.rank, "
                "route = EXCLUDED.route, item = EXCLUDED.item",
                (
                    row.event_id,
                    row.event_version,
                    row.repo_id,
                    list(row.manifests),
                    list(row.installed),
                    row.reachability,
                    row.rank,
                    row.route,
                    json.dumps(row.item),
                ),
            )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def live_for(self, event_id: UUID) -> MatchRow | None:
        found = self._conn.execute(
            f"SELECT {self.COLUMNS} FROM match WHERE event_id = %s "
            "ORDER BY event_version DESC LIMIT 1",
            (event_id,),
        ).fetchall()
        if not found:
            return None
        row = found[0]
        return MatchRow(
            event_id=row[0],
            event_version=row[1],
            repo_id=row[2],
            manifests=tuple(row[3]),
            installed=tuple(row[4]),
            reachability=row[5],
            rank=row[6],
            route=row[7],
            item=row[8],
        )

    def highest_version(self, event_id: UUID) -> int | None:
        found = self._conn.execute(
            "SELECT max(event_version) FROM match WHERE event_id = %s", (event_id,)
        ).fetchall()
        if not found or found[0][0] is None:
            return None
        return int(found[0][0])


class PostgresTwinLookup:
    """FI-1's index reads, over the twin's own tables (P1-11d).

    Filters reads `dependency` and `call_site` **directly in SQL** and does not import
    `sudarshan_twin`: the two are separate services that talk through the database and
    the event log, never by direct call (`rows.py`'s docstring, `docs/ARCHITECTURE.md`
    §Services). That boundary is why `tests/_measure_p1_11.py`'s `_TwinLookupFromDb`
    could not simply be promoted out of `tests/` — it imports the twin's stores, which a
    one-off measurement script may do and a shipped service may not.

    Columns are exactly those declared in `sudarshan_common/sql/007_dependency.sql` and
    `009_call_site.sql`, read from those files rather than remembered.
    """

    DEPENDENCY_COLUMNS = (
        "ecosystem, package, version, manifest_path, direct, scope, purl, "
        "pinned, vendored"
    )

    def __init__(self, conn: SchemaConnection) -> None:
        self._conn = conn

    def repos_for_package(self, ecosystem: str, package: str) -> list[UUID]:
        """ADR-002 / DT-6: one index scan on `dependency_by_package`, not a repo walk.

        `DISTINCT` because `dependency`'s primary key includes `manifest_path`, so a
        repo that lists the same package in two manifests has two rows and would
        otherwise be returned twice — and FI-7 wants one work item per `(event, repo)`.
        """
        found = self._conn.execute(
            "SELECT DISTINCT repo_id FROM dependency "
            "WHERE ecosystem = %s AND package = %s",
            (ecosystem, package),
        ).fetchall()
        return [row[0] for row in found]

    def dependencies_for(self, repo_id: UUID) -> list[Dependency]:
        found = self._conn.execute(
            f"SELECT {self.DEPENDENCY_COLUMNS} FROM dependency WHERE repo_id = %s",
            (repo_id,),
        ).fetchall()
        return [
            Dependency(
                ecosystem=row[0],
                package=row[1],
                version=row[2],
                manifest_path=row[3],
                direct=row[4],
                scope=row[5],
                # `purl` is the one nullable column of the nine (`007_dependency.sql`
                # declares it bare `text`), and `Dependency.purl` is `str`. An empty
                # string rather than `None` keeps FI-2's matching unchanged — nothing
                # compares purls — without widening the frozen row type.
                purl=row[6] or "",
                pinned=row[7],
                vendored=row[8],
            )
            for row in found
        ]

    def call_sites_for(self, repo_id: UUID, package: str) -> list[CallSite]:
        found = self._conn.execute(
            "SELECT package, symbol, file, line FROM call_site "
            "WHERE repo_id = %s AND package = %s",
            (repo_id, package),
        ).fetchall()
        return [
            CallSite(package=row[0], symbol=row[1], file=row[2], line=row[3])
            for row in found
        ]
