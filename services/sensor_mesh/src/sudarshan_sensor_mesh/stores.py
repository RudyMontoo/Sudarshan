"""Every table the Sensor Mesh owns, as a Protocol plus two implementations.

P1-1: `collector_cursor` (cursors) and `raw_seen` (SM-4). P1-4: `kev_entry` (PROP-008).
P1-5: `dedup_node` + `dedup_fingerprint` (SM-5) and `canonical_event` (SM-6 … SM-8).

Each is a Protocol with two implementations — in-memory for unit tests, psycopg for the
real thing. The Protocol is the point: the ingest runner and the dedup worker are then
testable without Postgres, and drift between the fake and the real store is a mypy error
(see `tests/services/sensor_mesh/test_stores.py`).
"""

from __future__ import annotations

from datetime import date
from typing import Protocol
from uuid import UUID

from pydantic import BaseModel
from sudarshan_common.db import SchemaConnection
from sudarshan_common.models import CanonicalEvent, PackageSubject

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


# --------------------------------------------------------------------------- P1-5
# `dedup_node` + `dedup_fingerprint` (SM-5) and `canonical_event` (SM-6 … SM-8).

# The `kind` given to a fingerprint node. It is deliberately **not** an id kind: the
# conflict guard compares "two different ids of the same kind", and a fingerprint is
# content, not an id, so it must never take part in that comparison (ADR-001 option D —
# `tests/design/_dedup.py` expresses the same thing by giving FP nodes no tags).
FINGERPRINT_KIND = "fp"


class DedupStore(Protocol):
    """`dedup_node(id, kind, parent, rank)` + `dedup_fingerprint(fp, root)`.

    Deliberately primitive: this is persistence for a union-find, not the algorithm.
    ADR-001's conflict guard lives in `dedup.py`, which composes `find` / `kinds_of` /
    `link` — so the guard is testable against the in-memory store and the SQL has no
    policy in it.
    """

    def add(self, node: str, kind: str) -> None: ...
    def known(self, node: str) -> bool: ...
    def find(self, node: str) -> str: ...
    def link(self, left_root: str, right_root: str) -> str: ...
    def kinds_of(self, root: str) -> dict[str, str]: ...
    def set_fingerprint(self, fingerprint: str, root: str) -> None: ...
    def fingerprint_root(self, fingerprint: str) -> str | None: ...


class InMemoryDedupStore:
    """`DedupStore` for unit tests. Path-halving find, union by rank."""

    def __init__(self) -> None:
        self._parent: dict[str, str] = {}
        self._kind: dict[str, str] = {}
        self._rank: dict[str, int] = {}
        self._fingerprints: dict[str, str] = {}

    def add(self, node: str, kind: str) -> None:
        # Idempotent: a replayed report re-adds every one of its nodes (SM-4).
        if node not in self._parent:
            self._parent[node] = node
            self._kind[node] = kind
            self._rank[node] = 0

    def known(self, node: str) -> bool:
        return node in self._parent

    def find(self, node: str) -> str:
        if node not in self._parent:
            raise KeyError(f"{node!r} is not a known dedup node; add() it first")
        while self._parent[node] != node:
            self._parent[node] = self._parent[self._parent[node]]
            node = self._parent[node]
        return node

    def link(self, left_root: str, right_root: str) -> str:
        if left_root == right_root:
            return left_root
        left_rank, right_rank = self._rank[left_root], self._rank[right_root]
        if left_rank < right_rank:
            self._parent[left_root] = right_root
            return right_root
        if right_rank < left_rank:
            self._parent[right_root] = left_root
            return left_root
        self._parent[right_root] = left_root
        self._rank[left_root] = left_rank + 1
        return left_root

    def kinds_of(self, root: str) -> dict[str, str]:
        tags: dict[str, str] = {}
        for node, kind in self._kind.items():
            if kind == FINGERPRINT_KIND or self.find(node) != root:
                continue
            # `min` keeps the answer stable when a cluster somehow holds two ids of one
            # kind — the guard stops that happening, but a stable answer makes the
            # refusal message reproducible either way.
            current = tags.get(kind)
            tags[kind] = node if current is None else min(current, node)
        return tags

    def set_fingerprint(self, fingerprint: str, root: str) -> None:
        self._fingerprints[fingerprint] = root

    def fingerprint_root(self, fingerprint: str) -> str | None:
        stored = self._fingerprints.get(fingerprint)
        # Resolved through the union-find rather than returned raw: when two clusters
        # merge, every fingerprint row pointing at the losing root is still correct this
        # way, so a merge does not have to rewrite rows it cannot cheaply find.
        return None if stored is None else self.find(stored)

    def size(self) -> int:
        return len(self._parent)


class PostgresDedupStore:
    """`DedupStore` over `dedup_node` and `dedup_fingerprint`."""

    def __init__(self, conn: SchemaConnection) -> None:
        self._conn = conn

    def add(self, node: str, kind: str) -> None:
        # A new node is its own parent: a one-member cluster.
        self._conn.execute(
            "INSERT INTO dedup_node (id, kind, parent, rank) VALUES (%s, %s, %s, 0) "
            "ON CONFLICT (id) DO NOTHING",
            (node, kind, node),
        )
        self._conn.commit()

    def known(self, node: str) -> bool:
        rows = self._conn.execute(
            "SELECT 1 FROM dedup_node WHERE id = %s", (node,)
        ).fetchall()
        return bool(rows)

    def _parent(self, node: str) -> str:
        rows = self._conn.execute(
            "SELECT parent FROM dedup_node WHERE id = %s", (node,)
        ).fetchall()
        if not rows:
            raise KeyError(f"{node!r} is not a known dedup node; add() it first")
        parent: str = rows[0][0]
        return parent

    def find(self, node: str) -> str:
        current = node
        while True:
            parent = self._parent(current)
            if parent == current:
                return current
            grandparent = self._parent(parent)
            if grandparent != parent:
                # Path halving, written back so the next lookup is shorter.
                self._conn.execute(
                    "UPDATE dedup_node SET parent = %s WHERE id = %s",
                    (grandparent, current),
                )
                self._conn.commit()
            current = parent

    def link(self, left_root: str, right_root: str) -> str:
        if left_root == right_root:
            return left_root
        ranks = self._conn.execute(
            "SELECT id, rank FROM dedup_node WHERE id IN (%s, %s)",
            (left_root, right_root),
        ).fetchall()
        by_id = {row[0]: row[1] for row in ranks}
        left_rank, right_rank = by_id.get(left_root, 0), by_id.get(right_root, 0)

        if left_rank < right_rank:
            child, winner = left_root, right_root
        else:
            child, winner = right_root, left_root
        self._conn.execute(
            "UPDATE dedup_node SET parent = %s WHERE id = %s", (winner, child)
        )
        if left_rank == right_rank:
            self._conn.execute(
                "UPDATE dedup_node SET rank = rank + 1 WHERE id = %s", (winner,)
            )
        self._conn.commit()
        return winner

    def kinds_of(self, root: str) -> dict[str, str]:
        """kind → id for every id node in `root`'s cluster.

        A recursive CTE down the `parent` edges, because spec 01 §Tables gives
        `dedup_node` no `root` column and inventing one would be a schema change.
        `n.id <> n.parent` stops the root's self-edge looping for ever. Clusters are a
        handful of ids (one CVE, one GHSA, one OSV id), so the walk is short.
        """
        rows = self._conn.execute(
            "WITH RECURSIVE cluster AS ("
            "  SELECT id, kind FROM dedup_node WHERE id = %s"
            "  UNION ALL"
            "  SELECT n.id, n.kind FROM dedup_node n "
            "    JOIN cluster c ON n.parent = c.id AND n.id <> n.parent"
            ") SELECT kind, min(id) FROM cluster WHERE kind <> %s GROUP BY kind",
            (root, FINGERPRINT_KIND),
        ).fetchall()
        return {row[0]: row[1] for row in rows}

    def set_fingerprint(self, fingerprint: str, root: str) -> None:
        self._conn.execute(
            "INSERT INTO dedup_fingerprint (fp, root) VALUES (%s, %s) "
            "ON CONFLICT (fp) DO UPDATE SET root = EXCLUDED.root",
            (fingerprint, root),
        )
        self._conn.commit()

    def fingerprint_root(self, fingerprint: str) -> str | None:
        rows = self._conn.execute(
            "SELECT root FROM dedup_fingerprint WHERE fp = %s", (fingerprint,)
        ).fetchall()
        if not rows:
            return None
        # Resolved, not returned raw — see `InMemoryDedupStore.fingerprint_root`.
        return self.find(rows[0][0])


class CanonicalEventStore(Protocol):
    """`canonical_event`, keyed for lookup by its dedup cluster `root` (PROP-009).

    `root` is what makes SM-8 possible: given an incoming report, the worker resolves a
    cluster and has to find the event that cluster already produced in order to bump its
    `version` instead of creating a second event for one real-world event.
    """

    def by_root(self, root: str) -> CanonicalEvent | None: ...
    def save(self, root: str, event: CanonicalEvent) -> None: ...
    def delete(self, root: str) -> None: ...
    def unexploited(
        self, *, limit: int, after_event_id: UUID | None
    ) -> list[tuple[str, CanonicalEvent]]: ...


class InMemoryCanonicalEventStore:
    """`CanonicalEventStore` for unit tests."""

    def __init__(self) -> None:
        self._by_root: dict[str, CanonicalEvent] = {}

    def by_root(self, root: str) -> CanonicalEvent | None:
        return self._by_root.get(root)

    def save(self, root: str, event: CanonicalEvent) -> None:
        # An event whose cluster merged keeps its id and moves root, so any row holding
        # that id under a different root is the same event in its old home. Mirrors the
        # DELETE in `PostgresCanonicalEventStore.save` — `id` is that table's primary
        # key, and leaving the stale row would be a second event with one identity.
        for other_root, stored in list(self._by_root.items()):
            if other_root != root and stored.event_id == event.event_id:
                del self._by_root[other_root]
        self._by_root[root] = event

    def delete(self, root: str) -> None:
        self._by_root.pop(root, None)

    def unexploited(
        self, *, limit: int, after_event_id: UUID | None
    ) -> list[tuple[str, CanonicalEvent]]:
        rows = sorted(self._by_root.items(), key=lambda item: item[1].event_id)
        page = [
            (root, event)
            for root, event in rows
            if not event.exploited
            and (after_event_id is None or event.event_id > after_event_id)
        ]
        return page[:limit]

    def count(self) -> int:
        return len(self._by_root)

    def roots(self) -> list[str]:
        return sorted(self._by_root)


class PostgresCanonicalEventStore:
    """`CanonicalEventStore` over `canonical_event`.

    The row carries both the flat columns `docs/ARCHITECTURE.md` §Core data model
    declares (`ecosystem`, `package`, `introduced`, `fixed`, …) and the whole
    `CanonicalEvent` as `subject`/`aliases`/`sources` JSON. The flat columns are for
    P1-10's lookups; the JSON is what the topic payload is rebuilt from, so a round trip
    through this table cannot quietly drop a field the flat columns have no room for.
    """

    def __init__(self, conn: SchemaConnection) -> None:
        self._conn = conn

    def by_root(self, root: str) -> CanonicalEvent | None:
        rows = self._conn.execute(
            "SELECT event FROM canonical_event WHERE root = %s", (root,)
        ).fetchall()
        if not rows:
            return None
        return CanonicalEvent.model_validate(rows[0][0])

    def delete(self, root: str) -> None:
        """Drop a cluster's row, once its event has been folded into another's."""
        self._conn.execute("DELETE FROM canonical_event WHERE root = %s", (root,))
        self._conn.commit()

    def save(self, root: str, event: CanonicalEvent) -> None:
        from psycopg.types.json import Jsonb

        ecosystem, package, introduced, fixed = _package_columns(event)
        # `id` is the primary key and `root` is UNIQUE, so an event that kept its id
        # while its cluster moved root would collide on the PK, which `ON CONFLICT
        # (root)` cannot catch. Clearing the old home first, in the same transaction as
        # the upsert below, is what makes "the survivor keeps the older id" storable.
        self._conn.execute(
            "DELETE FROM canonical_event WHERE id = %s AND root <> %s",
            (event.event_id, root),
        )
        self._conn.execute(
            "INSERT INTO canonical_event (id, root, ecosystem, package, introduced, "
            "fixed, severity, exploited, aliases, sources, type, subject, trust, lane, "
            "version, event, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, "
            "now()) "
            "ON CONFLICT (root) DO UPDATE SET "
            "introduced = EXCLUDED.introduced, fixed = EXCLUDED.fixed, "
            "severity = EXCLUDED.severity, exploited = EXCLUDED.exploited, "
            "aliases = EXCLUDED.aliases, sources = EXCLUDED.sources, "
            "subject = EXCLUDED.subject, trust = EXCLUDED.trust, "
            "lane = EXCLUDED.lane, version = EXCLUDED.version, "
            "event = EXCLUDED.event, updated_at = EXCLUDED.updated_at",
            (
                event.event_id,
                root,
                ecosystem,
                package,
                introduced,
                fixed,
                event.severity.value if event.severity is not None else None,
                event.exploited,
                list(event.aliases),
                Jsonb([ref.model_dump(mode="json") for ref in event.sources]),
                event.event_type.value,
                Jsonb(event.subject.model_dump(mode="json")),
                event.trust,
                event.lane,
                event.version,
                Jsonb(event.model_dump(mode="json")),
            ),
        )
        self._conn.commit()

    def unexploited(
        self, *, limit: int, after_event_id: UUID | None
    ) -> list[tuple[str, CanonicalEvent]]:
        """One page of not-yet-exploited events, ordered by `id` (keyset pagination).

        Keyset, not `OFFSET`: the reconcile pass flips `exploited` as it goes, so an
        offset into a shrinking result set would step over events it never looked at.
        """
        if after_event_id is None:
            rows = self._conn.execute(
                "SELECT root, event FROM canonical_event WHERE exploited = false "
                "ORDER BY id LIMIT %s",
                (limit,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT root, event FROM canonical_event WHERE exploited = false "
                "AND id > %s ORDER BY id LIMIT %s",
                (after_event_id, limit),
            ).fetchall()
        return [(row[0], CanonicalEvent.model_validate(row[1])) for row in rows]


def _package_columns(
    event: CanonicalEvent,
) -> tuple[str, str, str | None, str | None]:
    """The flat `ecosystem`/`package`/`introduced`/`fixed` columns for one event.

    `introduced`/`fixed` mirror the subject's single range, and are `NULL` when it has
    several: a flat pair cannot hold a set, and storing only the first would make the
    column lie to the Filters that read it (P1-5 task log §2a). `subject` carries the
    authoritative ranges either way.
    """
    subject = event.subject
    if not isinstance(subject, PackageSubject):
        # v1 has only `vulnerability` and `malicious_package`, both package-shaped;
        # a v2 subject would need its own columns, which is a v2 schema change.
        raise NotImplementedError(
            f"canonical_event has no columns for a {subject.kind!r} subject yet"
        )
    if len(subject.ranges) == 1:
        single = subject.ranges[0]
        return subject.ecosystem, subject.name, single.introduced, single.fixed
    return subject.ecosystem, subject.name, None, None
