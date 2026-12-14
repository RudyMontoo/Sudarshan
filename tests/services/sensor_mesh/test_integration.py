"""P1-1 against the real stack: Postgres and the object store from `docker compose`.

Marked `integration`, so `make check` never runs it (the gate stays offline). Run it
with `make test-integration` after `docker compose up -d`. Each test skips itself with a
reason when the stack is not reachable, rather than failing — a missing laptop stack is
not a regression.

What this covers that the unit tests cannot:
* the SQL in `sudarshan_common/sql/` is valid Postgres, and the DDL the spec wrote is
  what actually gets created;
* `apply_schema` is idempotent against a real `schema_version` table, across
  processes;
* `PostgresCursorStore` round-trips a `jsonb` cursor, and its upsert is an upsert;
* `PostgresRawSeenStore`'s three-column PK and `ON CONFLICT DO NOTHING` behave as SM-4
  needs under a real unique constraint;
* `S3BlobStore` writes an object the `raw/…` key can be read back from.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from sudarshan_common.blobstore import (
    ACCESS_KEY_ENV_VAR,
    SECRET_KEY_ENV_VAR,
    canonical_json,
    s3_blob_store,
    s3_client,
)
from sudarshan_common.db import apply_schema, connect, postgres_dsn, schema_files
from sudarshan_common.models import (
    CanonicalEvent,
    EventType,
    PackageSubject,
    Severity,
    SourceRef,
    VersionRange,
)
from sudarshan_sensor_mesh.keys import content_hash, raw_key
from sudarshan_sensor_mesh.stores import (
    FINGERPRINT_KIND,
    PostgresCanonicalEventStore,
    PostgresCursorStore,
    PostgresDedupStore,
    PostgresRawSeenStore,
)
from sudarshan_sensor_mesh.worker import event_id_for

from ._fakes import FETCHED_AT, package_report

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
def unique() -> str:
    """A per-test suffix, so reruns do not collide in a persistent database."""
    return uuid.uuid4().hex[:12]


# ------------------------------------------------------------------- the schema


def test_the_shipped_ddl_is_valid_postgres_and_creates_both_tables(conn: Any) -> None:
    rows = conn.execute(
        "SELECT table_name FROM information_schema.tables "
        "WHERE table_schema = 'public' AND table_name = ANY(%s)",
        (["collector_cursor", "raw_seen", "schema_version"],),
    ).fetchall()
    assert sorted(row[0] for row in rows) == [
        "collector_cursor",
        "raw_seen",
        "schema_version",
    ]


def test_raw_seens_primary_key_is_the_three_columns_the_spec_names(conn: Any) -> None:
    """Asserted against the real catalogue, not the file: what ran is what matters."""
    rows = conn.execute(
        """
        SELECT a.attname
        FROM pg_index i
        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
        WHERE i.indrelid = 'raw_seen'::regclass AND i.indisprimary
        ORDER BY a.attname
        """
    ).fetchall()
    assert [row[0] for row in rows] == ["content_hash", "source", "source_id"]


def test_applying_the_schema_again_applies_nothing(conn: Any) -> None:
    """Idempotent against a real `schema_version`, which the fake can only imitate."""
    assert apply_schema(conn) == []
    recorded = conn.execute("SELECT count(*) FROM schema_version").fetchall()[0][0]
    assert recorded == len(schema_files())


# ---------------------------------------------------------- collector_cursor


def test_a_jsonb_cursor_round_trips_through_postgres(conn: Any, unique: str) -> None:
    store = PostgresCursorStore(conn)
    name = f"osv-{unique}"
    cursor = {"modified_since": "2026-12-09T10:30:00Z", "page": 3, "done": False}

    store.save(name, cursor)

    assert store.load(name) == cursor


def test_an_unknown_collector_has_no_cursor_in_postgres(conn: Any, unique: str) -> None:
    assert PostgresCursorStore(conn).load(f"never-ran-{unique}") is None


def test_saving_twice_upserts_one_row_and_moves_updated_at(
    conn: Any, unique: str
) -> None:
    """`name` is the PK, so the second save must update, not raise or append."""
    store = PostgresCursorStore(conn)
    name = f"ghsa-{unique}"

    store.save(name, {"page": 1})
    first = conn.execute(
        "SELECT updated_at FROM collector_cursor WHERE name = %s", (name,)
    ).fetchall()[0][0]
    store.save(name, {"page": 2})
    rows = conn.execute(
        "SELECT cursor, updated_at FROM collector_cursor WHERE name = %s", (name,)
    ).fetchall()

    assert len(rows) == 1
    assert rows[0][0] == {"page": 2}
    assert rows[0][1] >= first


# ------------------------------------------------------------------ raw_seen


def test_sm4_mark_and_seen_round_trip_through_postgres(conn: Any, unique: str) -> None:
    store = PostgresRawSeenStore(conn)
    report = package_report(source_id=f"PYSEC-{unique}")
    digest = content_hash(report)

    assert not store.seen(report.source, report.source_id, digest)
    store.mark(report.source, report.source_id, digest)
    assert store.seen(report.source, report.source_id, digest)


def test_sm4_marking_the_same_row_twice_does_not_raise(conn: Any, unique: str) -> None:
    """`ON CONFLICT DO NOTHING` under the real PK: the replay path must not crash."""
    store = PostgresRawSeenStore(conn)
    store.mark("osv", f"PYSEC-{unique}", "a" * 64)
    store.mark("osv", f"PYSEC-{unique}", "a" * 64)

    rows = conn.execute(
        "SELECT count(*) FROM raw_seen WHERE source = %s AND source_id = %s",
        ("osv", f"PYSEC-{unique}"),
    ).fetchall()
    assert rows[0][0] == 1


def test_sm4_an_edited_advisory_is_a_second_row(conn: Any, unique: str) -> None:
    store = PostgresRawSeenStore(conn)
    source_id = f"PYSEC-{unique}"
    store.mark("osv", source_id, content_hash(package_report(fixed="2.31.0")))
    store.mark("osv", source_id, content_hash(package_report(fixed="2.32.0")))

    rows = conn.execute(
        "SELECT count(*) FROM raw_seen WHERE source = %s AND source_id = %s",
        ("osv", source_id),
    ).fetchall()
    assert rows[0][0] == 2


# -------------------------------------------------------------- object storage


def test_a_raw_payload_can_be_written_and_read_back(unique: str) -> None:
    if not os.environ.get(ACCESS_KEY_ENV_VAR) or not os.environ.get(SECRET_KEY_ENV_VAR):
        pytest.skip(f"set {ACCESS_KEY_ENV_VAR} and {SECRET_KEY_ENV_VAR} to run this")
    try:
        store = s3_blob_store()
        client = s3_client()
    except Exception as exc:  # pragma: no cover - depends on the laptop
        pytest.skip(f"object store not reachable: {exc}")

    key = raw_key(source="osv", fetched_at=FETCHED_AT, source_id=f"X-{unique}")
    payload = {"id": f"X-{unique}", "summary": "integration"}

    uri = store.put_json(key, payload)

    assert uri == f"s3://{store.bucket}/{key}"
    body = client.get_object(Bucket=store.bucket, Key=key)["Body"].read()
    assert body == canonical_json(payload)


# -------------------------------------------------- P1-5: dedup + canonical_event
#
# These cover the two things the unit tests structurally cannot: the recursive CTE in
# `PostgresDedupStore.kinds_of` (there is no in-memory equivalent of that SQL) and the
# `canonical_event.root` UNIQUE constraint PROP-009 relies on.


def test_sm5_the_p1_5_tables_exist(conn: Any) -> None:
    rows = conn.execute(
        "SELECT table_name FROM information_schema.tables "
        "WHERE table_schema = 'public' AND table_name = ANY(%s)",
        (["dedup_node", "dedup_fingerprint", "canonical_event"],),
    ).fetchall()
    assert sorted(row[0] for row in rows) == [
        "canonical_event",
        "dedup_fingerprint",
        "dedup_node",
    ]


def test_sm5_the_union_find_round_trips_through_postgres(
    conn: Any, unique: str
) -> None:
    """`find` / `link` against the real table, including the path-halving write-back."""
    store = PostgresDedupStore(conn)
    a, b, c = f"cve-a-{unique}", f"cve-b-{unique}", f"cve-c-{unique}"
    store.add(a, "cve")
    store.add(b, "ghsa")
    store.add(c, "osv")

    store.link(store.find(a), store.find(b))
    store.link(store.find(b), store.find(c))
    assert store.find(a) == store.find(b) == store.find(c)


def test_sm5_kinds_of_walks_the_cluster_with_the_recursive_cte(
    conn: Any, unique: str
) -> None:
    """ADR-001's guard depends on this query returning every id in a cluster.

    A recursive CTE that stopped one level short would silently stop refusing unions,
    which is the one failure mode option D exists to prevent — and it cannot be caught
    by the in-memory store, which walks a dict instead.
    """
    store = PostgresDedupStore(conn)
    cve, ghsa_id, fp = f"CVE-{unique}", f"GHSA-{unique}", f"fp:{unique}"
    store.add(cve, "cve")
    store.add(ghsa_id, "ghsa")
    store.add(fp, FINGERPRINT_KIND)
    store.link(store.find(cve), store.find(ghsa_id))
    store.link(store.find(cve), store.find(fp))

    tags = store.kinds_of(store.find(cve))
    assert tags == {"cve": cve, "ghsa": ghsa_id}


def test_sm5_a_fingerprint_row_resolves_through_a_merge_in_postgres(
    conn: Any, unique: str
) -> None:
    store = PostgresDedupStore(conn)
    left, right, fp = f"CVE-l-{unique}", f"GHSA-r-{unique}", f"fp:m:{unique}"
    for node, kind in ((left, "cve"), (right, "ghsa"), (fp, FINGERPRINT_KIND)):
        store.add(node, kind)
    store.link(store.find(fp), store.find(left))
    store.set_fingerprint(fp, store.find(fp))

    merged = store.link(store.find(left), store.find(right))
    assert store.fingerprint_root(fp) == merged


def test_prop_009_one_cluster_cannot_hold_two_canonical_events(
    conn: Any, unique: str
) -> None:
    """`root UNIQUE` is what makes "one canonical event per real-world event" real.

    Saving twice for one root must update the row, not insert a second one — the
    `ON CONFLICT (root)` path, which only a real unique constraint can exercise.
    """
    store = PostgresCanonicalEventStore(conn)
    root = f"pypi:requests#CVE-{unique}"
    event = _canonical_event(root)

    store.save(root, event)
    store.save(root, event.model_copy(update={"version": 2, "exploited": True}))

    rows = conn.execute(
        "SELECT count(*) FROM canonical_event WHERE root = %s", (root,)
    ).fetchall()
    assert rows[0][0] == 1

    stored = store.by_root(root)
    assert stored is not None
    assert (stored.version, stored.exploited) == (2, True)


def test_sm8_a_canonical_event_round_trips_every_frozen_field(
    conn: Any, unique: str
) -> None:
    """`epss` and `first_seen_at` have no flat column, so this is what proves the
    `event jsonb` payload really carries them back out."""
    store = PostgresCanonicalEventStore(conn)
    root = f"pypi:requests#CVE-rt-{unique}"
    event = _canonical_event(root).model_copy(update={"epss": 0.42})

    store.save(root, event)
    stored = store.by_root(root)
    assert stored == event


def test_p1_4_8a_unexploited_pages_in_key_order(conn: Any, unique: str) -> None:
    """The reconcile pass's keyset pagination, against the real index."""
    store = PostgresCanonicalEventStore(conn)
    roots = [f"pypi:p{index}#CVE-{unique}" for index in range(5)]
    for root in roots:
        store.save(root, _canonical_event(root))

    first = store.unexploited(limit=2, after_event_id=None)
    assert len(first) == 2
    second = store.unexploited(limit=2, after_event_id=first[-1][1].event_id)
    assert len(second) == 2
    assert {row[0] for row in first}.isdisjoint({row[0] for row in second})
    # ordered by id, so the pages do not overlap and nothing is visited twice
    assert first[-1][1].event_id < second[0][1].event_id


def _canonical_event(root: str) -> CanonicalEvent:
    """One stored event for the two tests above, built from the real model."""
    return CanonicalEvent(
        event_id=event_id_for(root),
        version=1,
        event_type=EventType.vulnerability,
        subject=PackageSubject(
            kind="package",
            ecosystem="pypi",
            name="requests",
            ranges=[VersionRange(introduced="0", fixed="2.31.0")],
        ),
        aliases=["CVE-2026-0001"],
        severity=Severity.high,
        epss=None,
        exploited=False,
        trust=0.9,
        sources=[
            SourceRef(source="osv", source_id="CVE-2026-0001", url=None, trust=0.9)
        ],
        lane="normal",
        first_seen_at=FETCHED_AT,
        updated_at=FETCHED_AT,
    )


def test_sm5_a_merge_survivor_can_move_root_without_a_primary_key_collision(
    conn: Any, unique: str
) -> None:
    """The survivor of a cluster merge keeps its `event_id` and changes `root`.

    `id` is the primary key and `root` is only UNIQUE, so `ON CONFLICT (root)` cannot
    catch the PK collision this causes — only a real Postgres run proves the DELETE in
    `save` is what makes it work.
    """
    store = PostgresCanonicalEventStore(conn)
    old_root = f"pypi:requests#CVE-old-{unique}"
    new_root = f"pypi:requests#CVE-new-{unique}"
    event = _canonical_event(old_root)

    store.save(old_root, event)
    store.save(new_root, event.model_copy(update={"version": 2}))

    assert store.by_root(old_root) is None
    survivor = store.by_root(new_root)
    assert survivor is not None
    assert survivor.event_id == event.event_id
    rows = conn.execute(
        "SELECT count(*) FROM canonical_event WHERE id = %s", (event.event_id,)
    ).fetchall()
    assert rows[0][0] == 1


def test_sm5_deleting_a_retired_cluster_in_postgres(conn: Any, unique: str) -> None:
    store = PostgresCanonicalEventStore(conn)
    root = f"pypi:requests#CVE-del-{unique}"
    store.save(root, _canonical_event(root))

    store.delete(root)
    assert store.by_root(root) is None


def test_sm5_the_dedup_node_known_check_sees_only_added_nodes(
    conn: Any, unique: str
) -> None:
    """`resolve` asks `known` before adding anything, to tell a pre-existing cluster
    from a node it is about to create."""
    store = PostgresDedupStore(conn)
    node = f"CVE-known-{unique}"
    assert store.known(node) is False
    store.add(node, "cve")
    assert store.known(node) is True
