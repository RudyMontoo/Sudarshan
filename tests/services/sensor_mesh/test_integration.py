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
from sudarshan_sensor_mesh.keys import content_hash, raw_key
from sudarshan_sensor_mesh.stores import PostgresCursorStore, PostgresRawSeenStore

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
