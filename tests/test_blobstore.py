"""`sudarshan_common.blobstore` — the object store behind `RawReport.raw_uri` (spec 01).

Object storage is in the frozen stack (`docs/ARCHITECTURE.md`): RustFS locally,
S3/GCS in cloud. No network here — the S3 client is only pinned to the Protocol at type
level and driven through a stubbed boto3 client; compose exercises the real one in
`tests/services/sensor_mesh/test_integration.py`.
"""

from __future__ import annotations

import io
from typing import TYPE_CHECKING, Any

import pytest
from botocore.exceptions import IncompleteReadError  # type: ignore[import-untyped]
from botocore.response import StreamingBody  # type: ignore[import-untyped]
from sudarshan_common.blobstore import (
    BUCKET_ENV_VAR,
    ENDPOINT_ENV_VAR,
    InMemoryBlobStore,
    ObjectTooLarge,
    S3BlobStore,
    canonical_json,
)

if TYPE_CHECKING:  # pragma: no cover - a type-level assertion, never executed
    from sudarshan_common.blobstore import BlobStore, ObjectStore

    def _p1_1_both_stores_satisfy_the_protocol(
        memory: InMemoryBlobStore, s3: S3BlobStore
    ) -> None:
        _a: BlobStore = memory
        _b: BlobStore = s3
        _c: ObjectStore = memory
        _d: ObjectStore = s3


class StubS3Client:
    """Stands in for `boto3.client("s3")`, whose signature is `(*args, **kwargs)`."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def put_object(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        return {"ETag": '"deadbeef"'}


class _NoSuchKey(Exception):
    pass


class StubObjects(StubS3Client):
    """The calls behind reading and deleting, with two keys on each page of a list."""

    class exceptions:
        NoSuchKey = _NoSuchKey

    def __init__(self, objects: dict[str, bytes]) -> None:
        super().__init__()
        self.stored = objects

    def get_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        if Key not in self.stored:
            raise _NoSuchKey
        body = self.stored[Key]
        return {"Body": io.BytesIO(body), "ContentLength": len(body)}

    def delete_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        self.stored.pop(Key, None)
        return {}

    def get_paginator(self, name: str) -> Any:
        assert name == "list_objects_v2"
        return self

    def paginate(self, *, Bucket: str, Prefix: str) -> Any:
        keys = sorted(k for k in self.stored if k.startswith(Prefix))
        for at in range(0, len(keys), 2):
            yield {"Contents": [{"Key": key} for key in keys[at : at + 2]]}
        yield {}


def test_in_memory_put_json_returns_a_uri_that_names_the_key() -> None:
    store = InMemoryBlobStore(bucket="sudarshan")
    uri = store.put_json("raw/osv/2026/12/09/X-1.json", {"id": "X-1"})
    assert uri == "s3://sudarshan/raw/osv/2026/12/09/X-1.json"


def test_in_memory_keeps_what_was_written() -> None:
    store = InMemoryBlobStore()
    store.put_json("a/b.json", {"n": 1})
    assert store.objects["a/b.json"] == {"n": 1}


def test_s3_put_json_sends_the_bucket_key_body_and_content_type() -> None:
    client = StubS3Client()
    store = S3BlobStore(client=client, bucket="sudarshan")

    uri = store.put_json("raw/osv/2026/12/09/X-1.json", {"id": "X-1"})

    (call,) = client.calls
    assert call["Bucket"] == "sudarshan"
    assert call["Key"] == "raw/osv/2026/12/09/X-1.json"
    assert call["Body"] == b'{"id":"X-1"}'
    assert call["ContentType"] == "application/json"
    assert uri == "s3://sudarshan/raw/osv/2026/12/09/X-1.json"


def test_a_string_payload_is_stored_as_given() -> None:
    """A dead-lettered payload is often the raw text that failed to parse."""
    client = StubS3Client()
    store = S3BlobStore(client=client, bucket="sudarshan")

    store.put_json("raw/osv/2026/12/09/X-1.json", "<html>502</html>")

    (call,) = client.calls
    assert call["Body"] == b"<html>502</html>"


def test_canonical_json_is_stable_and_compact() -> None:
    """Same mapping, two orders, one byte string — SM-4's hash depends on this."""
    assert canonical_json({"b": 1, "a": 2}) == canonical_json({"a": 2, "b": 1})
    assert canonical_json({"a": 1}) == b'{"a":1}'


def test_canonical_json_is_utf8_without_escapes() -> None:
    assert canonical_json({"name": "café"}) == '{"name":"café"}'.encode()


def test_an_empty_key_is_refused() -> None:
    with pytest.raises(ValueError, match="key"):
        InMemoryBlobStore().put_json("", {})


def test_env_var_names_are_the_ones_the_task_log_records() -> None:
    """No spec names these, so they are pinned here and written down (task log §8)."""
    assert ENDPOINT_ENV_VAR == "SUDARSHAN_S3_ENDPOINT"
    assert BUCKET_ENV_VAR == "SUDARSHAN_S3_BUCKET"


# ------------------------------------------- PROP-027: bytes, reading back, deleting


@pytest.fixture(params=["memory", "s3"])
def objects(request: pytest.FixtureRequest) -> InMemoryBlobStore | S3BlobStore:
    if request.param == "memory":
        return InMemoryBlobStore()
    client = StubObjects({})

    def put_object(**kwargs: Any) -> None:
        client.stored[kwargs["Key"]] = kwargs["Body"]

    client.put_object = put_object  # type: ignore[assignment,method-assign]
    return S3BlobStore(client=client)


def test_prop027_bytes_come_back_as_they_were_written(
    objects: InMemoryBlobStore | S3BlobStore,
) -> None:
    uri = objects.put_bytes("code/r/c.json.gz", b"\x1f\x8b", "application/gzip")
    assert uri == "s3://sudarshan/code/r/c.json.gz"
    assert objects.get_bytes("code/r/c.json.gz", max_bytes=2) == b"\x1f\x8b"


def test_prop027_a_missing_object_is_none_and_deleting_it_is_fine(
    objects: InMemoryBlobStore | S3BlobStore,
) -> None:
    assert objects.get_bytes("code/r/none", max_bytes=10) is None
    objects.delete("code/r/none")


def test_prop027_an_object_over_the_limit_is_refused(
    objects: InMemoryBlobStore | S3BlobStore,
) -> None:
    objects.put_bytes("a", b"12345", "application/gzip")
    with pytest.raises(ObjectTooLarge):
        objects.get_bytes("a", max_bytes=4)


def test_prop027_keys_are_listed_over_all_pages_and_can_be_deleted(
    objects: InMemoryBlobStore | S3BlobStore,
) -> None:
    for key in ("code/r/1", "code/r/2", "code/r/3", "code/s/1"):
        objects.put_bytes(key, b"x", "application/gzip")
    assert sorted(objects.keys("code/r/")) == ["code/r/1", "code/r/2", "code/r/3"]
    objects.delete("code/r/2")
    assert sorted(objects.keys("code/r/")) == ["code/r/1", "code/r/3"]


def test_prop027_a_prefix_must_end_at_a_folder(
    objects: InMemoryBlobStore | S3BlobStore,
) -> None:
    """`code/1` would also list what belongs to repo `code/12`."""
    with pytest.raises(ValueError, match="key"):
        objects.keys("code/1")


def test_prop027_a_dropped_connection_is_an_error_not_a_short_object() -> None:
    """botocore's own body, which checks the length on an empty read only."""
    client = StubObjects({})
    body = StreamingBody(io.BytesIO(b"x" * 300), content_length=1000)
    client.get_object = lambda **_: {"Body": body}  # type: ignore[method-assign]
    with pytest.raises(IncompleteReadError):
        S3BlobStore(client=client).get_bytes("k", max_bytes=5000)


def test_prop027_an_empty_prefix_or_key_is_refused(
    objects: InMemoryBlobStore | S3BlobStore,
) -> None:
    """An empty prefix would list, and let a caller delete, everything in the bucket."""
    for call in (
        lambda: objects.keys(""),
        lambda: objects.delete(""),
        lambda: objects.put_bytes("", b"", "x"),
        lambda: objects.get_bytes("", max_bytes=1),
    ):
        with pytest.raises(ValueError, match="key"):
            call()
