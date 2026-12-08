"""`sudarshan_common.blobstore` — the object store behind `RawReport.raw_uri` (spec 01).

Object storage is in the frozen stack (`docs/ARCHITECTURE.md`): RustFS locally,
S3/GCS in cloud. No network here — the S3 client is only pinned to the Protocol at type
level and driven through a stubbed boto3 client; compose exercises the real one in
`tests/services/sensor_mesh/test_integration.py`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from sudarshan_common.blobstore import (
    BUCKET_ENV_VAR,
    ENDPOINT_ENV_VAR,
    InMemoryBlobStore,
    S3BlobStore,
    canonical_json,
)

if TYPE_CHECKING:  # pragma: no cover - a type-level assertion, never executed
    from sudarshan_common.blobstore import BlobStore

    def _p1_1_both_stores_satisfy_the_protocol(
        memory: InMemoryBlobStore, s3: S3BlobStore
    ) -> None:
        _a: BlobStore = memory
        _b: BlobStore = s3


class StubS3Client:
    """Stands in for `boto3.client("s3")`, whose signature is `(*args, **kwargs)`."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def put_object(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        return {"ETag": '"deadbeef"'}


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
