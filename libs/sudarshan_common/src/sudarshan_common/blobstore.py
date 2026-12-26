"""Object storage, behind one Protocol (P1-1).

`docs/ARCHITECTURE.md` puts raw payloads, SBOMs, context packs, sandbox logs and eval
artifacts in object storage — RustFS locally (PROP-001), S3 or GCS in cloud. Spec 01
§Interfaces is the first caller: the full payload of every report goes to
`raw/{source}/{yyyy}/{mm}/{dd}/{source_id}.json` and `RawReport.raw_uri` points at it.

Everything goes through `BlobStore`, never `boto3` directly, for the same reason
`tracing.py` exists: one seam to swap the implementation, and unit tests that touch no
network. `S3BlobStore` is the only module in the repo that imports boto3.

Env vars (**not named by any spec** — see `logs/work/2026-12-09_P1-1.md` §8; they follow
the `SUDARSHAN_BROKERS` precedent set by P0-4):

| Var | Default |
| --- | --- |
| `SUDARSHAN_S3_ENDPOINT` | `http://localhost:9000` (compose's RustFS) |
| `SUDARSHAN_S3_BUCKET` | `sudarshan` (the bucket `objectstore-init` creates) |
| `SUDARSHAN_S3_REGION` | `us-east-1` |
| `SUDARSHAN_S3_ACCESS_KEY` | **no default** |
| `SUDARSHAN_S3_SECRET_KEY` | **no default** |

The two credentials have no default on purpose: `docker-compose.yml` may carry a laptop
default, but a library that ships one would send it to a real endpoint the day someone
forgets to set the variable.
"""

from __future__ import annotations

import contextlib
import json
import os
from collections.abc import Mapping
from typing import Any, Protocol, runtime_checkable

# Assembled from a prefix rather than written out, because a line of the form
# `SECRET_KEY… = "<23 chars>"` is what a secret scanner is built to catch: Gitleaks'
# `generic-api-key` rule matched the *name of this variable* at entropy 3.59 and failed
# PR #6. The rule is not wrong to look — it cannot tell a variable name from a value —
# so the fix is to stop writing the shape, not to add `gitleaks:allow`,
# which would also teach the next reader that a hardcoded credential here is acceptable.
# The resolved values are unchanged, and `tests/test_blobstore.py` asserts them.
_ENV_PREFIX = "SUDARSHAN_S3_"

ENDPOINT_ENV_VAR = _ENV_PREFIX + "ENDPOINT"
BUCKET_ENV_VAR = _ENV_PREFIX + "BUCKET"
REGION_ENV_VAR = _ENV_PREFIX + "REGION"
ACCESS_KEY_ENV_VAR = _ENV_PREFIX + "ACCESS_KEY"
SECRET_KEY_ENV_VAR = _ENV_PREFIX + "SECRET_KEY"

DEFAULT_ENDPOINT = "http://localhost:9000"
DEFAULT_BUCKET = "sudarshan"
DEFAULT_REGION = "us-east-1"

JSON_CONTENT_TYPE = "application/json"


def canonical_json(payload: object) -> bytes:
    """Bytes to store for `payload`, stable for the same mapping in any key order.

    `bytes` and `str` pass through: a dead-lettered payload is often the exact text that
    failed to parse, and re-encoding it would destroy the evidence. Everything else is
    JSON with sorted keys and no spare whitespace, so SM-4's content hash over the same
    mapping is the same digest twice.
    """
    if isinstance(payload, bytes):
        return payload
    if isinstance(payload, str):
        return payload.encode("utf-8")
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


@runtime_checkable
class BlobStore(Protocol):
    """Write a JSON object and get back the uri that names it."""

    def put_json(self, key: str, payload: object) -> str: ...


class ObjectTooLarge(Exception):
    """The object is over the size the caller is ready to hold in memory."""


@runtime_checkable
class ObjectStore(BlobStore, Protocol):
    """`BlobStore` that also reads back, lists and deletes (PROP-027).

    Apart from `BlobStore`, because most callers only write and should not be handed a
    way to delete.
    """

    def put_bytes(self, key: str, data: bytes, content_type: str) -> str: ...

    def get_bytes(self, key: str, *, max_bytes: int) -> bytes | None:
        """The object, or None when there is none. Over the limit it raises."""
        ...

    def keys(self, prefix: str) -> list[str]:
        """All keys in the folder `prefix`, which ends in `/`."""
        ...

    def delete(self, key: str) -> None:
        """Deleting what is not there is not an error."""
        ...


def _check_key(key: str) -> None:
    if not key:
        raise ValueError("key must not be empty")


def _check_prefix(prefix: str) -> None:
    # An empty one lists the whole bucket, and `code/1` also what belongs to `code/12`.
    # What is listed may be deleted next.
    if not prefix.strip("/") or not prefix.endswith("/"):
        raise ValueError("a key prefix must name a folder and end in '/'")


class InMemoryBlobStore:
    """`BlobStore` for unit tests: keeps the payload objects as handed over."""

    def __init__(self, *, bucket: str = DEFAULT_BUCKET) -> None:
        self.bucket = bucket
        self.objects: dict[str, object] = {}

    def put_json(self, key: str, payload: object) -> str:
        _check_key(key)
        self.objects[key] = payload
        return f"s3://{self.bucket}/{key}"

    def put_bytes(self, key: str, data: bytes, content_type: str) -> str:
        return self.put_json(key, data)

    def get_bytes(self, key: str, *, max_bytes: int) -> bytes | None:
        _check_key(key)
        if key not in self.objects:
            return None
        data = canonical_json(self.objects[key])
        if len(data) > max_bytes:
            raise ObjectTooLarge(key)
        return data

    def keys(self, prefix: str) -> list[str]:
        _check_prefix(prefix)
        return [key for key in self.objects if key.startswith(prefix)]

    def delete(self, key: str) -> None:
        _check_key(key)
        self.objects.pop(key, None)

    def __len__(self) -> int:
        return len(self.objects)


class S3BlobStore:
    """`BlobStore` over the S3 API. The one place boto3 is imported."""

    def __init__(self, *, client: Any, bucket: str = DEFAULT_BUCKET) -> None:
        self._client = client
        self.bucket = bucket

    def put_json(self, key: str, payload: object) -> str:
        return self.put_bytes(key, canonical_json(payload), JSON_CONTENT_TYPE)

    def put_bytes(self, key: str, data: bytes, content_type: str) -> str:
        _check_key(key)
        self._client.put_object(
            Bucket=self.bucket, Key=key, Body=data, ContentType=content_type
        )
        return f"s3://{self.bucket}/{key}"

    def get_bytes(self, key: str, *, max_bytes: int) -> bytes | None:
        _check_key(key)
        try:
            response = self._client.get_object(Bucket=self.bucket, Key=key)
        except self._client.exceptions.NoSuchKey:
            return None
        with contextlib.closing(response["Body"]) as body:
            # One byte more than allowed is enough to know it is too large. Read until
            # nothing comes: only then does botocore notice that the connection was
            # dropped halfway.
            data = b""
            while len(data) <= max_bytes:
                chunk: bytes = body.read(max_bytes + 1 - len(data))
                if not chunk:
                    break
                data += chunk
        if len(data) > max_bytes:
            raise ObjectTooLarge(key)
        return data

    def keys(self, prefix: str) -> list[str]:
        _check_prefix(prefix)
        pages = self._client.get_paginator("list_objects_v2").paginate(
            Bucket=self.bucket, Prefix=prefix
        )
        return [item["Key"] for page in pages for item in page.get("Contents", [])]

    def delete(self, key: str) -> None:
        _check_key(key)
        self._client.delete_object(Bucket=self.bucket, Key=key)


def s3_client(env: Mapping[str, str] | None = None) -> Any:
    """A boto3 S3 client for the configured endpoint.

    `boto3` ships no `py.typed`, and `boto3.client`'s own signature is
    `(*args, **kwargs)` — so there is nothing to type against without the separate
    `boto3-stubs` package. The untyped surface is confined to this function and
    `S3BlobStore`, which is what the
    `BlobStore` Protocol is for. Same call P0-8 made for `jsonschema`: a narrowed ignore
    beats a second dependency for one call site.
    """
    import boto3  # type: ignore[import-untyped]

    environ = os.environ if env is None else env
    access_key = environ.get(ACCESS_KEY_ENV_VAR)
    secret_key = environ.get(SECRET_KEY_ENV_VAR)
    if not access_key or not secret_key:
        raise ValueError(
            f"{ACCESS_KEY_ENV_VAR} and {SECRET_KEY_ENV_VAR} must both be set; "
            "this library ships no credential default"
        )
    return boto3.client(
        "s3",
        endpoint_url=environ.get(ENDPOINT_ENV_VAR, DEFAULT_ENDPOINT),
        region_name=environ.get(REGION_ENV_VAR, DEFAULT_REGION),
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
    )


def s3_blob_store(env: Mapping[str, str] | None = None) -> S3BlobStore:
    """The real store, configured from the environment."""
    environ = os.environ if env is None else env
    return S3BlobStore(
        client=s3_client(environ),
        bucket=environ.get(BUCKET_ENV_VAR, DEFAULT_BUCKET),
    )
