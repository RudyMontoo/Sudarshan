"""DT-1 — `POST /webhooks/github`: authenticate first, then believe the payload.

Two orderings matter here and both are Rudra's conditions (task log §9a):

* **The signature is checked before the body is parsed.** `verify_signature` takes raw
  bytes and never looks inside them, so an unauthenticated caller cannot reach the JSON
  parser, let alone the clone. `api.py` calls the two in that order and
  `test_webhook.py` pins it.
* **The comparison is constant-time.** `hmac.compare_digest`, never `==`: comparing
  digests with `==` leaks how many leading bytes were right, which is enough to forge a
  signature one byte at a time.

Everything `parse_push` returns is **untrusted input** that reaches a `git` command line
(`commit`) or a network call (`clone_url`), so both are validated to a shape rather than
sanitised: a 40-hex-character sha cannot be an option, and an `https://` URL with no
userinfo cannot be git's `ext::` transport (which runs a shell command) or `file://`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

SIGNATURE_HEADER = "X-Hub-Signature-256"
SIGNATURE_PREFIX = "sha256="

# A git object name, and nothing that could be read as an option or a path.
COMMIT_SHA = re.compile(r"\A[0-9a-f]{7,64}\Z")
# GitHub's "no commit" sentinel: a branch or tag deletion pushes all zeros.
NULL_SHA = re.compile(r"\A0+\Z")


class BadSignature(Exception):
    """The delivery is not signed by the configured secret."""


class MalformedPush(Exception):
    """The payload is authentic but is not a push we can snapshot."""


@dataclass(frozen=True)
class PushEvent:
    """What a push tells the twin."""

    clone_url: str
    commit: str
    committed_at: datetime | None
    ref: str


def verify_signature(*, body: bytes, header: str | None, secret: str) -> None:
    """Raise `BadSignature` unless `header` is the HMAC-SHA256 of `body` under `secret`.

    Takes `body` as bytes on purpose: the signature covers the exact octets GitHub sent,
    so decoding or re-serialising the JSON first would verify a different document.
    """
    if not secret:
        # Fail closed. With an empty secret an attacker can compute a valid signature,
        # so an unset SUDARSHAN_GITHUB_WEBHOOK_SECRET must reject every delivery rather
        # than accept every delivery.
        raise BadSignature(
            "the webhook secret is not configured; refusing to verify any delivery"
        )

    if not header:
        raise BadSignature(f"missing {SIGNATURE_HEADER}")

    if not header.startswith(SIGNATURE_PREFIX):
        # GitHub also sends the deprecated `sha1=` header. Accepting it would let the
        # caller pick the weaker digest, so only sha256 is honoured.
        raise BadSignature(f"{SIGNATURE_HEADER} must be of the form sha256=<hex>")

    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(header[len(SIGNATURE_PREFIX) :], expected):
        raise BadSignature("signature does not match the body")


def _repository(payload: dict[str, Any]) -> dict[str, Any]:
    repository = payload.get("repository")
    if not isinstance(repository, dict):
        raise MalformedPush("push payload has no `repository` object")
    return repository


def _clone_url(payload: dict[str, Any]) -> str:
    url = _repository(payload).get("clone_url")
    if not isinstance(url, str) or not url:
        raise MalformedPush("push payload has no `repository.clone_url`")

    parts = urlsplit(url)
    if parts.scheme not in ("https",):
        # `ext::` executes a command, `file://` reads the local disk, `ssh://` and
        # `git@…` need a key we do not hold. Only https is a clone this service makes.
        raise MalformedPush(
            f"clone_url must be an https URL, got {parts.scheme or url!r}"
        )
    if "@" in parts.netloc:
        raise MalformedPush("clone_url must not carry a credential in its userinfo")
    return url


def _commit(payload: dict[str, Any]) -> str:
    commit = payload.get("after")
    if not isinstance(commit, str) or not commit:
        raise MalformedPush("push payload has no `after` commit")

    if payload.get("deleted") is True:
        raise MalformedPush(
            f"push is a branch/tag deletion (deleted=true, after={commit[:8]}…); "
            "there is no tree to snapshot"
        )
    if NULL_SHA.match(commit):
        raise MalformedPush(
            "push `after` commit is all zeros, which is git's 'no such commit'"
        )
    if not COMMIT_SHA.match(commit):
        raise MalformedPush(
            f"push `after` commit is not a hex object name: {commit[:32]!r}"
        )
    return commit


def _committed_at(payload: dict[str, Any]) -> datetime | None:
    """`head_commit.timestamp`, the *commit's* own time.

    §Edge cases decides out-of-order pushes by comparing commit timestamps, so this has
    to be the commit's and not ours: using arrival time would make every redelivery look
    newer than what we already have. `None` when the payload omits it (a tag push, a
    branch deletion) — honest, and `snapshot_queue` accepts it.
    """
    head = payload.get("head_commit")
    if not isinstance(head, dict):
        return None
    raw = head.get("timestamp")
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return datetime.fromisoformat(raw)
    except ValueError:
        # A timestamp we cannot read is not a reason to drop a real push; it only costs
        # the ordering check for this one delivery.
        return None


def parse_push(body: bytes) -> PushEvent:
    """The push, validated. Call **after** `verify_signature` (§9a.3)."""
    try:
        payload = json.loads(body)
    except json.JSONDecodeError as error:
        raise MalformedPush(f"push payload is not JSON: {error}") from error
    if not isinstance(payload, dict):
        raise MalformedPush("push payload is not a JSON object")

    ref = payload.get("ref")
    return PushEvent(
        clone_url=_clone_url(payload),
        commit=_commit(payload),
        committed_at=_committed_at(payload),
        ref=ref if isinstance(ref, str) else "",
    )
