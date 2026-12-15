"""DT-1 — the GitHub webhook's HMAC check, and what a push turns into.

Rudra's condition §9a.3: the signature is verified **before** the body is parsed any
further, and the comparison is constant-time.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime

import pytest
from sudarshan_twin.webhook import (
    BadSignature,
    MalformedPush,
    PushEvent,
    parse_push,
    verify_signature,
)

from tests._support import fake_secret

SECRET = fake_secret("webhook")


def sign(body: bytes, secret: str = SECRET) -> str:
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


# ------------------------------------------------------------------- the HMAC check


def test_dt1_webhook_accepts_a_good_hmac() -> None:
    body = b'{"after": "abc"}'
    verify_signature(body=body, header=sign(body), secret=SECRET)  # does not raise


def test_dt1_webhook_rejects_a_bad_hmac() -> None:
    body = b'{"after": "abc"}'
    with pytest.raises(BadSignature):
        verify_signature(
            body=body, header=sign(body, "the-wrong-secret"), secret=SECRET
        )


def test_dt1_webhook_rejects_a_tampered_body() -> None:
    """The signature is over the exact bytes; one flipped byte invalidates it."""
    signature = sign(b'{"after": "abc"}')
    with pytest.raises(BadSignature):
        verify_signature(body=b'{"after": "abd"}', header=signature, secret=SECRET)


def test_dt1_webhook_rejects_a_missing_signature_header() -> None:
    with pytest.raises(BadSignature, match="missing"):
        verify_signature(body=b"{}", header=None, secret=SECRET)


def test_dt1_webhook_rejects_an_unsigned_prefix() -> None:
    """GitHub's deprecated `sha1=` form is not accepted: SHA-1 is the weaker digest and
    accepting both would let a caller choose which one we check."""
    body = b"{}"
    sha1 = hmac.new(SECRET.encode(), body, hashlib.sha1).hexdigest()
    with pytest.raises(BadSignature, match="sha256"):
        verify_signature(body=body, header=f"sha1={sha1}", secret=SECRET)


def test_dt1_webhook_rejects_a_header_with_no_prefix() -> None:
    body = b"{}"
    bare = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    with pytest.raises(BadSignature, match="sha256"):
        verify_signature(body=body, header=bare, secret=SECRET)


def test_dt1_webhook_rejects_a_non_hex_signature() -> None:
    """A signature that is not hex cannot be compared; it must not crash the handler."""
    with pytest.raises(BadSignature):
        verify_signature(body=b"{}", header="sha256=zzzz", secret=SECRET)


def test_dt1_an_empty_secret_is_refused_rather_than_verifying_everything() -> None:
    """An unset `SUDARSHAN_GITHUB_WEBHOOK_SECRET` must fail closed. With an empty secret
    an attacker can compute a valid signature, so "no secret configured" has to be an
    error and not an open door."""
    body = b"{}"
    with pytest.raises(BadSignature, match="not configured"):
        verify_signature(body=body, header=sign(body, ""), secret="")


def test_the_comparison_is_constant_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """§9a.3. Asserted structurally — a timing measurement in a unit test is flaky —
    by proving `hmac.compare_digest` is what does the comparing."""
    calls: list[tuple[str, str]] = []
    real = hmac.compare_digest

    def recording(a: str, b: str) -> bool:
        calls.append((a, b))
        return real(a, b)

    monkeypatch.setattr(hmac, "compare_digest", recording)
    body = b'{"after": "abc"}'
    verify_signature(body=body, header=sign(body), secret=SECRET)

    assert len(calls) == 1


def test_the_signature_is_checked_before_the_body_is_parsed() -> None:
    """§9a.3: "reject bad HMAC before parsing the body further".

    The body here is not JSON at all. If `verify_signature` is reached first — as it
    must
    be — the failure is `BadSignature`, not a JSON error. That ordering is what keeps an
    unauthenticated caller from reaching the parser at all.
    """
    with pytest.raises(BadSignature):
        verify_signature(body=b"not json {{{", header="sha256=00", secret=SECRET)


def test_a_valid_signature_over_an_unparseable_body_is_a_parse_error() -> None:
    """The other half of the ordering: once the bytes are authentic, a malformed payload
    is a payload problem, reported as such."""
    body = b"not json {{{"
    verify_signature(body=body, header=sign(body), secret=SECRET)
    with pytest.raises(MalformedPush):
        parse_push(body)


# -------------------------------------------------------------- the push payload


def push_body(
    *,
    after: str = "a" * 40,
    repository_url: str = "https://github.com/o/r",
    timestamp: str | None = "2026-12-14T09:00:00+00:00",
    ref: str = "refs/heads/main",
    deleted: bool = False,
) -> bytes:
    payload: dict[str, object] = {
        "ref": ref,
        "after": after,
        "deleted": deleted,
        "repository": {"clone_url": repository_url, "default_branch": "main"},
    }
    if timestamp is not None:
        payload["head_commit"] = {"id": after, "timestamp": timestamp}
    return json.dumps(payload).encode()


def test_dt1_a_push_yields_the_commit_the_clone_url_and_the_commit_time() -> None:
    event = parse_push(push_body())

    assert event == PushEvent(
        clone_url="https://github.com/o/r",
        commit="a" * 40,
        committed_at=datetime(2026, 12, 14, 9, 0, tzinfo=UTC),
        ref="refs/heads/main",
    )


def test_the_commit_timestamp_is_the_commits_own_not_our_arrival_time() -> None:
    """§Edge cases compares *commit* timestamps, so the field has to come from
    `head_commit.timestamp` — using arrival time would make every replay look newer."""
    event = parse_push(push_body(timestamp="2020-01-01T00:00:00+00:00"))
    assert event.committed_at == datetime(2020, 1, 1, tzinfo=UTC)


def test_a_push_with_no_head_commit_still_parses() -> None:
    """A payload without `head_commit` is real (a branch deletion, a tag push). The
    commit is still known, so the snapshot can still run; only the ordering fact is
    missing, and `None` says that honestly."""
    event = parse_push(push_body(timestamp=None))
    assert event.committed_at is None
    assert event.commit == "a" * 40


def test_a_push_with_no_commit_is_refused() -> None:
    body = json.dumps({"repository": {"clone_url": "https://github.com/o/r"}}).encode()
    with pytest.raises(MalformedPush, match="after"):
        parse_push(body)


def test_a_push_with_no_clone_url_is_refused() -> None:
    body = json.dumps({"after": "a" * 40, "repository": {"id": 1}}).encode()
    with pytest.raises(MalformedPush, match="clone_url"):
        parse_push(body)


def test_a_push_with_no_repository_object_is_refused() -> None:
    """One step earlier than the above: without `repository` there is nothing to clone,
    and the two are separate messages so a real malformed delivery is diagnosable."""
    body = json.dumps({"after": "a" * 40}).encode()
    with pytest.raises(MalformedPush, match="repository"):
        parse_push(body)


def test_a_branch_deletion_is_not_a_snapshot() -> None:
    """`deleted: true` with an all-zero `after` is GitHub's branch-delete push. There is
    no tree to scan, and snapshotting it would wipe the repo's dependency rows."""
    with pytest.raises(MalformedPush, match="deleted"):
        parse_push(push_body(after="0" * 40, deleted=True))


def test_an_all_zero_commit_is_refused_even_without_the_deleted_flag() -> None:
    with pytest.raises(MalformedPush, match="commit"):
        parse_push(push_body(after="0" * 40))


def test_a_commit_that_is_not_a_sha_is_refused() -> None:
    """`commit` reaches a `git fetch` argument. Anything but a hex sha is refused here
    so
    that a crafted payload cannot smuggle an option or a path into that command."""
    for bad in (
        "--upload-pack=touch /tmp/x",
        "abc; rm -rf /",
        "../../etc/passwd",
        "HEAD",
    ):
        with pytest.raises(MalformedPush, match="commit"):
            parse_push(push_body(after=bad))


def test_a_clone_url_that_is_not_http_is_refused() -> None:
    """Likewise for the URL: `ext::` and `file://` are git transports that execute
    commands or read the local disk, and the URL comes from the payload."""
    for bad in (
        "ext::sh -c 'touch /tmp/pwned'",
        "file:///etc",
        "git@github.com:o/r.git",
        "ssh://github.com/o/r",
    ):
        with pytest.raises(MalformedPush, match="https"):
            parse_push(push_body(repository_url=bad))


def test_a_clone_url_carrying_a_credential_is_refused() -> None:
    """§9a.1, at the edge: a payload must not be able to put userinfo into
    `repo.url`."""
    with pytest.raises(MalformedPush):
        parse_push(push_body(repository_url="https://user:token@github.com/o/r"))
