"""`HttpZipSource`: the one place in the Sensor Mesh that touches the network (SM-1).

Spec 01 §Edge cases: "Source returns 5xx / rate-limit → exponential backoff with jitter;
cursor not advanced; lag metric rises." The backoff and the cursor are P1-1's
(`backoff.py`, `IngestRunner`); what this module owes them is the right exception, and
the source's own `Retry-After` when it sends one — a guessed delay against a rate limit
is how a client gets banned.

Offline: every test drives the real `httpx.Client` through `httpx.MockTransport`, so the
request path, the status handling and the header parsing are real and no socket opens.
"""

from __future__ import annotations

import httpx
import pytest
from sudarshan_sensor_mesh.collectors.base import SourceUnavailable
from sudarshan_sensor_mesh.sources import ZipSource, http_zip_source

URL = "https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip"


def _source(handler: object) -> ZipSource:
    transport = httpx.MockTransport(handler)  # type: ignore[arg-type]
    return http_zip_source(client=httpx.Client(transport=transport))


def test_sm1_http_zip_source_satisfies_the_zip_source_protocol() -> None:
    source = _source(lambda request: httpx.Response(200, content=b"PK\x03\x04"))

    assert isinstance(source, ZipSource)


def test_sm1_body_is_returned_verbatim() -> None:
    """Bytes, not text: a zip decoded as text is a corrupted zip."""
    source = _source(lambda request: httpx.Response(200, content=b"PK\x03\x04payload"))

    assert source.fetch(URL) == b"PK\x03\x04payload"


@pytest.mark.parametrize("status", [500, 502, 503, 504])
def test_sm1_server_error_raises_source_unavailable(status: int) -> None:
    source = _source(lambda request: httpx.Response(status))

    with pytest.raises(SourceUnavailable):
        source.fetch(URL)


def test_sm1_rate_limit_carries_the_sources_own_retry_after() -> None:
    source = _source(
        lambda request: httpx.Response(429, headers={"Retry-After": "120"})
    )

    with pytest.raises(SourceUnavailable) as caught:
        source.fetch(URL)

    assert caught.value.retry_after == 120.0


def test_sm1_retry_after_as_an_http_date_is_ignored_rather_than_guessed() -> None:
    """The header may be a date; P1-1's backoff takes seconds.

    `None` means "use the exponential backoff", which is a safe answer. A number parsed
    out of a date by guesswork would not be.
    """
    source = _source(
        lambda request: httpx.Response(
            503, headers={"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"}
        )
    )

    with pytest.raises(SourceUnavailable) as caught:
        source.fetch(URL)

    assert caught.value.retry_after is None


def test_sm1_not_found_raises_source_unavailable_without_a_retry_hint() -> None:
    """A 404 on a dump url is a wrong ecosystem name, not a parsed-but-broken payload.

    It still must not advance the cursor, and `SourceUnavailable` is the exception that
    guarantees that (P1-1 `IngestRunner`).
    """
    source = _source(lambda request: httpx.Response(404))

    with pytest.raises(SourceUnavailable) as caught:
        source.fetch(URL)

    assert caught.value.retry_after is None


def test_sm1_timeout_raises_source_unavailable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("too slow", request=request)

    with pytest.raises(SourceUnavailable):
        _source(handler).fetch(URL)


def test_sm1_transport_error_raises_source_unavailable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route to host", request=request)

    with pytest.raises(SourceUnavailable):
        _source(handler).fetch(URL)


def test_sm1_redirects_are_followed() -> None:
    """The GCS mirror redirects; a 302 is not a failure."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("all.zip"):
            return httpx.Response(302, headers={"Location": "https://cdn.invalid/z"})
        return httpx.Response(200, content=b"PK\x03\x04moved")

    assert _source(handler).fetch(URL) == b"PK\x03\x04moved"
