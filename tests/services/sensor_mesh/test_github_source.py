"""`HttpAdvisoriesSource`: the network touch-point for GHSA (SM-1).

Offline: every test drives the real `httpx.Client` through `httpx.MockTransport`, so
the request path, the `Link` header parsing and the auth header are real and no socket
opens.
"""

from __future__ import annotations

import httpx
import pytest
from sudarshan_sensor_mesh.collectors.base import SourceUnavailable
from sudarshan_sensor_mesh.github import AdvisoriesSource, http_advisories_source


def _source(handler: object, *, token: str | None = None) -> AdvisoriesSource:
    transport = httpx.MockTransport(handler)  # type: ignore[arg-type]
    return http_advisories_source(client=httpx.Client(transport=transport), token=token)


def test_sm1_http_advisories_source_satisfies_the_protocol() -> None:
    source = _source(lambda request: httpx.Response(200, content=b"[]"))

    assert isinstance(source, AdvisoriesSource)


def test_sm1_body_is_returned_verbatim() -> None:
    source = _source(lambda request: httpx.Response(200, content=b'[{"a": 1}]'))

    page = source.fetch(params={"type": "reviewed"}, after=None)

    assert page.body == b'[{"a": 1}]'
    assert page.next_after is None


def test_sm1_next_link_cursor_is_extracted() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        link = '<https://api.github.com/advisories?after=opaque-token-1>; rel="next"'
        return httpx.Response(200, content=b"[]", headers={"Link": link})

    page = _source(handler).fetch(params={"type": "reviewed"}, after=None)

    assert page.next_after == "opaque-token-1"


def test_sm1_no_link_header_means_no_next_page() -> None:
    page = _source(lambda request: httpx.Response(200, content=b"[]")).fetch(
        params={"type": "reviewed"}, after=None
    )

    assert page.next_after is None


def test_sm1_token_is_sent_as_a_bearer_header() -> None:
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["authorization"] = request.headers.get("authorization", "")
        return httpx.Response(200, content=b"[]")

    _source(handler, token="secret-token").fetch(
        params={"type": "reviewed"}, after=None
    )

    assert seen["authorization"] == "Bearer secret-token"


def test_sm1_no_token_means_no_authorization_header() -> None:
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["has_auth"] = str("authorization" in request.headers)
        return httpx.Response(200, content=b"[]")

    _source(handler).fetch(params={"type": "reviewed"}, after=None)

    assert seen["has_auth"] == "False"


def test_sm1_after_cursor_is_sent_as_a_query_parameter() -> None:
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["after"] = request.url.params.get("after", "")
        return httpx.Response(200, content=b"[]")

    _source(handler).fetch(params={"type": "reviewed"}, after="cursor-9")

    assert seen["after"] == "cursor-9"


@pytest.mark.parametrize("status", [401, 404, 500, 502, 503])
def test_sm1_error_status_raises_source_unavailable(status: int) -> None:
    source = _source(lambda request: httpx.Response(status))

    with pytest.raises(SourceUnavailable):
        source.fetch(params={"type": "reviewed"}, after=None)


def test_sm1_rate_limit_carries_the_sources_own_retry_after() -> None:
    source = _source(lambda request: httpx.Response(429, headers={"Retry-After": "90"}))

    with pytest.raises(SourceUnavailable) as caught:
        source.fetch(params={"type": "reviewed"}, after=None)

    assert caught.value.retry_after == 90.0


def test_sm1_timeout_raises_source_unavailable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("too slow", request=request)

    with pytest.raises(SourceUnavailable):
        _source(handler).fetch(params={"type": "reviewed"}, after=None)


def test_sm1_transport_error_raises_source_unavailable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route to host", request=request)

    with pytest.raises(SourceUnavailable):
        _source(handler).fetch(params={"type": "reviewed"}, after=None)
