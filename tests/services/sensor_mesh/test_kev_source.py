"""`HttpKevSource`: CISA KEV's one network touch-point (SM-1, PROP-008).

Same edge cases as `test_sources.py`'s `HttpZipSource` and `test_github_source.py`'s
`HttpAdvisoriesSource`: every failure becomes `SourceUnavailable`, with the source's own
`Retry-After` honoured when it sends one. Offline: a real `httpx.Client` driven through
`httpx.MockTransport`, no socket opens.
"""

from __future__ import annotations

import httpx
import pytest
from sudarshan_sensor_mesh.collectors.base import SourceUnavailable
from sudarshan_sensor_mesh.collectors.cisa_kev import KevSource, http_kev_source


def _source(handler: object) -> KevSource:
    transport = httpx.MockTransport(handler)  # type: ignore[arg-type]
    return http_kev_source(client=httpx.Client(transport=transport))


def test_sm1_http_kev_source_satisfies_the_kev_source_protocol() -> None:
    source = _source(lambda request: httpx.Response(200, content=b"{}"))

    assert isinstance(source, KevSource)


def test_sm1_body_is_returned_verbatim() -> None:
    source = _source(lambda request: httpx.Response(200, content=b'{"ok": true}'))

    assert source.fetch() == b'{"ok": true}'


@pytest.mark.parametrize("status", [500, 502, 503, 504])
def test_sm1_server_error_raises_source_unavailable(status: int) -> None:
    source = _source(lambda request: httpx.Response(status))

    with pytest.raises(SourceUnavailable):
        source.fetch()


def test_sm1_rate_limit_carries_the_sources_own_retry_after() -> None:
    source = _source(lambda request: httpx.Response(429, headers={"Retry-After": "60"}))

    with pytest.raises(SourceUnavailable) as caught:
        source.fetch()

    assert caught.value.retry_after == 60.0


def test_sm1_not_found_raises_source_unavailable_without_a_retry_hint() -> None:
    source = _source(lambda request: httpx.Response(404))

    with pytest.raises(SourceUnavailable) as caught:
        source.fetch()

    assert caught.value.retry_after is None


def test_sm1_timeout_raises_source_unavailable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("too slow", request=request)

    with pytest.raises(SourceUnavailable):
        _source(handler).fetch()


def test_sm1_transport_error_raises_source_unavailable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route to host", request=request)

    with pytest.raises(SourceUnavailable):
        _source(handler).fetch()
