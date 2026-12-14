"""`HttpEpssSource`: EPSS's one network touch-point (SM-2).

Same matrix as `test_sources.py`/`test_kev_source.py`: every failure becomes
`SourceUnavailable`, the source's own `Retry-After` is honoured when sent. Offline: a
real `httpx.Client` through `httpx.MockTransport`.
"""

from __future__ import annotations

import httpx
import pytest
from sudarshan_sensor_mesh.collectors.base import SourceUnavailable
from sudarshan_sensor_mesh.collectors.epss import EpssSource, http_epss_source


def _source(handler: object) -> EpssSource:
    transport = httpx.MockTransport(handler)  # type: ignore[arg-type]
    return http_epss_source(client=httpx.Client(transport=transport))


def test_sm2_http_epss_source_satisfies_the_epss_source_protocol() -> None:
    source = _source(lambda request: httpx.Response(200, content=b"gzip bytes"))

    assert isinstance(source, EpssSource)


def test_sm2_body_is_returned_verbatim() -> None:
    """Bytes, not text: the body is gzip-compressed and decoded by the parser, not
    here."""
    source = _source(lambda request: httpx.Response(200, content=b"\x1f\x8b\x08raw"))

    assert source.fetch() == b"\x1f\x8b\x08raw"


@pytest.mark.parametrize("status", [500, 502, 503, 504])
def test_sm2_server_error_raises_source_unavailable(status: int) -> None:
    source = _source(lambda request: httpx.Response(status))

    with pytest.raises(SourceUnavailable):
        source.fetch()


def test_sm2_rate_limit_carries_the_sources_own_retry_after() -> None:
    source = _source(lambda request: httpx.Response(429, headers={"Retry-After": "45"}))

    with pytest.raises(SourceUnavailable) as caught:
        source.fetch()

    assert caught.value.retry_after == 45.0


def test_sm2_timeout_raises_source_unavailable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("too slow", request=request)

    with pytest.raises(SourceUnavailable):
        _source(handler).fetch()


def test_sm2_transport_error_raises_source_unavailable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route to host", request=request)

    with pytest.raises(SourceUnavailable):
        _source(handler).fetch()


def test_sm2_redirects_are_followed() -> None:
    """The FIRST.org URL `does not change; fetching it always returns today's scores`
    and may redirect, per the EPSS docs (`WebFetch`, this session)."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("current.csv.gz"):
            return httpx.Response(302, headers={"Location": "https://cdn.invalid/e"})
        return httpx.Response(200, content=b"moved")

    assert _source(handler).fetch() == b"moved"
