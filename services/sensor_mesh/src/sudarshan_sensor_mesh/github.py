"""SM-1's other network touch-point: GitHub's `GET /advisories` (GHSA).

A `AdvisoriesSource` hands back one page's raw bytes and the next page's cursor — same
split as `sources.py`'s `ZipSource` for OSV, and for the same reason: everything that
can go wrong with *parsing* a response belongs to the collector (`ghsa.py`), which is
what can give a dead letter a useful `source_id`; everything that can go wrong
*reaching* the source is `SourceUnavailable`, raised here.

Checked against GitHub's own docs (`WebFetch`, approved by Rudra, P1-3 session;
`logs/work/2026-12-14_P1-3.md` §3):
- `docs.github.com/en/rest/security-advisories/global-advisories`: query params
  (`ecosystem`, `severity`, `type` — single-valued, default `reviewed` — `sort` default
  `published`, `direction` default `desc`, `updated`, `per_page` max 100, `before`/
  `after`); response fields (`ghsa_id`, `cve_id`, `identifiers[]`,
  `vulnerabilities[].package.{ecosystem,name}`, `cvss_severities.cvss_v3.{vector_string,
  score}`).
- `docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api`:
  `before`/`after` are opaque cursors taken only from the `Link` header's `rel="next"` /
  `rel="prev"`; nothing states they are safe to keep and reuse in a *later, separate*
  request, which is why PROP-007 made them intra-poll-only — see `ghsa.py`.
- `httpx.Response.links` (installed source, `inspect.getsource`): parses the `Link`
  header into `{rel: {"url": …, "rel": …}}`.

Every network failure is `SourceUnavailable`, exactly as `sources.py` does for OSV: the
exception `IngestRunner` refuses to advance the cursor on, including a 404 or a 401,
because an expired token must not be mistaken for "no new advisories".
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol, runtime_checkable
from urllib.parse import parse_qs, urlsplit

import httpx

from sudarshan_sensor_mesh.collectors.base import SourceUnavailable

API_URL = "https://api.github.com/advisories"
DEFAULT_TIMEOUT_SECONDS = 30.0


@dataclass(frozen=True)
class AdvisoriesPage:
    """One page's raw body, and the cursor for the next page.

    `next_after` is `None` once the response carries no `rel="next"` link — GitHub's own
    signal that there is nothing more *right now*. It is never guessed at.
    """

    body: bytes
    next_after: str | None


@runtime_checkable
class AdvisoriesSource(Protocol):
    """Fetches one page of advisories, raw."""

    def fetch(
        self, *, params: Mapping[str, str], after: str | None
    ) -> AdvisoriesPage: ...


def _after_from_link(url: str) -> str | None:
    """The `after` query parameter of a `Link` target URL, or `None` if it has none."""
    query = parse_qs(urlsplit(url).query)
    values = query.get("after")
    return values[0] if values else None


def _retry_after(response: httpx.Response) -> float | None:
    """The source's own `Retry-After`, honoured over the generic backoff when given."""
    raw = response.headers.get("Retry-After")
    if raw is None:
        return None
    try:
        return float(raw.strip())
    except ValueError:
        return None


class HttpAdvisoriesSource:
    """`AdvisoriesSource` over `httpx`, against the real GitHub REST API."""

    def __init__(
        self,
        *,
        client: httpx.Client,
        token: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self._client = client
        self._token = token
        self._timeout = timeout

    def fetch(self, *, params: Mapping[str, str], after: str | None) -> AdvisoriesPage:
        headers = {"Accept": "application/vnd.github+json"}
        # Never logged, never put in an exception message: RULEBOOK §3c.
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"

        query = dict(params)
        if after is not None:
            query["after"] = after

        try:
            response = self._client.get(
                API_URL, params=query, headers=headers, timeout=self._timeout
            )
        except httpx.TimeoutException as exc:
            raise SourceUnavailable(f"{API_URL} timed out: {exc}") from exc
        except httpx.TransportError as exc:
            raise SourceUnavailable(f"{API_URL} could not be reached: {exc}") from exc

        if response.status_code >= 400:
            raise SourceUnavailable(
                f"{API_URL} returned {response.status_code}",
                retry_after=_retry_after(response),
            )

        next_link = response.links.get("next")
        next_after = _after_from_link(next_link["url"]) if next_link else None
        return AdvisoriesPage(body=response.content, next_after=next_after)


def http_advisories_source(
    *,
    client: httpx.Client | None = None,
    token: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> HttpAdvisoriesSource:
    """An `HttpAdvisoriesSource` with its own client, or around one a caller owns."""
    return HttpAdvisoriesSource(
        client=client if client is not None else httpx.Client(),
        token=token,
        timeout=timeout,
    )
