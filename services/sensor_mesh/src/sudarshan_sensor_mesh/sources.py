"""The one place in the Sensor Mesh that touches the network (SM-1).

A `ZipSource` hands back the bytes of one OSV dump. It is a Protocol for the same reason
`BlobStore` and `CursorStore` are: the collector's parsing, filtering and cursor logic
are then testable without a socket, and a unit test that quietly reaches the internet is
impossible rather than merely discouraged.

Everything here answers spec 01's edge case "Source returns 5xx / rate-limit →
exponential backoff with jitter; cursor not advanced; lag metric rises". The backoff and
the cursor belong to P1-1 (`backoff.py`, `IngestRunner`); what this module owes them is
the right exception. Every failure is `SourceUnavailable`, which is the exception
`IngestRunner` refuses to advance the cursor on — including a 404, because a wrong
ecosystem name must not be mistaken for "that ecosystem had no advisories today".
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

import httpx

from sudarshan_sensor_mesh.collectors.base import SourceUnavailable

# Long, because these archives are tens of megabytes: a default 5 s timeout would turn
# every poll of a healthy source into a `SourceUnavailable`.
DEFAULT_TIMEOUT_SECONDS = 120.0


@runtime_checkable
class ZipSource(Protocol):
    """Fetches the bytes of one archive."""

    def fetch(self, url: str) -> bytes: ...


def _retry_after(response: httpx.Response) -> float | None:
    """The source's own `Retry-After`, in seconds, when it gives a usable one.

    The header may also be an HTTP date. That is not converted: `None` means "use the
    exponential backoff", which is a safe answer, while a number guessed out of a date
    is not — and honouring the source's number is how a client avoids being banned.
    """
    raw = response.headers.get("Retry-After")
    if raw is None:
        return None
    try:
        return float(raw.strip())
    except ValueError:
        return None


class HttpZipSource:
    """`ZipSource` over `httpx`."""

    def __init__(
        self, *, client: httpx.Client, timeout: float = DEFAULT_TIMEOUT_SECONDS
    ) -> None:
        self._client = client
        self._timeout = timeout

    def fetch(self, url: str) -> bytes:
        try:
            response = self._client.get(
                url, follow_redirects=True, timeout=self._timeout
            )
        except httpx.TimeoutException as exc:
            raise SourceUnavailable(f"{url} timed out: {exc}") from exc
        except httpx.TransportError as exc:
            raise SourceUnavailable(f"{url} could not be reached: {exc}") from exc

        if response.status_code >= 400:
            raise SourceUnavailable(
                f"{url} returned {response.status_code}",
                retry_after=_retry_after(response),
            )
        return response.content


def http_zip_source(
    *, client: httpx.Client | None = None, timeout: float = DEFAULT_TIMEOUT_SECONDS
) -> HttpZipSource:
    """An `HttpZipSource` with its own client, or around one a caller owns."""
    return HttpZipSource(
        client=client if client is not None else httpx.Client(), timeout=timeout
    )
