"""F0-9 — the one tracing interface every part calls (ADR-008).

Nothing in Sudarshan talks to a tracing SDK directly. Services call `llm_span`, so the
backend can change without touching a single service (RULEBOOK §9). Phase 0 ships the
`off` backend only; Langfuse (the default) and LangSmith arrive in P2-1, which is what
ADR-008 says.

Why `off` is a real backend and not a mock: unit tests must make no network calls
(`.claude/rules/python.md`), and a tracing call that quietly no-ops in tests but makes
a network round-trip in production is how a test suite starts lying. `off` is explicit,
selected by `SUDARSHAN_TRACING=off`, and does nothing at all.

Why an unimplemented backend raises rather than degrading to `off`: ADR-008 requires
that **every** Claude call is traceable, and RULEBOOK §9 lists what each must record.
Silently recording nothing would satisfy the type checker and violate the decision, so
asking for Langfuse before P2-1 is an error that names the task that fixes it.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from enum import StrEnum
from typing import Protocol

__all__ = [
    "TRACING_ENV_VAR",
    "Backend",
    "OffSpan",
    "Span",
    "TracingBackendNotAvailableError",
    "llm_span",
    "selected_backend",
]

TRACING_ENV_VAR = "SUDARSHAN_TRACING"


class Backend(StrEnum):
    """Tracing backends ADR-008 names. Only `off` is implemented in Phase 0."""

    off = "off"
    langfuse = "langfuse"
    langsmith = "langsmith"


# ADR-008: "Langfuse self-hosted is the default tracing backend."
DEFAULT_BACKEND = Backend.langfuse


class TracingBackendNotAvailableError(RuntimeError):
    """A backend ADR-008 names, but that this phase has not built yet."""


class Span(Protocol):
    """One traced LLM call. ADR-008 fixes this surface; P2-1 adds real backends."""

    @property
    def trace_id(self) -> str: ...

    def set_usage(
        self,
        input_tokens: int,
        output_tokens: int,
        cache_read_tokens: int,
        cost_usd: float,
    ) -> None: ...

    def set_output(self, output: object) -> None: ...


class OffSpan:
    """Records nothing, calls nothing, and says so.

    `trace_id` is still a real, unique string: callers put it in logs and on delivered
    suggestions, so returning `""` would make those records collide. It resolves in no
    backend, which is the honest consequence of tracing being off.
    """

    def __init__(self, trace_id: str | None = None) -> None:
        self._trace_id = uuid.uuid4().hex if trace_id is None else trace_id

    @property
    def trace_id(self) -> str:
        return self._trace_id

    def set_usage(
        self,
        input_tokens: int,
        output_tokens: int,
        cache_read_tokens: int,
        cost_usd: float,
    ) -> None:
        return None

    def set_output(self, output: object) -> None:
        return None


def selected_backend(env: Mapping[str, str] | None = None) -> Backend:
    """Which backend `SUDARSHAN_TRACING` asks for. Unset means ADR-008's default."""
    environ = os.environ if env is None else env
    raw = environ.get(TRACING_ENV_VAR)
    if raw is None or raw == "":
        return DEFAULT_BACKEND
    try:
        return Backend(raw.strip().lower())
    except ValueError as exc:
        names = ", ".join(sorted(str(backend) for backend in Backend))
        raise ValueError(
            f"{TRACING_ENV_VAR}={raw!r} is not a known backend; expected one of {names}"
        ) from exc


@contextmanager
def llm_span(
    name: str,
    *,
    model: str,
    prompt_version: str,
    item_id: str,
    lane: str,
    env: Mapping[str, str] | None = None,
) -> Iterator[Span]:
    """Trace one Claude call. The signature is ADR-008's, and is frozen.

    `env` is for tests only; production reads the real environment.
    """
    backend = selected_backend(env)
    if backend is not Backend.off:
        raise TracingBackendNotAvailableError(
            f"{backend} tracing is not implemented yet; P2-1 adds it (ADR-008). "
            f"Set {TRACING_ENV_VAR}=off to run without tracing."
        )
    yield OffSpan()
