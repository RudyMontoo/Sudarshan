"""F0-9, EO-1b — the one tracing interface every part calls (ADR-008).

Nothing in Sudarshan talks to a tracing SDK directly. Services call `llm_span`, so the
backend can change without touching a single service (RULEBOOK §9). `langfuse` is the
default, `off` is for unit tests, and `langsmith` arrives with P2-1b.

Why `off` is a real backend and not a mock: unit tests must make no network calls
(`.claude/rules/python.md`), and a tracing call that quietly no-ops in tests but makes
a network round-trip in production is how a test suite starts lying. `off` is explicit,
selected by `SUDARSHAN_TRACING=off`, and does nothing at all.

Two failures, treated differently on purpose:

* **Wrong setup raises.** ADR-008 requires that every Claude call is traceable, so a
  missing key must not degrade to recording nothing. A missing *address* is worse: the
  SDK would fall back to Langfuse's cloud, and private code would leave the machine.
* **A Langfuse outage does not.** The SDK exports from a background thread, so a tool
  that only watches the system can never stop it.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from enum import StrEnum
from functools import lru_cache
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from langfuse import Langfuse, LangfuseGeneration

__all__ = [
    "TRACING_ENV_VAR",
    "Backend",
    "LangfuseSpan",
    "OffSpan",
    "Span",
    "TracingBackendNotAvailableError",
    "TracingConfigurationError",
    "llm_span",
    "selected_backend",
]

TRACING_ENV_VAR = "SUDARSHAN_TRACING"


class Backend(StrEnum):
    """Tracing backends ADR-008 names. `langsmith` is not implemented yet."""

    off = "off"
    langfuse = "langfuse"
    langsmith = "langsmith"


# ADR-008: "Langfuse self-hosted is the default tracing backend."
DEFAULT_BACKEND = Backend.langfuse


class TracingBackendNotAvailableError(RuntimeError):
    """A backend ADR-008 names, but that is not built yet."""


class TracingConfigurationError(RuntimeError):
    """The selected backend cannot record anything with the settings it was given."""


class Span(Protocol):
    """One traced LLM call. ADR-008 fixes this surface."""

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


class LangfuseSpan:
    """One Langfuse generation. The SDK sends it in the background when it ends."""

    def __init__(self, generation: LangfuseGeneration) -> None:
        self._generation = generation

    @property
    def trace_id(self) -> str:
        return self._generation.trace_id

    def set_usage(
        self,
        input_tokens: int,
        output_tokens: int,
        cache_read_tokens: int,
        cost_usd: float,
    ) -> None:
        self._generation.update(
            usage_details={
                "input": input_tokens,
                "output": output_tokens,
                "cache_read_input_tokens": cache_read_tokens,
            },
            cost_details={"total": cost_usd},
        )

    def set_output(self, output: object) -> None:
        self._generation.update(output=output)


@lru_cache(maxsize=8)
def _langfuse_client(public_key: str, secret_key: str, base_url: str) -> Langfuse:
    """One client per project: each owns a background export thread.

    Imported here because only the parts that call Claude install the SDK. The client
    gets a tracer provider of its own; by default the SDK would install itself as the
    process-wide OpenTelemetry provider, which belongs to the service traces (EO-13).
    """
    try:
        from langfuse import Langfuse
        from opentelemetry.sdk.trace import TracerProvider
    except ImportError as exc:
        raise TracingConfigurationError(
            "langfuse tracing needs the SDK; depend on `sudarshan-common[langfuse]`, "
            f"or set {TRACING_ENV_VAR}=off to run without tracing."
        ) from exc
    return Langfuse(
        public_key=public_key,
        secret_key=secret_key,
        base_url=base_url,
        tracer_provider=TracerProvider(),
    )


def _langfuse_settings(environ: Mapping[str, str]) -> tuple[str, str, str]:
    names = ("LANGFUSE_PUBLIC_KEY", "LANGFUSE_SECRET_KEY", "LANGFUSE_BASE_URL")
    values = [environ.get(name, "").strip() for name in names]
    missing = [name for name, value in zip(names, values, strict=True) if not value]
    if missing:
        raise TracingConfigurationError(
            f"langfuse tracing needs {', '.join(missing)}. "
            f"Set {TRACING_ENV_VAR}=off to run without tracing."
        )
    public_key, secret_key, base_url = values
    return public_key, secret_key, base_url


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
    if backend is Backend.off:
        yield OffSpan()
        return
    if backend is Backend.langsmith:
        raise TracingBackendNotAvailableError(
            f"{backend} tracing is not implemented yet; P2-1b adds it (ADR-008). "
            f"Set {TRACING_ENV_VAR} to langfuse, or to off to run without tracing."
        )

    client = _langfuse_client(*_langfuse_settings(os.environ if env is None else env))
    failure: BaseException | None = None
    with client.start_as_current_observation(
        name=name,
        as_type="generation",
        model=model,
        metadata={"prompt_version": prompt_version, "item_id": item_id, "lane": lane},
    ) as generation:
        # Held and re-raised below, outside the SDK's own `with`: it would otherwise
        # record the message and traceback, which can quote a secret or a repo's code
        # (RULEBOOK §9). Only the exception's type is recorded.
        try:
            yield LangfuseSpan(generation)
        except BaseException as exc:
            failure = exc
            generation.update(level="ERROR", status_message=type(exc).__name__)
    if failure is not None:
        raise failure
