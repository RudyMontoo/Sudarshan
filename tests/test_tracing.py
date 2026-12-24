"""F0-9 — the ADR-008 tracing interface and its `off` backend.

The Langfuse backend (EO-1b) is tested in `tests/test_tracing_langfuse.py`.
"""

from __future__ import annotations

import inspect
import socket
from typing import TYPE_CHECKING

import pytest
from sudarshan_common.tracing import (
    TRACING_ENV_VAR,
    Backend,
    OffSpan,
    TracingBackendNotAvailableError,
    TracingConfigurationError,
    llm_span,
    selected_backend,
)

if TYPE_CHECKING:  # pragma: no cover - a type-level assertion, never executed
    from sudarshan_common.tracing import Span

    def _f0_9_off_span_satisfies_the_adr_008_interface(span: OffSpan) -> None:
        _span: Span = span


OFF = {TRACING_ENV_VAR: "off"}


def a_span_call() -> dict[str, str]:
    return {
        "model": "claude-opus-5-5",
        "prompt_version": "v1",
        "item_id": "item-1",
        "lane": "critical",
    }


# -------------------------------------------------------------------- backend selection


def test_f0_9_backend_enum_holds_the_three_backends_adr_008_names() -> None:
    assert {str(backend) for backend in Backend} == {"off", "langfuse", "langsmith"}


def test_f0_9_unset_means_langfuse_the_adr_008_default() -> None:
    assert selected_backend(env={}) is Backend.langfuse


def test_f0_9_env_var_selects_the_backend() -> None:
    assert selected_backend(env=OFF) is Backend.off


@pytest.mark.parametrize("raw", ["OFF", " off ", "Off"])
def test_f0_9_backend_name_is_read_case_and_space_insensitively(raw: str) -> None:
    assert selected_backend(env={TRACING_ENV_VAR: raw}) is Backend.off


def test_f0_9_an_unknown_backend_name_is_an_error_that_lists_the_real_ones() -> None:
    with pytest.raises(ValueError) as caught:
        selected_backend(env={TRACING_ENV_VAR: "jaeger"})
    message = str(caught.value)
    assert "jaeger" in message
    for backend in ("off", "langfuse", "langsmith"):
        assert backend in message


def test_f0_9_an_empty_env_var_falls_back_to_the_default_rather_than_erroring() -> None:
    assert selected_backend(env={TRACING_ENV_VAR: ""}) is Backend.langfuse


def test_f0_9_selected_backend_reads_the_real_environment_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(TRACING_ENV_VAR, "off")
    assert selected_backend() is Backend.off


# ------------------------------------------------------------------- the `off` backend


def test_f0_9_llm_span_yields_a_usable_span_when_tracing_is_off() -> None:
    with llm_span("judge", env=OFF, **a_span_call()) as span:
        span.set_usage(6000, 800, 0, 0.021)
        span.set_output({"verdict": "affected"})
        assert isinstance(span.trace_id, str)
        assert span.trace_id


def test_f0_9_off_makes_llm_span_a_no_op_with_no_network_calls() -> None:
    """The spec-00 edge case, proven by making any socket use an immediate failure."""

    def refuse(*args: object, **kwargs: object) -> object:
        raise AssertionError("tracing must not touch the network when it is off")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(socket, "socket", refuse)
        patch.setattr(socket, "create_connection", refuse)
        patch.setattr(socket, "getaddrinfo", refuse)
        with llm_span("judge", env=OFF, **a_span_call()) as span:
            span.set_usage(1, 2, 3, 0.4)
            span.set_output("anything")
            _ = span.trace_id


def test_f0_9_each_span_gets_its_own_trace_id() -> None:
    with llm_span("a", env=OFF, **a_span_call()) as first:
        first_id = first.trace_id
    with llm_span("b", env=OFF, **a_span_call()) as second:
        assert second.trace_id != first_id


def test_f0_9_trace_id_is_stable_within_one_span() -> None:
    with llm_span("judge", env=OFF, **a_span_call()) as span:
        assert span.trace_id == span.trace_id


def test_f0_9_an_exception_inside_the_span_propagates() -> None:
    """A traced call that fails must not be swallowed by the tracing wrapper."""
    with pytest.raises(RuntimeError), llm_span("judge", env=OFF, **a_span_call()):
        raise RuntimeError("the model call failed")


def test_f0_9_off_span_setters_record_nothing_and_do_not_raise() -> None:
    span = OffSpan("fixed-id")
    span.set_usage(1, 2, 3, 0.4)
    span.set_output({"any": "thing"})
    assert span.trace_id == "fixed-id"  # nothing observable changed


def test_f0_9_off_span_accepts_an_explicit_trace_id() -> None:
    assert OffSpan("abc123").trace_id == "abc123"


# ------------------------------------------------------- the backend not built yet


def test_f0_9_langsmith_refuses_and_names_the_task_that_adds_it() -> None:
    """ADR-008 requires every call to be traceable, so this must not degrade to `off`.

    Silently recording nothing would type-check and violate the decision.
    """
    with (
        pytest.raises(TracingBackendNotAvailableError) as caught,
        llm_span("judge", env={TRACING_ENV_VAR: "langsmith"}, **a_span_call()),
    ):
        pass
    message = str(caught.value)
    assert "P2-1b" in message
    assert TRACING_ENV_VAR in message


def test_f0_9_the_default_backend_is_not_silently_treated_as_off() -> None:
    """Unset means Langfuse, and Langfuse without settings is an error, not silence."""
    with (
        pytest.raises(TracingConfigurationError),
        llm_span("judge", env={}, **a_span_call()),
    ):
        pass


# ---------------------------------------------------------------- the frozen signature


def test_f0_9_llm_span_has_the_adr_008_signature() -> None:
    """ADR-008 fixes this interface; every service is written against it."""
    parameters = inspect.signature(llm_span).parameters
    assert list(parameters)[0] == "name"
    assert parameters["name"].kind is inspect.Parameter.POSITIONAL_OR_KEYWORD
    for required in ("model", "prompt_version", "item_id", "lane"):
        assert parameters[required].kind is inspect.Parameter.KEYWORD_ONLY
        assert parameters[required].default is inspect.Parameter.empty


def test_f0_9_span_exposes_exactly_the_adr_008_members() -> None:
    assert inspect.signature(OffSpan.set_usage).parameters.keys() == {
        "self",
        "input_tokens",
        "output_tokens",
        "cache_read_tokens",
        "cost_usd",
    }
    assert "output" in inspect.signature(OffSpan.set_output).parameters
    assert isinstance(OffSpan.trace_id, property)
