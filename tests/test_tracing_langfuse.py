"""EO-1b — the Langfuse backend behind the ADR-008 interface.

These run the real SDK against an in-memory exporter, so the attribute names asserted
here are the ones the SDK really sends, and no test touches the network. The round trip
through a real server is in `tests/test_integration_observability.py`.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import uuid
from collections.abc import Iterator

import pytest
from langfuse import Langfuse
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from sudarshan_common import tracing
from sudarshan_common.tracing import (
    TRACING_ENV_VAR,
    TracingConfigurationError,
    llm_span,
)

ENV = {
    TRACING_ENV_VAR: "langfuse",
    "LANGFUSE_BASE_URL": "http://localhost:3000",
    "LANGFUSE_PUBLIC_KEY": "pk-lf-unit",
    "LANGFUSE_SECRET_KEY": "sk-lf-unit",
}
CALL = {
    "model": "claude-opus-5-5",
    "prompt_version": "reasoner.judge@v1",
    "item_id": "item-1",
    "lane": "critical",
}


@pytest.fixture
def exporter(monkeypatch: pytest.MonkeyPatch) -> Iterator[InMemorySpanExporter]:
    memory = InMemorySpanExporter()
    client = Langfuse(
        # Unique: the SDK shares one exporter per public key, even after a shutdown.
        public_key=f"pk-lf-{uuid.uuid4().hex}",
        secret_key="sk-lf-unit",
        base_url="http://localhost:3000",
        span_exporter=memory,
        tracer_provider=TracerProvider(),
    )
    monkeypatch.setattr(tracing, "_langfuse_client", lambda *_: client)
    yield memory
    client.shutdown()


def only_span(exporter: InMemorySpanExporter) -> ReadableSpan:
    client = tracing._langfuse_client("", "", "")
    client.flush()
    (span,) = exporter.get_finished_spans()
    return span


def attribute(span: ReadableSpan, name: str) -> object:
    return (span.attributes or {})[f"langfuse.observation.{name}"]


def test_eo1b_a_span_carries_every_field_rulebook_9_lists(
    exporter: InMemorySpanExporter,
) -> None:
    with llm_span("judge", env=ENV, **CALL) as span:
        span.set_usage(6000, 800, 5000, 0.021)
        span.set_output({"verdict": "affected"})

    sent = only_span(exporter)
    assert sent.name == "judge"
    assert attribute(sent, "type") == "generation"
    assert attribute(sent, "model.name") == "claude-opus-5-5"
    assert json.loads(str(attribute(sent, "output"))) == {"verdict": "affected"}
    assert json.loads(str(attribute(sent, "usage_details"))) == {
        "input": 6000,
        "output": 800,
        "cache_read_input_tokens": 5000,
    }
    assert json.loads(str(attribute(sent, "cost_details"))) == {"total": 0.021}
    for key in ("item_id", "lane", "prompt_version"):
        assert CALL[key] in str(attribute(sent, f"metadata.{key}"))
    assert sent.start_time and sent.end_time  # latency


def test_eo1b_trace_id_is_the_id_langfuse_stores(
    exporter: InMemorySpanExporter,
) -> None:
    """Delivery links the PR to this id, so it must resolve in Langfuse."""
    with llm_span("judge", env=ENV, **CALL) as span:
        trace_id = span.trace_id
    context = only_span(exporter).context
    assert context is not None
    assert trace_id == format(context.trace_id, "032x")


def test_eo1b_an_exception_marks_the_span_and_propagates_unchanged(
    exporter: InMemorySpanExporter,
) -> None:
    failure = RuntimeError("overloaded: key sk-ant-something")
    with pytest.raises(RuntimeError) as caught, llm_span("judge", env=ENV, **CALL):
        raise failure
    assert caught.value is failure

    sent = only_span(exporter)
    assert attribute(sent, "level") == "ERROR"
    assert attribute(sent, "status_message") == "RuntimeError"
    # RULEBOOK §9: an exception's text may quote a secret or a repo's code.
    assert "sk-ant-something" not in sent.to_json()


@pytest.mark.parametrize(
    "missing", ["LANGFUSE_BASE_URL", "LANGFUSE_PUBLIC_KEY", "LANGFUSE_SECRET_KEY"]
)
@pytest.mark.parametrize("blank", [None, "", "  "])
def test_eo1b_a_missing_setting_refuses_and_names_it(
    missing: str, blank: str | None
) -> None:
    """Without a key the SDK only warns and records nothing; without an address it
    sends to Langfuse's cloud. Neither may happen quietly."""
    env = {key: value for key, value in ENV.items() if key != missing}
    if blank is not None:
        env[missing] = blank
    with (
        pytest.raises(TracingConfigurationError) as caught,
        llm_span("judge", env=env, **CALL),
    ):
        pass
    assert missing in str(caught.value)
    assert "sk-lf-unit" not in str(caught.value)


def test_eo1b_a_langfuse_outage_does_not_break_the_claude_call() -> None:
    """Nothing listens on the port; the traced code must still finish and return."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = ENV | {
        "LANGFUSE_BASE_URL": f"http://127.0.0.1:{port}",
        "LANGFUSE_PUBLIC_KEY": "pk-lf-outage",
    }
    with llm_span("judge", env=env, **CALL) as span:
        span.set_usage(1, 1, 0, 0.0)
        span.set_output("done")
        assert len(span.trace_id) == 32


def test_eo1b_off_never_imports_the_sdk() -> None:
    """Eight of nine images do not install it, so `off` must work without it."""
    code = (
        "import sys\n"
        "from sudarshan_common.tracing import llm_span\n"
        "with llm_span('a', model='m', prompt_version='v', item_id='i', lane='l',"
        " env={'SUDARSHAN_TRACING': 'off'}) as s: s.set_output(1)\n"
        "assert 'langfuse' not in sys.modules\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr


def test_eo1b_a_service_without_the_sdk_gets_a_clear_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "langfuse", None)
    tracing._langfuse_client.cache_clear()
    env = ENV | {"LANGFUSE_PUBLIC_KEY": "pk-lf-no-sdk"}
    with (
        pytest.raises(TracingConfigurationError, match=r"sudarshan-common\[langfuse\]"),
        llm_span("judge", env=env, **CALL),
    ):
        pass
