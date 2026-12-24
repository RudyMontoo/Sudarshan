"""EO-4 — the Claude client, the MLflow record and `make eval`. No network, no money."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import anthropic
import httpx2
import mlflow
import pytest
from sudarshan_common.models import Severity
from sudarshan_ops.evals.__main__ import main
from sudarshan_ops.evals.answers import Reply
from sudarshan_ops.evals.claude import MAX_RETRIES, ClaudeModel
from sudarshan_ops.evals.question import Question

from tests._golden import GOLDEN
from tests._support import REPO_ROOT
from tests.services.ops.test_evals import (
    AFFECTED,
    CASES,
    NOT_AFFECTED,
    SAFETY,
    FakeModel,
    fake_fetch,
    right_answer,
)

QUESTION = Question(system="the rules", user="the question")
Handler = Callable[[httpx2.Request], httpx2.Response]


# ------------------------------------------------------------------- the Claude client


def _stream(text: str, stop_reason: str = "end_turn") -> httpx2.Response:
    usage = {"input_tokens": 1200, "output_tokens": 1}
    message: dict[str, Any] = {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-5",
        "content": [],
        "stop_reason": None,
        "stop_sequence": None,
        "usage": usage,
    }
    events: list[dict[str, Any]] = [{"type": "message_start", "message": message}]
    if text:
        block = {"type": "text", "text": ""}
        delta = {"type": "text_delta", "text": text}
        events += [
            {"type": "content_block_start", "index": 0, "content_block": block},
            {"type": "content_block_delta", "index": 0, "delta": delta},
            {"type": "content_block_stop", "index": 0},
        ]
    events += [
        {
            "type": "message_delta",
            "delta": {"stop_reason": stop_reason, "stop_sequence": None},
            "usage": {"output_tokens": 345},
        },
        {"type": "message_stop"},
    ]
    body = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)
    return httpx2.Response(
        200, headers={"content-type": "text/event-stream"}, content=body.encode()
    )


def _ask(handler: Handler, waits: list[float] | None = None) -> Reply:
    client = anthropic.Anthropic(
        api_key="not-a-key",
        base_url="http://claude.test",
        max_retries=0,
        http_client=anthropic.DefaultHttpxClient(
            transport=httpx2.MockTransport(handler)
        ),
    )
    waits = [] if waits is None else waits
    model = ClaudeModel("claude-opus-5-5", "medium", client=client, sleep=waits.append)
    return model.ask(QUESTION, max_output_tokens=16_000)


def test_cr9_the_request_fixes_the_answer_shape_and_cr10_gives_no_tools() -> None:
    sent: list[dict[str, Any]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        sent.append(json.loads(request.content))
        return _stream('{"a": 1}')

    reply = _ask(handler)
    assert (reply.text, reply.stop_reason) == ('{"a": 1}', "end_turn")
    assert (reply.input_tokens, reply.output_tokens) == (1200, 345)
    body = sent[0]
    assert body["model"] == "claude-opus-5-5"
    assert body["max_tokens"] == 16_000
    assert body["system"] == "the rules"
    assert body["messages"] == [{"role": "user", "content": "the question"}]
    assert body["output_config"]["effort"] == "medium"
    shape = body["output_config"]["format"]["schema"]
    assert shape["additionalProperties"] is False
    assert set(shape["required"]) == {
        "relevant",
        "reachable",
        "severity",
        "confidence",
        "evidence",
    }
    assert not {"tools", "temperature", "fallbacks"} & set(body)


@pytest.mark.parametrize("reason", ["refusal", "schema_enforcement_failed"])
def test_cr16_a_refusal_comes_back_as_it_is(reason: str) -> None:
    reply = _ask(lambda request: _stream("", reason))
    assert (reply.text, reply.stop_reason) == ("", reason)


@pytest.mark.parametrize("status", [429, 500, 529])
def test_cr16_an_error_status_is_tried_again(status: int) -> None:
    waits: list[float] = []
    calls: list[int] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        calls.append(1)
        return httpx2.Response(status, json={}) if len(calls) < 3 else _stream("ok")

    assert _ask(handler, waits).text == "ok"
    assert waits == [5.0, 20.0]


def test_cr16_the_tries_are_limited() -> None:
    calls: list[int] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        calls.append(1)
        return httpx2.Response(429, json={})

    with pytest.raises(anthropic.RateLimitError):
        _ask(handler)
    assert len(calls) == 1 + MAX_RETRIES


def test_p2_3_a_timeout_is_not_tried_again_because_it_may_be_billed() -> None:
    calls: list[int] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        calls.append(1)
        raise httpx2.ReadTimeout("too slow")

    with pytest.raises(anthropic.APITimeoutError):
        _ask(handler)
    assert len(calls) == 1


# ------------------------------------------------------------------------- the command


@pytest.fixture
def store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """MLflow writing to a folder; the server is not needed to test what is recorded."""
    monkeypatch.setenv("SUDARSHAN_TRACING", "off")
    monkeypatch.setenv("MLFLOW_ALLOW_FILE_STORE", "true")
    monkeypatch.setenv("MLFLOW_DISABLE_TELEMETRY", "true")
    monkeypatch.setenv("MLFLOW_TRACKING_URI", (tmp_path / "mlruns").as_uri())
    return tmp_path


def _main(store: Path, model: FakeModel, *extra: str) -> int:
    argv = ["--answers", str(store / "answers.jsonl"), "--golden", str(GOLDEN)]
    for case in (AFFECTED, NOT_AFFECTED):
        argv += ["--case", case.case_id]
    return main([*argv, *extra], model=model, fetch=fake_fetch, safety=SAFETY)


def _runs() -> list[Any]:
    found: list[Any] = mlflow.search_runs(
        experiment_names=["sudarshan-reasoner"], output_format="list"
    )
    return found


def test_eo4_a_run_is_scored_by_mlflow_and_agrees_with_our_summary(
    store: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    answers = [right_answer(c.expected) for c in (AFFECTED, NOT_AFFECTED)]
    wrong = answers[1].model_copy(update={"reachable": True, "severity": Severity.high})
    model = FakeModel(answers[0].model_dump_json(), wrong.model_dump_json())
    # Cases run in the order of their ids, so the fake must answer in that order.
    if AFFECTED.case_id > NOT_AFFECTED.case_id:
        model.replies.reverse()

    assert _main(store, model, "--limit-usd", "5") == 0
    (found,) = _runs()
    metrics, params = found.data.metrics, found.data.params
    assert params["model"] == "claude-opus-5-5"
    assert params["effort"] == "medium"
    assert params["prompt_version"] == "baseline-1"
    assert metrics["summary.cases"] == 2
    assert (metrics["summary.precision"], metrics["summary.recall"]) == (0.5, 1.0)
    assert metrics["correct/mean"] == metrics["summary.accuracy"] == 0.5
    assert metrics["relevant/mean"] == 1.0
    # Severity applies to the affected case only.
    assert metrics["severity/mean"] == metrics["summary.severity_accuracy"] == 1.0
    assert metrics["valid_schema/mean"] == 1.0
    assert metrics["latency_seconds/mean"] == 2.0
    assert metrics["summary.cost_usd"] == pytest.approx(0.048)
    assert found.info.run_id in capsys.readouterr().out


def test_eo4_unanswered_cases_are_recorded_too(store: Path) -> None:
    model = FakeModel("", stop_reason="refusal")
    assert _main(store, model, "--limit-usd", "5") == 0
    metrics = _runs()[0].data.metrics
    assert metrics["summary.unanswered"] == 2
    assert metrics["valid_schema/mean"] == 0.0


def test_p2_3_a_run_that_the_limit_cut_short_is_not_recorded(
    store: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    model = FakeModel("{}")
    assert _main(store, model, "--limit-usd", "0.01") == 1
    assert model.asked == []
    assert _runs() == []
    assert "No score" in capsys.readouterr().out


def test_p2_3_a_dry_run_asks_nothing(
    store: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    model = FakeModel("{}")
    assert _main(store, model, "--dry-run") == 0
    assert model.asked == []
    assert "2 questions built" in capsys.readouterr().out


def test_p2_3_an_unknown_case_is_refused(store: Path) -> None:
    model = FakeModel("{}")
    assert _main(store, model, "--limit-usd", "5", "--case", "no-such-case") == 2
    assert model.asked == []


@pytest.mark.parametrize("limit", [[], ["--limit-usd", "0"], ["--limit-usd", "-1"]])
def test_p2_3_no_limit_no_run(store: Path, limit: list[str]) -> None:
    model = FakeModel("{}")
    with pytest.raises(SystemExit):
        _main(store, model, *limit)
    assert model.asked == []


def test_eo4_make_eval_refuses_to_start_without_a_money_limit() -> None:
    result = subprocess.run(
        ["make", "eval"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert "LIMIT_USD" in result.stderr


def test_eo2_the_full_set_is_the_default() -> None:
    assert len(CASES) == len(list(GOLDEN.glob("*/event.json")))
