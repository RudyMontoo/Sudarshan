"""CR-9, CR-10, CR-16 — one question to Claude: a fixed answer shape, no tools."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Literal

import anthropic
from anthropic import transform_schema

from sudarshan_ops.evals.answers import Reply
from sudarshan_ops.evals.question import Question
from sudarshan_ops.evals.scoring import Answer

Effort = Literal["low", "medium", "high", "xhigh", "max"]
MAX_RETRIES = 3  # CR-16
_WAIT_SECONDS = 5.0


class ClaudeModel:
    """The SDK's own retries are off, because it also retries a timeout.

    A request that timed out may still be billed, and the money limit would not know. An
    error status (429, 5xx) is an answer without tokens, so only those are tried again.

    No `fallbacks` either: a refused question must not be answered by another model, or
    the score would belong to two models. A refusal counts as no answer.
    """

    def __init__(
        self,
        model: str,
        effort: Effort,
        *,
        client: anthropic.Anthropic | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._client = client or anthropic.Anthropic(max_retries=0)
        self._model, self._effort, self._sleep = model, effort, sleep

    def ask(self, question: Question, *, max_output_tokens: int) -> Reply:
        for attempt in range(MAX_RETRIES + 1):
            try:
                return self._ask_once(question, max_output_tokens)
            except (anthropic.RateLimitError, anthropic.InternalServerError):
                if attempt == MAX_RETRIES:
                    raise
                self._sleep(_WAIT_SECONDS * 4**attempt)
        raise AssertionError("the last attempt returns or raises")

    def _ask_once(self, question: Question, max_output_tokens: int) -> Reply:
        started = time.monotonic()
        # Streamed, so that a long answer does not run into a timeout.
        with self._client.messages.stream(
            model=self._model,
            max_tokens=max_output_tokens,
            system=question.system,
            messages=[{"role": "user", "content": question.user}],
            output_config={
                "effort": self._effort,
                "format": {"type": "json_schema", "schema": transform_schema(Answer)},
            },
        ) as stream:
            message = stream.get_final_message()
        texts = [block.text for block in message.content if block.type == "text"]
        return Reply(
            text=texts[-1] if texts else "",
            stop_reason=message.stop_reason or "none",
            input_tokens=message.usage.input_tokens,
            output_tokens=message.usage.output_tokens,
            seconds=time.monotonic() - started,
        )
