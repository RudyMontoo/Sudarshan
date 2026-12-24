"""P2-3 — asks each question once and never goes past a money limit.

The limit is checked *before* a call, against the most that call could cost. Checking
afterwards would find out about the overspend only once it had happened.
"""

from __future__ import annotations

from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Protocol

from pydantic import ValidationError
from sudarshan_common.tracing import llm_span

from sudarshan_ops.evals.answers import AnswerFile, Reply
from sudarshan_ops.evals.cases import Case
from sudarshan_ops.evals.evidence import Fetch, SourceGone
from sudarshan_ops.evals.question import (
    PROMPT_VERSION,
    Question,
    Safety,
    build_question,
)
from sudarshan_ops.evals.scoring import Answer, CaseScore, Summary, score, summarise

MAX_OUTPUT_TOKENS = 16_000


@dataclass(frozen=True)
class Price:
    """US dollars per million tokens."""

    input: float
    output: float

    def cost(self, input_tokens: int, output_tokens: int) -> float:
        return (input_tokens * self.input + output_tokens * self.output) / 1_000_000


class Model(Protocol):
    def ask(self, question: Question, *, max_output_tokens: int) -> Reply: ...


@dataclass(frozen=True)
class CaseResult:
    case_id: str
    question_sha256: str
    answer: Answer | None
    stop_reason: str
    cost_usd: float  # what this answer cost when it was bought
    seconds: float
    reused: bool
    score: CaseScore


@dataclass
class Run:
    results: list[CaseResult] = field(default_factory=list)
    stale: list[str] = field(default_factory=list)
    not_asked: list[str] = field(default_factory=list)  # the money limit came first
    spent_usd: float = 0.0  # in this run; reused answers are free

    @property
    def summary(self) -> Summary | None:
        """None for a run cut short: a score over the first few cases is not a score."""
        if self.not_asked or not self.results:
            return None
        return summarise([result.score for result in self.results])


def most_it_can_cost(question: Question, price: Price, max_output: int) -> float:
    # A token is at least one byte, so the byte count is a ceiling. The margin is for
    # the answer schema and the message frame, which are billed as input as well.
    size = len(question.system.encode()) + len(question.user.encode()) + 2_000
    return price.cost(size, max_output)


def _read_answer(reply: Reply) -> Answer | None:
    """CR-16: a refusal, a cut-off or a broken answer is never repaired by code."""
    if reply.stop_reason != "end_turn":
        return None
    try:
        return Answer.model_validate_json(reply.text)
    except ValidationError:
        return None


def build_questions(
    cases: Sequence[Case], fetch: Fetch, safety: Safety
) -> tuple[list[tuple[Case, Question]], list[str]]:
    """The questions, and the ids of the cases whose source is gone."""

    def build(case: Case) -> Question | None:
        try:
            return build_question(case, fetch, safety)
        except SourceGone:
            return None

    with ThreadPoolExecutor(max_workers=6) as pool:
        built = list(zip(cases, pool.map(build, cases), strict=True))
    questions = [(case, question) for case, question in built if question is not None]
    return questions, [case.case_id for case, question in built if question is None]


def run(
    cases: Sequence[Case],
    model: Model,
    *,
    model_name: str,
    fetch: Fetch,
    safety: Safety,
    price: Price,
    limit_usd: float,
    saved: AnswerFile,
    max_output_tokens: int = MAX_OUTPUT_TOKENS,
) -> Run:
    # Every question is built before the first one is asked: a lost connection must not
    # stop a run that is already costing money.
    questions, stale = build_questions(cases, fetch, safety)
    outcome = Run(stale=stale)
    for case, question in questions:
        reply = saved.get(question)
        reused = reply is not None
        if reply is None:
            worst = most_it_can_cost(question, price, max_output_tokens)
            if outcome.not_asked or outcome.spent_usd + worst > limit_usd:
                outcome.not_asked.append(case.case_id)
                continue
            # CR-14. The span opens first: tracing that is not set up fails for free.
            with llm_span(
                "eval.baseline",
                model=model_name,
                prompt_version=PROMPT_VERSION,
                item_id=case.case_id,
                lane=case.event.lane,
            ) as span:
                reply = model.ask(question, max_output_tokens=max_output_tokens)
                saved.put(question, reply)
                cost = price.cost(reply.input_tokens, reply.output_tokens)
                span.set_usage(reply.input_tokens, reply.output_tokens, 0, cost)
                span.set_output({"text": reply.text, "stop_reason": reply.stop_reason})
            outcome.spent_usd += cost
        answer = _read_answer(reply)
        outcome.results.append(
            CaseResult(
                case_id=case.case_id,
                question_sha256=question.sha256,
                answer=answer,
                stop_reason=reply.stop_reason,
                cost_usd=price.cost(reply.input_tokens, reply.output_tokens),
                seconds=reply.seconds,
                reused=reused,
                score=score(case.expected, answer),
            )
        )
    return outcome
