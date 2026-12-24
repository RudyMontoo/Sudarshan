"""P2-3 — asks each question once and never goes past a money limit.

The limit is checked *before* a call, against the most that call could cost. Checking
afterwards would find out about the overspend only once it had happened.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Protocol

from pydantic import ValidationError

from sudarshan_ops.evals.cases import Case
from sudarshan_ops.evals.evidence import Fetch, SourceGone
from sudarshan_ops.evals.question import Question, Safety, build_question
from sudarshan_ops.evals.scoring import Answer, CaseScore, Summary, score, summarise


@dataclass(frozen=True)
class Price:
    """US dollars per million tokens."""

    input: float
    output: float

    def cost(self, input_tokens: int, output_tokens: int) -> float:
        return (input_tokens * self.input + output_tokens * self.output) / 1_000_000


@dataclass(frozen=True)
class Reply:
    text: str
    stop_reason: str
    input_tokens: int
    output_tokens: int  # thinking included: it is billed as output


class Model(Protocol):
    def ask(self, question: Question, *, max_output_tokens: int) -> Reply: ...


@dataclass(frozen=True)
class CaseResult:
    case_id: str
    question_sha256: str
    answer: Answer | None
    stop_reason: str
    cost_usd: float
    score: CaseScore


@dataclass
class Run:
    results: list[CaseResult] = field(default_factory=list)
    stale: list[str] = field(default_factory=list)
    not_asked: list[str] = field(default_factory=list)  # the money limit came first
    spent_usd: float = 0.0

    @property
    def summary(self) -> Summary | None:
        """None for a run cut short: a score over the first few cases is not a score."""
        if self.not_asked or not self.results:
            return None
        return summarise([result.score for result in self.results])


def _most_it_can_cost(question: Question, price: Price, max_output: int) -> float:
    # A token is at least one byte, so the byte count is a ceiling. The margin is for the
    # answer schema and the message frame, which are billed as input as well.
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


def run(
    cases: Sequence[Case],
    model: Model,
    *,
    fetch: Fetch,
    safety: Safety,
    price: Price,
    limit_usd: float,
    max_output_tokens: int = 16_000,
) -> Run:
    outcome = Run()
    # Every question is built before the first one is asked: a lost connection must not
    # throw away answers that are already paid for.
    questions: list[tuple[Case, Question]] = []
    for case in cases:
        try:
            questions.append((case, build_question(case, fetch, safety)))
        except SourceGone:
            outcome.stale.append(case.case_id)
    for position, (case, question) in enumerate(questions):
        worst = _most_it_can_cost(question, price, max_output_tokens)
        if outcome.spent_usd + worst > limit_usd:
            outcome.not_asked = [c.case_id for c, _ in questions[position:]]
            break
        reply = model.ask(question, max_output_tokens=max_output_tokens)
        cost = price.cost(reply.input_tokens, reply.output_tokens)
        outcome.spent_usd += cost
        answer = _read_answer(reply)
        outcome.results.append(
            CaseResult(
                case_id=case.case_id,
                question_sha256=question.sha256,
                answer=answer,
                stop_reason=reply.stop_reason,
                cost_usd=cost,
                score=score(case.expected, answer),
            )
        )
    return outcome
