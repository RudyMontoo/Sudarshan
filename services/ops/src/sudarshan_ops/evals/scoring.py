"""EO-4, EO-5 — comparing answers with the golden set. No model is involved."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field
from sudarshan_common.models import Severity

from sudarshan_ops.evals.cases import Expected

_FILE_LINE = re.compile(r"[^\s:`'\"()]+:[1-9][0-9]*")


class Answer(BaseModel):
    """What the baseline asks for: the Reasoner's output without `action` and `patch`."""

    model_config = ConfigDict(extra="forbid")

    relevant: bool
    reachable: bool
    severity: Severity | None
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: list[str]

    @property
    def affected(self) -> bool:
        return self.relevant and self.reachable


@dataclass(frozen=True)
class CaseScore:
    """`None` means the question does not apply to this case, not that it was wrong."""

    affected_expected: bool
    affected_answered: bool | None  # None: no usable answer
    relevant: bool
    reachable: bool | None
    severity: bool | None
    evidence_jaccard: float
    evidence_complete: bool

    @property
    def correct(self) -> bool:
        return self.affected_answered == self.affected_expected


def cited_lines(evidence: Iterable[str]) -> set[str]:
    return {found for text in evidence for found in _FILE_LINE.findall(text)}


def score(expected: Expected, answer: Answer | None) -> CaseScore:
    applies = expected.relevant
    if answer is None:
        return CaseScore(
            affected_expected=expected.affected,
            affected_answered=None,
            relevant=False,
            reachable=False if applies else None,
            severity=False if expected.affected else None,
            evidence_jaccard=0.0,
            evidence_complete=False,
        )
    wanted, cited = set(expected.must_cite), cited_lines(answer.evidence)
    return CaseScore(
        affected_expected=expected.affected,
        affected_answered=answer.affected,
        relevant=answer.relevant == expected.relevant,
        reachable=answer.reachable == (expected.reachable == "proven")
        if applies
        else None,
        severity=answer.severity == expected.severity if expected.affected else None,
        evidence_jaccard=len(wanted & cited) / len(wanted | cited),
        evidence_complete=wanted <= cited,
    )


@dataclass(frozen=True)
class Summary:
    cases: int
    unanswered: int
    precision: float | None
    recall: float | None
    accuracy: float
    relevant_accuracy: float
    reachable_accuracy: float | None
    severity_accuracy: float | None
    evidence_jaccard: float
    evidence_complete: float


def _share(values: Sequence[bool | float | None]) -> float | None:
    counted = [float(value) for value in values if value is not None]
    return sum(counted) / len(counted) if counted else None


def summarise(scores: Sequence[CaseScore]) -> Summary:
    """EO-5. An unanswered case is a mistake on both sides: a missed problem when the
    repo is affected, a false alarm when it is not, because a human must look at it."""
    if not scores:
        raise ValueError("there is nothing to summarise")
    hits = sum(s.affected_expected and s.affected_answered is True for s in scores)
    alarms = sum(
        not s.affected_expected and s.affected_answered is not False for s in scores
    )
    affected = sum(s.affected_expected for s in scores)
    return Summary(
        cases=len(scores),
        unanswered=sum(s.affected_answered is None for s in scores),
        precision=hits / (hits + alarms) if hits + alarms else None,
        recall=hits / affected if affected else None,
        accuracy=_share([s.correct for s in scores]) or 0.0,
        relevant_accuracy=_share([s.relevant for s in scores]) or 0.0,
        reachable_accuracy=_share([s.reachable for s in scores]),
        severity_accuracy=_share([s.severity for s in scores]),
        evidence_jaccard=_share([s.evidence_jaccard for s in scores]) or 0.0,
        evidence_complete=_share([s.evidence_complete for s in scores]) or 0.0,
    )
