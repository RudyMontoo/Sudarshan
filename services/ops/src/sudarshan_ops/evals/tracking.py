"""EO-4, EO-6 — the finished run goes to MLflow, scored by `mlflow.genai.evaluate`."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import asdict
from typing import Any

import mlflow
from mlflow.genai import evaluate, scorer

from sudarshan_ops.evals.cases import Case, Expected
from sudarshan_ops.evals.question import SYSTEM
from sudarshan_ops.evals.runner import Run
from sudarshan_ops.evals.scoring import Answer, CaseScore, score

EXPERIMENT = "sudarshan-reasoner"  # docs/MLOPS.md


def connect(tracking_uri: str) -> None:
    """Called before the first paid call: a score needs a place to go."""
    mlflow.set_tracking_uri(tracking_uri)
    mlflow.set_experiment(EXPERIMENT)


def _score(outputs: Mapping[str, Any], expectations: Mapping[str, Any]) -> CaseScore:
    answer = outputs["answer"]
    return score(
        Expected.model_validate({"severity": None, **expectations}),
        None if answer is None else Answer.model_validate(answer),
    )


def _scorers() -> list[Any]:
    """One per EO-4 score. `None` leaves the case out of that score's average."""

    @scorer
    def correct(outputs: Any, expectations: Any) -> bool:
        return _score(outputs, expectations).correct

    @scorer
    def relevant(outputs: Any, expectations: Any) -> bool:
        return _score(outputs, expectations).relevant

    @scorer
    def reachable(outputs: Any, expectations: Any) -> bool | None:
        return _score(outputs, expectations).reachable

    @scorer
    def severity(outputs: Any, expectations: Any) -> bool | None:
        return _score(outputs, expectations).severity

    @scorer
    def evidence_jaccard(outputs: Any, expectations: Any) -> float:
        return _score(outputs, expectations).evidence_jaccard

    @scorer
    def evidence_complete(outputs: Any, expectations: Any) -> bool:
        return _score(outputs, expectations).evidence_complete

    @scorer
    def valid_schema(outputs: Any) -> bool:
        return outputs["answer"] is not None

    @scorer
    def cost_usd(outputs: Any) -> float:
        return float(outputs["cost_usd"])

    @scorer
    def latency_seconds(outputs: Any) -> float:
        return float(outputs["seconds"])

    return [
        correct,
        relevant,
        reachable,
        severity,
        evidence_jaccard,
        evidence_complete,
        valid_schema,
        cost_usd,
        latency_seconds,
    ]


def record(outcome: Run, cases: Sequence[Case], params: Mapping[str, str]) -> str:
    """Write one finished run and return its MLflow id."""
    summary = outcome.summary
    if summary is None:
        raise ValueError("a run that was cut short has no score to record")
    expected = {case.case_id: case.expected for case in cases}
    rows = [
        {
            "inputs": {"case_id": r.case_id, "question_sha256": r.question_sha256},
            "outputs": {
                "answer": r.answer.model_dump(mode="json") if r.answer else None,
                "stop_reason": r.stop_reason,
                "cost_usd": r.cost_usd,
                "seconds": r.seconds,
            },
            # MLflow refuses an expectation without a value; `_score` puts it back.
            "expectations": expected[r.case_id].model_dump(
                mode="json", exclude_none=True
            ),
        }
        for r in outcome.results
    ]
    with mlflow.start_run() as active:
        mlflow.log_params(dict(params))
        mlflow.set_tags(
            {
                "prompt_sha256": hashlib.sha256(SYSTEM.encode()).hexdigest(),
                "stale_cases": ",".join(outcome.stale) or "none",
            }
        )
        mlflow.log_text(SYSTEM, "prompt.txt")
        evaluate(data=rows, scorers=_scorers())
        mlflow.log_metrics(
            {
                f"summary.{name}": float(value)
                for name, value in asdict(summary).items()
                if value is not None
            }
            | {"summary.cost_usd": sum(r.cost_usd for r in outcome.results)}
        )
        return str(active.info.run_id)
