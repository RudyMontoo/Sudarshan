"""EO-4 — `make eval LIMIT_USD=5`: ask, score, and store the result in MLflow."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from sudarshan_shield.isolation import UNTRUSTED_NOTICE, wrap_untrusted
from sudarshan_shield.secret_scan import Gitleaks

from sudarshan_ops.evals import tracking
from sudarshan_ops.evals.answers import AnswerFile
from sudarshan_ops.evals.cases import load_approved_cases
from sudarshan_ops.evals.claude import ClaudeModel
from sudarshan_ops.evals.evidence import Fetch, fetch
from sudarshan_ops.evals.question import PROMPT_VERSION, Safety
from sudarshan_ops.evals.runner import (
    MAX_OUTPUT_TOKENS,
    Model,
    Price,
    build_questions,
    most_it_can_cost,
    run,
)

# US dollars per million tokens, checked 2026-12-25. Haiku's holds up to 100,000 tokens
# in one question; the longest here is about 7,000.
PRICES = {
    "claude-opus-5-5": Price(input=4.0, output=20.0),
    "claude-haiku-5-5": Price(input=0.10, output=0.50),
}


def _arguments(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="make eval", description=__doc__)
    parser.add_argument("--limit-usd", type=float, help="stop before spending more")
    parser.add_argument(
        "--dry-run", action="store_true", help="build the questions, ask nothing"
    )
    parser.add_argument("--model", choices=sorted(PRICES), default="claude-opus-5-5")
    parser.add_argument(
        "--effort", choices=["low", "medium", "high", "xhigh", "max"], default="medium"
    )
    parser.add_argument("--case", action="append", help="only this case; repeatable")
    parser.add_argument("--golden", type=Path, default=Path("evals/golden"))
    parser.add_argument(
        "--answers", type=Path, default=Path("logs/tmp/evals/answers.jsonl")
    )
    args = parser.parse_args(argv)
    if not args.dry_run and not (args.limit_usd and args.limit_usd > 0):
        parser.error("this spends money: give LIMIT_USD=<dollars>, or DRY_RUN=1")
    return args


def main(
    argv: Sequence[str] | None = None,
    *,
    model: Model | None = None,
    fetch: Fetch = fetch,
    safety: Safety | None = None,
) -> int:
    args = _arguments(argv)
    cases = load_approved_cases(args.golden)
    if args.case:
        unknown = set(args.case) - {case.case_id for case in cases}
        if unknown:
            print(f"not an approved case: {', '.join(sorted(unknown))}")
            return 2
        cases = [case for case in cases if case.case_id in args.case]
    if safety is None:
        scanner = Gitleaks()
        safety = Safety(
            notice=UNTRUSTED_NOTICE,
            wrap=wrap_untrusted,
            redact=lambda text: scanner.redact(text).text,
        )
    price = PRICES[args.model]

    if args.dry_run:
        questions, stale = build_questions(cases, fetch, safety)
        worst = sum(most_it_can_cost(q, price, MAX_OUTPUT_TOKENS) for _, q in questions)
        print(f"{len(questions)} questions built, {len(stale)} stale, nothing asked.")
        print(f"The most that {args.model} could cost: ${worst:.2f}")
        return 0

    tracking.connect(os.environ.get("MLFLOW_TRACKING_URI") or "http://127.0.0.1:5000")
    outcome = run(
        cases,
        model or ClaudeModel(args.model, args.effort),
        model_name=args.model,
        fetch=fetch,
        safety=safety,
        price=price,
        limit_usd=args.limit_usd,
        saved=AnswerFile(
            args.answers, f"{args.model} {args.effort} {MAX_OUTPUT_TOKENS}"
        ),
    )
    reused = sum(result.reused for result in outcome.results)
    print(f"Spent now: ${outcome.spent_usd:.4f}. Answers reused: {reused}.")
    if outcome.stale:
        print(f"Stale, not counted: {', '.join(outcome.stale)}")
    if outcome.summary is None:
        print(f"No score: {len(outcome.not_asked)} cases were not asked (money limit).")
        return 1
    run_id = tracking.record(
        outcome,
        cases,
        {
            "model": args.model,
            "effort": args.effort,
            "max_tokens": str(MAX_OUTPUT_TOKENS),
            "prompt_version": PROMPT_VERSION,
        },
    )
    for name, value in asdict(outcome.summary).items():
        shown = f"{value:.3f}" if isinstance(value, float) else value
        print(f"{name:20} {shown}")
    print(f"MLflow run {run_id}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
