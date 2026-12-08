"""ADR-006 — the LLM is the last resort: what 1,000,000 raw reports cost.

Port of `sim/sim6_cost.py`.

Measured inputs come from ADR-001 … ADR-003: unique vulns after dedup, mean repos
per event, and the share of installed versions inside the affected range. They are
recorded here as constants, and `test_design.py` asserts that each one still equals
what its own 1M run produces — that is the join `sim/` made through a `fanout.npy`
file written by test 2 and read by test 6.

ASSUMED inputs are marked as such and are what P1-11 replaces with real rates.

- Option A: Opus on every event-repo pair.
- Option B: filters first, then Opus on what is left.
- Option C: filters, Haiku triage, Opus only where a version bump is not enough.
- Option D: C with the Batch API (50% off) for non-urgent work.
"""

from __future__ import annotations

from dataclasses import dataclass

from tests.design._common import N

# Measured by the other design tests. The chain is asserted, not trusted.
MEASURED_UNIQUE_VULNS = 156_902  # ADR-001, option D's true-vuln count
MEASURED_MEAN_FANOUT = 1267.683925  # ADR-002, mean repos per event
MEASURED_IN_RANGE_SHARE = 333_035 / 1_000_000  # ADR-003, truly-affected share

# ASSUMED, and the reason ADR-006 says "measure in Phase 1" (P1-11).
ASSUMED_REACHABLE = 0.15  # share of in-range deps whose vulnerable code is called
ASSUMED_HIGH_CRIT = 0.45  # share rated High or Critical
ASSUMED_NEEDS_REASONING = 0.10  # share where a plain version bump is not enough
ASSUMED_INPUT_TOKENS = 6_000  # context per call
ASSUMED_OUTPUT_TOKENS = 800  # answer per call

# Anthropic list prices as recorded by ADR-006 (Dec 2026), USD per 1M tokens:
# (input, output). Model ids per RULEBOOK §4.4; sonnet is priced for comparison
# only — the decision uses Haiku for triage and Opus for judgment.
PRICES: dict[str, tuple[float, float]] = {
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-sonnet-5-5": (2.0, 10.0),
    "claude-opus-5-5": (4.0, 20.0),
}


def call_cost(model: str) -> float:
    """USD for one call of the assumed shape."""
    input_price, output_price = PRICES[model]
    return (
        ASSUMED_INPUT_TOKENS * input_price + ASSUMED_OUTPUT_TOKENS * output_price
    ) / 1e6


@dataclass(frozen=True)
class CostResult:
    raw_reports: int
    unique_vulns: int
    mean_fanout: float
    event_repo_pairs: float
    in_range_pairs: float
    reachable_pairs: float
    high_crit_pairs: float
    opus_calls_option_c: float
    options: dict[str, float]


def measure_cost(
    *,
    unique_vulns: int = MEASURED_UNIQUE_VULNS,
    mean_fanout: float = MEASURED_MEAN_FANOUT,
    in_range_share: float = MEASURED_IN_RANGE_SHARE,
) -> CostResult:
    pairs = unique_vulns * mean_fanout
    in_range_pairs = pairs * in_range_share
    reachable = in_range_pairs * ASSUMED_REACHABLE
    serious = reachable * ASSUMED_HIGH_CRIT
    needs_opus = serious * ASSUMED_NEEDS_REASONING

    haiku, opus = call_cost("claude-haiku-5-5"), call_cost("claude-opus-5-5")
    triage_then_judge = serious * haiku + needs_opus * opus
    return CostResult(
        raw_reports=N,
        unique_vulns=unique_vulns,
        mean_fanout=mean_fanout,
        event_repo_pairs=pairs,
        in_range_pairs=in_range_pairs,
        reachable_pairs=reachable,
        high_crit_pairs=serious,
        opus_calls_option_c=needs_opus,
        options={
            "A_opus_every_pair": pairs * opus,
            "B_filters_then_opus": serious * opus,
            "C_filters_haiku_then_opus": triage_then_judge,
            "D_c_with_batch_api": 0.5 * triage_then_judge,
        },
    )
