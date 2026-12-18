"""P1-11 §14: rerun `sim/sim6_cost.py` (`tests/design/_cost.py`) with the two shares
P1-11 could measure plugged in, leaving `ASSUMED_REACHABLE` untouched and flagged.

Not a test (no `test_` prefix, same convention as `_measure_p1_11.py` and
`_sbom_scrub.py`) — a one-off comparison driver. Does not edit `tests/design/_cost.py`;
this is a *partial* rerun, not the full ADR-006 replacement the roadmap originally
asked for, because `ASSUMED_REACHABLE`'s own measurement on the 7-repo sample came back
0/342 for a reason that does not generalise (see `logs/work/2026-12-17_P1-11.md` §14:
every in-range pair's OSV record carried no affected-symbol data at all, so the number
characterises OSV's symbol-population rate on this sample, not real-world reachability).

What *can* be measured without conditioning on reachability (`high_crit`, `needs_opus`
are defined over "in-range pairs", not "reachable pairs", in `measure_cost`'s own
arithmetic — `ASSUMED_HIGH_CRIT` and `ASSUMED_NEEDS_REASONING` are each one multiply
away from `reachable`, not derived from a reachable *count*) is the severity and route
distribution over the 342 real in-range pairs from the same sample:
  MEASURED_HIGH_CRIT_P1_11 = 205 / 342  (severity in {high, critical})
  MEASURED_NEEDS_REASONING_P1_11 = 199 / 205  (high_crit AND route == 'judge')
Both measured 2026-12-18 against the local dev Postgres; see the diagnosis report in
this session's chat log for the exact queries.
"""

from __future__ import annotations

from dataclasses import dataclass

from tests.design._common import N
from tests.design._cost import (
    ASSUMED_HIGH_CRIT,
    ASSUMED_NEEDS_REASONING,
    ASSUMED_REACHABLE,
    MEASURED_IN_RANGE_SHARE,
    MEASURED_MEAN_FANOUT,
    MEASURED_UNIQUE_VULNS,
    CostResult,
    call_cost,
    measure_cost,
)

MEASURED_HIGH_CRIT_P1_11 = 205 / 342
MEASURED_NEEDS_REASONING_P1_11 = 199 / 205


@dataclass(frozen=True)
class PartialCostResult(CostResult):
    reachable_is_assumed: bool = True  # UNKNOWN — see module docstring


def measure_cost_partial() -> PartialCostResult:
    """Same arithmetic as `measure_cost`, with `high_crit`/`needs_reasoning` swapped
    for this session's measured shares. `ASSUMED_REACHABLE` is deliberately left as
    the pre-existing assumption, not plugged with this sample's (invalid) 0.0."""
    pairs = MEASURED_UNIQUE_VULNS * MEASURED_MEAN_FANOUT
    in_range_pairs = pairs * MEASURED_IN_RANGE_SHARE
    reachable = in_range_pairs * ASSUMED_REACHABLE  # ASSUMED, UNKNOWN — unchanged
    serious = reachable * MEASURED_HIGH_CRIT_P1_11
    needs_opus = serious * MEASURED_NEEDS_REASONING_P1_11

    haiku, opus = call_cost("claude-haiku-5-5"), call_cost("claude-opus-5-5")
    triage_then_judge = serious * haiku + needs_opus * opus
    return PartialCostResult(
        raw_reports=N,
        unique_vulns=MEASURED_UNIQUE_VULNS,
        mean_fanout=MEASURED_MEAN_FANOUT,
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


def _print_table(label: str, result: CostResult) -> None:
    print(f"--- {label} ---")
    print(f"  in_range_pairs      = {result.in_range_pairs:,.1f}")
    print(f"  reachable_pairs     = {result.reachable_pairs:,.1f}")
    print(f"  high_crit_pairs     = {result.high_crit_pairs:,.1f}")
    print(f"  opus_calls (opt. C) = {result.opus_calls_option_c:,.1f}")
    for name, cost in result.options.items():
        print(f"  {name:28s} = ${cost:,.2f}")


def main() -> None:
    print(
        f"ASSUMED_REACHABLE kept as-is: {ASSUMED_REACHABLE} "
        f"(UNKNOWN whether this is close to real — P1-11's own measurement of this "
        f"input was invalid on this sample, see module docstring)"
    )
    print(
        f"ASSUMED_HIGH_CRIT (before) = {ASSUMED_HIGH_CRIT}  ->  "
        f"MEASURED_HIGH_CRIT_P1_11 (after) = {MEASURED_HIGH_CRIT_P1_11:.4f} "
        f"(205/342, NOT conditional on reachable)"
    )
    print(
        f"ASSUMED_NEEDS_REASONING (before) = {ASSUMED_NEEDS_REASONING}  ->  "
        f"MEASURED_NEEDS_REASONING_P1_11 (after) = "
        f"{MEASURED_NEEDS_REASONING_P1_11:.4f} (199/205, NOT conditional on reachable)"
    )
    print()
    _print_table("BEFORE (all three downstream rates ASSUMED)", measure_cost())
    print()
    _print_table(
        "AFTER (high_crit + needs_reasoning MEASURED; reachable still ASSUMED/UNKNOWN)",
        measure_cost_partial(),
    )


if __name__ == "__main__":
    main()
