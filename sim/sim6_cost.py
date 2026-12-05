"""Test 6: what 1,000,000 raw reports cost in LLM calls, by design option.

Measured inputs (from tests 1-3): unique vulns after dedup, mean repos per event,
share of installed versions inside the affected range.
ASSUMED inputs (marked): reachability, severity mix, share needing more than a
plain version bump, tokens per call. Prices: Anthropic list prices, Dec 2026.
"""
import numpy as np
from sim_common import report

raw = 1_000_000
unique = 156_902                       # measured, test 1 (true vulns behind 1M reports)
fanout = np.load("fanout.npy")
mean_fanout = fanout.mean()            # measured, test 2
in_range = 333_035 / 1_000_000         # measured on synthetic versions, test 3
REACHABLE = 0.15                       # ASSUMED: share of in-range deps whose vulnerable code is called
HIGH_CRIT = 0.45                       # ASSUMED: share rated High or Critical
NEEDS_REASONING = 0.10                 # ASSUMED: share where a plain version bump is not enough
IN_TOK, OUT_TOK = 6_000, 800           # ASSUMED: context per call, answer per call

price = {"haiku-5.5": (0.10, 0.50), "sonnet-5.5": (2.0, 10.0), "opus-5.5": (4.0, 20.0)}
def call_cost(m): i, o = price[m]; return (IN_TOK * i + OUT_TOK * o) / 1e6

pairs = unique * mean_fanout
in_range_pairs = pairs * in_range
reachable = in_range_pairs * REACHABLE
serious = reachable * HIGH_CRIT
llm = serious * NEEDS_REASONING

options = {
    "A: Opus on every event-repo pair": pairs * call_cost("opus-5.5"),
    "B: filters first, then Opus on what's left": serious * call_cost("opus-5.5"),
    "C: filters, Haiku triage, Opus only where a bump isn't enough":
        serious * call_cost("haiku-5.5") + llm * call_cost("opus-5.5"),
    "D: C with Batch API (50% off) for non-urgent work":
        0.5 * (serious * call_cost("haiku-5.5") + llm * call_cost("opus-5.5")),
}
report("Test 6: funnel and cost per 1M raw reports",
       raw_reports=f"{raw:,}", unique_vulns=f"{unique:,}", mean_repos_per_event=round(mean_fanout, 1),
       event_repo_pairs=f"{pairs:,.0f}", in_range_pairs=f"{in_range_pairs:,.0f}",
       reachable_pairs_ASSUMED=f"{reachable:,.0f}", high_crit_pairs_ASSUMED=f"{serious:,.0f}",
       opus_calls_option_C=f"{llm:,.0f}",
       cost_per_call={k: round(call_cost(k), 4) for k in price},
       **{k: f"${v:,.0f}" for k, v in options.items()})
