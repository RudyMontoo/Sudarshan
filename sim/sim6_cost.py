"""ADR-006 funnel and cost. Moved to `tests/design/_cost.py` by P0-8 (F0-10).

`docs/DECISIONS.md:35`, `docs/PRD.md:227` and roadmap P1-11 all say "rerun
`sim/sim6_cost.py`" once Phase 1 measures the real rates. That rerun is this path: the
ASSUMED constants to replace live in `tests/design/_cost.py`.
"""

from _shim import main

main("test_adr006")
