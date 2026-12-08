#!/usr/bin/env bash
# The seven design simulations now live in `tests/design/` as pytest tests (P0-8, F0-10).
#
# This script is kept because `CLAUDE.md`, `docs/DECISIONS.md:3`, `docs/PRD.md:227` and
# `docs/KICKOFF_PROMPT.md` all point at it. It forwards to the suite rather than holding a
# second copy of the logic, so there is exactly one implementation to keep true.
set -euo pipefail
cd "$(dirname "$0")/.."
echo "sim/run_all.sh → make test-design (the simulations are tests/design/ since P0-8)"
exec make test-design
