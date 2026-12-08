"""Moved to `tests/design/_common.py` by P0-8 (F0-10).

`N`, `SEED`, `rng`, `Timer` and `report` live there now, with the same values: the fixed
seeds are what make the `docs/DECISIONS.md` numbers reproducible, so they were ported
unchanged. Nothing imports this module any more; it is kept only so the move is
discoverable from the path the ADRs were written against.
"""
