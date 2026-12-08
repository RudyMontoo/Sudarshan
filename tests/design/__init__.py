"""Design-scale tests (F0-10): the seven one-million-case runs behind ADR-001 … ADR-007.

Ported from `sim/` (`docs/TESTING_STRATEGY.md:11`). Every module here is marked `slow`
by `conftest.py` and is therefore deselected from `make check`; run them with
`make test-design` or on the nightly schedule.
"""
