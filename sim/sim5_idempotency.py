"""ADR-005 delivery idempotency. Moved to `tests/design/_idempotency.py` (P0-8, F0-10)."""

from _shim import main

main("test_adr005_reserve_then_create_never_duplicates_or_loses_a_pr")
