"""ADR-007 output gate fuzz. Moved to `tests/design/_guard.py` by P0-8 (F0-10).

Named by `specs/06-guardrail-shield.md:48`, so the path still works.
"""

from _shim import main

main("test_adr007_output_gate_needs_schema_and_policy")
