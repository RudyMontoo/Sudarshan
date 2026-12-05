---
paths:
  - "**/*.py"
---
# Python rules
- Python 3.13, type hints everywhere, `mypy --strict` clean.
- Pydantic models for every message on the event log; schemas live in `libs/sudarshan_common/schemas/`.
- Consumers are idempotent: processing the same message twice has the same effect as once.
- No bare `except:` and no `except Exception: pass`. Log with context and re-raise or route to a dead-letter topic.
- Tests: pytest, no network in unit tests; use testcontainers for Postgres/Redpanda in integration tests.
