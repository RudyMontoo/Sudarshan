# Evals

`golden/<case-id>/` holds one known outcome per folder:
- `event.json` — canonical event
- `repo.json` — dependencies and call sites (twin snapshot)
- `expected.json` — `relevant`, `reachable`, `severity`, `fix`, `must_cite` (file:line list)

Rules: at least one not-affected case for every affected case; never edit `expected.json` to make a failing run pass.
Run: `make eval` → MLflow experiment `sudarshan-reasoner`.
