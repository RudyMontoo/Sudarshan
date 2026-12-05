---
name: add-eval-case
description: Turn a real past event into a golden eval case for the Impact Reasoner. Use when adding eval data.
---
1. Pick a real past advisory and a repo where the outcome is known (affected or not, and the right fix).
2. Create `evals/golden/<id>/` with: `event.json` (canonical event), `repo.json` (dependencies and call sites from the twin), `expected.json` (relevant, reachable, severity, fix, and the evidence lines a correct answer must cite).
3. Include at least one "not affected" case for every "affected" case you add, so precision is measured too.
4. Run `make eval` and confirm the new case appears in the MLflow run.
