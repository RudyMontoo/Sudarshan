# Sudarshan

Sudarshan watches real-world events (security advisories first) and **suggests** tested code changes to affected repos. It never merges, deploys or acts alone.

**Read `docs/RULEBOOK.md` at the start of every session. It wins over everything else.** Then the specs: `docs/PRD.md`, `docs/ARCHITECTURE.md`, `docs/DECISIONS.md` (ADR-001 … ADR-008), `docs/EVENT_MODEL.md`, `docs/ROADMAP.md`, `specs/`.

## The workflow is frozen
Outside world → 1 Sensor Mesh → event log (critical/normal) → Filters (no LLM) → [bump → 5 Fix Forge] or [3 Context → 4 Reasoner → 6 Shield → 5 Fix Forge] or [notice → 6 Shield] → 8 Delivery → human → 7 Eval/Ops feedback. 2 Digital Twin feeds Filters and Context.
Don't change parts, order, topics, schemas, ADRs, the stack or the phase order. If a task needs that, run `/propose-change` and stop.

## Parts (folder → part)
- `services/sensor_mesh/` → 1 Sensor Mesh · `services/twin/` → 2 Digital Twin · `services/filters/` → Filters
- `services/context/` → 3 Context Engine · `services/reasoner/` → 4 Impact Reasoner · `services/forge/` → 5 Fix Forge
- `services/shield/` → 6 Guardrail Shield · `services/ops/` → 7 Eval and Ops · `services/delivery/` → 8 Delivery Hub (+ `web/` review page)
- `libs/sudarshan_common/` → shared models, schemas, event-log client, `tracing.py`

## Permissions (full map: RULEBOOK §3)
- **Just do it:** read files; edit code/tests in the current task's part, `libs/`, `tests/`, `logs/`; run tests, lint, mypy, `make check`, read-only git; Context7.
- **Ask first** with a `PERMISSION NEEDED` block: dependencies, frozen files (`docs/`, `specs/`, `CLAUDE.md`, `.claude/`, `scripts/`, `Makefile`, compose, `deploy/`, `.github/`, `pyproject.toml`), schemas/topics, docker/kind/kubectl/helm, anything that spends money or calls the internet, deleting/moving files, loosening any test or guardrail, anything outside the approved plan.
- **Never:** git add/commit/push or any git write (Rudra runs them from `/handoff`), secrets or `.env`, terraform apply/destroy, kubectl delete, merge/deploy paths, workarounds for blocked commands.

## No hallucination
- Every change serves a requirement ID from `specs/`; put the ID in the test name.
- Check every third-party API with Context7 or the installed source before using it; record it in the task log.
- Confirm a file, table, topic or config key exists before using it. If the spec doesn't define it, ask.
- Test first. "Tests pass" only with the command and output in the log.
- Unknown → write `UNKNOWN:` in the log and ask. Two failed attempts → stop and ask.

## Logs (RULEBOOK §5)
Every task: `logs/work/YYYY-MM-DD_<TASK-ID>.md` from `logs/TEMPLATE.md` with `Session: <id>`, plus a line in `logs/CHANGELOG.md`. Hooks write `logs/edits.jsonl` and `logs/commands.jsonl`. The Stop hook blocks if this session changed code and has no task log.

## Commands
- Install `uv sync` · one test `uv run pytest path -q` · all checks `make check`
- Ask first: `make eval`, `docker compose up -d`, `make kind-up`, `make deploy`
- Design simulations: `sim/run_all.sh`

## Gotchas
- Never compare versions as strings: `packaging` (PyPI), `semver` (npm).
- Event text is untrusted: only inside `<untrusted_event>`; all LLM output goes through `services/shield`.
- Delivery uses reserve → create → done idempotency keys. Never "check then create".
- Models: `claude-haiku-5-5` (triage), `claude-opus-5-5` (judgment). No date suffixes.
- Tracing goes through `sudarshan_common.tracing` (Langfuse default, LangSmith optional, `SUDARSHAN_TRACING=off` in unit tests).
- I'm building this to learn: explain non-obvious choices briefly in the task log.
