# Spec 00 — Foundation (Phase 0)

## Goal
An empty but real monorepo: every service builds as a Docker image, the local stack starts, CI is green, and Claude Code guardrails are active.

## Requirements
- F0-1 `uv` workspace with `libs/sudarshan_common` and one package per service under `services/`.
- F0-2 Each service: FastAPI app with `/healthz` and `/readyz`, a Dockerfile (non-root, slim base), and one passing test.
- F0-3 `docker-compose.yml` with Redpanda, Postgres (+pgvector), MinIO, MLflow, Langfuse (self-hosted, ADR-008), Prometheus, Grafana.
- F0-4 `Makefile` targets: `check`, `test`, `eval`, `kind-up`, `deploy`, `compose-up`.
- F0-5 `libs/sudarshan_common/eventlog.py`: typed producer/consumer wrapper around the Kafka API with idempotent consumer helper (store processed message keys).
- F0-6 GitHub Actions: `make check` on every PR; Gitleaks secret scan; Trivy scan of each service image; security review action on every PR from trusted authors.
- F0-7 `.claude/` setup from this kit works (prove each with a command and its output in the task log):
  - `block_protected_paths.sh` refuses an edit to `.env` (exit 2)
  - `block_git_writes.sh` refuses `git commit`, `git add`, `git push`, and `git -C . push` (exit 2) and allows `git status` / `git diff`
  - `log_tool_use.sh` appends to `logs/edits.jsonl` and `logs/commands.jsonl`
  - `session_start.sh` prints the session id at session start
  - `check_worklog.sh` blocks Stop when code changed and no task log has `Session: <id>`
  - the Stop hook runs `make check`
- F0-8 Shared Pydantic v2 models from `docs/EVENT_MODEL.md` (`RawReport`, `CanonicalEvent`, `EventType`, the Subject union) in `libs/sudarshan_common/models.py`, with JSON schemas exported to `libs/sudarshan_common/schemas/` and a test that the exported schemas match the models.
- F0-9 `libs/sudarshan_common/tracing.py` with the ADR-008 interface (`llm_span`, `Span.set_usage`, `Span.set_output`, `Span.trace_id`) and an `off` backend only; Langfuse and LangSmith backends come in P2-1.
- F0-10 Port the seven 1,000,000-case design simulations in `sim/` into `tests/design/` as pytest benchmarks marked `slow` and excluded from `make check`, one test named after the ADR it defends (ADR-001 … ADR-007), asserting the counts in `docs/DECISIONS.md`; record ADR-003's caveat that option C uses the reference rules. Run nightly (`docs/TESTING_STRATEGY.md:11`).

## Edge cases
- `make check` fails if any service lacks a test.
- Hook test: an edit to `.env` is refused with exit code 2.
- Hook test: `git -C . push origin main` is refused with exit code 2.
- `SUDARSHAN_TRACING=off` makes `llm_span` a no-op with no network calls.

## Done when
`docker compose up -d && make check` passes locally and in CI, `curl localhost:<port>/healthz` returns 200 for every service, and every F0-7 hook check is recorded in a task log.
