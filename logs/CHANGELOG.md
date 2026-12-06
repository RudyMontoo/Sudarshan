# Changelog (newest first)

Format: `YYYY-MM-DD · TASK-ID · summary · files · logs/work/<file>.md`

2026-12-06 · P0-3 · `Makefile` quality gate (F0-4): `check` = ruff format --check + ruff check + mypy --strict + pytest, plus `test`, `compose-up`, `help`, `install`, `format`, `lint`, `typecheck`; `eval`, `kind-up` and `deploy` exist but refuse and name their roadmap task (P2-2 / P3-1); all targets `.PHONY` because `deploy/` is a real directory; `[tool.pytest.ini_options]` settled with `-ra --strict-markers --strict-config`; spec-00 edge case "`make check` fails if any service lacks a test" driven off pytest's own collection; 151 tests (119 existing + 32 new), `make check` green; repaired the `.venv` shebangs left pointing at `dev/encore` by the P0-R rename (`uv sync --reinstall`) · `Makefile`, `pyproject.toml`, `tests/test_makefile.py` · logs/work/2026-12-06_P0-3.md

2026-12-06 · P0-R · renamed the product ENCORE → Sudarshan (PROP-002, ADR-010): prose, `sudarshan-*` distributions, `sudarshan_*` modules, `SUDARSHAN_*` env vars, Docker image/project/user names, Postgres and bucket names, Prometheus job; history left as written; 119 tests unchanged, stack verified with `docker compose up -d` · `CLAUDE.md`, `README.md`, `docs/**`, `specs/**`, `.claude/**`, `scripts/`, `libs/**`, `services/**`, `tests/**`, `deploy/`, `docker-compose.yml`, `pyproject.toml`, `uv.lock`, `sim/` · logs/work/2026-12-06_P0-R.md

2026-12-05 · P0-2 · `docker-compose.yml` local stack (F0-3): Redpanda, Postgres + pgvector, RustFS object store (PROP-001, MinIO's image is gone), MLflow, Prometheus, Grafana and the 9 services on 8001–8009; Langfuse + ClickHouse + Redis behind the `tracing` profile; 119 tests, ruff + mypy --strict clean; `docker compose up -d --build` verified, every service `/healthz` 200, Langfuse 200 · `docker-compose.yml`, `deploy/**`, `tests/test_compose.py`, `tests/_support.py`, `pyproject.toml`, `uv.lock`, `logs/PROPOSALS.md` · logs/work/2026-12-05_P0-2.md

2026-12-05 · P0-1 · uv workspace + `libs/encore_common` + 9 FastAPI service skeletons with `/healthz`, `/readyz` and non-root slim Dockerfiles (F0-1, F0-2); 59 tests, ruff + mypy --strict clean; images not built (no Docker daemon) · `pyproject.toml`, `uv.lock`, `.python-version`, `.gitignore`, `.dockerignore`, `libs/encore_common/**`, `services/*/**`, `tests/**` · logs/work/2026-12-05_P0-1.md

