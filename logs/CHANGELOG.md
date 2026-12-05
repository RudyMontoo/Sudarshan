# Changelog (newest first)

Format: `YYYY-MM-DD · TASK-ID · summary · files · logs/work/<file>.md`

2026-12-05 · P0-2 · `docker-compose.yml` local stack (F0-3): Redpanda, Postgres + pgvector, RustFS object store (PROP-001, MinIO's image is gone), MLflow, Prometheus, Grafana and the 9 services on 8001–8009; Langfuse + ClickHouse + Redis behind the `tracing` profile; 119 tests, ruff + mypy --strict clean; `docker compose up -d --build` verified, every service `/healthz` 200, Langfuse 200 · `docker-compose.yml`, `deploy/**`, `tests/test_compose.py`, `tests/_support.py`, `pyproject.toml`, `uv.lock`, `logs/PROPOSALS.md` · logs/work/2026-12-05_P0-2.md

2026-12-05 · P0-1 · uv workspace + `libs/encore_common` + 9 FastAPI service skeletons with `/healthz`, `/readyz` and non-root slim Dockerfiles (F0-1, F0-2); 59 tests, ruff + mypy --strict clean; images not built (no Docker daemon) · `pyproject.toml`, `uv.lock`, `.python-version`, `.gitignore`, `.dockerignore`, `libs/encore_common/**`, `services/*/**`, `tests/**` · logs/work/2026-12-05_P0-1.md

