# Small decisions inside the specs

Format: `YYYY-MM-DD · TASK-ID · decision · reason`

2026-12-05 · P0-1 · distribution `encore-<part>`, module `encore_<part>`, folder `<part>` · folder map is frozen; the `encore_` prefix matches `encore_common` and stops generic module names (`context`, `filters`, `ops`, `shield`) colliding in site-packages
2026-12-05 · P0-1 · `/healthz` + `/readyz` implemented once in `encore_common.service.create_app` · avoids the nine-way copy-paste RULEBOOK §4.9 rejects, and makes every service exercise the `{ workspace = true }` dependency edge
2026-12-05 · P0-1 · `src/` layout for all members, workspace root virtual (`[tool.uv] package = false`) · a green pytest then proves the package installed, not that a directory was importable
2026-12-05 · P0-1 · `/readyz` returns ready unconditionally in Phase 0 · no service has a dependency to check yet; each part tightens it when it gains one (Redpanda P0-4, Postgres P1-7)
2026-12-05 · P0-1 · containers listen on 8000, no host port map · the port map belongs to `docker-compose.yml` (P0-2)
2026-12-05 · P0-1 · Dockerfile build context is the repo root · a workspace member needs `uv.lock` and its sibling packages for `uv sync --locked`
2026-12-05 · P0-1 · ruff/mypy exclude `sim`, `docs`, `specs`, `evals`, `*.md` with `force-exclude = true` · they are frozen (RULEBOOK §2); the PostToolUse formatter hook had already reformatted 12 of them, and `force-exclude` is what stops a tool pointed at an explicit path
2026-12-05 · P0-1 · minimal `[tool.ruff]` / `[tool.mypy]` / `[tool.pytest.ini_options]` in the root `pyproject.toml` · P0-1 needs some config to run the checks at all; P0-3 (F0-4) owns the full version

2026-12-05 · P0-2 · host ports: services 8001–8009 in the CLAUDE.md part order, Redpanda external listeners 19092/18081/18082/19644, Grafana 3001 · the spec says `localhost:<port>` without fixing numbers, and Grafana moves off 3000 so Langfuse can keep its documented port
2026-12-05 · P0-2 · Langfuse + its required ClickHouse, Redis and worker sit behind the compose profile `tracing` · Langfuse v4 cannot start without them (verified in its own docs), while ADR-008 names only Langfuse; no ENCORE code talks to ClickHouse or Redis, so they are Langfuse-internal infrastructure, and the profile keeps the everyday laptop stack to the core 8 containers
2026-12-05 · P0-2 · service healthchecks use `python -c "import urllib.request; …"`, not curl · the `python:3.13-slim` base image from P0-1 ships no curl, so a curl probe would report every service unhealthy forever
2026-12-05 · P0-2 · every image pinned to a verified version tag, no `:latest` · reproducible stack and a stable base for the Trivy scan in P0-6; all 7 tags I first wrote from memory were wrong or stale, so each one was checked against its registry
2026-12-05 · P0-2 · MLflow runs on SQLite with a `mlflow-data` volume, not Postgres + object storage · `ghcr.io/mlflow/mlflow:v3.8.1` ships neither `psycopg2` nor `boto3` (verified); F0-3 only requires MLflow in compose, and EO-1's Postgres backend + S3 artifacts belong to P2-1, which can add the drivers in a thin image
2026-12-05 · P0-2 · object store is RustFS (`objectstore`), bucket bootstrap by a one-shot `amazon/aws-cli` container using `head-bucket || mb` · PROP-001 approved; `head-bucket || mb` is idempotent without swallowing a real failure the way `mb --ignore-existing` would

2026-12-06 · P0-3 · every Makefile target is `.PHONY`, and `deploy` must be · `deploy/` is a real directory, so Make treats the name as an up-to-date file target and `make deploy` would print "'deploy' is up to date" and exit 0; the failing-tests-first run caught it, because the dry-run test passed before the Makefile existed
2026-12-06 · P0-3 · `eval`, `kind-up`, `deploy` exist now but exit non-zero naming P2-2 / P3-1 · F0-4 lists all six target names, and a target that prints "not implemented" and exits 0 is the silent fallback RULEBOOK §4.9 rejects; Rudra chose this over omitting them
2026-12-06 · P0-3 · `make check` order is lint → typecheck → test · cheapest and most localised failure first, and the Stop hook reruns it on every session end
2026-12-06 · P0-3 · `make check` is kept free of docker/kind/kubectl/helm/terraform, with a test per command · the Stop hook runs it unattended, where an infrastructure call would both hang and bypass the §3b permission ask
2026-12-06 · P0-3 · F0-4 tests assert against `make --dry-run`, not the Makefile's text, and the "every service has a test" edge case runs off `pytest --collect-only` · tests what the command will do rather than how the file is spelled, and asserts about tests that are really collected instead of a grep hit
2026-12-06 · P0-3 · ruff rule set and mypy strictness left exactly as P0-1 set them · P0-3 owns the build entrypoint; widening the bar would churn `libs/` and `services/` under a requirement that does not ask for it
2026-12-06 · P0-3 · `addopts = ["-ra", "--strict-markers", "--strict-config"]` · `-ra` shows every failure reason without a rerun; the strict flags turn a typo'd marker or unknown config key into an error instead of a test that looks registered and never runs
