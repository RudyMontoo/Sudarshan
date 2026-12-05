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

