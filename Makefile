# Sudarshan — build entrypoint (F0-4, specs/00-foundation.md).
#
# `make check` is the quality gate: formatting, lint, types, tests. CI (P0-6) and the Stop
# hook in `.claude/settings.json` both call it unattended, so it stays offline and free of
# side effects: no container, no cluster, no network, no money.
#
# Targets whose real work needs something a later phase builds refuse and name the roadmap
# task that implements them, instead of exiting 0 having done nothing.
#
# Every target is .PHONY. `deploy` in particular has to be: a `deploy/` directory exists,
# so without it make would report "'deploy' is up to date" and run nothing.

UV ?= uv
RUN := $(UV) run

.DEFAULT_GOAL := help

.PHONY: help install format lint typecheck test test-design test-integration check \
	db-schema compose-up eval kind-up deploy

help:  ## List the targets
	@echo "Sudarshan — make targets:"
	@grep -hE '^[a-z][a-z0-9-]*:.*## ' $(MAKEFILE_LIST) \
		| sort \
		| awk 'BEGIN {FS = ":.*## "} {printf "  %-12s %s\n", $$1, $$2}'

install:  ## Sync the uv workspace into .venv
	$(UV) sync

format:  ## Rewrite code with the ruff formatter
	$(RUN) ruff format .

lint:  ## Formatting and lint rules, without rewriting
	$(RUN) ruff format --check .
	$(RUN) ruff check .

typecheck:  ## mypy --strict over the workspace
	$(RUN) mypy --strict .

test:  ## Run the test suite
	$(RUN) pytest -q

# The F0-10 design-scale suite: seven 1,000,000-case runs that re-measure the evidence
# under ADR-001 … ADR-007. `-m slow` *selects* what pytest's default addopts deselect.
# Measured at 3 min 37 s and 750 MB of peak RSS, which is why `make check` does not call
# it (docs/TESTING_STRATEGY.md:11 schedules it nightly and on changes to those modules).
# Two thirds of that is ADR-007 alone: 1M fuzzed answers through three gates.
test-design:  ## Run the 1M-case design tests behind the ADRs (slow, ~4 min)
	$(RUN) pytest tests/design -m slow -v

# Needs Postgres and the object store, so it is not part of `make check` (which stays
# offline and side-effect free). Deselected by the `integration` marker; the tests skip
# themselves with a reason when the stack is not reachable.
test-integration:  ## Run the tests that need compose (Postgres + object store)
	$(RUN) pytest -m integration -v

check: lint typecheck test  ## The quality gate: lint, typecheck, test

# Forward-only, numbered SQL in sudarshan_common/sql/, recorded in schema_version
# (P1-1). Safe to repeat: already-applied files are skipped, and an applied file that
# has been *edited* is an error rather than a silent no-op — the change belongs in a new
# numbered file, since CREATE TABLE IF NOT EXISTS cannot alter a table that exists.
db-schema:  ## Apply pending database migrations to SUDARSHAN_POSTGRES_DSN
	$(RUN) python -m sudarshan_common.db

compose-up:  ## Start the local stack in the background (F0-3)
	docker compose up -d --build

# Costs money and calls the internet, so it refuses to start without a limit:
#   make eval DRY_RUN=1                        builds the questions, asks nothing
#   make eval LIMIT_USD=5                      the full golden set
#   make eval LIMIT_USD=1 EVAL_ARGS="--case <id>"
# Needs MLflow and Langfuse running, and Claude credentials.
eval:  ## Golden-set eval run (EO-4): PAID, needs LIMIT_USD=<dollars> or DRY_RUN=1
	$(RUN) python -m sudarshan_ops.evals $(if $(LIMIT_USD),--limit-usd $(LIMIT_USD)) $(if $(DRY_RUN),--dry-run) $(EVAL_ARGS)

kind-up:  ## (P3-1) Create the local kind cluster — not implemented yet
	@echo "make kind-up: not implemented yet. P3-1 brings the kind cluster config." >&2
	@exit 1

deploy:  ## (P3-1) Install the Helm charts into the cluster — not implemented yet
	@echo "make deploy: not implemented yet. P3-1 brings the Helm charts." >&2
	@exit 1
