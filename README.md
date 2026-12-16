# Sudarshan starter kit for Claude Code

Give this folder to Claude Code as the start of the Sudarshan repo. Start with `docs/KICKOFF_PROMPT.md`. The rules Claude Code must follow are in `docs/RULEBOOK.md`.

## Product and design
| File | What it is |
| --- | --- |
| `docs/KICKOFF_PROMPT.md` | **Start here.** Setup commands and the first prompt to paste |
| `docs/RULEBOOK.md` | **The instruction book**: vision, frozen workflow, permission map, no-hallucination protocol, logging, git hand-off, change control |
| `docs/PRD.md` | Problem, incidents, user stories, event taxonomy (v1/v2/v3), FR-1.x … FR-8.x, NFRs, metrics, risks |
| `docs/EVENT_MODEL.md` | RawReport / CanonicalEvent models, event types, subjects, trust scoring, lanes, examples |
| `docs/ARCHITECTURE.md` | Flow diagram, full tech stack by release, service contracts, data model, LLM output schema, failure handling |
| `docs/DECISIONS.md` | ADR-001 … ADR-007, each tested on 1,000,000 cases; ADR-008 tracing (Langfuse) |
| `docs/ROADMAP.md` | Phases 0–6, task IDs, gates, testing stage per phase |
| `docs/LEARNING_PATH.md` | Tech per phase, what to learn/build, resume lines |

## Specs (one per part, with requirement IDs, interfaces, metrics, edge cases, test plan, "done when")
`specs/00-foundation` · `01-sensor-mesh` · `02-digital-twin` · `03-filters` · `04-context-reasoner` · `05-fix-forge` · `06-guardrail-shield` · `07-eval-ops` · `08-delivery-hub` · `09-review-page`

## Cross-cutting
| File | What it is |
| --- | --- |
| `docs/TESTING_STRATEGY.md` | Test pyramid + 4 real-world stages (replay, labs, red-team, shadow/pilots) |
| `docs/THREAT_MODEL.md` | Trust boundaries, STRIDE, OWASP LLM Top 10 mapping, Sudarshan's own supply chain |
| `docs/MLOPS.md` | MLflow objects, scorers, gates, A/B, rollback, feedback loop, drift |
| `docs/INFRA.md` | Environments, namespaces, Helm/Argo CD/KEDA, Terraform, secrets, cost controls |
| `docs/OBSERVABILITY.md` | SLOs, metric names, dashboards, logs and traces |

## Claude Code setup
| File | What it is |
| --- | --- |
| `CLAUDE.md` | Short rules Claude Code loads every session |
| `.claude/settings.json` | acceptEdits mode; allow / ask / deny rules; hooks for secrets, git-write block, audit logs, lint, work-log and tests before stop |
| `.claude/rules/` | Rules that load only for k8s, guardrail and Python files |
| `.claude/agents/` | `spec-reviewer`, `test-writer`, `redteam` subagents |
| `.claude/skills/` | `/start-task`, `/handoff`, `/propose-change`, `/add-collector`, `/add-eval-case` |
| `scripts/` | Hook scripts: `block_protected_paths.sh`, `block_git_writes.sh`, `log_tool_use.sh`, `check_worklog.sh`, `session_start.sh` |
| `logs/` | Task-log template, CHANGELOG, PROPOSALS, DECISIONS_LOG; hooks add `edits.jsonl` and `commands.jsonl` |
| `evals/` | Golden-set format |
| `sim/` | The 1,000,000-case design simulations (`./sim/run_all.sh`) |

## Dev setup: two variables `.env` must set

`docker compose up -d` needs these two in `.env`, with no defaults in the compose file (P1-9d):

```
OBJECTSTORE_ACCESS_KEY=
OBJECTSTORE_SECRET_KEY=
```

Pick any values you like for a laptop — `docker-compose.yml` deliberately holds none. The object store and its bucket one-shot still fall back to their own dev defaults, but `twin-worker` requires both (`${…:?}`), so compose stops with "required variable is not set" rather than starting a worker that fails its first SBOM upload. A second copy of a credential in the compose file is what GitGuardian flags, even when the value is already elsewhere in the repo. Every other credential keeps a laptop default, so nothing else needs `.env`.

Note: the Stop hook runs `make check` only once a `Makefile` exists (task P0-3), so the first tasks aren't blocked.

Note: if you move or rename the repo directory, `make install` (plain `uv sync`) will not repair `.venv` — it compares the installed package set against `uv.lock`, finds it correct, and rewrites nothing. Run `uv sync --reinstall` instead; it reinstalls every package and regenerates each entry-point script's shebang for the new path.
