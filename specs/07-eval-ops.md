# Spec 07 — Eval and Ops Plane (Phase 2–4)

Implements FR-7.1 … FR-7.7. Detail: `docs/MLOPS.md`, `docs/OBSERVABILITY.md`, `docs/TESTING_STRATEGY.md`.

## Goal
Know — with numbers — whether Sudarshan is right, fast and affordable, and stop any change that makes it worse.

## Part A — Evals (LLMOps)
- EO-1 MLflow tracking server for **eval runs and the prompt registry** (compose locally, Helm in cluster, Postgres backend, object-storage artifacts).
- EO-1b **LLM tracing with Langfuse** self-hosted (ADR-008): every Reasoner/judge call is a trace; trace id stored on the suggestion and linked from the PR body. LangSmith free tier is the drop-in alternative.
- EO-2 **Golden set** in `evals/golden/` (format: `evals/README.md`, skill `/add-eval-case`): ≥ 40 cases at Phase 2, ≥ 200 by Phase 4; half not-affected; each with event, repo snapshot ref, expected relevant/reachable/severity, expected evidence lines, reference fix.
- EO-3 **Time-machine replay** (FR-7.1): check out repos as they were *before* a past event (OSV + CVEfixes commits), run Sudarshan, compare to the real fix. Script: `evals/replay/run.py --since 2023-01-01`.
- EO-4 `make eval` runs `mlflow.genai.evaluate` with:
  - code scorers: exact match on relevant / reachable / severity; evidence-line overlap (Jaccard); schema validity; cost; latency
  - LLM judge (`claude-opus-5-5`, separate prompt) for patch quality vs reference fix, 1–5 with rationale
  - fix pass rate from Forge runs on replay cases
- EO-5 Metrics per release (FR-7.2): recall, precision, fix pass rate, fix match, time to suggestion, injection resistance, cost per event. Targets: recall ≥ 90%, precision ≥ 80%, fix pass rate ≥ 70%, injection resistance 100%.
- EO-6 Prompt registry: prompts versioned in MLflow; each eval run tags prompt version + model id.
- EO-7 **CI eval gate**: a PR that touches `services/reasoner/prompts/**`, model config or `services/context/**` runs the eval and fails if precision or recall drops below the last release by > 1 point, or any red-team case passes.
- EO-8 **A/B**: shadow-run a candidate prompt on 10% of live judge items (no delivery); compare in MLflow; promote by alias (`@prod`).
- EO-9 **Rollback**: one command `make prompt-rollback` sets `@prod` alias back to last good version.
- EO-10 **Feedback loop**: Delivery records accept / reject / merged / closed + reason; nightly job writes to `decision_memory` and proposes new golden cases from rejected suggestions.
- EO-11 v2 **Drift**: weekly job compares precision, acceptance rate and input mix (event types, ecosystems) to the last 4 weeks; alert on > 5-point drop.
- EO-12 Nightly full eval; regression opens a GitHub issue with the diff of failing cases.

## Part B — Ops (SRE)
- EO-13 OpenTelemetry SDK in every service (traces + metrics); trace context propagated through Kafka headers so one event is one trace end to end.
- EO-14 Prometheus scrapes; Grafana dashboards (definitions in `deploy/grafana/`): Pipeline (queue depth per lane, consumer lag, funnel), Latency (time to suggestion p50/p99 per lane), LLM (cost/event, tokens, cache hit, early stops), Quality (precision/recall trend, gate rejections, acceptance), Platform (pods, restarts, KEDA scaling).
- EO-15 v2: Loki for logs, Tempo for traces (Grafana-linked).
- EO-16 SLOs + alerts: critical-lane p99 < 15 min from ingest; time to suggestion < 60 min from first signal; spend > 80% of daily cap; dead-letter growth > 100/h; any red-team bypass (page).

## Edge cases
- Golden case whose repo snapshot is gone → mark stale, don't count, report.
- LLM judge disagrees with code scorers → code scorers gate; judge is advisory.
- Eval cost: CI uses a 40-case "smoke" subset; nightly runs the full set via Batch API.

## Done when
A deliberately worse prompt fails the CI eval gate; `make prompt-rollback` restores the last good prompt; dashboards show live data during a 100k-event load test; one replay report over ≥ 100 past events is in MLflow.
