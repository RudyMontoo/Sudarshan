# ENCORE — Observability and SLOs

## SLOs
| SLO | Target | Alert |
| --- | --- | --- |
| Critical-lane time to suggestion (ingest → PR), p99 | < 15 min | Page if breached 10 min |
| Security time to suggestion (first signal → PR), p95 | < 60 min | Warn |
| Delivery duplicates | 0 | Page on any |
| Gate escapes (bad output reaching sandbox/GitHub) | 0 | Page on any |
| Daily LLM spend | < cap | Warn at 80%, pause normal lane at 100% |

## Metrics (Prometheus names)
| Metric | Type | Labels |
| --- | --- | --- |
| `encore_reports_ingested_total` | counter | source |
| `encore_dedup_refused_unions_total` | counter | kind |
| `encore_canonical_events_total` | counter | event_type, lane |
| `encore_funnel_items_total` | counter | step (matched, in_range, reachable, serious, llm) |
| `encore_queue_lag` | gauge | topic |
| `encore_reasoner_calls_total` | counter | model, tier, outcome |
| `encore_reasoner_cost_usd_total` | counter | model, lane |
| `encore_reasoner_latency_seconds` | histogram | model |
| `encore_gate_decisions_total` | counter | result, rule |
| `encore_sandbox_runs_total` | counter | result (pass, fail, timeout) |
| `encore_deliveries_total` | counter | kind (pr, issue), result |
| `encore_time_to_suggestion_seconds` | histogram | lane, clock (ingest, first_signal) |
| `encore_suggestions_feedback_total` | counter | outcome (merged, rejected, ignored), reason |

## Dashboards (Grafana)
1. **Pipeline:** ingest rate per source, dedup ratio, queue lag per lane, funnel.
2. **Quality:** precision/recall from latest eval, acceptance and false-alarm rate, gate rejections by rule.
3. **Cost:** spend per day, cost per event, cost per lane and model.
4. **Latency:** time to suggestion p50/p95/p99 per lane and clock.
5. **Sandbox:** runs, pass rate, duration.

## Logs and traces
- Structured JSON logs (event_id, repo_id, trace_id) → Loki (v2).
- OpenTelemetry traces across services → Tempo (v2); LLM call traces → MLflow.
- Never log untrusted event text or code in plain text outside object storage; log hashes and ids.
