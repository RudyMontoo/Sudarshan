# Sudarshan — MLOps / LLMOps

Prompts and models are versioned like code, scored like models, and rolled back like deployments.

## What MLflow holds

| Object | MLflow feature | Naming |
| --- | --- | --- |
| Every Reasoner call | Tracing (Langfuse, ADR-008) | trace tags: `event_id`, `repo_id`, `lane`, `prompt_version`, `model` |
| Prompt templates | Prompt registry (or versioned files in `services/reasoner/prompts/` logged as artifacts) | `reasoner.triage@vN`, `reasoner.judge@vN` |
| Model choice and settings | Run params | `model=claude-opus-5-5`, `effort`, `max_tokens` |
| Eval runs | `mlflow.genai.evaluate` with scorers | experiment `sudarshan-reasoner`, run per PR / nightly |
| Release candidates | Registered "app version" = (prompt versions, model ids, context-engine commit) | `sudarshan-app@<git sha>` |

## Scorers
- Code scorers: exact match on `relevant`, `reachable`, `severity`; evidence must cite every `must_cite` line; valid schema.
- LLM-as-judge: fix match vs the human-shipped fix (rubric: same files, same intent, no extra risk).
- Calibration: reliability curve of `confidence` vs correctness (v2).
- Cost and latency per case.

## Gates
| Gate | When | Rule |
| --- | --- | --- |
| PR gate | PR touches prompts, models, context or reasoner | precision, recall, fix-match not below last release (tolerance 1 pt); cost/case not above +20% |
| Nightly | Every night | Full golden set + red-team; regression opens a GitHub issue |
| Release | Before tagging | Stage-1 replay metrics meet PRD §7 goals |

## A/B and rollback
- Two prompt versions can run side by side on the normal lane (e.g. 90/10 split by `event_id` hash); compare acceptance and precision in MLflow.
- Rollback = set the active app version back to the last good `sudarshan-app@sha` (config map), no rebuild.

## Feedback loop
1. Delivery Hub records merge / close / reject + reason.
2. Outcome is logged to the trace of the call that produced the suggestion.
3. Verified outcomes are added to decision memory (Context Engine) and, after human review, to the golden set.

## Drift (v2)
Weekly job compares: event-type mix, ecosystem mix, acceptance rate, precision on a fresh sample, average confidence. Alert if any moves more than a set threshold for two weeks in a row.
