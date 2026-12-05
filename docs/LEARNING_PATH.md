# Sudarshan — Learning path and resume map

Learn each technology by building the Sudarshan part that needs it. Move to the next phase only when its gate passes (see `docs/ROADMAP.md`). Every resume line below is earned only after its gate passes, with every `[X]` replaced by a number you measured.

## How to learn with Claude Code (not just ship with it)
- Turn on the **Learning** or **Explanatory** output style (`/output-style`) so Claude explains choices and leaves small parts (`TODO(human)`) for you.
- Write the spec's acceptance tests and the first failing test **yourself**.
- Before merging, ask: *"Quiz me with 5 questions on this diff. Don't show answers until I reply."*
- If you can't explain a file in an interview, you haven't learned it yet. Keep a `notes/LEARNED.md` log: one paragraph per task.

## The build loop (every task)
1. **Spec**: the requirement IDs in `specs/`. If missing, interview-mode: *"Interview me until you could write this spec."*
2. **Plan**: fresh session, plan mode, approve the plan.
3. **Ground**: Context7 for every library API.
4. **Test first**: failing test, confirm it fails, commit.
5. **Small change**: one function / file / config.
6. **Hooks**: format+lint after edits, `make check` before stop.
7. **Spec review**: `spec-reviewer` subagent ("gaps that affect correctness, skip style").
8. **PR**: CI runs tests, evals, `/code-review`, security review. You merge; Claude never does.

Signs of sloppy AI code to reject on sight: imports you never added, functions not in the library's docs, tests that assert nothing or mock the thing under test, `try/except: pass`, copy-pasted blocks with tiny edits, line-by-line comments. Ask for evidence: the command and its output. After two failed corrections, `/clear` and write one better prompt.

## Phase × technology map

| Phase | Tech you learn | Sudarshan part | What to learn | What to build (proof) | Gate |
| --- | --- | --- | --- | --- | --- |
| 0 Foundations | Git, Python 3.13 + FastAPI, uv, Docker, Compose, GitHub Actions, Claude Code | Repo skeleton | Typed Python, pytest, Dockerfiles (non-root, slim), Compose; CLAUDE.md, rules, hooks, subagents, skills, CI | 9 service skeletons that build; hooks + CI green | CI green, every service healthy |
| 1 Sense and map | Redpanda (Kafka API), Postgres, Syft SBOM (CycloneDX), tree-sitter, `packaging`/`semver`, Hypothesis | Sensor Mesh, Digital Twin, filters | Consumers, partitions, offsets, idempotent consumers; union-find dedup; SBOM formats; inverted indexes; version-range semantics; property-based tests | OSV + GHSA + KEV collectors; twin of 3 repos; filters | A real advisory returns the right repos, files, lines |
| 2 Reason | Claude API (structured outputs, Batch API, prompt caching), pgvector hybrid retrieval, MLflow 3 GenAI | Context Engine, Impact Reasoner, Eval Plane | Retrieval + ranking, token budgets, prompt versioning; `mlflow.genai.evaluate`, code scorers, LLM judges; calibration | Reasoner answering the 4 questions with evidence; golden set ≥ 40 | Precision/recall beat recorded baseline |
| 3 Fix and protect | Kubernetes (kind), Jobs, NetworkPolicy, gVisor, jsonschema, Semgrep, Gitleaks, GitHub Apps, OWASP LLM Top 10 | Fix Forge, Guardrail Shield, Delivery Hub | Running untrusted code safely; prompt injection, improper output handling, excessive agency; least privilege; idempotent delivery | Sandboxed patch runs; red-team suite in CI; draft PRs with idempotency keys | Red-team suite passes; no code path can merge |
| 4 Operate | Helm, Argo CD, KEDA, Terraform, EKS/GKE, OpenTelemetry, Prometheus, Grafana, Loki, Tempo, headless `claude -p` | Eval and Ops Plane, whole system | GitOps deploys, queue-based autoscaling, IaC, SLOs and alerts, traces; prompt registry, eval gates, drift | One-command deploy; dashboards; nightly evals block regressions | Deploy from scratch; worse prompt blocked in CI |
| 5 Harden + v2 | Cosign, SLSA provenance, Kyverno, Trivy, Checkov, Chaos Mesh | Supply chain of Sudarshan itself; v2 events | Signing and verifying images, admission policy, IaC scanning, chaos testing | Signed images enforced by Kyverno; IaC + vendor events | Unsigned image refused; chaos run passes SLOs |
| 6 v3 events | Regulation/sanctions feeds, compliance drafting, data residency | Sensor Mesh v3, Delivery Hub compliance drafts | Modelling non-code events, human-review workflows | Regulation → compliance-draft issue | Pilot repos accept ≥ 1 v3 suggestion |

## Resume lines (fill `[X]` with measured numbers)

| Phase | Resume line | Skills it proves |
| --- | --- | --- |
| 0 | Set up an AI-assisted engineering workflow with Claude Code: spec-first development, enforced pre-merge hooks, subagent review and automated security review in GitHub Actions | Claude Code, CI/CD, GitHub Actions, secure SDLC |
| 1 | Built a streaming ingestion service (Redpanda) that de-duplicates security advisories from [X] sources at [X] events/s and maps them to affected files using SBOMs and an inverted dependency index | Python, Kafka/Redpanda, Postgres, SBOM / supply-chain security |
| 1 | Validated 7 design decisions with 1,000,000-case simulations and 1M-case property-based tests (version-range logic agrees 100% with `packaging`) | System design, testing |
| 2 | Designed a context-engineering pipeline (hybrid retrieval, ranking, token budgets) for an LLM impact-analysis agent; tracked [X] prompt versions in MLflow, improving precision from [X]% to [X]% at $[X] per event | Context engineering, RAG, LLM evaluation, MLflow |
| 3 | Built prompt-injection and output guardrails mapped to the OWASP Top 10 for LLM Applications, with a red-team suite of [X] attacks run in CI (0 bypasses) | AI security, guardrails, threat modelling |
| 3 | Ran AI-generated patches in gVisor-sandboxed Kubernetes Jobs against each repo's own tests; only passing fixes became draft PRs via an idempotent, least-privilege GitHub App | Kubernetes, sandboxing, GitHub Apps |
| 4 | Deployed to [cloud] with Terraform, Helm and Argo CD; KEDA autoscaling held critical-lane p99 at [X] min under a 100k-event burst; Grafana dashboards for latency, cost and accuracy | Cloud, IaC, Kubernetes, observability, SRE |
| 4 | Built LLMOps gates: nightly MLflow evals and CI eval gates block any prompt/model change that lowers precision or recall | MLOps / LLMOps |
| 5 | Secured Sudarshan's own supply chain with Cosign-signed images, SLSA provenance and Kyverno admission policies | Supply-chain security, Kubernetes policy |

## Prove it on GitHub
Keep `specs/`, `docs/DECISIONS.md`, eval results (MLflow screenshots), Grafana screenshots and a short architecture write-up in the README. That turns each line into something an interviewer can open.
