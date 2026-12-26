# Sudarshan — Architecture

An event enters once, passes cheap deterministic checks, reaches the LLM only if it needs judgment, and leaves as a draft for a human. Only a human can merge.

## Event flow

```mermaid
flowchart LR
  SRC[Outside sources<br/>v1: OSV, GHSA, CISA KEV, EPSS<br/>v2: RDAP, maintainers, vendor status<br/>v3: regulation, sanctions] --> MESH[1 Sensor Mesh<br/>collectors, dedup, trust, lanes]
  MESH --> LOG[(Event log · Redpanda<br/>critical / normal lanes)]
  LOG --> FILT[Deterministic filters<br/>index, version rules,<br/>reachability, rank, route]
  TWIN[(2 Digital Twin<br/>deps, call sites, owners<br/>v2: domains, infra, vendors)] --> FILT
  FILT -- plain bump, no LLM --> FORGE[5 Fix Forge<br/>K8s Job sandbox<br/>v2: gVisor]
  FILT -- needs judgment --> CTX[3 Context Engine<br/>hybrid retrieval, budget,<br/>decision memory]
  FILT -- non-code event --> GATE
  CTX --> REAS[4 Impact Reasoner<br/>Haiku triage, Opus judgment<br/>4 ordered questions]
  REAS --> GATE[6 Guardrail Shield<br/>schema, policy, evidence,<br/>Gitleaks, Semgrep, 2-source rule]
  GATE --> FORGE
  GATE -- reject --> RQ[(review.queue)]
  FORGE --> HUB[8 Delivery Hub<br/>draft PR / issue, exactly once<br/>review page, audit trail]
  GATE -- notice --> HUB
  HUB --> HUMAN([Human review and merge])
  HUMAN -- accept / reject + reason --> OPS
  OPS[7 Eval and Ops Plane<br/>MLflow, OTel, Prometheus,<br/>Grafana, Loki, Tempo] -.-> REAS
  OPS -. decision memory .-> CTX
```

## Tech stack by layer

`v1` = Phases 0–4, `v2` = Phase 5, `v3` = Phase 6.

| Layer | Technology | Used for | Release |
| --- | --- | --- | --- |
| Dev workflow | GitHub, GitHub Actions, Claude Code (hooks, subagents, skills, Context7 MCP), `claude -p` in CI | Spec-first dev, PR checks, security review | v1 |
| Language / services | Python 3.13, FastAPI, Pydantic v2, uv, ruff, mypy, pytest, Hypothesis | All services | v1 |
| Event log | Redpanda (Kafka API) | Raw + canonical events, lanes, work topics | v1 |
| Database | Postgres 16 + pgvector | Twin, dedup, matches, delivery keys, decision memory, embeddings | v1 |
| Object storage | MinIO locally; S3 / GCS in cloud | Raw payloads, SBOMs, code copies of public repos, contexts, sandbox logs, eval artifacts | v1 |
| Supply-chain analysis | Syft (CycloneDX), tree-sitter, OpenSSF Scorecard | Twin, new-dependency trust | v1 |
| Version rules | `packaging` (PyPI), `semver` (npm) | Filters | v1 |
| LLM | Claude API: `claude-haiku-5-5` triage, `claude-opus-5-5` judgment; structured outputs; Batch API; prompt caching | Impact Reasoner, LLM judge | v1 |
| Guardrails | jsonschema, policy rules (YAML), Gitleaks, Semgrep, least-privilege GitHub App | Guardrail Shield | v1 |
| Sandbox | Kubernetes Jobs, NetworkPolicy deny-all, package mirror (Devpi/Verdaccio); gVisor | Fix Forge | v1 / v2 |
| Delivery | GitHub App (no merge/admin/workflows), FastAPI + Jinja2 + HTMX review page; Slack webhook | Delivery Hub | v1 / v2 |
| Evals / LLMOps | MLflow 3 (`mlflow.genai.evaluate`, prompt registry), OSV + CVEfixes replay | Eval Plane | v1 |
| LLM tracing | Langfuse self-hosted (MIT, free, Docker Compose); LangSmith free tier as optional backend (ADR-008) | Every Claude call | v1 |
| Observability | OpenTelemetry, Prometheus, Grafana; Loki, Tempo | Metrics, traces, logs, SLO alerts | v1 / v2 |
| Runtime | Docker, Kubernetes (kind → EKS/GKE), Helm, Argo CD, KEDA | Deploy, GitOps, autoscaling on lag | v1 |
| Infra as code | Terraform (+ Checkov scan) | Cloud cluster, DB, storage, secrets | v1 |
| Secrets | K8s Secrets locally; cloud secret manager + External Secrets in cloud | API keys, GitHub App key | v1 |
| Sudarshan's own supply chain | Trivy, Cosign, SLSA provenance, Kyverno | Signed images, admission policy | v2 |
| Resilience testing | k6 / Python producer, Chaos Mesh | Load + chaos | v1 |

Full details: `docs/INFRA.md`, `docs/OBSERVABILITY.md`, `docs/MLOPS.md`, `docs/THREAT_MODEL.md`.

## Services and their contracts

| Service | Consumes | Produces | Stores |
| --- | --- | --- | --- |
| `sensor_mesh` | Source APIs | `events.raw` topic, then `events.canonical.{critical,normal}` | `dedup_node`, `dedup_edge`, `canonical_event` |
| `twin` | Repo webhooks / commits | — | `repo`, `owner`, `dependency`, `call_site`; v2 `external_ref`, `infra_fact`, `vendor_use` |
| `filters` | `events.canonical.*` | `work.bump`, `work.judge`, `work.notice`, `work.withdraw` | `match` |
| `context` + `reasoner` | `work.judge` | `work.patch_candidate` | `decision_memory`, `reasoner_call` (+ Langfuse trace) |
| `shield` | `work.patch_candidate`, `work.notice` | `work.patch_approved` or `review.queue` | `gate_decision` |
| `forge` | `work.bump`, `work.patch_approved` | `work.tested`, `work.failed` | `sandbox_run` |
| `delivery` | `work.tested`, `work.failed`, approved notices, `work.withdraw` | GitHub draft PR / issue, Slack (v2), `feedback.decision` | `delivery_key`, `suggestion`, `audit_log` |
| `ops` | everything (metrics, traces) | dashboards, eval gate result | MLflow, Prometheus |

Full table definitions for each service are in its spec. All services talk through the event log, never by direct calls, so a crash in one does not spread.

## Core data model (Postgres)

```sql
CREATE TABLE canonical_event (
  id           uuid PRIMARY KEY,
  ecosystem    text NOT NULL,           -- 'pypi' | 'npm'
  package      text NOT NULL,
  introduced   text,                    -- version string, ecosystem rules
  fixed        text,
  severity     text,                    -- low | medium | high | critical
  exploited    boolean DEFAULT false,   -- e.g. on CISA KEV
  aliases      text[] NOT NULL,         -- CVE, GHSA, OSV ids
  sources      jsonb NOT NULL,          -- source -> trust score, url
  created_at   timestamptz DEFAULT now()
);

CREATE TABLE dependency (
  repo_id       uuid NOT NULL,
  ecosystem     text NOT NULL,
  package       text NOT NULL,
  version       text NOT NULL,
  manifest_path text NOT NULL,
  PRIMARY KEY (repo_id, ecosystem, package, manifest_path)
);
CREATE INDEX dependency_by_package ON dependency (ecosystem, package);  -- the inverted index

CREATE TABLE call_site (
  repo_id  uuid NOT NULL,
  package  text NOT NULL,
  symbol   text NOT NULL,
  file     text NOT NULL,
  line     int  NOT NULL
);
CREATE INDEX call_site_by_package ON call_site (package, symbol);

CREATE TABLE delivery_key (
  key        text PRIMARY KEY,           -- hash(event_id, repo_id, fix)
  state      text NOT NULL,              -- reserved | done
  pr_url     text,
  updated_at timestamptz DEFAULT now()
);
```

## Impact Reasoner output schema

The gate rejects anything that does not match this exactly (`additionalProperties: false` everywhere):

```json
{
  "relevant": true,
  "reachable": true,
  "severity": "high",
  "confidence": 0.82,
  "evidence": ["src/app/loader.py:12 calls yaml.load on user input"],
  "action": "suggest",
  "patch": { "files": [ { "path": "requirements.txt", "diff": "-pyyaml==5.3\n+pyyaml==6.0.1" } ] }
}
```

Policy rules on top of the schema: no paths under `.github/`, `.env`, `secrets/`, `deploy/prod/`, no `Dockerfile`; no diff adding `curl`, `wget`, `eval(`, `exec(`, `subprocess`, `os.system`, `base64 -d`; `action` must be `"suggest"`.

## Failure handling

| Failure | Behaviour |
| --- | --- |
| Source down | Other sources still report; collector resumes from its last offset |
| Worker crash | Redelivery; idempotency keys prevent duplicates; reconciler finishes `reserved` keys |
| Burst | Critical lane always served first; workers autoscale on queue depth |
| Injection in event text | Text is labelled data; gate rejects odd output; no write tools; no merge scope |
| Low confidence | Issue instead of PR |
| Worse model/prompt | Eval gate fails the release |
| LLM API down | Bump PRs still flow; judgment work waits |
| Spend spike | Move to Batch API, then pause at cap |
| Patch breaks build | Never leaves the sandbox |
