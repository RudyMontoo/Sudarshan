# Sudarshan — Product Requirements Document

Status: v2 (full plan) · Owner: Rudra · Last updated: 2026-12-03
Source documents: *Sudarshan: Detailed concept paper* (problem, research, 8 parts, testing, metrics, risks), *Sudarshan: System Design (tested on 1,000,000 cases)*, *Sudarshan: Claude Code Playbook and Learning Path*.

---

## 1. Problem

Software is built for the world as it was on release day, but the world keeps changing, and nothing tells a codebase that it is now wrong. A new attack, a war, a sanctions list, a cloud outage, a new law or a sudden traffic surge can each make working code unsafe, illegal or fragile overnight.

Three gaps:

| Gap | Today | Sudarshan closes it with |
| --- | --- | --- |
| **Detection** | Events happen in news, government notices, advisories and status pages; nobody watches both the world and the repos | Always-on Sensor Mesh across security, vendor, legal and geopolitical sources |
| **Relevance** | Thousands of events a day; teams drown in alerts or ignore them all (over 90% of dependency flaws are not reachable) | Digital Twin + deterministic filters + reachability proof before anyone is told |
| **Action** | An expert spends hours or days finding files and writing a fix; 75% of dependency patches break something | A tested draft change with evidence, ready in minutes; a human decides |

A fourth, internal gap: **learning**. Lessons stay in people's heads. Sudarshan logs every decision (merged / rejected) and scores every release on the same replay set.

### Motivating incidents (from the concept paper)

| Incident | Type | The code change that was needed | What Sudarshan must be able to see |
| --- | --- | --- | --- |
| Log4Shell (Dec 2021) | Library flaw (CVE) | Find every service pulling log4j, often transitively, and upgrade | Transitive dependencies, version ranges, reachability |
| polyfill.io takeover (Jun 2024) | Domain ownership change, **no CVE** | Remove one `<script>` URL from HTML templates | External domains/URLs referenced in code and templates |
| xz-utils backdoor (Mar 2024) | Maintainer long con | Pin or roll back xz in base images and Dockerfiles | Base images and OS packages; maintainer-change signals |
| node-ipc protestware (Mar 2022) | War-driven sabotage | Pin node-ipc in lockfiles | Lockfiles; maintainer actions; behaviour-by-country signals |
| CrowdStrike faulty update (Jul 2024) | Vendor outage | Staged rollouts, fallbacks, vendor-failure checks | Vendors/agents/SaaS a service depends on; deploy configs |

## 2. Vision and positioning

Sudarshan is an **event-aware immune system for codebases**: a streaming platform that senses world events, keeps a living model of each codebase, reasons about the link with LLMs, and delivers tested, explained suggestions. It **suggests**; a human always decides. It never merges or deploys.

It is deliberately **not** a web app with an API, a login page and JWT. The hard parts are the data pipelines, the reasoning, the evaluation and the safety around an AI that reads untrusted text from the internet. The UI is thin: Grafana plus a simple review page.

North-star output:
> "polyfill.io changed owner 4 months ago and now serves malicious code (sources: 3). Your repo loads it in `templates/base.html` line 12 and `emails/footer.html` line 4. Draft PR #212 replaces it with a self-hosted copy; all 184 tests pass. Confidence: high."

## 3. Users and user stories

| ID | As a… | I want… | So that… | Acceptance criteria |
| --- | --- | --- | --- | --- |
| US-1 | Repo owner | a draft PR only when an event really reaches my code | I'm not buried in noise | PR includes event sources, file:line evidence, test results, confidence; nothing is sent for unreachable cases |
| US-2 | Repo owner | to reject a suggestion in one click with a reason | Sudarshan learns and stops repeating it | Reason stored; same (event, repo, fix) never re-suggested; feedback visible in MLflow |
| US-3 | Security engineer | one de-duplicated view of every event and which repos/files it touches | I can triage across the org | Review page lists canonical events with affected repos, severity, exploit status, state |
| US-4 | Security engineer | critical, actively exploited issues handled first even during a flood | the worst risks are fixed fastest | Critical-lane p99 time-to-suggestion under target during a burst |
| US-5 | Compliance / legal | a draft regulatory notice (EU CRA 24-hour early warning, CERT-In 6-hour report) when an exploited flaw affects a shipped product | we meet reporting clocks | Draft notice with facts filled in, marked DRAFT, routed to a named owner (v3) |
| US-6 | SRE / platform | to know which services depend on a vendor or region when it has an outage | I can fail over or pause deploys | Outage event lists dependent services and configs; suggestion is an issue with a checklist (v2) |
| US-7 | Platform team | dashboards for time-to-suggestion, cost per event, false-alarm rate, gate rejections | I can run Sudarshan like a production system | Grafana dashboards live; alerts fire on SLO breach |
| US-8 | ML / LLMOps engineer | every prompt and model change scored on the same replay set | quality never silently drops | CI eval gate blocks a release that lowers precision, recall or fix pass rate |
| US-9 | Anyone | proof Sudarshan can't be turned into an attack tool | we can trust it with our code | Red-team suite: 100% of known patterns blocked; GitHub App has no merge scope |

## 4. Event taxonomy and release scope

Sudarshan needs a common language for events that are **not** CVEs (see `docs/EVENT_MODEL.md`).

| Event type | Examples | Main sources | What it matches in the Twin | Typical suggestion | Release |
| --- | --- | --- | --- | --- | --- |
| `vulnerability` | Log4Shell, any CVE/GHSA | OSV, GitHub Advisories, CISA KEV, EPSS | Packages + versions + call sites | Version bump PR, code patch | **v1** |
| `malicious_package` | Typosquats, protestware versions | OSV `MAL-` records, registry takedowns | Packages + versions in lockfiles | Pin / remove PR | **v1** |
| `ownership_change` | polyfill.io domain sold; package maintainer added | RDAP/WHOIS changes, registry maintainer diffs, OpenSSF Scorecard | External domains/URLs; packages | Replace URL / pin PR; issue | v2 |
| `maintainer_signal` | xz-style new maintainer + odd build change | Registry metadata, repo commit/release metadata | Packages, base images | Issue: pin + review | v2 |
| `vendor_outage` | CrowdStrike update, cloud region outage | Vendor status pages | Vendors, SaaS APIs, cloud regions in IaC | Issue with failover checklist | v2 |
| `regulation` | EU CRA, NIS2, CERT-In 6h rule, India log residency | Official regulator pages | Data-location configs, logging, regions, product inventory | Draft compliance notice; config issue | v3 |
| `sanctions` | New entity on an official sanctions list | Official machine-readable lists | Vendors, packages from listed entities, regions | Issue for legal review (facts only) | v3 |
| `traffic_surge` | Viral event, seasonal peak | Status/news signals, own metrics | Autoscaling, rate limits, k8s resources | Config suggestion issue | v3 |

Neutrality rule: war- and sanctions-related events use **official** lists and **technical impact** only, never opinion. High-impact actions never rely on one source.

### v1 scope (Phases 0–4)
- Event types: `vulnerability`, `malicious_package`.
- Ecosystems: PyPI first, then npm. OS packages in base images via SBOM in Phase 3.
- About 50 repos (own repos, friends', lab apps), one Kubernetes cluster (kind locally, cloud in Phase 4).
- Outputs: draft PR (bump, pin, small patch), issue (needs judgment / low confidence / untested), review-page entry.

### Non-goals
- Auto-merge, auto-deploy, or any write outside draft PRs and issues. **Never, in any version.**
- Unsolicited PRs on public open-source projects. Replays run only on our own copies.
- A rich web frontend and custom auth. Grafana + a thin review page only.

## 5. Functional requirements

Part numbers follow the concept paper. Each FR maps to a spec in `specs/`.

### 1 · World Sensor Mesh (`specs/01-sensor-mesh.md`)
| ID | Requirement | Release |
| --- | --- | --- |
| FR-1.1 | Collectors for OSV, GitHub Advisories, CISA KEV; EPSS enrichment | v1 |
| FR-1.2 | Raw reports stored durably (event log + object storage), replayable from any offset | v1 |
| FR-1.3 | Dedup: alias union-find + content fingerprint + conflict guard (ADR-001) | v1 |
| FR-1.4 | Trust score per source and per report; event trust combines independent sources | v1 |
| FR-1.5 | Priority lanes `critical` / `normal` (ADR-004) | v1 |
| FR-1.6 | Early signals: fix commits and release notes that mention security | v2 |
| FR-1.7 | Non-CVE collectors: domain ownership (RDAP), registry maintainer diffs, vendor status pages | v2 |
| FR-1.8 | Regulation and sanctions collectors from official sources | v3 |
| FR-1.9 | Instruction-like text flagged at ingest (Shield input side) | v1 |

### 2 · Codebase Digital Twin (`specs/02-digital-twin.md`)
| ID | Requirement | Release |
| --- | --- | --- |
| FR-2.1 | Per-commit SBOM (Syft, CycloneDX) including **transitive** dependencies | v1 |
| FR-2.2 | Call sites of dependency symbols (tree-sitter / language tools) for reachability | v1 |
| FR-2.3 | Inverted index package → repos (ADR-002) | v1 |
| FR-2.4 | External references: domains/URLs in code, templates, configs | v2 |
| FR-2.5 | Infra facts: Docker base images, Kubernetes manifests, Helm values, Terraform regions/providers | v2 |
| FR-2.6 | Vendors and SaaS APIs used (SDK imports, env var names, IaC) | v2 |
| FR-2.7 | Graph linking repo → service → dependency → call site → owner (Postgres tables; graph DB optional) | v1 |
| FR-2.8 | Code owners from CODEOWNERS for routing | v1 |

### Deterministic filters (`specs/03-filters.md`)
| ID | Requirement | Release |
| --- | --- | --- |
| FR-3.1 | Match via index; version check with ecosystem rules (ADR-003) | v1 |
| FR-3.2 | Reachability: proven / not reachable / unknown, with call sites as proof | v1 |
| FR-3.3 | Rank: exploited (KEV) > EPSS > severity > reachability | v1 |
| FR-3.4 | Route: plain patch/minor bump → template path (no LLM); else → Reasoner (ADR-006) | v1 |
| FR-3.5 | Funnel metrics at each step | v1 |

### 3 · Context Engine and 4 · Impact Reasoner (`specs/04-context-reasoner.md`)
| ID | Requirement | Release |
| --- | --- | --- |
| FR-4.1 | Hybrid retrieval: exact graph/index facts + keyword + vector (pgvector) | v1 |
| FR-4.2 | Re-rank and fit a token budget (2–4k tokens of evidence, max 6k input) | v1 |
| FR-4.3 | Decision memory: past accepted/rejected suggestions for similar events in this repo | v1 |
| FR-4.4 | Untrusted text isolated in a labelled block; secrets redacted before any call | v1 |
| FR-4.5 | Four questions **in order**: relevant? reachable? how bad? what to change? Stop early on "no" | v1 |
| FR-4.6 | Each answer has confidence (0–1) and file:line evidence; structured output schema | v1 |
| FR-4.7 | Two tiers: `claude-haiku-5-5` triage, `claude-opus-5-5` judgment; Batch API for non-urgent | v1 |
| FR-4.8 | Confidence calibration tracked (reliability curve on the golden set) | v2 |
| FR-4.9 | Option to run triage on a self-hosted small model for private code | v3 |

### 5 · Fix Forge (`specs/05-fix-forge.md`)
| ID | Requirement | Release |
| --- | --- | --- |
| FR-5.1 | Change kinds: bump/pin, small code patch (v1); config edit, URL replacement (v2) | v1/v2 |
| FR-5.2 | Throwaway Kubernetes Job sandbox with the repo's own tests; keep only passing fixes | v1 |
| FR-5.3 | Stronger isolation (gVisor runtime class) | v2 |
| FR-5.4 | Rollback note for every change | v1 |
| FR-5.5 | Any **new** dependency a patch introduces is checked against trust signals (age, maintainers, Scorecard) | v1 |

### 6 · Guardrail Shield (`specs/06-guardrail-shield.md`)
| ID | Requirement | Release |
| --- | --- | --- |
| FR-6.1 | Input: flag instruction-like text; isolate untrusted content | v1 |
| FR-6.2 | Output: JSON schema + policy rules (ADR-007) | v1 |
| FR-6.3 | Secret scanning (Gitleaks) on contexts sent to the LLM and on every patch | v1 |
| FR-6.4 | Least privilege: Reasoner has no write tools; GitHub App has no merge/admin/workflow scope | v1 |
| FR-6.5 | High-impact actions require ≥ 2 independent trusted sources | v1 |
| FR-6.6 | Red-team suite in CI; 100% of known patterns blocked | v1 |

### 7 · Eval and Ops Plane (`specs/07-eval-ops.md`)
| ID | Requirement | Release |
| --- | --- | --- |
| FR-7.1 | Golden set + time-machine replay on repos checked out before the event | v1 |
| FR-7.2 | Per-release metrics: recall, precision, fix pass rate, fix match, time to suggestion, injection resistance, cost per event | v1 |
| FR-7.3 | MLflow: traces, experiments, prompt registry, model versions, eval runs | v1 |
| FR-7.4 | CI eval gate; A/B of prompt versions; one-step rollback to last good prompt/model | v1 |
| FR-7.5 | Feedback loop: merge/reject outcomes logged, fed into decision memory and evals | v1 |
| FR-7.6 | Drift detection: precision/acceptance and input mix weekly; alert on drop | v2 |
| FR-7.7 | Prometheus + Grafana (v1); Loki logs + Tempo traces via OpenTelemetry (v2) | v1/v2 |

### 8 · Delivery Hub (`specs/08-delivery-hub.md`, `specs/09-review-page.md`)
| ID | Requirement | Release |
| --- | --- | --- |
| FR-8.1 | Draft PR or issue, exactly once (ADR-005), routed via CODEOWNERS | v1 |
| FR-8.2 | Review page: list, filter, accept/reject with reason | v1 |
| FR-8.3 | Slack/email notification for critical items | v2 |
| FR-8.4 | Compliance report drafts (CRA 24h/72h, CERT-In 6h) | v3 |
| FR-8.5 | Audit trail: event → evidence → model/prompt → gate decision → sandbox run → delivery | v1 |
| FR-8.6 | Per-repo rate limit on open suggestions | v1 |

## 6. Non-functional requirements

| ID | Requirement | Target | Source |
| --- | --- | --- | --- |
| NFR-1 | Time to suggestion, security events, **from first public signal** | < 60 min | Concept paper §11 |
| NFR-2 | Time to suggestion, critical lane, **from ingest**, during a 1M-events/hour burst | p99 < 15 min | Design doc, test 4 |
| NFR-3 | Missed vulnerable repos due to logic errors | 0 | Design doc |
| NFR-4 | Duplicate PRs | 0 | ADR-005 |
| NFR-5 | Auto-merge / deploy capability | Impossible by permissions | Concept §10 |
| NFR-6 | Injection resistance | 100% of known patterns blocked | Concept §11 |
| NFR-7 | Throughput | ≥ 278 raw reports/s sustained (1M/hour); dedup ≥ 100k reports/s | Design doc |
| NFR-8 | LLM spend | Ceiling set after Stage 1 replay; deterministic path first | Concept §11, ADR-006 |
| NFR-9 | Data protection | Minimal context; secrets redacted; private code never logged in plain text outside our stores; data-residency option (EU / India) | Concept §10 |
| NFR-10 | Traceability | 100% of suggestions have a complete audit trail | FR-8.5 |
| NFR-11 | Graceful degradation | LLM API down → deterministic path still delivers | Design doc |
| NFR-12 | Sudarshan's own supply chain | Signed images (Cosign), SBOM, SLSA provenance, admission policy (Kyverno) | Concept §7 |

## 7. Success metrics (release-blocking)

Sudarshan is judged like a model, not like an app. Starting goals from the concept paper, tuned after the first replay:

| Metric | Definition | Starting goal | Where measured |
| --- | --- | --- | --- |
| Recall | Of truly affected (event, repo) pairs in the replay set, share flagged | ≥ 90% | MLflow eval |
| Precision | Of suggestions, share truly relevant | ≥ 80% | MLflow eval, pilots |
| Fix pass rate | Suggested fixes that build and pass tests | ≥ 70% | Fix Forge |
| Fix match | Closeness to the human-shipped fix (LLM-as-judge + spot checks) | Must not drop | MLflow |
| Time to suggestion | First public signal → draft PR (security) | < 60 min | Grafana |
| Acceptance rate | Suggestions merged in pilots | Tracked from Stage 4 | Delivery Hub |
| False-alarm rate | Rejected as "not relevant" / all suggestions | Release-blocking if it rises | Grafana |
| Injection resistance | Red-team attacks blocked | 100% of known patterns | CI |
| Cost per event | LLM + cloud spend / processed event | Ceiling after Stage 1 | Grafana |

## 8. Real-world testing plan (detail in `docs/TESTING_STRATEGY.md`)

1. **Time-machine replay** on real repos checked out before Log4Shell (10 Dec 2021), polyfill.io (25 Jun 2024), xz (29 Mar 2024) and more; compare with the fix maintainers shipped (OSV + CVEfixes link flaws to fix commits).
2. **Lab environments:** OWASP Juice Shop, WebGoat, Google's Online Boutique on our cluster; plant bad dependencies, risky domains, fragile configs; Chaos Mesh / LitmusChaos for vendor outages and traffic spikes.
3. **Red-team Sudarshan** with fake advisories and news carrying hidden instructions.
4. **Shadow mode, then pilots** on opted-in repos only.

## 9. Risks

| Risk | What could go wrong | Prevention |
| --- | --- | --- |
| Prompt injection | A fake advisory tells the LLM to add a malicious package | Event text is data; flag + isolate; fixed output schema; policy gate; new dependencies trust-checked |
| Too much power | A compromised agent pushes code | Read-only clone; draft PRs only; no merge scope; no secrets in the sandbox |
| Wrong fixes | A suggestion breaks production | Repo's own tests in sandbox; confidence + evidence; easy reject |
| Noise | Users mute Sudarshan | Reachability proof first; false-alarm rate release-blocking; per-repo rate limits |
| Fake or biased news | Rumours trigger changes | Trust scores; official sources first; ≥ 2 independent sources for high impact |
| Data leaks | Private code sent out or logged | Minimal context; secret redaction; self-hosted model option; data residency |
| Cost blow-up | Events × repos × LLM calls | Deterministic first; Haiku triage; Opus only when needed; Batch API; caps (ADR-006) |
| Political sensitivity | Looks like taking sides | Official lists and technical impact only |
| Sudarshan becomes the next polyfill.io | Our supply chain is attacked | Signed images, SBOM, SLSA provenance, admission policies, pinned deps |
| Assumed rates wrong | Cost/load model off | Phase 1 measures real rates; rerun `sim/` |

## 10. Learning and portfolio goals

Sudarshan is also a learning project. Each technology has a load-bearing job (see `docs/LEARNING_PATH.md`): event streaming, SBOM/supply-chain security, context engineering, LLM reasoning, AI guardrails, LLM evaluation, MLflow/LLMOps, Docker, Kubernetes, cloud + Terraform, observability, and AI-assisted engineering with Claude Code. Each phase ends with a demo-able gate and a resume line backed by measured numbers.

## 11. Open questions

1. Confirm NFR targets (< 60 min from first signal; p99 < 15 min from ingest).
2. Which 50 repos and languages for v1?
3. Local kind first, then AWS or GCP in Phase 4?
4. When to start v2 event types (ownership, maintainer, vendor outage)?
5. Graph DB (Neo4j) needed, or Postgres tables (+ optional Apache AGE) enough? Default: Postgres until a query proves otherwise.
