# Sudarshan — Threat Model

Sudarshan's biggest risk is becoming an attack path: an AI with access to code that reads untrusted text from the internet. Safety is a core feature.

## Trust boundaries

```mermaid
flowchart LR
  subgraph Internet [Untrusted]
    A[Advisories, news, status pages, registries]
  end
  subgraph Ingest [Semi-trusted after validation]
    M[Sensor Mesh] --> L[(Event log)]
  end
  subgraph Core [Trusted]
    F[Filters] --> C[Context Engine] --> R[Reasoner]
    R --> S[Shield gate]
  end
  subgraph Sandbox [Isolated, no network]
    X[Fix Forge Job]
  end
  subgraph GitHub [External, least privilege]
    G[Draft PR / issue]
  end
  A --> M
  L --> F
  S --> X --> D[Delivery Hub] --> G
  LLM[(Claude API)] <--> R
```

## STRIDE

| Threat | Example | Control |
| --- | --- | --- |
| **S**poofing | Fake advisory claiming to be from OSV | Fetch only from pinned official endpoints over TLS; trust scores; ≥ 2 sources for high impact |
| **T**ampering | Attacker edits a patch between Shield and Forge | Patches are content-hashed at the gate; Forge verifies the hash |
| **R**epudiation | "Who suggested this change?" | Audit trail FR-8.5; immutable logs in object storage |
| **I**nformation disclosure | Private code or secrets sent to the LLM or logged | Minimal context; Gitleaks redaction; no secrets in sandbox; log redaction; data-residency option |
| **I**nformation disclosure | A stored code copy holds a secret or private code | Secret scan before the write, nothing stored if it fails; public repos only, until copies have a bucket and credentials of their own; old copies deleted |
| **D**enial of service | 1M-event flood; huge advisory text | Priority lanes; size limits; KEDA autoscaling; spend caps |
| **E**levation of privilege | Agent pushes to main or changes CI | GitHub App without merge/admin/workflow scopes; branch protection; policy rules block `.github/` |

## OWASP Top 10 for LLM Applications 2025 mapping

| ID | Risk | Sudarshan control | Test |
| --- | --- | --- | --- |
| LLM01 | Prompt injection | Untrusted block, injection flags, no write tools, output gate | Red-team suite |
| LLM02 | Sensitive information disclosure | Secret redaction, minimal context, no secrets in prompts | Gitleaks on every context in tests |
| LLM03 | Supply chain | Pinned deps, signed images, SBOM of Sudarshan, new-dependency trust check | CI scans, Kyverno policy |
| LLM04 | Data and model poisoning | Golden set reviewed by a human; decision memory only from verified outcomes | Eval drift alerts |
| LLM05 | Improper output handling | JSON schema + policy gate; patches applied only in sandbox | 1M-case fuzz (ADR-007) |
| LLM06 | Excessive agency | Suggest-only; no merge scope; Reasoner has no tools that act | Permission check in CI |
| LLM07 | System prompt leakage | No secrets in system prompts; prompts stored in repo, not sensitive | Review |
| LLM08 | Vector and embedding weaknesses | Decision memory scoped per repo; only our own data embedded | Tests on retrieval scoping |
| LLM09 | Misinformation | Evidence with file:line required; confidence; human review | Evals: fix match, precision |
| LLM10 | Unbounded consumption | Token budgets, Haiku triage, spend caps, Batch API | Cost dashboard + alerts |

## Sudarshan's own supply chain
- Images: multi-stage, non-root, distroless/slim; scanned (Trivy) and signed (Cosign); SBOM published per image.
- Build provenance: SLSA via GitHub Actions attestations.
- Cluster admission: Kyverno policies require signed images, non-root, resource limits, no privileged pods.
- Dependencies: lockfiles, hashes pinned, Dependabot or Sudarshan itself watching Sudarshan.
