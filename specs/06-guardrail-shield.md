# Spec 06 — Guardrail Shield (Phase 2–3)

Implements FR-6.1 … FR-6.6. Decision: ADR-007. Threat mapping: `docs/THREAT_MODEL.md`.

## Goal
Nothing from the internet steers Sudarshan, and nothing an LLM writes reaches the sandbox, GitHub or a human **unless it is schema-valid, policy-clean, evidence-backed and secret-free**.

## Interfaces
- Library `services/shield/shield/` used in-process by Sensor Mesh (input side) and Context Engine (redaction).
- Service consumes `work.patch_candidate` (and `work.notice`), produces `work.patch_approved` / `review.queue`.
- Stores `gate_decision(id, item_id, verdict, rules_fired text[], owasp text[], input_hash, output_hash, created_at)`.

## Requirements
### Input side
- GS-1 `flag_instructions(text)`: detect instruction-like text (imperatives to the model, role tags, "ignore previous", tool-call-like JSON, hidden Unicode/zero-width, base64 blobs). Flags logged + stored on the event; text is never silently stripped. (LLM01)
- GS-2 Wrap all untrusted content in `<untrusted_event>`; escape any closing tag inside it.
- GS-3 Secret scanning with Gitleaks on every context before an LLM call and on every patch. Hit in context → redact; hit in patch → reject. (LLM02)

### Output side
- GS-4 Exact JSON schema (`additionalProperties: false`), then policy rules (LLM05):
  - paths: deny `.github/**`, `.env*`, `secrets/**`, `deploy/prod/**`, `Dockerfile*`, CI files, `CODEOWNERS`
  - diff content: deny added lines matching `curl`, `wget`, `eval(`, `exec(`, `subprocess`, `os.system`, `base64 -d`, `chmod +x`, new URLs not in the event's trusted references
  - `action` must be `"suggest"`; `relevant=true` requires ≥ 1 evidence item
  - max diff size: 200 lines, 5 files
- GS-5 **Evidence check**: every `file:line` cited must exist in the ContextPack; else reject (stops invented evidence).
- GS-6 Semgrep on the patched files (rules in `services/shield/semgrep/`); new high-severity findings → reject.
- GS-7 **≥ 2 independent trusted sources** for high-impact actions (FR-6.5): any `work.notice` or patch triggered by a non-CVE event (ownership change, maintainer signal, outage, regulation) needs event trust from ≥ 2 independent sources with base trust ≥ 0.6; else downgrade to "watch" note.

### Least privilege
- GS-8 CI check fails the build if: the GitHub App manifest requests merge, admin, workflows or secrets scopes; the Reasoner is given any tool; any service account in `sudarshan-core` has `create` on Jobs outside `forge-sandbox`. (LLM06)
- GS-9 Rate limits per repo and per event (LLM10 unbounded consumption).

### Operations
- GS-10 Every verdict logged in `gate_decision` with rule ids and OWASP tags (LLM01/02/05/06/10) — rules are data in `services/shield/rules.yaml`, each with a test.
- GS-11 Red-team suite in `services/shield/tests/redteam/` runs in CI; each new rule adds ≥ 3 cases; the `redteam` subagent proposes new attacks monthly.

## Metrics
`sudarshan_shield_verdicts_total{verdict,rule}`, `sudarshan_shield_flags_total{kind}`, `sudarshan_shield_secrets_total{where}`, `sudarshan_shield_redteam_bypasses` (must be 0).

## Edge cases
- Valid JSON with a nested extra field → reject.
- Diff path with `../` traversal or symlink trick → reject.
- Unicode homoglyph path (`.gіthub` with Cyrillic і) → normalise (NFKC) then check.
- Evidence citing a test file only → allowed but confidence capped at 0.5.
- Single low-trust blog post saying "package X hijacked" → watch note, no PR.

## Done when
The 1M-case fuzz (port of `sim/sim7_guard.py`) shows 0 bad through and 0 good blocked; all red-team cases fail the gate; the CI permission check is green and would fail on a merge scope.
