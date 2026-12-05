# Spec 05 — Fix Forge (Phase 3 v1 · Phase 5 v2)

Implements FR-5.1 … FR-5.5. Threats: `docs/THREAT_MODEL.md` (sandbox escape, malicious dependency).

## Goal
Turn a suggestion into a patch that **passes the repo's own tests in isolation**, with a rollback note. Only passing patches leave.

## Change kinds
| Release | Kind | Source |
| --- | --- | --- |
| v1 | Version bump / pin (manifest + lockfile) | template, from `work.bump` |
| v1 | Small code patch (e.g. `yaml.load` → `yaml.safe_load`) | LLM, from `work.patch_approved` only |
| v2 | Config edit (K8s/Helm/Terraform values), URL/domain replacement, vendor fallback toggle | template or LLM |

## Interfaces
- Consumes `work.bump`, `work.patch_approved`. Produces `work.tested` or `work.failed`.
- Stores `sandbox_run(id, item_id, kind, commit, image_digest, attempt, status, duration_s, tests_passed, tests_failed, flaky boolean, log_uri, created_at)`.

## Requirements
- FF-1 Bump templates per ecosystem: pip (`requirements*.txt`, `pyproject` via `uv lock --upgrade-package`), npm (`npm install pkg@ver --package-lock-only`). Transitive: npm `overrides`, pip constraints file.
- FF-2 LLM patches only from `work.patch_approved` (already passed Shield). The Forge never calls an LLM.
- FF-3 Each run is a Kubernetes Job in namespace `forge-sandbox`:
  - default-deny NetworkPolicy; egress only to the internal package mirror (Devpi / Verdaccio) and nothing else
  - `runAsNonRoot`, `readOnlyRootFilesystem` except `/work` (emptyDir), drop all capabilities, `seccompProfile: RuntimeDefault`
  - CPU/memory limits, `activeDeadlineSeconds: 900`, `ttlSecondsAfterFinished: 600`
  - `automountServiceAccountToken: false`; no secrets mounted
  - v2: `runtimeClassName: gvisor` (FR-5.3)
- FF-4 Steps: clone at commit (read-only deploy token fetched by the controller, not the pod) → apply patch → install → run `repo.test_command` → collect JUnit XML + logs to object storage.
- FF-5 **New dependency trust check** (FR-5.5): if a patch adds a package not already in the repo, check age (> 90 days), maintainers (≥ 2 or known org), OpenSSF Scorecard (≥ 5), not in `malicious_package` events. Fail → `work.failed` with reason, routed to review.
- FF-6 Baseline run: tests run on the unpatched commit too (cached per commit); a patch only "passes" if it doesn't add failures vs baseline.
- FF-7 Flaky handling: failing test re-run up to 2 times; pass-on-retry marked `flaky=true` and reported.
- FF-8 Rollback note per patch: exact revert steps (git revert, previous version pin, config value).
- FF-9 Repo with no tests → `untested`, delivered as an **issue**, never a PR.
- FF-10 Concurrency: max parallel Jobs per repo = 2, global cap from config; queue via KEDA on `work.bump` + `work.patch_approved` lag.

## Metrics
`sudarshan_forge_runs_total{kind,status}`, `sudarshan_forge_duration_seconds`, `sudarshan_forge_pass_rate`, `sudarshan_forge_flaky_total`, `sudarshan_forge_new_dep_rejected_total`.

## Edge cases
- Patch that tries network access (e.g. `curl` in a test script) → blocked, run fails closed.
- Patch writes outside `/work` → read-only FS error.
- Infinite loop in tests → deadline kills the Job.
- Lockfile conflict after bump (peer deps) → `work.failed` with resolver output; goes to judge for a manual suggestion.
- Baseline already failing → report "pre-existing failures", compare by test id.

## Test plan
Unit: template generators (golden-file tests). Integration on kind: 10 real bump patches end to end; network-escape test; deadline test; non-root test. v2: same suite under gVisor.

## Done when
10 real bump patches run end to end in kind with fix pass rate recorded; a patch with `curl` cannot reach the internet; a patch adding a 2-day-old package is rejected.
