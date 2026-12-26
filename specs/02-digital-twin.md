# Spec 02 — Codebase Digital Twin (Phase 1 v1 · Phase 5 v2)

Implements FR-2.1 … FR-2.8. Decision: ADR-002 (inverted index).

## Goal
For every registered repo, know — fresh on each commit — what it depends on (packages, base images, domains, vendors, cloud regions), where the code uses each one, and who owns it.

## Scope by release
| Release | Facts captured |
| --- | --- |
| v1 | Direct + transitive packages (PyPI, npm) via Syft CycloneDX; Python + JS/TypeScript call sites via tree-sitter; CODEOWNERS; repo → service mapping |
| v2 | External refs (domains/URLs in code, templates, configs, CSP headers); infra facts (Docker base images, K8s manifests, Helm values, Terraform providers/regions); vendor/SaaS usage (SDK imports, env var names, IaC resources); Go + Java call sites |

## Interfaces
### API (FastAPI, `services/twin`)
| Method | Path | Returns |
| --- | --- | --- |
| POST | `/repos` | register `{url, default_branch, service_name?}` → repo id |
| POST | `/webhooks/github` | push events (HMAC-verified) → enqueue snapshot |
| GET | `/repos/{id}/dependencies?direct=` | dependency rows |
| GET | `/packages/{ecosystem}/{name}/repos` | inverted-index lookup |
| GET | `/repos/{id}/call-sites?package=&symbol=` | call sites |
| GET | `/domains/{domain}/repos` (v2) · `/vendors/{vendor}/repos` (v2) · `/regions/{region}/repos` (v2) | reverse lookups |

### Tables (additions to `docs/ARCHITECTURE.md`)
```sql
CREATE TABLE repo (id uuid PRIMARY KEY, url text UNIQUE, default_branch text, service_name text,
                   last_commit text, last_snapshot_at timestamptz, test_command text, residency text);
CREATE TABLE owner (repo_id uuid, path_glob text, owners text[], PRIMARY KEY (repo_id, path_glob));
-- dependency gains: direct boolean, scope text ('runtime'|'dev'), purl text,
--                    pinned boolean, vendored boolean   (PROP-012, approved 2026-12-14)
--   pinned=false   the version came from a manifest range because no lockfile was found;
--                  FI-1 treats it as "possibly affected" (§Edge cases).
--   vendored=true  the component was found under vendor/ or third_party/ (§Edge cases).
-- The queue `POST /webhooks/github` enqueues onto, and DT-1's initial snapshot (PROP-012):
-- the twin has no output topic, and a snapshot is a clone plus a Syft run, so it cannot
-- run inside the webhook request. PRIMARY KEY (repo_id, commit) is what makes DT-8's
-- "webhook replay" edge case a database constraint rather than a convention.
CREATE TABLE snapshot_queue (repo_id uuid NOT NULL, commit text NOT NULL,
                   committed_at timestamptz, state text NOT NULL, -- queued|running|done|failed
                   attempts int NOT NULL DEFAULT 0, enqueued_at timestamptz NOT NULL DEFAULT now(),
                   PRIMARY KEY (repo_id, commit));
CREATE TABLE external_ref (repo_id uuid, kind text, value text, file text, line int);   -- v2: kind = domain|url|ip
CREATE TABLE infra_fact (repo_id uuid, kind text, key text, value text, file text, line int); -- v2: base_image|k8s_image|tf_provider|tf_region
CREATE TABLE vendor_use (repo_id uuid, vendor text, evidence text, file text, line int); -- v2
CREATE INDEX external_ref_by_value ON external_ref (kind, value);
CREATE INDEX infra_fact_by_value ON infra_fact (kind, value);
CREATE INDEX vendor_use_by_vendor ON vendor_use (vendor);
```
SBOMs stored in object storage at `sbom/{repo_id}/{commit}.cdx.json`.
Code of public repos stored in object storage at `code/{repo_id}/{commit}.json.gz` (DT-12, PROP-027).

## Requirements
- DT-1 Registration + GitHub webhook (HMAC check). Initial full snapshot on register.
- DT-2 Snapshot job per push: shallow clone at commit → `syft dir:. -o cyclonedx-json` → upsert rows in one transaction (delete-then-insert per repo, keyed by commit).
- DT-3 Transitive deps included, `direct=false`; dev vs runtime scope recorded when lockfiles say so.
- DT-4 Name normalisation: PyPI per PEP 503 (`PyYAML` → `pyyaml`); npm names case-sensitive, scoped names kept.
- DT-5 Call sites via tree-sitter queries: imports, `module.attr(...)` calls, `from x import y` aliases resolved within the file. Store `symbol` fully qualified (`yaml.load`).
- DT-6 Inverted index `dependency(ecosystem, package)` (ADR-002) — lookups must be O(index) not O(repos).
- DT-7 CODEOWNERS parsed into `owner`; `owners_for(repo, file)` uses last-match-wins semantics.
- DT-8 Idempotent: same commit twice → no change; removing a dependency deletes its rows.
- DT-9 Test command detection: from `Makefile` `test` target, `pyproject` (`pytest`), `package.json` `scripts.test`; overridable in registration. Stored in `repo.test_command` for Fix Forge.
- DT-10 v2 extractors: URL/domain regex + tree-sitter string literals; Dockerfile `FROM`; K8s `image:`; Terraform `provider`/`region`; vendor detection by SDK import map in `services/twin/vendors.yaml`.
- DT-11 Secrets never stored: snippets that Gitleaks flags are replaced by `<redacted>` before any row or object write.
- DT-12 Code copy: the text files the Context Engine can use, without secrets, written before the rows are replaced. Files left out are listed with the reason. If the secret scan fails, no copy is written. Only for repos that GitHub shows without a token; for any other repo, existing copies are deleted. Kept: the newest copy and the one before.

## Metrics
`sudarshan_twin_snapshot_seconds`, `sudarshan_twin_snapshot_failures_total`, `sudarshan_twin_repos_total`, `sudarshan_twin_staleness_seconds{repo}` (now − last snapshot), `sudarshan_twin_rows{table}`.

## Edge cases
- Same package in two manifests with different versions → two rows.
- Monorepo with 30 manifests and vendored code (`vendor/`, `third_party/` marked `vendored=true`).
- Lockfile missing → versions from manifest ranges flagged `pinned=false` (filters treat as "possibly affected").
- Aliased import (`import yaml as y; y.load(...)`) → `yaml.load` found.
- Webhook replay / out-of-order pushes → only newer commit wins (compare commit timestamps).
- Huge repo (> 1 GB) → snapshot times out at 10 min, marked stale, alert.

## Test plan
Fixture repos in `tests/fixtures/repos/` (python-basic, npm-monorepo, aliased-imports, iac-sample for v2). Compare against `pip freeze` / `npm ls --all --json`. Property test: normalisation is idempotent.

## Done when
For 3 sample repos the dependency list matches lockfiles exactly, `yaml.load` call sites are found at the right lines, and a push updates the twin within 2 minutes.
