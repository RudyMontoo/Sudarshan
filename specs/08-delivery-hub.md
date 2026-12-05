# Spec 08 — Delivery Hub (Phase 3 v1 · v2 notifications · v3 compliance)

Implements FR-8.1, FR-8.3 … FR-8.6. Review UI: `specs/09-review-page.md`. Decision: ADR-005 (exactly once).

## Goal
Put each tested suggestion in front of the right human **exactly once**, as a draft they can trust and audit. Never merge, never deploy.

## Interfaces
- Consumes `work.tested`, `work.failed` (as issue when useful), `work.notice` (after Shield), `work.withdraw`.
- Writes to GitHub via a GitHub App; Slack via incoming webhook (v2).
- Tables:
```sql
CREATE TABLE delivery_key (key text PRIMARY KEY, state text NOT NULL CHECK (state IN ('reserved','done','closed')),
  kind text, url text, item_id text, repo_id uuid, attempts int DEFAULT 0, updated_at timestamptz DEFAULT now());
CREATE TABLE suggestion (id uuid PRIMARY KEY, key text REFERENCES delivery_key, event_id text, repo_id uuid,
  kind text, status text, confidence real, rank real, created_at timestamptz, decided_at timestamptz,
  decided_by text, decision text, reason text);
CREATE TABLE audit_log (id bigserial PRIMARY KEY, suggestion_id uuid, step text, ref text, hash text, at timestamptz);
```

## Requirements
- DH-1 GitHub App permissions: contents **write** (branches only; default branch protected), pull_requests write, issues write, metadata read. **No** merge, admin, workflows, secrets.
- DH-2 Idempotency (ADR-005): `key = sha256(event_id, repo_id, fix_fingerprint)`. Flow: `INSERT … ON CONFLICT DO NOTHING` with `reserved` → create branch + PR/issue (label `sudarshan-key:<short key>`) → update to `done` with URL. Conflict on insert → skip.
- DH-3 Reconciler every 5 min: keys `reserved` > 10 min → search GitHub by key label; found → `done`; not found → create.
- DH-4 PR is a **draft**, branch `sudarshan/<event-short>/<pkg>`, labels `sudarshan`, lane, severity. Body template (`services/delivery/templates/pr.md.j2`):
  - what happened (event summary + source links + trust)
  - why this repo (manifests, installed version, call sites with file:line)
  - the change + test results (passed/failed/flaky counts, link to logs)
  - rollback note
  - confidence + model + prompt version + trace link
  - "Sudarshan suggests; a human decides" footer
- DH-5 Issue instead of PR when: confidence < 0.6, `untested`, `not_reachable`, Forge failure with a useful reason, or any `work.notice`.
- DH-6 Reviewers from CODEOWNERS (twin `owner` table); fallback to repo admins list from config.
- DH-7 Rate limit: max 3 open Sudarshan PRs per repo; overflow queued by rank; critical lane bypasses the cap.
- DH-8 Updates: newer event version → update existing PR/issue body (same key), never a new one. `work.withdraw` → comment + close as "withdrawn".
- DH-9 Human-closed PR → state `closed`; never re-opened for the same key. Outcome sent to feedback loop (EO-10).
- DH-10 **Audit trail** (FR-8.5): append-only `audit_log` rows for event → context → model/prompt → gate decision → sandbox run → delivery, each with content hash. 100% of suggestions complete (NFR-10).
- DH-11 v2: Slack notification for critical lane (channel per team from config); message links to PR + review page; no secrets or code in the message.
- DH-12 v3: **Compliance drafts** for regulation events: issue with a pre-filled report draft (EU CRA 24h early warning / 72h notification, CERT-In 6h) marked DRAFT — a human submits it; Sudarshan never sends to a regulator.

## Metrics
`sudarshan_delivery_total{kind}`, `sudarshan_delivery_duplicates_prevented_total`, `sudarshan_delivery_reconciled_total`, `sudarshan_delivery_open{repo}`, `sudarshan_time_to_suggestion_seconds{lane}` (histogram, first signal → delivered), `sudarshan_feedback_total{decision}`.

## Edge cases
- Two workers deliver the same item at once → exactly one PR.
- Crash after creating the PR, before `done` → reconciler marks `done`, no second PR.
- GitHub API 5xx / secondary rate limit → backoff; key stays `reserved`; reconciler finishes.
- Repo archived or App uninstalled → mark `closed`, alert owner.
- Branch name collision → suffix with short key.

## Done when
A concurrency test with 20 parallel workers on 1,000 items yields exactly 1,000 PRs (GitHub test org or mocked API); a crash-injection test yields 0 duplicates; every delivered suggestion has a complete audit trail.
