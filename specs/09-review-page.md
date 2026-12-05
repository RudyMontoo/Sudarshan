# Spec 09 — Review page (Phase 3 v1)

Implements FR-8.2 and user stories US-2, US-3 in `docs/PRD.md`.

## Goal
One page where an owner sees what Sudarshan suggested, why, and records accept / reject with a reason — the reasons feed decision memory and evals.

## Scope
- v1: server-rendered FastAPI + Jinja2 + HTMX page in `services/delivery/web/` (no SPA). GitHub OAuth login; a user sees only repos they can read on GitHub.
- v2: team views, Slack deep links, CSV export.

## Pages and API
| Route | What |
| --- | --- |
| `GET /` | list of suggestions: filters by repo, lane, severity, status, event type; sorted by rank |
| `GET /s/{id}` | detail: event + sources + trust, evidence (file:line links to GitHub), change diff, test results, confidence, model/prompt, full audit trail |
| `POST /s/{id}/decision` | `{decision: accept|reject|snooze, reason_code, note}`; reason codes: `not_reachable`, `wrong_version`, `fix_breaks`, `already_fixed`, `not_relevant`, `other` |
| `GET /api/suggestions` | JSON for the same list (paginated) |
| `GET /metrics` | Prometheus |

## Requirements
- RP-1 Auth: GitHub OAuth; session cookie `HttpOnly`, `Secure`, `SameSite=Lax`; CSRF token on POST.
- RP-2 Authorisation: user must have read on the repo (checked via GitHub API, cached 10 min).
- RP-3 All event text is rendered escaped (it is untrusted); diff rendered as text, never as HTML.
- RP-4 Decision writes `suggestion.decision/reason`, appends `audit_log`, emits `feedback.decision` topic for EO-10.
- RP-5 Accept does **not** merge; it only records the decision and links to the PR.
- RP-6 Page loads < 500 ms p95 for 1,000 suggestions (indexed queries, pagination 50).

## Edge cases
- XSS payload in advisory text → shown as text.
- User loses repo access → 403 on detail and API.
- Decision on a withdrawn suggestion → allowed, marked "withdrawn".

## Test plan
FastAPI TestClient tests for each route and auth case; an XSS test; Playwright smoke test (list → detail → reject with reason).

## Done when
A reviewer can log in, filter, open a suggestion with its full audit trail, reject with a reason, and the reason appears in `decision_memory` the next night.
