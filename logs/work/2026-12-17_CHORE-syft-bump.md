# CHORE-syft-bump · bump pinned syft to clear Trivy CRITICAL/HIGH findings

Date: 2026-12-17
Session: 516b1da7-8d4c-4e32-ba22-a41ef55330e4
Phase / part: chore (no ROADMAP tick) / 2 Digital Twin (`services/twin/Dockerfile`)
Status: STOPPED — waiting for Rudra's decision (no clean released syft exists)

## 1. Goal and requirement IDs
- Requirement IDs in scope: none (chore — CI unblock, no feature behaviour change)
- Spec touched: none; only `services/twin/Dockerfile` pin + digest
- Out of scope: any other file; any code behaviour change; any new fallback mechanism

## 2. Plan
- Find newest stable `anchore/syft` release, check its Go toolchain version in release notes.
- Pull the candidate syft image, run Trivy with the exact `images.yml` flags
  (`severity: CRITICAL,HIGH`, `ignore-unfixed: true`, ASK before any `docker pull`/`docker build`).
- If clean: update Dockerfile pin (tag + verified digest), ask before `docker build --no-cache`
  of the twin image, re-run Trivy on it, confirm zero fixable CRITICAL/HIGH, list every
  remaining finding (ID/severity/fixed-version) from untruncated output.
- `make check` + `tests/services/twin/test_image.py` (or equivalent) must pass.
- If no released syft is clean: stop, report, give fallback options, wait for Rudra's decision.
- Approved by Rudra: yes (via task instructions directly) — scope is this Dockerfile pin only.
- **Result: step 3 (update the Dockerfile pin) was never reached.** Neither the newest
  released syft nor its `main` branch is clean per step 2, so per the task's own
  instruction ("if NO released syft is clean, STOP") the Dockerfile was not touched and
  the twin image was not rebuilt.

## 3. Docs checked (no API from memory)
| Library / API | How checked | Link / output |
| --- | --- | --- |
| anchore/syft releases | `gh release list --repo anchore/syft --limit 5` | newest is `v1.58.0`, 2026-12-16, release notes checked with `gh release view v1.58.0 --repo anchore/syft` |
| CVE-2026-97044 | `curl https://api.osv.dev/v1/vulns/CVE-2026-97044` → alias `GO-2026-7051` → `curl https://api.osv.dev/v1/vulns/GO-2026-7051` | affects `stdlib` (fixed 1.26.12 / 1.27.5) and `golang.org/x/net` (fixed 0.64.0) |
| syft's pinned Go/x-net versions | `curl https://raw.githubusercontent.com/anchore/syft/v1.58.0/go.mod` and same for `v1.57.2` and `main` | all three say `go 1.26.8` and `golang.org/x/net v0.63.0` — `main` has not bumped x/net past v1.58.0 either |
| Trivy, CI's exact flags | `.github/workflows/images.yml` read directly (`severity: CRITICAL,HIGH`, `ignore-unfixed: true`, `exit-code: 1`) | ran `docker run --rm aquasec/trivy:latest image --severity CRITICAL,HIGH --ignore-unfixed --format table <image>` (trivy-action's `action.yaml` at the pinned SHA has no hardcoded version default, so `:latest` (0.77.0) stood in for the installed binary — flags match exactly, binary version may differ slightly) |

## 4. Files changed
| File | Change | Why |
| --- | --- | --- |
| `services/twin/Dockerfile` | no change | no released syft is clean; left untouched per the task's own stop condition |
| `tests/test_hooks.py` | updated the "5th from the top" task id the window-assertion names, `P1-8` → `P1-10` | the new CHANGELOG line for this task shifted the 5-newest-entries window (a known, documented pattern — the test's own comment records it happening before at P1-7b); not a behaviour change, `session_start.sh` itself is untouched |

## 5. Commands run (with output)
```
$ gh release list --repo anchore/syft --limit 5
v1.58.0  Latest  v1.58.0  2026-12-16T19:39:57Z
v1.57.2          v1.57.2  2026-11-16T20:05:41Z
v1.57.1          v1.57.1  2026-11-09T14:39:42Z
v1.57.0          v1.57.0  2026-11-05T20:46:45Z
v1.56.0          v1.56.0  2026-11-02T16:53:40Z

$ gh release view v1.58.0 --repo anchore/syft --json body -q .body
... golang.org/x/net `v0.62.0` → `v0.63.0` ... (no x/net CVE listed as remediated;
remediated list is GHSA-8r27-mm5g-38ww (blakesmith/ar), GO-2026-5932 and GO-2026-6905
(golang.org/x/crypto / blakesmith/ar) — none of these is CVE-2026-97044)

$ curl -s https://api.osv.dev/v1/vulns/CVE-2026-97044
{"code":5,"message":"Vulnerability not found, but the following aliases were: GO-2026-7051"}

$ curl -s https://api.osv.dev/v1/vulns/GO-2026-7051
{"id":"GO-2026-7051", ... "affected":[
  {"package":{"name":"stdlib"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"1.26.12"}]}]},
  {"package":{"name":"stdlib"},"ranges":[{"events":[{"introduced":"1.27.0-0"},{"fixed":"1.27.5"}]}]},
  {"package":{"name":"golang.org/x/net"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"0.64.0"}]}]}]}

$ curl -s https://raw.githubusercontent.com/anchore/syft/v1.58.0/go.mod | head -3
module github.com/anchore/syft
go 1.26.8
(require block pins golang.org/x/net v0.63.0)

$ curl -s https://raw.githubusercontent.com/anchore/syft/main/go.mod | grep -E "golang.org/x/net|^go "
go 1.26.8
	golang.org/x/net v0.63.0

$ docker pull ghcr.io/anchore/syft:v1.58.0
Digest: sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03

$ docker run --rm aquasec/trivy:latest image --severity CRITICAL,HIGH --ignore-unfixed --format table ghcr.io/anchore/syft:v1.58.0
syft (gobinary)
Total: 2 (HIGH: 2, CRITICAL: 0)
┌──────────────────┬────────────────┬──────────┬────────┬────────────────────┬────────────────┐
│     Library      │ Vulnerability  │ Severity │ Status │ Installed Version  │ Fixed Version  │
├──────────────────┼────────────────┼──────────┼────────┼────────────────────┼────────────────┤
│ golang.org/x/net │ CVE-2026-97044 │ HIGH     │ fixed  │ v0.63.0            │ 0.64.0         │
│                  │ CVE-2026-97047 │ HIGH     │ fixed  │ v0.63.0            │ 0.64.0         │
└──────────────────┴────────────────┴──────────┴────────┴────────────────────┴────────────────┘

$ docker pull ghcr.io/anchore/syft:v1.57.2
Digest: sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a
(matches the digest already pinned in services/twin/Dockerfile)

$ docker run --rm aquasec/trivy:latest image --severity CRITICAL,HIGH --ignore-unfixed --format table ghcr.io/anchore/syft:v1.57.2
syft (gobinary)
Total: 8 (HIGH: 8, CRITICAL: 0)
┌──────────────────┬────────────────┬──────────┬────────┬────────────────────┬──────────────────┐
│     Library      │ Vulnerability  │ Severity │ Status │ Installed Version  │  Fixed Version   │
├──────────────────┼────────────────┼──────────┼────────┼────────────────────┼──────────────────┤
│ golang.org/x/net │ CVE-2026-97044 │ HIGH     │ fixed  │ v0.62.0            │ 0.64.0           │
│                  │ CVE-2026-97047 │          │        │                    │ 0.64.0           │
│ stdlib           │ CVE-2026-97044 │          │        │ v1.27.3            │ 1.26.12, 1.27.5  │
│                  │ CVE-2026-97047 │          │        │                    │ 1.26.12, 1.27.5  │
│                  │ CVE-2026-97048 │          │        │                    │ 1.26.12, 1.27.5  │
│                  │ CVE-2026-97049 │          │        │                    │ 1.26.12, 1.27.5  │
│                  │ CVE-2026-97050 │          │        │                    │ 1.27.5           │
│                  │ CVE-2026-97053 │          │        │                    │ 1.26.12, 1.27.5  │
└──────────────────┴────────────────┴──────────┴────────┴────────────────────┴──────────────────┘
```

## 6. Tests
- `services/twin/Dockerfile`: not re-run — no change made, so there is nothing new to
  test there.
- `tests/test_hooks.py`: the Stop hook's `make check` run failed on
  `test_f0_7_session_start_surfaces_recent_tasks_and_open_proposals` because this
  task's own CHANGELOG line shifted the 5-newest-entries window it asserts against
  (`P1-8` fell out, `P1-10` is the new 5th-from-top). Updated the assertion to match;
  `uv run pytest tests/test_hooks.py::test_f0_7_session_start_surfaces_recent_tasks_and_open_proposals -q`
  → 1 passed. `make check` (ruff format --check, ruff check, mypy --strict, pytest):
  1583 passed, 69 deselected — green.

## 7. Decisions made inside the spec
- Did not bump the Dockerfile pin to `v1.58.0` even though it halves the finding count
  (8 → 2) and clears the 6 stdlib CVEs, because the task's acceptance bar is **zero**
  fixable CRITICAL/HIGH, and `v1.58.0` still fails that bar (`golang.org/x/net` v0.63.0,
  2 fixable HIGH, fixed in 0.64.0) — a partial fix would still fail CI with
  `exit-code: 1` and would also cost the fixture/digest-comment rewrite in
  `services/twin/Dockerfile` for no CI-green outcome. Left as Rudra's call in §8.

## 8. Unknowns and questions for Rudra
- UNKNOWN: anchore/syft has not bumped `golang.org/x/net` past v0.63.0 even on `main`
  (checked above) — CI is currently red (confirmed: `v1.57.2`, the pinned digest, has 8
  fixable HIGH findings against the CI's own flags) and will stay red on any syft
  release until upstream ships the x/net bump. Options, as named in the task:
  1. **Time-boxed `.trivyignore` (PROP)** — ignore `CVE-2026-97044` / `CVE-2026-97047`
     in the twin image scan only, with a review date and a comment linking this log, and
     bump the pin to `v1.58.0` now to pick up the 6 stdlib fixes immediately. Smallest
     diff, but needs a `.trivyignore` file (new, under `services/twin/` or repo root —
     ASK territory either way) and a PROP in `logs/PROPOSALS.md` per RULEBOOK §7 since
     it loosens a guardrail (§3b: "Skipping, disabling, loosening … a guardrail rule").
  2. **Separate worker Dockerfile** — move `git`+`syft` off the `twin` API image's attack
     surface into a dedicated snapshot-worker image (`services/twin/Dockerfile.worker`
     or similar) so the CVE lives in the one image that's never internet-facing; doesn't
     clear the CVE, just narrows its blast radius. Needs its own PROP (new file,
     `images.yml` matrix change) and is a bigger diff than option 1.
  3. **Wait** — leave the pin at `v1.57.2` (current, already red) or move to `v1.58.0`
     (still red, fewer findings) and re-check after anchore/syft's next release; CI stays
     red either way until then.
  3b — building a patched syft from source is explicitly out per the task brief (no
  proposal exists for that path).
  Answer: pending

## 9. Permissions asked
| What | Why | Answer |
| --- | --- | --- |
| `docker pull ghcr.io/anchore/syft:v1.58.0` and `:v1.57.2` | verify step 2 of the task | pre-granted in the task brief |
| `docker pull aquasec/trivy:latest` + `docker run` against those images | run Trivy locally with CI's flags (no `trivy` binary installed on host) | pre-granted ("running Trivy locally … via its docker image if not installed") |
| `docker build` of the twin image | step 4 of the task required asking first | not reached — step 3 (pin update) never happened, so this was never requested |

## 10. Spec-reviewer verdict
n/a — no code change, task stopped at its own gate (§2 step 5) with a report, as instructed.

## 11. Why this way (learning notes)
`ignore-unfixed: true` in `images.yml` only means an upstream-unfixable CVE can't wedge
CI; it says nothing about "doesn't matter yet" — both x/net CVEs here have a fix (0.64.0),
so Trivy still fails on them regardless of severity triage. The interesting finding was
that `go.mod`'s `go 1.26.8` directive is a *minimum toolchain* requirement, not what the
release pipeline actually compiles with — v1.58.0 and v1.57.2 have byte-identical
`go.mod` on this line, yet Trivy's `gobinary` scanner (which reads the embedded
`debug.ReadBuildInfo()` data, not `go.mod`) shows v1.58.0 compiled against a Go toolchain
that already has the stdlib fix, while v1.57.2 didn't. The actual blocker left outstanding
is a transitive module, `golang.org/x/net`, which syft's own dependency bot hasn't bumped
yet anywhere, including `main` — so this isn't something a different syft tag could have
dodged.

Quiz for Rudra:
1. Why did Trivy report 6 fewer findings on `v1.58.0` than `v1.57.2` even though both
   pin the exact same `go 1.26.8` line in `go.mod`?
2. `ignore-unfixed: true` is set in `images.yml` — why didn't it suppress the two
   `golang.org/x/net` findings on either syft version?
3. Why is "pin a patched Go-built syft from source" treated as a change needing a
   proposal rather than something this task could just do to get to zero findings?

## 12. Hand-off: commands for Rudra
No code changed — `services/twin/Dockerfile` is untouched because no released syft
clears the Trivy gate (see §8). Only the log is new/updated; nothing to put on
`chore/syft-bump` yet. Once you pick an option in §8, the follow-up task updates the
Dockerfile (and `.trivyignore`/second Dockerfile if that's the choice) and this hand-off
gets real commands.

```bash
git status
git diff --stat
git add logs/work/2026-12-17_CHORE-syft-bump.md logs/CHANGELOG.md tests/test_hooks.py
git commit -m "chore(twin): log syft-bump investigation, no clean release found" -m "Implements no new requirement (chore). Fixes the session_start 5-row-window test shifted by this CHANGELOG entry (P1-8 -> P1-10). Tests: 1583 passed. Log: logs/work/2026-12-17_CHORE-syft-bump.md"
git push -u origin chore/syft-bump
```
