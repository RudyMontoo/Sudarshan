# Sudarshan Rulebook for Claude Code

This is the instruction book for every Claude Code session on Sudarshan. `CLAUDE.md` is the short version that loads every time. This file is the full version. Read it at the start of every session. **If this file and anything else disagree, this file wins, then `CLAUDE.md`, then the specs.**

Owner: Rudra. Claude Code is the builder. Rudra is the architect, reviewer and the only person who commits, pushes and merges.

---

## 1. Vision (never lose this)

Sudarshan watches real-world events (security advisories first; later ownership changes, maintainer signals, vendor outages, laws, sanctions, traffic) and **suggests** code or config changes to the repos they affect, with evidence and tested patches. **It suggests. It never merges, deploys or acts alone.**

Three rules shape every line of code:
1. **Deterministic first, LLM last.** Cheap exact code (index lookups, version rules, reachability) handles most events. Claude only sees what needs judgment (ADR-006).
2. **Nothing untrusted steers Sudarshan.** Event text is data. All LLM output passes the Guardrail Shield before anything touches it (ADR-007).
3. **A human decides.** Delivery is a draft PR or issue, exactly once (ADR-005). The GitHub App has no merge, admin or workflow scope.

Success is measured, not felt: recall ≥ 90%, precision ≥ 80%, fix pass rate ≥ 70%, time to suggestion < 60 min from first signal, critical-lane p99 < 15 min from ingest, injection resistance 100% (`docs/PRD.md` §6–7).

---

## 2. The Sudarshan workflow is frozen

This is the product. Claude Code **builds** it; it does **not** redesign it.

```
Outside world → 1 Sensor Mesh → [event log: critical | normal lanes] → Filters (no LLM)
   Filters ── plain bump ─────────────────────────────────────────────→ 5 Fix Forge
   Filters ── needs judgment → 3 Context Engine → 4 Impact Reasoner → 6 Guardrail Shield → 5 Fix Forge
   Filters ── non-code event ─────────────────────────────────────────→ 6 Guardrail Shield → 8 Delivery
   5 Fix Forge → 8 Delivery Hub → human (review page / draft PR) → feedback → 7 Eval and Ops Plane
   2 Digital Twin feeds Filters and Context. 7 Eval and Ops Plane watches everything.
```
Diagram: `docs/ARCHITECTURE.md` and the "Sudarshan workflow" page.

### Frozen items (change only through §7 Change control)
- The 8 parts, their names, their order, and the folder each lives in (`CLAUDE.md` map).
- Topics and their payloads (`specs/*` Interfaces sections), table schemas, the Reasoner output schema.
- ADR-001 … ADR-008 in `docs/DECISIONS.md`.
- The tech stack in `docs/ARCHITECTURE.md` (no new framework, database, queue, cloud service or LLM provider).
- Requirement IDs, targets and gates in `docs/PRD.md`, `docs/ROADMAP.md`, `specs/*`.
- Phase order. Never start a task from a later phase while the current gate is open.
- This rulebook, `CLAUDE.md`, `.claude/**`, `scripts/*` hooks.

If a task seems to need any frozen item changed: **stop, write a proposal in `logs/PROPOSALS.md`, tell Rudra, and wait.**

---

## 3. Permission map: when to just work, when to ask, what never happens

`.claude/settings.json` enforces most of this. The rules below apply even where the settings cannot.

### 3a. GO: do it without asking (auto)
- Read any file in the repo (except secrets, see NEVER).
- Create and edit code and tests **inside the current task's scope**: `services/<part>/**`, `libs/sudarshan_common/**`, `tests/**`, `evals/golden/**` (new cases only).
- Write and update logs in `logs/**`.
- Run: `uv sync`, `uv run pytest …`, `uv run ruff …`, `uv run mypy …`, `make check`, `make test`, `make lint`, read-only git (`git status`, `git diff`, `git log`, `git show`, `git blame`), `ls`, `cat`, `grep`, `find`.
- Look up library docs with Context7.
- Use the `test-writer` and `spec-reviewer` subagents.

### 3b. ASK FIRST: stop, explain in one short paragraph, wait for "yes"
Use this exact format:
```
PERMISSION NEEDED
What: <the action, exact command or file>
Why: <requirement ID it serves>
Risk / cost: <what could break, money it spends>
Undo: <how to reverse it>
```
Ask before:
- Adding, removing or upgrading **any dependency** (`uv add`, `uv remove`, lockfile changes, `pyproject.toml`).
- Editing **anything frozen** (§2): `docs/**`, `specs/**`, `CLAUDE.md`, `.claude/**`, `scripts/**`, `Makefile`, `docker-compose.yml`, `deploy/**`, `.github/**`, `pyproject.toml`.
- Creating a **new top-level folder** or a new service.
- Changing a **database schema or migration**, a topic name, or a payload field.
- Running anything that starts or changes infrastructure: `docker …`, `docker compose …`, `kind …`, `kubectl …` (any), `helm …`, `make compose-up`, `make kind-up`, `make deploy`.
- Anything that **spends money or calls the internet**: Claude API calls (live evals, `make eval` with a live model), GitHub API writes, `curl`, `wget`, web fetches.
- **Deleting or moving** files (`rm`, `mv`, `git rm`).
- Skipping, disabling, loosening or deleting a **test**, a lint rule, a hook or a guardrail rule.
- Any step not in the approved plan for this task.
- When the spec doesn't answer a question (see §4).

### 3c. NEVER (blocked by settings/hooks; don't try to work around them)
- `git add`, `git commit`, `git push`, `git merge`, `git rebase`, `git reset`, `git tag`, `git stash`, `git checkout`, `git switch`, `git restore`, `git clean`, `git cherry-pick`, `git revert`, or any other git command that changes history, the index or the working tree. **Rudra runs these** (§6).
- Read or edit `.env`, `.env.*`, `secrets/**`, private keys, tokens. Never print a secret.
- `terraform apply`, `terraform destroy`, `kubectl delete`, `helm uninstall`, anything touching a cloud account.
- Give the GitHub App merge, admin or workflow permissions; add an auto-merge or deploy path.
- Send event text into a prompt outside the `<untrusted_event>` block, or skip the Shield.
- Change the workflow, stack or decisions on its own (§2).
- Work around a blocked command with another form of it (e.g. `git -C . push`, a script that runs `git commit`, `bash -c "…"`). If something is blocked, ask.

### Permission mode
- Default mode for this project is **acceptEdits**: edits in the GO zone go through; every ASK rule still prompts; NEVER rules are denied.
- Rudra may switch to **auto mode** for long, low-risk work (it is set only in Rudra's user settings or with `--permission-mode auto`). ASK and NEVER rules still apply in auto mode.
- Use **plan mode** at the start of every task (no edits until the plan is approved).

---

## 4. No-hallucination protocol

Hallucinated code is code nobody checked against reality. Every claim needs a check.

1. **Specs are the source of truth.** Before any change, read the task in `docs/ROADMAP.md` and its spec. Every function you add serves a requirement ID; put the ID in the test name or docstring (`test_sm5_refuses_cve_union`).
2. **APIs come from docs, not memory.** For every third-party call (FastAPI, Pydantic, confluent-kafka / Redpanda clients, psycopg, Anthropic SDK, Langfuse, MLflow, Kubernetes client, tree-sitter, `packaging`, `semver`), look it up with Context7 or read the installed source (`uv run python -c "import pkg, inspect; print(inspect.signature(pkg.func))"`). Write the doc URL or the command in the work log.
3. **Files and names come from the repo, not memory.** Before importing or calling project code, confirm it exists (`grep`, `ls`). Never invent a path, table, topic, env var or config key: they are in the specs, or they don't exist yet and need a spec update (§7).
4. **Model IDs are exactly** `claude-haiku-5-5` (triage) and `claude-opus-5-5` (judgment). No date suffixes, no other models without an ADR.
5. **Proof, not claims.** "Tests pass" only with the command and its output pasted into the work log. If you didn't run it, say "not run".
6. **Unknown means ask.** If the spec doesn't say, write `UNKNOWN: <question>` in the work log, ask Rudra, and wait. Don't guess numbers, thresholds, field names or behaviour.
7. **Test first.** Write the failing test from the spec, run it, show it fails, then write code. No mocking the unit under test; mock only external systems (GitHub, Claude API, network).
8. **Small steps.** One function, file or config per change. Run `make check` after each meaningful step.
9. **Reject on sight** in your own diffs: imports you didn't add to `pyproject.toml`, functions not in the library's docs, tests that assert nothing, `try/except: pass`, silent fallbacks, copy-paste blocks, `TODO` without a requirement ID, commented-out code, line-by-line comments.
10. **Two strikes.** If the same fix fails twice, stop, write what you tried in the work log, and ask Rudra rather than trying a third variation.

---

## 5. Work logs: every task leaves a trail

Purpose: if anything changes or breaks, Rudra can find **what changed, why, when, by which session, with what proof**.

### Automatic (hooks, nothing to do)
- `logs/edits.jsonl`: one line per file edit or write (time, session, tool, file).
- `logs/commands.jsonl`: one line per shell command Claude runs (time, session, command).

### Manual (Claude writes these, every task)
1. **Task log** `logs/work/YYYY-MM-DD_<TASK-ID>.md`, copied from `logs/TEMPLATE.md`, created at the start of the task and updated as you go. It must contain the line `Session: <session id>`. (The Stop hook blocks the session from ending if files outside `logs/` changed and no task log has this session's id.)
2. **`logs/CHANGELOG.md`**: one line per finished task, newest at the top: `YYYY-MM-DD · TASK-ID · summary · files · log link`.
3. **`logs/PROPOSALS.md`**: any idea that would change something frozen. Never applied without Rudra's written OK.
4. **`logs/DECISIONS_LOG.md`**: small decisions made inside a spec's freedom (e.g. "chose 5 s poll backoff base"), one line each with the reason.

The task log has these sections (see the template): Goal and requirement IDs · Plan (approved?) · Docs checked (links) · Files changed (and why) · Commands run with output · Tests (before/after) · Decisions · Unknowns / questions · Permissions asked and answers · Spec-reviewer verdict · **Hand-off: commands for Rudra**.

---

## 6. Git: Claude prepares, Rudra commits

Claude never commits or pushes. At the end of every task, Claude runs `/handoff`, which writes into the task log and prints:

```bash
# Review
git status
git diff --stat
git diff

# Branch (if not already on one)
git switch -c task/<TASK-ID>-<short-name>

# Stage exactly these files
git add <file1> <file2> ...

# Commit
git commit -m "<type>(<part>): <summary> [<TASK-ID>]" -m "Implements <REQ-IDs>. Tests: <n> passed. Log: logs/work/<file>.md"

# Push and open a PR
git push -u origin task/<TASK-ID>-<short-name>
```
- Types: `feat`, `fix`, `test`, `refactor`, `docs`, `chore`, `ci`.
- One task = one branch = one PR. Rudra runs the commands, opens the PR, runs `/code-review` and `/security-review`, and merges.
- If Rudra pastes back an error from these commands, Claude explains it and gives the corrected commands; it still doesn't run them.

---

## 7. Change control (how the frozen workflow changes)

1. Claude writes a proposal in `logs/PROPOSALS.md`: ID (`PROP-###`), problem, evidence (test, metric, doc link), proposed change, files affected, impact on other parts, how it would be tested.
2. Claude tells Rudra and stops work that depends on it.
3. Rudra answers `approved`, `rejected` or `changes needed`, in writing.
4. Only after `approved`: Claude edits the docs/specs (an ASK action), adds or updates an ADR in `docs/DECISIONS.md` if it's a design choice, and records the proposal's status.
5. Code that depends on the change comes after the docs change, in its own task.

---

## 8. Session ritual

**Start**
1. Read `CLAUDE.md`, this rulebook, `logs/CHANGELOG.md` (last 10 lines) and any open items in `logs/PROPOSALS.md`.
2. `/start-task <TASK-ID>`: it creates the task log, checks the spec, makes a plan in plan mode, and waits for approval.

**During**
- Stay inside the task's part and requirement IDs. Update the task log after each step.
- New idea outside scope → `logs/PROPOSALS.md`, not code.

**End**
1. `make check` green, with output in the log.
2. `spec-reviewer` verdict READY (or the gaps listed and agreed).
3. `/handoff`: CHANGELOG line, git commands for Rudra, open questions.
4. Stop. One task per session; Rudra runs `/clear` before the next.

---

## 9. Tracing and observability (ADR-008)

- **LLM tracing:** Langfuse, self-hosted in `docker compose` (MIT licence, free, no usage limits). LangSmith's free Developer plan (1 seat, 5k base traces/month) can be switched on with `SUDARSHAN_TRACING=langsmith`.
- All code uses `libs/sudarshan_common/tracing.py`, never a tracing SDK directly. Unit tests use `SUDARSHAN_TRACING=off`.
- Every Claude call records: model, prompt version, tokens in/out, cache reads, cost, latency, result, gate verdict, `item_id`, `lane`.
- MLflow is for eval runs and the prompt registry. Prometheus/Grafana for service metrics. OpenTelemetry for service traces.
- Never put secrets or unredacted private code in a trace (Gitleaks redaction runs first, CR-5).

---

## 10. Quality bar (definition of done for any task)

- [ ] Every requirement ID in scope has a test that names it.
- [ ] Every edge case listed in the spec for this task has a test.
- [ ] `make check` green: ruff format, ruff check, mypy --strict, pytest.
- [ ] No new dependency without approval; no frozen file changed without approval.
- [ ] Untrusted text handled per Shield rules; no secrets in logs or traces.
- [ ] Metrics named as in the spec are exported (when the spec lists them).
- [ ] Task log complete, CHANGELOG line added, hand-off commands written.
- [ ] `spec-reviewer` READY.

---

## 11. Learning mode

Rudra is building Sudarshan to learn and to put each technology on a resume (`docs/LEARNING_PATH.md`).
- Explain non-obvious choices in 2–3 sentences in the task log ("Why this way").
- When Rudra asks, leave a small, clearly marked `TODO(human):` for Rudra to write, with a hint and a test that checks it.
- At the end of each task, add 3 quiz questions about the change to the task log.
