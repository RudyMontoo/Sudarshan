# How to start with Claude Code

## One-time setup (you run these in your terminal)
```bash
mkdir sudarshan && cd sudarshan && git init
# copy everything from this kit into the folder, then:
chmod +x scripts/*.sh sim/run_all.sh
git add -A && git commit -m "Add Sudarshan docs, specs, rulebook and Claude Code setup"
claude mcp add --transport http context7 https://mcp.context7.com/mcp   # live library docs
claude
```
Check the Context7 README for the current setup command and any API key it needs. The first time Claude Code opens the folder, accept the workspace trust prompt so the project's allow rules apply.

## How the safety setup works
- `docs/RULEBOOK.md` is the instruction book. `CLAUDE.md` is its short form, loaded every session.
- `.claude/settings.json` starts sessions in **acceptEdits** mode: Claude edits code and tests and runs tests without asking. It must ask before dependencies, frozen docs, docker/k8s, internet or paid calls, deletes. Git writes, secrets and destructive infra commands are denied.
- Hooks: block secrets and git writes, log every edit and command to `logs/*.jsonl`, run ruff after edits, and on Stop require a task log and a green `make check`.
- Want fewer prompts on a long, low-risk task? Start with `claude --permission-mode auto`. Ask and deny rules still apply.

## First prompt (in plan mode: Shift+Tab until "plan mode")
```
Read docs/RULEBOOK.md, CLAUDE.md, docs/PRD.md, docs/ARCHITECTURE.md, docs/DECISIONS.md, docs/ROADMAP.md and specs/00-foundation.md.
Then:
1. In 10 lines, tell me what Sudarshan is, the frozen workflow, and what Phase 0 must deliver, so I can check you understood.
2. In 8 lines, tell me what you may do without asking, what needs my permission, and what you must never do.
3. List anything in the docs that is unclear or contradicts itself.
4. Propose a plan for task P0-1 only: files, tests, commands, and any permission you will need.
Don't write code yet.
```

## Every task after that
```
/start-task P0-2
```
It creates the task log, checks the spec, plans (waits for your "approved"), writes failing tests, builds in small steps with Context7, runs `make check`, gets a spec review, then `/handoff` prints the git commands. **You run the git commands**, open the PR, run `/code-review` and `/security-review`, and merge.

Other commands: `/propose-change` (Claude wants to change something frozen), `/add-collector`, `/add-eval-case`.

## Tracing (ADR-008)
Langfuse runs self-hosted in `docker compose` (free, MIT). Set `SUDARSHAN_TRACING=langfuse` (default) or `langsmith` (free Developer plan: 1 seat, 5k traces/month) in your own `.env`, which Claude cannot read.

## Habits
- One task per session. Run `/clear` between tasks.
- After two failed corrections, `/clear` and write one better prompt.
- Read the task log before you commit; it explains every changed file.
- Learning mode: `/output-style learning` makes Claude leave small parts for you to write.
