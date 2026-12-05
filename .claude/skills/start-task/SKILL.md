---
name: start-task
description: Start any Sudarshan roadmap task the safe way - rulebook, task log, spec check, plan, failing tests, small steps, review, hand-off. Use when beginning work on a roadmap task.
disable-model-invocation: true
---
Task: $ARGUMENTS

Follow `docs/RULEBOOK.md`. Steps in order; don't skip any.

1. **Context.** Read `docs/RULEBOOK.md`, the last 10 lines of `logs/CHANGELOG.md`, open items in `logs/PROPOSALS.md`, the task in `docs/ROADMAP.md`, and its spec in `specs/`. If the task belongs to a later phase than the current open gate, stop and tell me.
2. **Task log.** Copy `logs/TEMPLATE.md` to `logs/work/<today>_<TASK-ID>.md`. Fill Date, Session (the id from the session start message), Phase/part, Goal and requirement IDs.
3. **Spec check.** If the spec doesn't answer something the task needs, write `UNKNOWN:` lines in the log and ask me. If the task seems to need a frozen item changed, use `/propose-change` and stop.
4. **Plan (plan mode).** Files to touch, tests to add (one per requirement ID and spec edge case), commands to run, any ASK-FIRST actions from the rulebook §3b. Write it in the log and wait for my "approved".
5. **Failing tests first.** Use the `test-writer` agent. Run them and paste the failing output in the log.
6. **Implement in small steps.** Before any third-party API, check it with Context7 or the installed source and record it in "Docs checked". After each step run the relevant tests; update "Files changed" and "Commands run".
7. **Check.** `make check` (or the Phase 0 equivalent). Paste the output.
8. **Review.** Use the `spec-reviewer` agent on the diff. Fix NOT READY gaps, or list them for me.
9. **Hand-off.** Run `/handoff`. Then stop. I commit, push and open the PR.
