---
name: handoff
description: Finish an Sudarshan task - complete the task log, add the CHANGELOG line, and write the exact git commands for Rudra to run. Use at the end of every task.
disable-model-invocation: true
---
Do not run any git write command. Read-only git is fine.

1. Run `git status --porcelain` and `git diff --stat`. List every changed or new file.
2. Check each file is in the task log's "Files changed" table with a reason. Add any missing ones. Flag any file outside the approved plan as `UNPLANNED` and explain it.
3. Confirm the log has: Docs checked, Commands run with output, `make check` output, spec-reviewer verdict, permissions asked, unknowns, learning notes with 3 quiz questions. Fill the gaps.
4. Write the Hand-off section with exact commands, listing files explicitly (never `git add -A` or `git add .`):
   - branch name `task/<TASK-ID>-<short-name>`
   - commit message `<type>(<part>): <summary> [<TASK-ID>]` + body `Implements <REQ-IDs>. Tests: <n> passed. Log: logs/work/<file>`
   - include the logs: the task log, `logs/CHANGELOG.md`, `logs/edits.jsonl`, `logs/commands.jsonl`, and `logs/DECISIONS_LOG.md` / `logs/PROPOSALS.md` if they changed
5. Add one line at the top of `logs/CHANGELOG.md` (under the header): `YYYY-MM-DD · TASK-ID · summary · files · logs/work/<file>.md`.
6. Set the task log Status to `waiting for Rudra`.
7. Print the commands block in the chat so I can copy it, plus any open questions. Then stop.
