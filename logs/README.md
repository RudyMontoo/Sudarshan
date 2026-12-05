# logs/: the trail of every change

| File | Written by | What |
| --- | --- | --- |
| `edits.jsonl` | hook, automatic | One line per file Claude edits or writes: time, session, tool, file |
| `commands.jsonl` | hook, automatic | One line per shell command Claude runs |
| `work/YYYY-MM-DD_<TASK-ID>.md` | Claude, every task | Full task log from `TEMPLATE.md` (plan, docs checked, files, commands + output, decisions, permissions, hand-off) |
| `CHANGELOG.md` | Claude, end of task | One line per finished task, newest first |
| `PROPOSALS.md` | Claude | Ideas that would change something frozen; applied only after Rudra approves |
| `DECISIONS_LOG.md` | Claude | Small choices made inside a spec's freedom, with the reason |

How to investigate a change:
1. `grep <file> logs/edits.jsonl` → which session changed it and when.
2. `grep -l "Session: <id>" logs/work/*.md` → the task log that explains why.
3. The task log's Hand-off section → the commit that shipped it.
