# <TASK-ID> · <short title>

Date: YYYY-MM-DD
Session: <session id from the session start message>
Phase / part: <phase> / <Sudarshan part>
Status: in progress | waiting for Rudra | done

## 1. Goal and requirement IDs
- Requirement IDs in scope: <e.g. SM-5, SM-6>
- Spec: `specs/<file>.md`
- Out of scope: <what this task will not touch>

## 2. Plan
- Files to create or change:
- Tests to add (one per requirement ID and edge case):
- Commands to run:
- Approved by Rudra: yes / no (time)

## 3. Docs checked (no API from memory)
| Library / API | How checked (Context7 or command) | Link / output |
| --- | --- | --- |

## 4. Files changed
| File | Change | Why (requirement ID) |
| --- | --- | --- |

## 5. Commands run (with output)
```
$ <command>
<output, trimmed to what matters>
```

## 6. Tests
- Before (failing as expected):
- After: `make check` output:

## 7. Decisions made inside the spec
- <choice> · because <reason> (also add to `logs/DECISIONS_LOG.md`)

## 8. Unknowns and questions for Rudra
- UNKNOWN: <question> · answer: <pending / answer>

## 9. Permissions asked
| What | Why | Answer |
| --- | --- | --- |

## 10. Spec-reviewer verdict
READY / NOT READY: <gaps>

## 11. Why this way (learning notes)
<2–3 sentences on the non-obvious choices>

Quiz for Rudra:
1.
2.
3.

## 12. Hand-off: commands for Rudra
```bash
git status
git diff --stat
git switch -c task/<TASK-ID>-<short-name>
git add <exact files>
git commit -m "<type>(<part>): <summary> [<TASK-ID>]" -m "Implements <REQ-IDs>. Tests: <n> passed. Log: logs/work/<this file>"
git push -u origin task/<TASK-ID>-<short-name>
```
Then open the PR, run `/code-review` and `/security-review`, and merge when happy.
