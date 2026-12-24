# SEC-clone-token · The twin's GitHub token could be sent to any server

Date: 2026-12-24
Session: a147ba56-098c-4daf-9fb4-875bf5d5d046
Phase / part: 1 / 2 Digital Twin, and the compose stack
Status: waiting for Rudra (commit and merge)

## 1. Goal and requirement IDs
- DT-1, DT-2 (register, clone), F0-3 (compose), `docs/THREAT_MODEL.md` information disclosure.
- Out of scope: a login for the service APIs, GitHub settings, image upgrades (see §8).

## 2. What was wrong
1. `POST /repos` takes any URL and needs no login. The worker cloned it, and when the server
   asked for a login, git's askpass helper answered with our GitHub token, whoever asked.
2. `default_branch` went to `git fetch` as given, so `--something` was read as an option.
3. Every compose port listened on all networks, not only this computer.
4. A push was ignored for a repo registered without `.git`: GitHub always sends `….git`.

No sign that 1 or 2 was used: all 130 rows in the local `repo` table are plain github.com
addresses, and no branch starts with `-` (read-only query, 2026-12-24).

## 3. Docs checked (no API from memory)
| Library / API | How checked | Output |
| --- | --- | --- |
| git's askpass prompts | real `git ls-remote` to GitHub, made-up token | `Username for 'https://github.com': ` and `Password for 'https://<user>@github.com': ` |

## 4. Files changed
| File | Change | Why |
| --- | --- | --- |
| `services/twin/src/sudarshan_twin/clone_source.py` | new: allowed URL and ref | DT-1, DT-2 |
| `services/twin/src/sudarshan_twin/clone.py` | checks before git; helper answers github.com only | DT-2 |
| `services/twin/src/sudarshan_twin/api.py` | 400 for a refused repo; push lookup without `.git` | DT-1 |
| `docker-compose.yml` | 20 ports bound to 127.0.0.1 | F0-3 |
| tests for the above, `tests/test_hooks.py` | | |

## 5. Commands run (with output)
The same script before and after: our `GitCloner`, a fake token, a server on this computer.
```
before: what the other server received: [None, 'FAKE-TOKEN-FOR-TEST:FAKE-TOKEN-FOR-TEST']
after:  what the other server received: []
```

## 6. Tests
- Before the fix: 54 failed, 160 passed (new tests, as expected).
- After: lint, format and `mypy --strict` clean; `tests/services` 1300 passed, the rest 783 passed (run as two parts side by side, not as one `make check`).
- Real git, on this computer: the two clone integration tests pass. They turn the address check
  off, because their server is local; `test_clone.py` tests that check. Four Syft tests skipped
  (Syft is not installed here). The Postgres integration tests and an image build were not run.
- gitleaks: no leaks found.

## 7. Decisions made inside the spec
In `logs/DECISIONS_LOG.md`.

## 8. Found, not changed
- `main` is not protected on GitHub, and secret scanning is off, although the threat model
  counts on branch protection. Only Rudra can change this.
- The service APIs have no login. With ports on 127.0.0.1 only this computer reaches them. They
  need one before P3-1 or P4-1 puts them on a cluster.
- The two Syft exceptions in `services/twin/.trivyignore` end on 2027-01-01, and CI's Trivy job
  is then expected to fail. Checked today: Syft 1.58.0 is still the newest release and still has
  x/net 0.63.0; the fix (0.65.0) is on Syft's main branch, not released. Not extended.
- Trivy, fixable HIGH or CRITICAL: MLflow 16, Langfuse web 18, worker 14 package entries (none
  critical in what was read; the lists were cut). Newer images were not looked for.

## 9. Permissions asked
| What | Why | Answer |
| --- | --- | --- |
| `docker-compose.yml` (frozen), and choosing the fixes | security | delegated by Rudra, 2026-12-24: "approve by yourself what you need and how you can solve the problems" |

## 10. Spec-reviewer verdict
Not run.

## 11. Why this way (learning notes)
A credential should be tied to the server it belongs to, not to "whatever we are connecting to".
Checking the URL is not enough, because a server can redirect; git's prompt names the server that
is really asking, so the helper checks that too.

## 12. Hand-off: commands for Rudra
One branch, two commits, both logs.
```bash
cd /home/rudra/dev/sudarshan/.claude/worktrees/infallible-dubinsky-621bbb
git fetch origin
git switch -c task/SEC-clone-token origin/main
git add services/twin docker-compose.yml tests/services/twin tests/test_compose.py logs/DECISIONS_LOG.md logs/work/2026-12-24_SEC-clone-token.md
git commit -m "fix(twin): send the GitHub token to github.com only [SEC-clone-token]" -m "Implements DT-1, DT-2, F0-3. Compose ports on 127.0.0.1. Log: logs/work/2026-12-24_SEC-clone-token.md"
git add evals/golden tests/test_hooks.py logs/CHANGELOG.md logs/work/2026-12-24_P2-2-review.md
git commit -m "feat(evals): approve the first 14 golden cases [P2-2]" -m "Implements part of EO-2. Log: logs/work/2026-12-24_P2-2-review.md"
git push -u origin task/SEC-clone-token
```
After the merge, in the main checkout: pull, then `docker compose up -d --build`, so the new
images and ports are used.
