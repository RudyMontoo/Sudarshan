#!/usr/bin/env bash
# Stop hook: if this session edited files outside logs/, a task log in logs/work/
# must contain "Session: <session id>". Exit 2 = Claude must write it before stopping.
input="$(cat)"
root="${CLAUDE_PROJECT_DIR:-.}"
printf '%s' "$input" | ROOT="$root" python3 -c '
import sys, json, os, glob
d = json.load(sys.stdin)
if d.get("stop_hook_active"):
    sys.exit(0)  # already reminded once in this stop; avoid a loop
sid = d.get("session_id", "")
root = os.environ["ROOT"]
edits = os.path.join(root, "logs", "edits.jsonl")
if not sid or not os.path.exists(edits):
    sys.exit(0)
changed = set()
for line in open(edits):
    try:
        r = json.loads(line)
    except ValueError:
        continue
    if r.get("session") == sid and r.get("file") and not r["file"].startswith("logs/"):
        changed.add(r["file"])
if not changed:
    sys.exit(0)
for p in glob.glob(os.path.join(root, "logs", "work", "*.md")):
    if ("Session: " + sid) in open(p, errors="ignore").read():
        sys.exit(0)
print("Work log missing: this session changed " + ", ".join(sorted(changed)[:10]) +
      ". Create or update logs/work/YYYY-MM-DD_<TASK-ID>.md from logs/TEMPLATE.md with the line Session: " + sid +
      " and fill every section, then stop (docs/RULEBOOK.md section 5).", file=sys.stderr)
sys.exit(2)
'
