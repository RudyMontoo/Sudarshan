#!/usr/bin/env bash
# PostToolUse hook: append an audit line for every edit/write and every shell command.
# logs/edits.jsonl and logs/commands.jsonl (docs/RULEBOOK.md §5). Never blocks.
input="$(cat)"
root="${CLAUDE_PROJECT_DIR:-.}"
mkdir -p "$root/logs"
printf '%s' "$input" | python3 -c '
import sys, json, datetime, os
d = json.load(sys.stdin)
root = os.environ.get("CLAUDE_PROJECT_DIR", ".")
tool = d.get("tool_name", "")
ti = d.get("tool_input", {}) or {}
rec = {"ts": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
       "session": d.get("session_id", ""), "tool": tool}
if tool == "Bash":
    rec["command"] = ti.get("command", "")[:2000]
    path = os.path.join(root, "logs", "commands.jsonl")
else:
    fp = ti.get("file_path", "")
    rec["file"] = os.path.relpath(fp, root) if fp.startswith("/") else fp
    path = os.path.join(root, "logs", "edits.jsonl")
with open(path, "a") as f:
    f.write(json.dumps(rec) + "\n")
' 2>/dev/null
exit 0
