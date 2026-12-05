#!/usr/bin/env bash
# SessionStart hook: plain stdout is added to Claude's context.
input="$(cat)"
sid="$(printf '%s' "$input" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("session_id",""))' 2>/dev/null)"
root="${CLAUDE_PROJECT_DIR:-.}"
echo "Sudarshan session id: ${sid}. Put the line 'Session: ${sid}' in the task log you write in logs/work/."
echo "Before any work: read docs/RULEBOOK.md (frozen workflow, permission map, no-hallucination protocol, logging, git hand-off)."
echo "You never run git write commands; Rudra runs them from the Hand-off section (/handoff)."
if [ -f "$root/logs/CHANGELOG.md" ] && grep -qE '^[0-9]{4}-' "$root/logs/CHANGELOG.md"; then
  echo "Last finished tasks:"; grep -E '^[0-9]{4}-' "$root/logs/CHANGELOG.md" | head -5
fi
if [ -f "$root/logs/PROPOSALS.md" ] && grep -qE '^Status: open$' "$root/logs/PROPOSALS.md"; then
  echo "Open proposals waiting for Rudra:"; grep -B1 -E '^Status: open$' "$root/logs/PROPOSALS.md" | grep -E '^## PROP-' 
fi
exit 0
