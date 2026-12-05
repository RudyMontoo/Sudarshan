#!/usr/bin/env bash
# PreToolUse hook (Bash): block every git command that changes history, index or working tree.
# Rudra runs those by hand (docs/RULEBOOK.md §6). Exit 2 = block and tell Claude why.
input="$(cat)"
cmd="$(printf '%s' "$input" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("tool_input",{}).get("command",""))' 2>/dev/null)"
[ -z "$cmd" ] && exit 0
# Find "git" followed (after optional global options like -C path, -c k=v) by a write subcommand.
if printf '%s' "$cmd" | grep -Eq '(^|[;&|(`$[:space:]])git([[:space:]]+(-C[[:space:]]+[^[:space:]]+|-c[[:space:]]+[^[:space:]]+|--[a-z-]+(=[^[:space:]]+)?))*[[:space:]]+(add|commit|push|merge|rebase|reset|tag|stash|checkout|switch|restore|clean|cherry-pick|revert|rm|mv|am|apply|pull|fetch|branch|worktree|submodule|filter-branch|update-ref|gc)([[:space:]]|$)'; then
  echo "BLOCKED: git write commands are run by Rudra, not Claude (docs/RULEBOOK.md §6). Put the exact commands in the task log's Hand-off section instead (/handoff)." >&2
  exit 2
fi
exit 0
