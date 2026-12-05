#!/usr/bin/env bash
# PreToolUse hook: blocks edits to secrets, env files and production deploy config.
# Claude Code passes the tool call as JSON on stdin. Exit 2 blocks the edit and
# sends stderr back to Claude as the reason.
set -euo pipefail
path=$(python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("tool_input",{}).get("file_path",""))')
case "$path" in
  *.env|*.env.*|*/secrets/*|*/deploy/prod/*)
    echo "Blocked: $path is protected. Ask Rudra to change it by hand." >&2
    exit 2 ;;
esac
exit 0
