#!/usr/bin/env bash
# PostToolUse hook (Edit|Write): format and lint ONLY the Python file just edited,
# and only inside services/, libs/ or tests/. Never touches docs, specs, sim or Markdown.
input="$(cat)"
fp="$(printf '%s' "$input" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("tool_input",{}).get("file_path",""))' 2>/dev/null)"
root="${CLAUDE_PROJECT_DIR:-.}"
case "$fp" in
  "$root"/*) rel="${fp#"$root"/}" ;;
  /*) exit 0 ;;
  *) rel="$fp" ;;
esac
case "$rel" in
  services/*.py|libs/*.py|tests/*.py)
    cd "$root" && uv run ruff format --quiet "$rel" && uv run ruff check --fix --quiet "$rel" || true ;;
esac
exit 0
