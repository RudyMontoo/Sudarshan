#!/usr/bin/env bash
# PostToolUse hook: append an audit line for every edit/write and every shell command.
# logs/edits.jsonl and logs/commands.jsonl (docs/RULEBOOK.md §5). Never blocks.
#
# Commands are masked before they are written. RULEBOOK §3c says never print a secret, and
# a credential on a command line is the easy way to do it by accident — it lands in a
# *committed* file, which is where Gitleaks finds it. P1-1 did exactly that with the
# compose dev credentials. Masking belongs here rather than in a reviewer's attention,
# because the journal is written unattended.
#
# Four shapes are masked. The first three only when the NAME mentions one of the keywords
# below (case-insensitive, hyphens or underscores); the fourth needs no name, because the
# position *is* the name:
#
#   NAME=value        FOO_TOKEN=<value> ./run      →  FOO_TOKEN=*** ./run
#   NAME: value       'fastapi': '<value>'         →  'fastapi': ***
#   --name value      --password <value> ./run     →  --password *** ./run
#   scheme://user:password@host                    →  scheme://user:***@host
#
# The colon-and-spaces form was added in CHORE-log-masking (PROP-017), after Gitleaks
# flagged `logs/commands.jsonl` line 1781: a dict entry inside a `uv run python -c "…"`
# snippet, whose key ended in the letters `api` and whose value was a 36-char identifier
# from the dev database. Every rule here had assumed *shell* syntax, but `python -c` puts
# a second language on the command line, where assignment is `NAME = value` and a mapping
# is `'name': value`. The keyword list was widened in the same change to the one Gitleaks'
# `generic-api-key` rule uses (read from its config on 2026-12-18, v8.30.1): the masker
# and the scanner that gates the push have to agree on what a secret *name* looks like,
# and any name the gate calls secret-ish that this hook does not is a leak waiting for the
# right punctuation. AUTH needs a non-letter after it so `git log --author=<name>` stays
# readable, with AUTHORIZATION spelled out as the one long form worth keeping.
#
# The URI form was added in P1-9d, after GitGuardian found three "Generic Password"
# incidents in `logs/commands.jsonl` itself: a `postgresql://user:pw@host/db` on a command
# line is a credential in the one position every scanner checks, and no amount of name
# matching catches it, because there is no `NAME=` to match. The user name is kept — it is
# routinely a public default (`db.py`'s `DEFAULT_POSTGRES_USER`) and it is what makes the
# journal line still readable — and only the password is replaced.
#
# Over-masking is deliberate: `--key config.json` loses a filename, and that costs the
# journal almost nothing, while under-masking costs a leaked credential. What is *not*
# covered, and cannot be without knowing the value: a secret passed as a bare argument,
# e.g. `grep "thevalue"`. Short flags (`-p foo`) are left alone too — `-p` is a port as
# often as a password, and guessing wrong would gut the journal.
input="$(cat)"
root="${CLAUDE_PROJECT_DIR:-.}"
mkdir -p "$root/logs"
printf '%s' "$input" | python3 -c '
import sys, json, datetime, os, re

SECRET_WORD = (
    r"(?:ACCESS|API|AUTHORIZATION|AUTH(?![A-Za-z])|CREDENTIAL|CREDS"
    r"|KEY|PASSWORD|PASSWD|SECRET|TOKEN)"
)
SECRET_NAME = r"[A-Za-z0-9_-]*" + SECRET_WORD + r"[A-Za-z0-9_-]*"
QUOTED = r"\"[^\"]*\"|\x27[^\x27]*\x27"

# NAME=value, including the --name=value form. The value may be empty (NAME=).
ASSIGNMENT = re.compile(
    r"\b(" + SECRET_NAME + r")=(?:" + QUOTED + r"|\S*)", re.IGNORECASE
)
# NAME = value, "name": value, name: value — Python, JSON and YAML. The optional matching
# quote around the name is what recognises a mapping key. A bare value stops at `@` and
# `/`, which is the whole reason this is a separate rule rather than a widened separator
# on the one above: `https://x-access-token:<token>@github.com/o/r.git` matches this name
# vocabulary, and a `\S*` value would eat the host and the path behind the credential and
# leave the journal line meaningless. The URI rule below masks that password instead.
SPACED_ASSIGNMENT = re.compile(
    r"([\"\x27]?)(" + SECRET_NAME + r")\1(\s*[:=]\s*)"
    r"(?:" + QUOTED + r"|[^\s@/\x22\x27]*)",
    re.IGNORECASE,
)
# --name value. The negative lookahead stops it eating the *next* flag when the value is
# absent: `--token --verbose` must not become `--token ***`.
FLAG = re.compile(
    r"(--" + SECRET_NAME + r")(\s+)(?!-)(?:" + QUOTED + r"|\S+)", re.IGNORECASE
)

# scheme://user:password@host. The password class excludes the quote and backslash a
# shell or a JSON string would use to end it, so the match cannot run past the URI; `@`
# is excluded so the *last* `@` before the host wins when a password contains one.
URI_CREDENTIALS = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@\x22\x27\\]+:)[^/\s@\x22\x27\\]+@"
)

def mask(text):
    text = ASSIGNMENT.sub(lambda m: m.group(1) + "=***", text)
    text = SPACED_ASSIGNMENT.sub(
        lambda m: m.group(1) + m.group(2) + m.group(1) + m.group(3) + "***", text
    )
    text = FLAG.sub(lambda m: m.group(1) + m.group(2) + "***", text)
    return URI_CREDENTIALS.sub(lambda m: m.group(1) + "***@", text)

d = json.load(sys.stdin)
root = os.environ.get("CLAUDE_PROJECT_DIR", ".")
tool = d.get("tool_name", "")
ti = d.get("tool_input", {}) or {}
rec = {"ts": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
       "session": d.get("session_id", ""), "tool": tool}
if tool == "Bash":
    # Mask the whole command, then truncate. Either order ends up masked, but this way a
    # half-cut value never exists even briefly, and the 2000-char budget is spent on the
    # command rather than on a secret.
    rec["command"] = mask(ti.get("command", ""))[:2000]
    path = os.path.join(root, "logs", "commands.jsonl")
else:
    fp = ti.get("file_path", "")
    rec["file"] = os.path.relpath(fp, root) if fp.startswith("/") else fp
    path = os.path.join(root, "logs", "edits.jsonl")
with open(path, "a") as f:
    f.write(json.dumps(rec) + "\n")
' 2>/dev/null
exit 0
