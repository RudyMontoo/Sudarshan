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
# Three shapes are masked. The first two only when the NAME mentions KEY, SECRET, TOKEN,
# PASSWORD, PASSWD or CREDENTIAL (case-insensitive, hyphens or underscores); the third
# needs no name, because the position *is* the name:
#
#   NAME=value        FOO_TOKEN=<value> ./run      →  FOO_TOKEN=*** ./run
#   --name value      --password <value> ./run     →  --password *** ./run
#   scheme://user:password@host                    →  scheme://user:***@host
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

SECRET_WORD = r"(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL)"
SECRET_NAME = r"[A-Za-z0-9_-]*" + SECRET_WORD + r"[A-Za-z0-9_-]*"
QUOTED = r"\"[^\"]*\"|\x27[^\x27]*\x27"

# NAME=value, including the --name=value form. The value may be empty (NAME=).
ASSIGNMENT = re.compile(
    r"\b(" + SECRET_NAME + r")=(?:" + QUOTED + r"|\S*)", re.IGNORECASE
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
