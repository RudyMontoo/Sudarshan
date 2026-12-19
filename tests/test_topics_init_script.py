"""PROP-019's `topics-init` entrypoint — the `have` partition count, for real.

Found 2026-12-19 running `topics-init` for real: `rpk topic describe … --format json`
prints the whole object on one line, so the old `grep -c '"partition"'` always counted
one matching *line* and returned 1, regardless of the topic's real partition count.
Every already-correctly-sized topic then looked under-provisioned and got grown by
`want - 1` more partitions (`events.raw` went from its declared 12 to 23). `test_compose
.py` parses the YAML but never executes the script, so this is the only test that would
have caught it.

This runs the *exact* shell text `docker-compose.yml` ships, against a stub `rpk` that
answers like the real one on a multi-partition topic (one line of JSON, `N` embedded
`"partition":` keys) — no Docker, no network, still a unit test.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

from tests._support import compose_services

STUB_RPK = r"""#!/bin/sh
# Fakes exactly the four `rpk` subcommands `topics-init`'s script calls, tracking one
# topic's partition count in a state file (pre-seeded by the test before this script
# ever runs) so `describe` can report it back truthfully — the real bug was that the
# old parsing ignored the real count entirely and always "saw" 1.
set -e
state="$RPK_STUB_STATE"

case "$1 $2" in
  "topic create")
    shift 2
    topic="$1"
    echo "TOPIC STATUS"
    echo "$topic OK (topic already exists)"
    ;;
  "topic describe")
    shift 2
    topic="$1"
    n=$(cat "$state")
    # One line, exactly like the real `--format json` — this is the shape the bug
    # depended on.
    line="{\"summary\":{\"name\":\"$topic\"},\"partitions\":["
    i=0
    while [ "$i" -lt "$n" ]; do
      [ "$i" -gt 0 ] && line="$line,"
      line="$line{\"partition\":$i,\"leader\":0}"
      i=$((i + 1))
    done
    line="$line]}"
    echo "$line"
    ;;
  "topic add-partitions")
    shift 2
    topic="$1"
    shift
    num=0
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --num) num="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    current=$(cat "$state")
    echo $((current + num)) > "$state"
    echo "TOPIC STATUS"
    echo "$topic OK"
    ;;
  "topic alter-config")
    shift 2
    echo "TOPIC STATUS"
    echo "$1 OK"
    ;;
  *)
    echo "unstubbed rpk call: $*" >&2
    exit 1
    ;;
esac
"""


def extract_align_function() -> str:
    """The real `align()` body `docker-compose.yml` ships, with `$$` unescaped back
    to `$` — compose's own interpolation does that substitution before the shell
    ever sees the string; reading the YAML directly skips that step, so this does it
    instead. Read from the file, not retyped, so a future edit to the `have`
    computation is covered automatically; the per-topic `align …` calls are *not*
    reused here, so each test can drive one topic under a controlled stub."""
    spec = compose_services()["topics-init"]
    entrypoint = spec["entrypoint"]
    assert entrypoint[:2] == ["/bin/sh", "-c"]
    script = str(entrypoint[2])
    before, marker, after = script.partition("align() {\n")
    assert marker, "topics-init's entrypoint no longer defines align()"
    body, close_brace, _ = after.partition("\n}\n")
    assert close_brace, "could not find align()'s closing brace"
    return ("align() {\n" + body + "\n}\n").replace("$$", "$")


def run_script(
    tmp_path: Path, *, partition_count: int
) -> subprocess.CompletedProcess[str]:
    """Run the real `align()` against the stub, pre-seeded to `partition_count`, for
    one call: `align events.raw 12 2592000000` — spec 01's own declared numbers."""
    stub = tmp_path / "rpk"
    stub.write_text(STUB_RPK)
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)

    state = tmp_path / "state"
    state.write_text(str(partition_count))

    script = tmp_path / "topics-init.sh"
    script.write_text(
        "set -e\n" + extract_align_function() + "align events.raw 12 2592000000\n"
    )

    env = dict(os.environ)
    env["PATH"] = f"{tmp_path}:{env.get('PATH', '')}"
    env["RPK_STUB_STATE"] = str(state)
    return subprocess.run(
        ["sh", str(script)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_p1_11d_a_topic_already_at_its_declared_size_is_not_regrown(
    tmp_path: Path,
) -> None:
    """The regression itself: a topic the stub reports as already having 12
    partitions (`events.raw`'s declared count) must not be told it has 1 and grown
    to 23 — the exact bug found running this for real (task log §13)."""
    result = run_script(tmp_path, partition_count=12)

    assert result.returncode == 0, result.stdout + result.stderr
    assert "growing to" not in result.stdout, (
        f"a correctly-sized topic was reported as under-provisioned: {result.stdout}"
    )


def test_p1_11d_an_under_provisioned_topic_is_still_grown_to_exactly_its_target(
    tmp_path: Path,
) -> None:
    """The other side: the fix must not have broken the real growth path. Stubbed at
    1 partition (a freshly auto-created topic), it must grow to exactly 12, not to
    `12 - 1 = 11` and not past 12."""
    result = run_script(tmp_path, partition_count=1)

    assert result.returncode == 0, result.stdout + result.stderr
    assert "events.raw has 1 partitions, growing to 12" in result.stdout
    final = (tmp_path / "state").read_text().strip()
    assert final == "12"


def test_p1_11d_running_the_script_twice_changes_nothing_the_second_time(
    tmp_path: Path,
) -> None:
    """Idempotence end to end: a second run against an already-correct topic must
    neither grow it further nor exit non-zero."""
    first = run_script(tmp_path, partition_count=1)
    assert first.returncode == 0, first.stdout + first.stderr

    second = run_script(tmp_path, partition_count=12)

    assert second.returncode == 0, second.stdout + second.stderr
    assert "growing to" not in second.stdout
    assert (tmp_path / "state").read_text().strip() == "12"
