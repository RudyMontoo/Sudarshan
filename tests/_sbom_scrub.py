"""Make a recorded Syft SBOM reproducible, without changing what it says (P1-7b).

`tests/fixtures/sbom/*.cdx.json` are **recordings of a real `syft` run**, not
hand-written documents — that distinction is the whole point of P1-7b, because the
hand-written files they replaced hid a dead code path for two tasks (`:realPath` never
matched anything Syft emits; `logs/work/2026-12-16_P1-9d.md` §8b defect 2).

A raw recording carries three fields that differ on every run and say nothing about the
repo that was scanned: a fresh `serialNumber` UUID, the wall-clock `metadata.timestamp`,
and `metadata.component.name`, which is the path Syft was pointed at. Committed as-is
they make every re-recording a noisy diff and date the file. This module rewrites
**exactly those three** to fixed values and touches nothing else: every component, every
`dependsOn` edge and every `syft:*` property is passed through byte for byte, which
`tests/services/twin/test_sbom_fixtures.py` asserts rather than trusts.

It is in `tests/` and not `scripts/` because `scripts/` is frozen (RULEBOOK §3b) and
`mypy --strict .` covers both.

Re-record and re-scrub — `$IMG` is the digest-pinned Syft image, spelled out once in
`tests/fixtures/sbom/README.md` along with the per-fixture table:

    docker run --rm --network none \
      -v "$PWD/tests/fixtures/repos/python-basic:/src:ro" "$IMG" \
      dir:/src -o cyclonedx-json \
      | uv run python tests/_sbom_scrub.py python-basic \
      > tests/fixtures/sbom/python-basic.cdx.json
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Mapping, Sequence
from typing import Any

# The three rewrites. Constants, so scrubbing twice cannot change the bytes again —
# `test_p1_7b_the_scrubber_is_idempotent` is what holds that true.
FIXED_SERIAL_NUMBER = "urn:uuid:00000000-0000-0000-0000-000000000000"
FIXED_TIMESTAMP = "1970-01-01T00:00:00Z"

# Where the recording command mounts the fixture repo. Using a fixed mount point is why
# no host path can reach a fixture in the first place: Syft only ever sees `/src`.
SCANNED_ROOT = "/src"

SCRUBBED_FIELDS = ("serialNumber", "metadata.timestamp", "metadata.component.name")

# Machine-specific or credential-shaped text that must never reach a committed fixture
# (Rudra's card 4; DT-11). Shapes only, and no entropy heuristic: a recording
# legitimately contains SHA-1 and SHA-256 file hashes, and a "looks random" rule would
# flag every one.
MACHINE_TEXT_PATTERNS: tuple[tuple[str, str], ...] = (
    ("home directory path", r"/(?:home|Users)/[A-Za-z0-9._-]+"),
    ("root home path", r"/root/[A-Za-z0-9._-]+"),
    ("email address", r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    ("github token", r"gh[pousr]_[A-Za-z0-9]{20,}"),
    ("github fine-grained token", r"github_pat_[A-Za-z0-9_]{20,}"),
    ("aws access key id", r"AKIA[0-9A-Z]{16}"),
    ("slack token", r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    ("private key header", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


class SbomScrubError(Exception):
    """The input is not shaped like a Syft CycloneDX recording.

    Loud on purpose (card 4): a scrubber that silently passed an unexpected document
    through would commit whatever it was given under a filename claiming it is a
    scrubbed recording.
    """


def _require_mapping(value: object, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise SbomScrubError(
            f"{what} must be a JSON object, got {type(value).__name__}"
        )
    return dict(value)


def scrub(document: Mapping[str, Any], *, fixture_name: str) -> dict[str, Any]:
    """A copy of `document` with the three run-specific fields fixed.

    `fixture_name` replaces the scanned path in `metadata.component.name`, so the
    recording names the fixture repo it came from rather than a mount point.
    """
    if not fixture_name or "/" in fixture_name:
        raise SbomScrubError(f"fixture name must be a bare name, got {fixture_name!r}")

    scrubbed = _require_mapping(document, "an SBOM")

    if scrubbed.get("bomFormat") != "CycloneDX":
        raise SbomScrubError(
            f"not a CycloneDX document: bomFormat={scrubbed.get('bomFormat')!r}"
        )
    if not isinstance(scrubbed.get("specVersion"), str):
        raise SbomScrubError("CycloneDX document has no `specVersion`")
    if not isinstance(scrubbed.get("serialNumber"), str):
        raise SbomScrubError("recording has no `serialNumber` to scrub")

    metadata = _require_mapping(scrubbed.get("metadata"), "`metadata`")
    if not isinstance(metadata.get("timestamp"), str):
        raise SbomScrubError("recording has no `metadata.timestamp` to scrub")
    component = _require_mapping(metadata.get("component"), "`metadata.component`")
    if not isinstance(component.get("name"), str):
        raise SbomScrubError("recording has no `metadata.component.name` to scrub")

    components = scrubbed.get("components")
    if components is not None and not isinstance(components, list):
        raise SbomScrubError("`components` must be an array when present")

    scrubbed["serialNumber"] = FIXED_SERIAL_NUMBER
    metadata["timestamp"] = FIXED_TIMESTAMP
    component["name"] = fixture_name
    metadata["component"] = component
    scrubbed["metadata"] = metadata
    return scrubbed


def dumps(document: Mapping[str, Any]) -> str:
    """The committed form: 2-space indent, key order preserved, trailing newline.

    Key order is Syft's, not sorted, so the diff between a re-recording and the
    committed file is the diff in what Syft *said*.
    """
    return json.dumps(dict(document), indent=2, ensure_ascii=False) + "\n"


def machine_specific_text(text: str, *, extra: Sequence[str] = ()) -> list[str]:
    """Every machine-specific or credential-shaped string found in `text`.

    `extra` holds values the caller knows are machine-specific here and now — the host's
    username, for example — which no pattern can know in advance.
    """
    findings: list[str] = []
    for label, pattern in MACHINE_TEXT_PATTERNS:
        for match in re.findall(pattern, text):
            findings.append(f"{label}: {match}")
    for value in extra:
        if value and value in text:
            findings.append(f"host-specific value: {value}")
    return findings


def main(argv: Sequence[str]) -> int:
    """`… | python tests/_sbom_scrub.py <fixture-name> > <fixture>.cdx.json`."""
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    document = json.loads(sys.stdin.read())
    sys.stdout.write(dumps(scrub(document, fixture_name=argv[1])))
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised through `scrub`/`dumps`
    raise SystemExit(main(sys.argv))
