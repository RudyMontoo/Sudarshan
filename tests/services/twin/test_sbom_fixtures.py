"""P1-7b — the recorded SBOM fixtures, and the scrubber that makes them reproducible.

`tests/services/twin/test_sbom.py` asks whether the parser reads Syft's output
correctly. This file asks the question underneath it: **are these files really
recordings, and does the step between `syft` and the repo change anything they say?**
That matters because the documents these replaced were hand-written, agreed with the
published format, and were wrong about the one property the parser depended on.

Requirement IDs: DT-3 (the rows these fixtures produce), DT-11 (nothing machine-specific
or credential-shaped reaches a committed artefact), PROP-012 (`pinned`).
"""

from __future__ import annotations

import getpass
import json
from pathlib import Path
from typing import Any

import pytest

from tests._sbom_scrub import (
    FIXED_SERIAL_NUMBER,
    FIXED_TIMESTAMP,
    SbomScrubError,
    dumps,
    machine_specific_text,
    scrub,
)
from tests._support import fake_secret

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "sbom"

# Every recorded fixture, and the fixture repo each was recorded from. The README
# carries
# the same table with the exact command; this is the machine-readable half of it.
RECORDINGS: tuple[tuple[str, str], ...] = (
    ("python-basic.cdx.json", "python-basic"),
    ("npm-locked.cdx.json", "npm-locked"),
    ("npm-locked.dev.cdx.json", "npm-locked"),
    ("npm-monorepo.cdx.json", "npm-monorepo"),
)

SYFT_VERSION = "1.57.2"

RECORDING_NAMES = [name for name, _ in RECORDINGS]


def read(name: str) -> dict[str, Any]:
    data: Any = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"{name} is not a JSON object"
    return data


@pytest.fixture
def recording() -> dict[str, Any]:
    """A real recording, used as the scrubber's input in the behaviour tests."""
    return read("npm-locked.cdx.json")


# ------------------------------------------------- the fixtures really are recordings


@pytest.mark.parametrize("name", RECORDING_NAMES)
def test_p1_7b_every_recorded_fixture_names_the_syft_that_produced_it(
    name: str,
) -> None:
    """A fixture that cannot say which tool version produced it is a fixture nobody can
    re-record, which is how the hand-written ones drifted from reality unnoticed."""
    tools = read(name)["metadata"]["tools"]
    assert isinstance(tools, dict)
    recorded = [
        (component["name"], component["version"]) for component in tools["components"]
    ]
    assert ("syft", SYFT_VERSION) in recorded


@pytest.mark.parametrize(("name", "repo"), RECORDINGS)
def test_p1_7b_every_recorded_fixture_is_already_scrubbed(name: str, repo: str) -> None:
    """Re-scrubbing a committed fixture is a no-op, byte for byte.

    This is what makes the README's command reproducible: anyone can re-record, scrub,
    and diff against the committed file, and the only difference will be a difference in
    what Syft said.
    """
    committed = (FIXTURES / name).read_text(encoding="utf-8")

    assert committed == dumps(scrub(read(name), fixture_name=repo))
    assert read(name)["serialNumber"] == FIXED_SERIAL_NUMBER
    assert read(name)["metadata"]["timestamp"] == FIXED_TIMESTAMP
    assert read(name)["metadata"]["component"]["name"] == repo


# ------------------------------------------------------------------- the scrubber


def test_p1_7b_the_scrubber_is_idempotent(recording: dict[str, Any]) -> None:
    once = dumps(scrub(recording, fixture_name="npm-locked"))
    twice = dumps(scrub(json.loads(once), fixture_name="npm-locked"))

    assert once == twice


def test_p1_7b_the_scrubber_fixes_exactly_the_three_run_specific_fields() -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": "urn:uuid:36148ea0-bf48-4a9d-a09b-ef37a8c77bd2",
        "metadata": {
            "timestamp": "2026-12-16T08:51:07Z",
            "component": {
                "bom-ref": "dfcd457ff0b35452",
                "type": "file",
                "name": "/src",
            },
        },
    }

    scrubbed = scrub(document, fixture_name="python-basic")

    assert scrubbed["serialNumber"] == FIXED_SERIAL_NUMBER
    assert scrubbed["metadata"]["timestamp"] == FIXED_TIMESTAMP
    assert scrubbed["metadata"]["component"]["name"] == "python-basic"
    # The component's own bom-ref is left alone: it is a hash, it is stable, and the
    # rule is "only the listed fields".
    assert scrubbed["metadata"]["component"]["bom-ref"] == "dfcd457ff0b35452"


def test_p1_7b_the_scrubber_changes_no_meaning(recording: dict[str, Any]) -> None:
    """`components[]`, `dependencies[]` and every `syft:*` property survive byte for
    byte (Rudra's card 4).

    Serialised and compared as text rather than as objects, because the committed file
    is text: a scrubber that reordered keys or re-encoded a string would pass an `==` on
    parsed dicts and still rewrite what the recording says.
    """
    before = {
        key: json.dumps(recording.get(key), ensure_ascii=False)
        for key in ("components", "dependencies")
    }

    scrubbed = scrub(recording, fixture_name="npm-locked")

    after = {
        key: json.dumps(scrubbed.get(key), ensure_ascii=False)
        for key in ("components", "dependencies")
    }
    assert before == after
    assert "syft:location:0:path" in after["components"]


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ([], "JSON object"),
        ({"bomFormat": "SPDX"}, "not a CycloneDX"),
        ({"bomFormat": "CycloneDX"}, "specVersion"),
        ({"bomFormat": "CycloneDX", "specVersion": "1.7"}, "serialNumber"),
        (
            {"bomFormat": "CycloneDX", "specVersion": "1.7", "serialNumber": "urn:x"},
            "metadata",
        ),
        (
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "serialNumber": "urn:x",
                "metadata": {"component": {"name": "/src"}},
            },
            "timestamp",
        ),
        (
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "serialNumber": "urn:x",
                "metadata": {"timestamp": "t", "component": {"name": "/src"}},
                "components": {},
            },
            "`components` must be an array",
        ),
    ],
)
def test_p1_7b_the_scrubber_refuses_an_unexpected_shape(
    document: object, message: str
) -> None:
    """Loud, not lenient (card 4): a scrubber that passed an unrecognised document
    through would commit it under a filename asserting it is a scrubbed recording."""
    with pytest.raises(SbomScrubError, match=message):
        scrub(document, fixture_name="python-basic")  # type: ignore[arg-type]


def test_p1_7b_the_scrubber_refuses_a_fixture_name_that_is_a_path() -> None:
    """`metadata.component.name` is the one field a caller supplies, so it is the one
    place a path could be reintroduced by hand."""
    with pytest.raises(SbomScrubError, match="bare name"):
        scrub(read("python-basic.cdx.json"), fixture_name="/home/someone/python-basic")


# --------------------------------------------------- DT-11 · nothing machine-specific


@pytest.mark.parametrize("name", RECORDING_NAMES)
def test_p1_7b_no_recorded_fixture_carries_machine_or_credential_text(
    name: str,
) -> None:
    """Recorded from a real machine, so it is scanned, not trusted (DT-11).

    The host's own home directory and username go in as `extra`, because no pattern can
    know them in advance — and they are the two strings most likely to ride along in a
    path Syft reports.
    """
    findings = machine_specific_text(
        (FIXTURES / name).read_text(encoding="utf-8"),
        extra=(str(Path.home()), getpass.getuser()),
    )

    assert findings == [], f"{name} carries {findings}"


def test_p1_7b_the_machine_text_scan_catches_what_it_claims_to() -> None:
    """The positive control for the test above — an assertion that can only pass is not
    a test.

    Every value is built at run time via `fake_secret()`, so this file contains nothing
    a secret scanner can match and needs no `gitleaks:allow` (`tests/_support.py:104`
    explains why that matters).
    """
    planted = " ".join(
        [
            f"/home/{fake_secret('user')}/dev/repo/requirements.txt",
            f"ghp_{fake_secret('github')}{fake_secret('github')}",
            f"someone@{fake_secret('domain')}.example.com",
        ]
    )

    findings = machine_specific_text(planted)

    assert len(findings) == 3
    assert any(finding.startswith("home directory path") for finding in findings)
    assert any(finding.startswith("github token") for finding in findings)
    assert any(finding.startswith("email address") for finding in findings)


def test_p1_7b_the_machine_text_scan_does_not_flag_a_file_hash() -> None:
    """A recording legitimately contains SHA-1 and SHA-256 hashes of the files Syft
    read.
    An entropy-based rule would flag every one, which is why the scan is shape-based."""
    hashes = json.dumps(read("python-basic.cdx.json").get("components"))

    assert machine_specific_text(hashes) == []
