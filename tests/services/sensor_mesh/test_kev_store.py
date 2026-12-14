"""`kev_entry` (spec 01 §Tables, PROP-008): CISA KEV's own list, not SM-1's raw_seen.

The in-memory store is tested for behaviour; `PostgresKevStore` is pinned to the same
Protocol by a type-level assertion, same shape as `test_stores.py`.
"""

from __future__ import annotations

from datetime import date
from typing import TYPE_CHECKING

from sudarshan_sensor_mesh.stores import InMemoryKevStore, KevEntry, PostgresKevStore

if TYPE_CHECKING:  # pragma: no cover - a type-level assertion, never executed
    from sudarshan_sensor_mesh.stores import KevStore

    def _p1_4_both_implementations_satisfy_the_protocol(
        memory: InMemoryKevStore, postgres: PostgresKevStore
    ) -> None:
        _a: KevStore = memory
        _b: KevStore = postgres


def _entry(
    *,
    cve_id: str = "CVE-2021-44228",
    vendor_project: str = "Apache",
    product: str = "Log4j2",
) -> KevEntry:
    return KevEntry(
        cve_id=cve_id,
        vendor_project=vendor_project,
        product=product,
        vulnerability_name="Apache Log4j2 Remote Code Execution Vulnerability",
        date_added=date(2021, 12, 10),
        due_date=date(2021, 12, 24),
        known_ransomware_campaign_use="Known",
        short_description="Remote code execution via attacker-controlled log messages.",
        cwes=["CWE-20", "CWE-400", "CWE-502"],
    )


def test_sm1_an_unknown_cve_has_no_entry() -> None:
    assert InMemoryKevStore().get("CVE-2021-44228") is None


def test_sm1_an_upserted_entry_round_trips() -> None:
    store = InMemoryKevStore()
    store.upsert(_entry())
    assert store.get("CVE-2021-44228") == _entry()


def test_sm1_upserting_twice_overwrites_rather_than_duplicates() -> None:
    """`kev_entry.cve_id` is the PK: one row per CVE, not a history."""
    store = InMemoryKevStore()
    store.upsert(_entry(vendor_project="Apache"))
    store.upsert(_entry(vendor_project="Apache Software Foundation"))

    assert store.get("CVE-2021-44228").vendor_project == "Apache Software Foundation"  # type: ignore[union-attr]


def test_sm1_entries_are_per_cve() -> None:
    store = InMemoryKevStore()
    store.upsert(_entry(cve_id="CVE-2021-44228"))
    store.upsert(_entry(cve_id="CVE-2017-0144", product="Windows"))

    assert store.get("CVE-2021-44228") is not None
    assert store.get("CVE-2017-0144").product == "Windows"  # type: ignore[union-attr]
