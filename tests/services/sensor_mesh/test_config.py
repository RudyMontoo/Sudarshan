"""`services/sensor_mesh/config.py` — spec 01 §Config, env-overridable."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sudarshan_sensor_mesh.config import SensorMeshConfig

from tests._support import fake_secret


def test_sources_defaults_to_the_v1_list() -> None:
    """SM-1 names the v1 sources; the default is that list, not an empty stack."""
    assert SensorMeshConfig.from_env({}).sources == ("osv", "ghsa", "cisa_kev")


def test_sources_is_read_from_the_env_as_a_comma_list() -> None:
    config = SensorMeshConfig.from_env({"SUDARSHAN_SOURCES": "osv,cisa_kev"})
    assert config.sources == ("osv", "cisa_kev")


def test_sources_tolerates_spaces_and_empty_entries() -> None:
    config = SensorMeshConfig.from_env({"SUDARSHAN_SOURCES": " osv , , ghsa "})
    assert config.sources == ("osv", "ghsa")


def test_an_empty_sources_var_disables_every_collector() -> None:
    """Explicitly empty is a real choice — "ingest nothing" — not a fall back to all."""
    assert SensorMeshConfig.from_env({"SUDARSHAN_SOURCES": ""}).sources == ()


def test_poll_seconds_falls_back_to_the_collectors_own_schedule() -> None:
    """SM-1 sets OSV/GHSA to 5 min and KEV to 1 h; config only *overrides*."""
    config = SensorMeshConfig.from_env({})
    assert config.poll_interval("osv", default=timedelta(minutes=5)) == timedelta(
        minutes=5
    )


def test_poll_seconds_is_overridden_per_source() -> None:
    config = SensorMeshConfig.from_env({"SUDARSHAN_POLL_SECONDS_OSV": "30"})
    assert config.poll_interval("osv", default=timedelta(minutes=5)) == timedelta(
        seconds=30
    )
    assert config.poll_interval("ghsa", default=timedelta(minutes=5)) == timedelta(
        minutes=5
    )


def test_poll_seconds_uppercases_the_source_name() -> None:
    """`cisa_kev` → `SUDARSHAN_POLL_SECONDS_CISA_KEV`."""
    config = SensorMeshConfig.from_env({"SUDARSHAN_POLL_SECONDS_CISA_KEV": "120"})
    assert config.poll_interval("cisa_kev", default=timedelta(hours=1)) == timedelta(
        seconds=120
    )


@pytest.mark.parametrize("value", ["0", "-1", "nonsense", ""])
def test_a_bad_poll_interval_is_refused_rather_than_silently_ignored(
    value: str,
) -> None:
    config = SensorMeshConfig.from_env({"SUDARSHAN_POLL_SECONDS_OSV": value})
    with pytest.raises(ValueError, match="SUDARSHAN_POLL_SECONDS_OSV"):
        config.poll_interval("osv", default=timedelta(minutes=5))


def test_epss_critical_defaults_to_the_spec_value() -> None:
    """§Config: `SUDARSHAN_EPSS_CRITICAL=0.5`, read by SM-7 for the critical lane."""
    assert SensorMeshConfig.from_env({}).epss_critical == 0.5


def test_epss_critical_is_overridable() -> None:
    assert (
        SensorMeshConfig.from_env({"SUDARSHAN_EPSS_CRITICAL": "0.8"}).epss_critical
        == 0.8
    )


@pytest.mark.parametrize("value", ["-0.1", "1.1", "high"])
def test_an_out_of_range_epss_threshold_is_refused(value: str) -> None:
    with pytest.raises(ValueError, match="SUDARSHAN_EPSS_CRITICAL"):
        SensorMeshConfig.from_env({"SUDARSHAN_EPSS_CRITICAL": value})


def test_the_github_token_is_absent_by_default() -> None:
    assert SensorMeshConfig.from_env({}).github_token is None


def test_the_github_token_is_read_from_the_env() -> None:
    token = fake_secret("github-token")
    config = SensorMeshConfig.from_env({"SUDARSHAN_GITHUB_TOKEN": token})
    assert config.github_token == token


def test_the_github_token_never_appears_in_repr_or_str() -> None:
    """RULEBOOK §3c: never print a secret. A config object lands in logs by accident."""
    token = fake_secret("github-token")
    config = SensorMeshConfig.from_env({"SUDARSHAN_GITHUB_TOKEN": token})
    assert token not in repr(config)
    assert token not in str(config)
    assert token not in f"{config}"
    assert "***" in repr(config)


def test_a_config_without_a_token_does_not_pretend_to_have_one() -> None:
    assert "***" not in repr(SensorMeshConfig.from_env({}))
