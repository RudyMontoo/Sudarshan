"""The twin's environment configuration (no spec names these; see the P1-7 task log)."""

from __future__ import annotations

import pytest
from sudarshan_twin.config import (
    DEFAULT_SYFT_PATH,
    GITHUB_TOKEN_ENV_VAR,
    SNAPSHOT_MAX_BYTES_ENV_VAR,
    SNAPSHOT_TIMEOUT_ENV_VAR,
    SYFT_PATH_ENV_VAR,
    WEBHOOK_SECRET_ENV_VAR,
    TwinConfig,
)

from tests._support import fake_secret


def test_the_defaults_need_no_environment() -> None:
    config = TwinConfig.from_env({})

    assert config.webhook_secret == ""
    assert config.github_token is None
    assert config.syft_path == DEFAULT_SYFT_PATH
    assert config.snapshot_timeout_seconds == 600.0  # §Edge cases' 10 minutes
    assert config.snapshot_max_bytes == 1_000_000_000  # §Edge cases' 1 GB


def test_an_unset_webhook_secret_is_empty_so_the_check_fails_closed() -> None:
    """`verify_signature` refuses every delivery on an empty secret, so the absence of
    the variable must not become some usable default."""
    assert TwinConfig.from_env({}).webhook_secret == ""


def test_the_github_token_variable_is_the_sensor_meshs() -> None:
    """One credential for the product, not two names for one token."""
    assert GITHUB_TOKEN_ENV_VAR == "SUDARSHAN_GITHUB_TOKEN"

    from sudarshan_sensor_mesh.config import GITHUB_TOKEN_ENV_VAR as mesh_var

    assert mesh_var == GITHUB_TOKEN_ENV_VAR


def test_every_value_can_be_overridden() -> None:
    webhook_secret = fake_secret("webhook")
    github_token = fake_secret("github-token")
    config = TwinConfig.from_env(
        {
            WEBHOOK_SECRET_ENV_VAR: webhook_secret,
            GITHUB_TOKEN_ENV_VAR: github_token,
            SYFT_PATH_ENV_VAR: "/opt/syft",
            SNAPSHOT_TIMEOUT_ENV_VAR: "30",
            SNAPSHOT_MAX_BYTES_ENV_VAR: "2048",
        }
    )

    assert config.webhook_secret == webhook_secret
    assert config.github_token == github_token
    assert config.syft_path == "/opt/syft"
    assert config.snapshot_timeout_seconds == 30.0
    assert config.snapshot_max_bytes == 2048


def test_an_empty_token_is_none_not_an_empty_string() -> None:
    """`GitCloner` treats `None` as "public clone" and any string as "use askpass"; an
    empty string would configure an askpass helper that prints nothing."""
    assert TwinConfig.from_env({GITHUB_TOKEN_ENV_VAR: ""}).github_token is None


@pytest.mark.parametrize("value", ["not-a-number", "-1", "0"])
def test_a_bad_numeric_setting_is_refused_at_startup(value: str) -> None:
    """Better a refusal at boot than a snapshot with a zero-second timeout."""
    with pytest.raises(ValueError, match=SNAPSHOT_TIMEOUT_ENV_VAR):
        TwinConfig.from_env({SNAPSHOT_TIMEOUT_ENV_VAR: value})
