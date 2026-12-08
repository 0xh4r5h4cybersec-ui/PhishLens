"""Configuration tests for safe PhishLens operating modes."""

from utils.app_config import AppMode, limits_for_mode, resolve_mode, resolve_secret


def test_mode_defaults_to_public_demo_when_unconfigured():
    selection = resolve_mode(environment={}, secrets={})

    assert selection.mode is AppMode.DEMO
    assert selection.valid is True
    assert selection.configured_by == "safe default"


def test_environment_mode_takes_precedence_over_streamlit_secrets():
    selection = resolve_mode(environment={"PHISHLENS_MODE": "local"}, secrets={"PHISHLENS_MODE": "demo"})

    assert selection.mode is AppMode.LOCAL
    assert selection.configured_by == "environment"


def test_mode_can_be_configured_from_streamlit_secrets():
    selection = resolve_mode(environment={}, secrets={"PHISHLENS_MODE": "demo"})

    assert selection.mode is AppMode.DEMO
    assert selection.configured_by == "Streamlit secrets"


def test_invalid_mode_fails_closed_to_public_demo():
    selection = resolve_mode(environment={"PHISHLENS_MODE": "production-ish"}, secrets={})

    assert selection.mode is AppMode.DEMO
    assert selection.valid is False


def test_private_mode_is_recognized_for_explicit_dashboard_gate():
    selection = resolve_mode(environment={"PHISHLENS_MODE": "private"}, secrets={})

    assert selection.mode is AppMode.PRIVATE
    assert selection.valid is True


def test_demo_limits_are_tighter_than_local_limits():
    demo = limits_for_mode(AppMode.DEMO)
    local = limits_for_mode(AppMode.LOCAL)

    assert demo.max_text_characters < local.max_text_characters
    assert demo.max_email_bytes < local.max_email_bytes
    assert demo.max_attachment_bytes < local.max_attachment_bytes
    assert demo.max_batch_items < local.max_batch_items
    assert demo.requests_per_minute < local.requests_per_minute


def test_secret_resolution_prefers_environment_without_returning_empty_values():
    assert resolve_secret("VIRUSTOTAL_API_KEY", environment={"VIRUSTOTAL_API_KEY": "  env-key  "},
                          secrets={"VIRUSTOTAL_API_KEY": "secret-key"}) == "env-key"
    assert resolve_secret("URLHAUS_AUTH_KEY", environment={}, secrets={"URLHAUS_AUTH_KEY": "toml-key"}) == "toml-key"
    assert resolve_secret("URLHAUS_AUTH_KEY", environment={"URLHAUS_AUTH_KEY": " "}, secrets={}) is None
    assert resolve_secret("bad-name; echo leaked", environment={}, secrets={}) is None
