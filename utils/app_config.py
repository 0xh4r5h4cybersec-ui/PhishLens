"""Runtime modes and bounded resource settings for PhishLens."""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum
from collections.abc import Mapping
from typing import Any

MIB = 1024 * 1024


class AppMode(str, Enum):
    """Supported deployment modes."""

    LOCAL = "local"
    DEMO = "demo"
    PRIVATE = "private"


@dataclass(frozen=True)
class ModeSelection:
    """Resolved mode plus a flag indicating whether configuration was valid."""

    mode: AppMode
    valid: bool = True
    configured_by: str = "default"


@dataclass(frozen=True)
class InputLimits:
    """Input and per-session processing limits for one operating mode."""

    max_text_characters: int
    max_email_bytes: int
    max_attachment_bytes: int
    max_url_characters: int
    max_batch_items: int
    requests_per_minute: int


_MODE_LIMITS = {
    AppMode.LOCAL: InputLimits(
        max_text_characters=2_000_000,
        max_email_bytes=2 * MIB,
        max_attachment_bytes=25 * MIB,
        max_url_characters=8_192,
        max_batch_items=100,
        requests_per_minute=60,
    ),
    AppMode.DEMO: InputLimits(
        max_text_characters=200_000,
        max_email_bytes=512 * 1024,
        max_attachment_bytes=5 * MIB,
        max_url_characters=4_096,
        max_batch_items=20,
        requests_per_minute=12,
    ),
    # Private mode is deliberately gated by the dashboard until user-scoped
    # authorization and storage have been implemented and verified.
    AppMode.PRIVATE: InputLimits(
        max_text_characters=200_000,
        max_email_bytes=512 * 1024,
        max_attachment_bytes=5 * MIB,
        max_url_characters=4_096,
        max_batch_items=20,
        requests_per_minute=12,
    ),
}


def _read_mapping_value(mapping: Any, key: str) -> Any:
    if mapping is None:
        return None
    try:
        return mapping.get(key)
    # Streamlit's SecretStore can raise StreamlitSecretNotFoundError while
    # resolving even a missing key when no secrets file is configured.
    except Exception:
        return None


def resolve_mode(
    *,
    environment: Mapping[str, str] | None = None,
    secrets: Mapping[str, Any] | None = None,
) -> ModeSelection:
    """Resolve `PHISHLENS_MODE`, defaulting safely to session-only demo mode.

    An explicit process environment setting takes precedence over Streamlit
    secrets. An invalid value fails closed to demo mode.
    """
    env = os.environ if environment is None else environment
    raw_mode = env.get("PHISHLENS_MODE")
    configured_by = "environment"
    if raw_mode is None:
        raw_mode = _read_mapping_value(secrets, "PHISHLENS_MODE")
        configured_by = "Streamlit secrets" if raw_mode is not None else "safe default"
    if raw_mode is None or (isinstance(raw_mode, str) and not raw_mode.strip()):
        return ModeSelection(AppMode.DEMO, valid=True, configured_by="safe default")
    try:
        mode = AppMode(str(raw_mode).strip().lower())
    except ValueError:
        return ModeSelection(AppMode.DEMO, valid=False, configured_by=configured_by)
    return ModeSelection(mode, valid=True, configured_by=configured_by)


def resolve_secret(
    name: str,
    *,
    environment: Mapping[str, str] | None = None,
    secrets: Mapping[str, Any] | None = None,
) -> str | None:
    """Read a credential from environment or Streamlit secrets without logging it."""
    if not isinstance(name, str) or not name or not name.replace("_", "").isalnum():
        return None
    env = os.environ if environment is None else environment
    value = env.get(name)
    if value is None:
        value = _read_mapping_value(secrets, name)
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value or None


def limits_for_mode(mode: AppMode) -> InputLimits:
    """Return bounded text, upload, batch, and request limits for a mode."""
    return _MODE_LIMITS[AppMode(mode)]
