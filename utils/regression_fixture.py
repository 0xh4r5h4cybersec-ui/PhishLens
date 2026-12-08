"""Build reviewable URL fixtures for the offline evaluation dataset."""

from urllib.parse import urlsplit

from analyzers.url_analyzer import analyze_url
from database.db import FEEDBACK_DISPOSITIONS


def build_url_fixture(value: str, disposition: str) -> dict[str, str]:
    """Accept a manually rewritten URL on a reserved domain."""
    value = value.strip()
    if disposition not in FEEDBACK_DISPOSITIONS or len(value) > 2048:
        raise ValueError("Choose a disposition and enter a synthetic URL under 2,049 characters.")
    result = analyze_url(value)
    domain = result.registrable_domain or ""
    if not result.valid or not (
        domain.endswith((".invalid", ".example", ".test"))
        or domain in {"example.com", "example.net", "example.org"}
    ):
        raise ValueError("Use an absolute HTTP or HTTPS URL on a reserved example domain.")
    parts = urlsplit(value)
    if "@" in parts.netloc or "?" in value or "#" in value:
        raise ValueError("Remove URL credentials, query strings, and fragments.")
    return {
        "id": "url-replace-with-unique-id",
        "type": "url",
        "label": "alert" if disposition == "Missed detection" else "no_alert",
        "input": value,
    }
