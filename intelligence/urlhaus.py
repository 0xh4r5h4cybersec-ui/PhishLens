"""Explicit-consent URL lookups against the URLhaus community API."""

from __future__ import annotations

import os
from collections.abc import Mapping

import requests

from intelligence.common import IntelResult, parse_retry_after, result
from intelligence.validators import validate_urlhaus_url

SOURCE = "URLhaus"
API_URL = "https://urlhaus-api.abuse.ch/v1/url/"
API_KEY_ENV = "URLHAUS_AUTH_KEY"
TIMEOUT = (4, 12)
DISCLOSURE = (
    "The full URL is sent in the HTTPS POST body to URLhaus for a read-only database query. "
    "The URLhaus service may retain or log API queries under its policies. This function does not submit a malware report."
)


def lookup_url(
    url: str,
    *,
    consent_to_share: bool = False,
    auth_key: str | None = None,
    session: requests.Session | None = None,
) -> IntelResult:
    """Query URLhaus for a URL record; this is not a submission operation."""
    error = validate_urlhaus_url(url)
    if error:
        return result(source=SOURCE, indicator_type="url", indicator=url if isinstance(url, str) else "",
                      status="invalid_input", summary=error, disclosure=DISCLOSURE)
    if not consent_to_share:
        return result(source=SOURCE, indicator_type="url", indicator=url,
                      status="consent_required", summary="No request sent; explicit disclosure consent is required.",
                      disclosure=DISCLOSURE)
    resolved_key = auth_key if auth_key is not None else os.getenv(API_KEY_ENV)
    if not resolved_key:
        return result(source=SOURCE, indicator_type="url", indicator=url,
                      status="not_configured", summary=f"Set {API_KEY_ENV} to enable this lookup.",
                      disclosure=DISCLOSURE)

    request = session.post if session is not None else requests.post
    try:
        response = request(
            API_URL,
            data={"url": url},
            headers={"accept": "application/json", "Auth-Key": resolved_key},
            timeout=TIMEOUT,
            allow_redirects=False,
        )
    except requests.Timeout:
        return result(source=SOURCE, indicator_type="url", indicator=url,
                      status="unavailable", summary="URLhaus request timed out; no reputation result is available.", disclosure=DISCLOSURE, disclosed=True)
    except requests.RequestException as exc:
        return result(source=SOURCE, indicator_type="url", indicator=url,
                      status="unavailable", summary=f"URLhaus is unavailable ({type(exc).__name__}); no reputation result is available.",
                      disclosure=DISCLOSURE, disclosed=True)

    if response.status_code == 429:
        return result(source=SOURCE, indicator_type="url", indicator=url,
                      status="rate_limited", summary="URLhaus rate limit reached; no automatic retry was made.",
                      disclosure=DISCLOSURE, disclosed=True,
                      retry_after=parse_retry_after(response.headers))
    if response.status_code in {401, 403}:
        return result(source=SOURCE, indicator_type="url", indicator=url,
                      status="error", summary="URLhaus rejected the Auth-Key or account permissions.",
                      disclosure=DISCLOSURE, disclosed=True)
    if response.status_code != 200:
        if response.status_code >= 500:
            return result(source=SOURCE, indicator_type="url", indicator=url,
                          status="unavailable", summary="URLhaus is temporarily unavailable.",
                          disclosure=DISCLOSURE, disclosed=True)
        return result(source=SOURCE, indicator_type="url", indicator=url,
                      status="error", summary=f"URLhaus returned HTTP {response.status_code}.",
                      disclosure=DISCLOSURE, disclosed=True)

    try:
        payload = response.json()
    except (ValueError, requests.JSONDecodeError):
        return result(source=SOURCE, indicator_type="url", indicator=url,
                      status="error", summary="URLhaus returned an invalid JSON response.",
                      disclosure=DISCLOSURE, disclosed=True)
    if not isinstance(payload, Mapping):
        return result(source=SOURCE, indicator_type="url", indicator=url,
                      status="error", summary="URLhaus response had an unexpected structure.",
                      disclosure=DISCLOSURE, disclosed=True)

    query_status = str(payload.get("query_status", "unknown"))
    if query_status == "no_results":
        return result(source=SOURCE, indicator_type="url", indicator=url,
                      status="not_listed", summary="URLhaus returned no matching malware URL record; this does not establish that the URL is safe.",
                      disclosure=DISCLOSURE, disclosed=True,
                      details={"query_status": query_status})
    if query_status == "invalid_url":
        return result(source=SOURCE, indicator_type="url", indicator=url,
                      status="invalid_input", summary="URLhaus rejected the URL format.",
                      disclosure=DISCLOSURE, disclosed=True,
                      details={"query_status": query_status})
    if query_status != "ok":
        return result(source=SOURCE, indicator_type="url", indicator=url,
                      status="error", summary=f"URLhaus query did not complete (query_status={query_status[:80]}).",
                      disclosure=DISCLOSURE, disclosed=True,
                      details={"query_status": query_status[:80]})

    raw_tags = payload.get("tags", [])
    tags = [str(tag)[:100] for tag in raw_tags[:100] if isinstance(tag, (str, int))] if isinstance(raw_tags, list) else []
    raw_blacklists = payload.get("blacklists", {})
    blacklists = {
        str(key)[:80]: str(value)[:120]
        for key, value in raw_blacklists.items()
        if isinstance(raw_blacklists, Mapping)
    } if isinstance(raw_blacklists, Mapping) else {}
    details = {
        "query_status": query_status,
        "id": str(payload.get("id", ""))[:80],
        "url_status": str(payload.get("url_status", "unknown"))[:40],
        "threat": str(payload.get("threat", ""))[:80],
        "host": str(payload.get("host", ""))[:253],
        "date_added": str(payload.get("date_added", ""))[:80],
        "last_online": str(payload.get("last_online", ""))[:80],
        "tags": tags,
        "blacklists": blacklists,
        "urlhaus_reference": str(payload.get("urlhaus_reference", ""))[:300],
    }
    return result(source=SOURCE, indicator_type="url", indicator=url,
                  status="listed", summary="URLhaus has a matching malware URL record. This database focuses on malware distribution URLs, not phishing-only pages.",
                  disclosure=DISCLOSURE, details=details, disclosed=True)
