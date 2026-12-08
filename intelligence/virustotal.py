"""Explicit-consent, read-only lookups against VirusTotal API v3."""

from __future__ import annotations

import base64
import os
from collections.abc import Mapping
from typing import Any

import requests

from intelligence.common import IntelResult, parse_retry_after, result
from intelligence.validators import validate_file_hash, validate_url_indicator

SOURCE = "VirusTotal"
BASE_URL = "https://www.virustotal.com/api/v3"
API_KEY_ENV = "VIRUSTOTAL_API_KEY"
TIMEOUT = (4, 12)
URL_DISCLOSURE = (
    "The full URL is sent to VirusTotal as a URL-report identifier in the HTTPS request path. "
    "VirusTotal may retain or log API lookups under its service policies. No URL scan or submission is requested."
)
HASH_DISCLOSURE = (
    "The file hash is sent to VirusTotal in an HTTPS report-lookup path. No file bytes are uploaded."
)


def _base64_url_id(value: str) -> str:
    return base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")


def _request_report(
    *,
    indicator: str,
    indicator_type: str,
    resource_path: str,
    disclosure: str,
    consent_to_share: bool,
    api_key: str | None,
    session: requests.Session | None,
) -> IntelResult:
    if not consent_to_share:
        return result(source=SOURCE, indicator_type=indicator_type, indicator=indicator,
                      status="consent_required", summary="No request sent; explicit disclosure consent is required.",
                      disclosure=disclosure)
    if not api_key:
        return result(source=SOURCE, indicator_type=indicator_type, indicator=indicator,
                      status="not_configured", summary=f"Set {API_KEY_ENV} to enable this lookup.",
                      disclosure=disclosure)

    request = session.get if session is not None else requests.get
    try:
        response = request(
            f"{BASE_URL}/{resource_path}",
            headers={"accept": "application/json", "x-apikey": api_key},
            timeout=TIMEOUT,
            allow_redirects=False,
        )
    except requests.Timeout:
        return result(source=SOURCE, indicator_type=indicator_type, indicator=indicator,
                      status="unavailable", summary="VirusTotal request timed out; no reputation result is available.", disclosure=disclosure, disclosed=True)
    except requests.RequestException as exc:
        return result(source=SOURCE, indicator_type=indicator_type, indicator=indicator,
                      status="unavailable", summary=f"VirusTotal is unavailable ({type(exc).__name__}); no reputation result is available.",
                      disclosure=disclosure, disclosed=True)

    if response.status_code == 429:
        return result(source=SOURCE, indicator_type=indicator_type, indicator=indicator,
                      status="rate_limited", summary="VirusTotal rate limit reached; no automatic retry was made.",
                      disclosure=disclosure, disclosed=True,
                      retry_after=parse_retry_after(response.headers))
    if response.status_code == 404:
        return result(source=SOURCE, indicator_type=indicator_type, indicator=indicator,
                      status="not_found", summary="No VirusTotal report was available for this indicator.",
                      disclosure=disclosure, disclosed=True)
    if response.status_code in {401, 403}:
        return result(source=SOURCE, indicator_type=indicator_type, indicator=indicator,
                      status="error", summary="VirusTotal rejected the API key or account permissions.",
                      disclosure=disclosure, disclosed=True)
    if response.status_code != 200:
        if response.status_code >= 500:
            return result(source=SOURCE, indicator_type=indicator_type, indicator=indicator,
                          status="unavailable", summary="VirusTotal is temporarily unavailable.",
                          disclosure=disclosure, disclosed=True)
        return result(source=SOURCE, indicator_type=indicator_type, indicator=indicator,
                      status="error", summary=f"VirusTotal returned HTTP {response.status_code}.",
                      disclosure=disclosure, disclosed=True)

    try:
        payload = response.json()
    except (ValueError, requests.JSONDecodeError):
        return result(source=SOURCE, indicator_type=indicator_type, indicator=indicator,
                      status="error", summary="VirusTotal returned an invalid JSON response.",
                      disclosure=disclosure, disclosed=True)
    data = payload.get("data") if isinstance(payload, Mapping) else None
    attributes = data.get("attributes") if isinstance(data, Mapping) else None
    if not isinstance(attributes, Mapping):
        return result(source=SOURCE, indicator_type=indicator_type, indicator=indicator,
                      status="error", summary="VirusTotal response did not contain report attributes.",
                      disclosure=disclosure, disclosed=True)

    raw_stats = attributes.get("last_analysis_stats", {})
    stats = {
        str(key): max(0, int(value))
        for key, value in raw_stats.items()
        if isinstance(raw_stats, Mapping) and str(key) in {"malicious", "suspicious", "harmless", "undetected", "timeout", "failure"} and isinstance(value, int)
    } if isinstance(raw_stats, Mapping) else {}
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    if malicious or suspicious:
        status = "listed"
        summary = f"VirusTotal reports {malicious} malicious and {suspicious} suspicious engine verdict(s)."
    elif any(stats.values()):
        status = "no_detections"
        summary = "No malicious or suspicious detections were reported in the available analysis; this does not prove the indicator is safe."
    else:
        status = "available"
        summary = "A VirusTotal report exists, but it contains no usable analysis counts."

    categories = attributes.get("categories", {})
    safe_categories = {
        str(key)[:80]: str(value)[:160]
        for key, value in categories.items()
        if isinstance(categories, Mapping)
    } if isinstance(categories, Mapping) else {}
    details: dict[str, Any] = {
        "last_analysis_stats": stats,
        "reputation": attributes.get("reputation") if isinstance(attributes.get("reputation"), int) else None,
        "last_analysis_date": attributes.get("last_analysis_date") if isinstance(attributes.get("last_analysis_date"), int) else None,
        "categories": safe_categories,
    }
    return result(source=SOURCE, indicator_type=indicator_type, indicator=indicator,
                  status=status, summary=summary, disclosure=disclosure,
                  details=details, disclosed=True)


def lookup_url(
    url: str,
    *,
    consent_to_share: bool = False,
    api_key: str | None = None,
    session: requests.Session | None = None,
) -> IntelResult:
    """Look up an existing URL report; never submits or scans the URL."""
    error = validate_url_indicator(url)
    if error:
        return result(source=SOURCE, indicator_type="url", indicator=url if isinstance(url, str) else "",
                      status="invalid_input", summary=error, disclosure=URL_DISCLOSURE)
    resolved_key = api_key if api_key is not None else os.getenv(API_KEY_ENV)
    return _request_report(
        indicator=url,
        indicator_type="url",
        resource_path=f"urls/{_base64_url_id(url)}",
        disclosure=URL_DISCLOSURE,
        consent_to_share=consent_to_share,
        api_key=resolved_key,
        session=session,
    )


def lookup_file_hash(
    file_hash: str,
    *,
    consent_to_share: bool = False,
    api_key: str | None = None,
    session: requests.Session | None = None,
) -> IntelResult:
    """Look up an existing file report using only an MD5/SHA-1/SHA-256 hash."""
    error = validate_file_hash(file_hash)
    if error:
        return result(source=SOURCE, indicator_type="file_hash", indicator=file_hash if isinstance(file_hash, str) else "",
                      status="invalid_input", summary=error, disclosure=HASH_DISCLOSURE)
    resolved_key = api_key if api_key is not None else os.getenv(API_KEY_ENV)
    return _request_report(
        indicator=file_hash.lower(),
        indicator_type="file_hash",
        resource_path=f"files/{file_hash.lower()}",
        disclosure=HASH_DISCLOSURE,
        consent_to_share=consent_to_share,
        api_key=resolved_key,
        session=session,
    )
