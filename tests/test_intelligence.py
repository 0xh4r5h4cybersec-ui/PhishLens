"""Offline tests for opt-in threat-intelligence provider lookups."""

import base64
import json

import requests

from intelligence.urlhaus import API_URL as URLHAUS_API_URL
from intelligence.urlhaus import lookup_url as lookup_urlhaus
from intelligence.virustotal import BASE_URL as VT_BASE_URL
from intelligence.virustotal import lookup_file_hash, lookup_url as lookup_vt_url


class FakeResponse:
    def __init__(self, status_code=200, payload=None, headers=None):
        self.status_code = status_code
        self._payload = payload or {}
        self.headers = headers or {}

    def json(self):
        return self._payload


class FakeSession:
    def __init__(self, response=None, error=None):
        self.response = response or FakeResponse()
        self.error = error
        self.get_calls = []
        self.post_calls = []

    def get(self, url, **kwargs):
        self.get_calls.append((url, kwargs))
        if self.error:
            raise self.error
        return self.response

    def post(self, url, **kwargs):
        self.post_calls.append((url, kwargs))
        if self.error:
            raise self.error
        return self.response


def test_virustotal_requires_explicit_consent_before_request() -> None:
    session = FakeSession()
    result = lookup_vt_url("https://example.invalid/path", consent_to_share=False, api_key="secret", session=session)

    assert result.status == "consent_required"
    assert result.disclosed_to_provider is False
    assert "full URL" in result.disclosure
    assert not session.get_calls


def test_virustotal_missing_key_is_not_a_clean_or_network_result() -> None:
    session = FakeSession()
    result = lookup_vt_url("https://example.invalid", consent_to_share=True, api_key="", session=session)

    assert result.status == "not_configured"
    assert "VIRUSTOTAL_API_KEY" in result.summary
    assert not session.get_calls


def test_virustotal_url_report_uses_read_only_report_path_and_summarizes_stats() -> None:
    session = FakeSession(FakeResponse(payload={
        "data": {"attributes": {
            "last_analysis_stats": {"malicious": 3, "suspicious": 1, "harmless": 5, "undetected": 12},
            "reputation": -2,
            "last_analysis_date": 1_700_000_000,
            "categories": {"provider": "phishing", "second": "malware"},
        }}
    }))
    url = "https://example.invalid/a?b=c"
    result = lookup_vt_url(url, consent_to_share=True, api_key="do-not-return-this", session=session)

    expected_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    assert result.status == "listed"
    assert result.disclosed_to_provider
    assert result.details["last_analysis_stats"]["malicious"] == 3
    assert session.get_calls[0][0] == f"{VT_BASE_URL}/urls/{expected_id}"
    assert session.get_calls[0][1]["allow_redirects"] is False
    assert session.get_calls[0][1]["headers"]["x-apikey"] == "do-not-return-this"
    assert "do-not-return-this" not in json.dumps(result.to_dict())


def test_virustotal_zero_counts_are_no_detections_not_a_safe_verdict() -> None:
    session = FakeSession(FakeResponse(payload={
        "data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 20}}}
    }))
    result = lookup_vt_url("https://example.invalid", consent_to_share=True, api_key="key", session=session)

    assert result.status == "no_detections"
    assert "does not prove" in result.summary


def test_virustotal_not_found_rate_limit_and_timeout_are_distinct() -> None:
    not_found = lookup_vt_url("https://example.invalid", consent_to_share=True, api_key="key", session=FakeSession(FakeResponse(404)))
    limited = lookup_vt_url("https://example.invalid", consent_to_share=True, api_key="key", session=FakeSession(FakeResponse(429, headers={"Retry-After": "30"})))
    timeout = lookup_vt_url("https://example.invalid", consent_to_share=True, api_key="key", session=FakeSession(error=requests.Timeout()))

    assert not_found.status == "not_found"
    assert limited.status == "rate_limited" and limited.retry_after_seconds == 30
    assert timeout.status == "unavailable" and "timed out" in timeout.summary


def test_virustotal_hash_lookup_accepts_hash_only_and_never_uploads_file() -> None:
    session = FakeSession(FakeResponse(404))
    digest = "A" * 64
    result = lookup_file_hash(digest, consent_to_share=True, api_key="key", session=session)

    assert result.status == "not_found"
    assert result.indicator == digest.lower()
    assert session.get_calls[0][0] == f"{VT_BASE_URL}/files/{digest.lower()}"
    assert "files" not in session.get_calls[0][1]


def test_invalid_vt_inputs_do_not_make_requests() -> None:
    session = FakeSession()
    bad_url = lookup_vt_url("file:///etc/passwd", consent_to_share=True, api_key="key", session=session)
    bad_hash = lookup_file_hash("not-a-hash", consent_to_share=True, api_key="key", session=session)

    assert bad_url.status == "invalid_input"
    assert bad_hash.status == "invalid_input"
    assert not session.get_calls


def test_urlhaus_requires_consent_and_auth_key_before_request() -> None:
    no_consent_session = FakeSession()
    no_consent = lookup_urlhaus("https://example.invalid", auth_key="secret", session=no_consent_session)
    no_key_session = FakeSession()
    no_key = lookup_urlhaus("https://example.invalid", consent_to_share=True, auth_key="", session=no_key_session)

    assert no_consent.status == "consent_required"
    assert no_key.status == "not_configured"
    assert "URLHAUS_AUTH_KEY" in no_key.summary
    assert not no_consent_session.post_calls
    assert not no_key_session.post_calls


def test_urlhaus_posts_only_the_requested_url_and_maps_record() -> None:
    session = FakeSession(FakeResponse(payload={
        "query_status": "ok",
        "id": "12345",
        "url_status": "offline",
        "threat": "malware_download",
        "host": "example.invalid",
        "date_added": "2026-01-01 00:00:00 UTC",
        "tags": ["synthetic"],
        "blacklists": {"surbl": "not listed"},
        "urlhaus_reference": "https://urlhaus.abuse.ch/url/12345/",
    }))
    target = "https://example.invalid/test"
    result = lookup_urlhaus(target, consent_to_share=True, auth_key="private-key", session=session)

    assert result.status == "listed"
    assert result.disclosed_to_provider
    assert result.details["id"] == "12345"
    assert "not phishing-only" in result.summary
    request_url, kwargs = session.post_calls[0]
    assert request_url == URLHAUS_API_URL
    assert kwargs["data"] == {"url": target}
    assert kwargs["headers"]["Auth-Key"] == "private-key"
    assert kwargs["allow_redirects"] is False
    assert "private-key" not in json.dumps(result.to_dict())


def test_urlhaus_not_listed_is_not_reported_as_clean() -> None:
    session = FakeSession(FakeResponse(payload={"query_status": "no_results"}))
    result = lookup_urlhaus("https://example.invalid", consent_to_share=True, auth_key="key", session=session)

    assert result.status == "not_listed"
    assert "does not establish" in result.summary


def test_urlhaus_rate_limit_and_non_global_ips_are_handled() -> None:
    limited = lookup_urlhaus("https://example.invalid", consent_to_share=True, auth_key="key",
                             session=FakeSession(FakeResponse(429, headers={"Retry-After": "3600"})))
    private_ip = lookup_urlhaus("http://192.168.1.2/", consent_to_share=True, auth_key="key", session=FakeSession())

    assert limited.status == "rate_limited" and limited.retry_after_seconds == 3600
    assert private_ip.status == "invalid_input"


def test_provider_errors_never_echo_credentials_or_raw_error_details() -> None:
    response = FakeResponse(403, payload={"message": "secret key invalid"})
    result = lookup_urlhaus("https://example.invalid", consent_to_share=True, auth_key="top-secret", session=FakeSession(response))

    assert result.status == "error"
    assert "top-secret" not in json.dumps(result.to_dict())
    assert "secret key invalid" not in json.dumps(result.to_dict())
