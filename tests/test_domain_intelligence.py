"""Offline, mocked tests for consent-gated RDAP and DNS context lookups."""

import json

import pytest
import requests

from intelligence import domain_intelligence as module
from intelligence.domain_intelligence import lookup_domain_intelligence


class FakeResponse:
    def __init__(self, payload, *, status=200, headers=None):
        self.status_code = status
        self.headers = headers or {}
        self.payload = json.dumps(payload).encode()
        self.closed = False

    def iter_content(self, chunk_size=16384):
        for offset in range(0, len(self.payload), chunk_size):
            yield self.payload[offset:offset + chunk_size]

    def close(self):
        self.closed = True


class FakeSession:
    def __init__(self, *, dns_statuses=None, rdap_status=200):
        self.calls = []
        self.dns_statuses = dns_statuses or {}
        self.rdap_status = rdap_status

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if url == module.IANA_RDAP_BOOTSTRAP:
            return FakeResponse({"services": [[ ["invalid"], ["https://rdap.registry.example.invalid"] ]]})
        if url.startswith("https://rdap.registry.example.invalid/"):
            return FakeResponse({
                "events": [
                    {"eventAction": "registration", "eventDate": "2020-01-02T00:00:00Z"},
                    {"eventAction": "expiration", "eventDate": "2030-01-02T00:00:00Z"},
                ],
                "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Synthetic Registrar"]]]}],
                "nameservers": [{"ldhName": "ns1.example.invalid"}],
            }, status=self.rdap_status)
        record_code = int(kwargs["params"]["type"])
        status = self.dns_statuses.get(record_code, 0)
        answer = []
        if status == 0 and record_code == 1:
            answer = [{"type": 1, "data": "192.0.2.45"}]
        if status == 0 and record_code == 16:
            answer = [{"type": 16, "data": '"v=spf1 -all"'}]
        return FakeResponse({"Status": status, "Answer": answer})


@pytest.fixture(autouse=True)
def clear_cache():
    module._CACHE.clear()


def test_lookup_requires_consent_and_valid_domain_before_network():
    session = FakeSession()
    result = lookup_domain_intelligence("example.invalid", session=session)

    assert result.status == "consent_required"
    assert result.sources and "Potential sources" in result.sources[0]
    assert session.calls == []
    for value in ("https://example.invalid/path", "user@example.invalid", "192.0.2.10", "bad..invalid"):
        with pytest.raises(ValueError):
            lookup_domain_intelligence(value, consent_to_share=True, session=session)
    assert session.calls == []


def test_consented_lookup_uses_declared_providers_and_returns_attributed_results():
    session = FakeSession()
    result = lookup_domain_intelligence("Portal.Example.INVALID.", consent_to_share=True, session=session)

    assert result.domain == "portal.example.invalid"
    assert result.status == "available"
    assert result.rdap_status == "available"
    assert result.rdap_provider == "rdap.registry.example.invalid"
    assert result.rdap_data["registrar"] == "Synthetic Registrar"
    assert result.rdap_data["registration_date"] == "2020-01-02T00:00:00Z"
    assert result.dns_records["A"] == ("192.0.2.45",)
    assert result.dns_status["AAAA"] == "no_records"
    assert any("Cloudflare" in source for source in result.sources)
    assert len(session.calls) == 7
    assert all(call[1]["allow_redirects"] is False for call in session.calls)
    assert all(call[1]["timeout"] == (3.05, 5.0) for call in session.calls)


def test_not_found_and_provider_failure_are_not_clean_results():
    session = FakeSession(dns_statuses={1: 3, 28: 3, 15: 3, 2: 3, 16: 3}, rdap_status=404)
    result = lookup_domain_intelligence("example.invalid", consent_to_share=True, session=session)

    assert result.status == "unavailable"
    assert result.rdap_status == "not_found"
    assert all(state == "no_records" for state in result.dns_status.values())
    assert result.errors
    assert "clean" not in result.status.casefold()


def test_rate_limit_redirect_timeout_and_oversized_responses_are_distinguished(monkeypatch):
    class FailureSession:
        def __init__(self, failure):
            self.failure = failure
            self.calls = 0

        def get(self, url, **kwargs):
            self.calls += 1
            if self.failure == "timeout":
                raise requests.Timeout("synthetic timeout")
            if self.failure == "rate":
                return FakeResponse({}, status=429)
            if self.failure == "redirect":
                return FakeResponse({}, status=302)
            return FakeResponse({}, headers={"Content-Length": str(module.MAX_BOOTSTRAP_BYTES + 1)})

    for failure, expected in (
        ("timeout", "timeout"), ("rate", "rate_limited"),
        ("redirect", "redirect_not_followed"), ("large", "response_too_large"),
    ):
        result = lookup_domain_intelligence("example.invalid", consent_to_share=True, session=FailureSession(failure))
        assert result.rdap_status == expected
        assert result.status == "unavailable"


def test_only_successful_complete_results_are_cached(monkeypatch):
    first = FakeSession()
    result_a = lookup_domain_intelligence("example.invalid", consent_to_share=True, session=first)
    second = FakeSession()
    result_b = lookup_domain_intelligence("example.invalid", consent_to_share=True, session=second)

    assert result_a == result_b
    assert len(first.calls) == 7
    assert second.calls == []
