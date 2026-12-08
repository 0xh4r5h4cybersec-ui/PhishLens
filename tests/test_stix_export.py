"""Offline tests for STIX 2.1 IOC bundle generation."""

import json

import pytest
import stix2

from analyzers.ioc_extractor import extract_iocs
from reports.stix_export import build_stix_bundle, case_iocs_for_stix, generate_stix_json


def test_bundle_contains_source_observables_indicators_and_tlp_marking():
    report = extract_iocs(
        "https://login.example.invalid/verify 192.0.2.10 2001:db8::1 "
        "analyst@example.invalid " + "a" * 64
    )
    bundle = build_stix_bundle(
        report,
        case_id="PL-ABCDEF123456",
        observed_at="2026-12-08T10:00:00+05:30",
        created_at="2026-12-08T10:05:00+05:30",
        confidence=85,
        tlp="TLP:GREEN",
    )
    objects = bundle["objects"]
    by_type = {}
    for item in objects:
        by_type.setdefault(item["type"], []).append(item)

    assert bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    assert by_type["identity"][0]["name"] == "PhishLens"
    assert by_type["marking-definition"][0]["id"] == "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"
    assert len(by_type["url"]) == 1
    assert len(by_type["domain-name"]) >= 1
    assert len(by_type["ipv4-addr"]) == 1
    assert len(by_type["ipv6-addr"]) == 1
    assert len(by_type["email-addr"]) == 1
    assert len(by_type["file"]) == 1
    assert len(by_type["indicator"]) == 7

    observed = by_type["observed-data"][0]
    assert observed["first_observed"] == "2026-12-08T04:30:00Z"
    assert observed["last_observed"] == observed["first_observed"]
    assert observed["created"] == "2026-12-08T04:35:00.000Z"
    assert observed["number_observed"] == 1
    assert len(observed["object_refs"]) == 7
    assert observed["confidence"] == 85
    assert observed["object_marking_refs"] == [by_type["marking-definition"][0]["id"]]

    indicators = by_type["indicator"]
    assert all(item["created_by_ref"] == by_type["identity"][0]["id"] for item in indicators)
    assert all(item["valid_from"] == "2026-12-08T04:35:00Z" for item in indicators)
    assert all(item["created"] == "2026-12-08T04:35:00.000Z" for item in indicators)
    assert all(item["confidence"] == 85 for item in indicators)
    assert all(item["object_marking_refs"] == observed["object_marking_refs"] for item in indicators)
    assert all(item["labels"] == ["phishlens-extracted"] for item in indicators)
    assert all("indicator_types" not in item for item in indicators)
    assert all("does not establish maliciousness" in item["description"] for item in indicators)
    assert any("file:hashes.'SHA-256'" in item["pattern"] for item in indicators)
    assert len(by_type["relationship"]) == len(indicators)
    assert all(item["relationship_type"] == "based-on" for item in by_type["relationship"])
    assert all(item["target_ref"] == observed["id"] for item in by_type["relationship"])
    assert all(item["created_by_ref"] == by_type["identity"][0]["id"] for item in by_type["relationship"])
    assert isinstance(stix2.parse(json.dumps(bundle), allow_custom=False, version="2.1"), stix2.Bundle)


def test_default_confidence_is_unspecified_and_does_not_copy_risk_score():
    iocs = extract_iocs("https://example.invalid/path")
    bundle = build_stix_bundle(iocs, observed_at="2026-12-08T10:00:00Z")

    indicators = [item for item in bundle["objects"] if item["type"] == "indicator"]
    observations = [item for item in bundle["objects"] if item["type"] == "observed-data"]
    assert indicators
    assert len(observations) == 1
    assert all("confidence" not in item for item in indicators)
    assert "confidence" not in observations[0]


def test_missing_observation_time_does_not_create_observed_data_or_observation_relationships():
    bundle = build_stix_bundle(
        extract_iocs("https://example.invalid/path"),
        created_at="2026-12-08T10:05:00Z",
    )
    types = [item["type"] for item in bundle["objects"]]
    indicator = next(item for item in bundle["objects"] if item["type"] == "indicator")

    assert "observed-data" not in types
    assert "relationship" not in types
    assert indicator["valid_from"] == "2026-12-08T10:05:00Z"
    assert isinstance(stix2.parse(json.dumps(bundle), allow_custom=False, version="2.1"), stix2.Bundle)


def test_defanged_input_is_refanged_in_machine_matching_patterns():
    report = extract_iocs("hxxps://verify[.]example[.]invalid/a")
    bundle = build_stix_bundle(report)

    patterns = [item["pattern"] for item in bundle["objects"] if item["type"] == "indicator"]
    assert "https://verify.example.invalid/a" in patterns[0]
    assert "[.]" not in patterns[0]


def test_stix_url_pattern_escapes_quotes_and_percent_encodes_backslashes():
    bundle = build_stix_bundle({"urls": [{"value": "https://example.invalid/o'hara\\path"}]})
    indicator = next(item for item in bundle["objects"] if item["type"] == "indicator")

    # Backslashes are not legal raw URI path characters and are normalized to
    # %5C before the value is escaped as a STIX pattern string.
    assert indicator["pattern"] == "[url:value = 'https://example.invalid/o\\'hara%5Cpath']"


def test_sco_ids_are_deterministic_for_equal_iocs():
    first = build_stix_bundle(extract_iocs("https://example.invalid/path"))
    second = build_stix_bundle(extract_iocs("https://example.invalid/path"))
    first_ids = [item["id"] for item in first["objects"] if item["type"] == "url"]
    second_ids = [item["id"] for item in second["objects"] if item["type"] == "url"]

    assert first_ids == second_ids


def test_suspicious_hostnames_are_exported_once_as_domains():
    report = extract_iocs("https://xn--paypa1-4ve.invalid/login")
    bundle = build_stix_bundle(report)

    domains = [item["value"] for item in bundle["objects"] if item["type"] == "domain-name"]
    assert domains.count("xn--paypa1-4ve.invalid") == 1


def test_bundle_serializes_as_json_and_rejects_empty_or_invalid_indicators():
    payload = generate_stix_json(extract_iocs("https://example.invalid"))
    assert json.loads(payload)["type"] == "bundle"

    with pytest.raises(ValueError, match="No exportable"):
        build_stix_bundle({})
    with pytest.raises(ValueError, match="valid MD5"):
        build_stix_bundle({"file_hashes": [{"algorithm": "SHA-256", "value": "xyz"}]})
    with pytest.raises(ValueError, match="absolute HTTP"):
        build_stix_bundle({"urls": [{"value": "javascript:alert(1)"}]})


def test_case_iocs_are_mapped_to_supported_groups_without_inventing_observation_time():
    converted = case_iocs_for_stix({
        "extracted_iocs": {"case_indicators": [
            {"type": "url", "value": "https://example.invalid/a"},
            {"type": "sender_domain", "value": "mail.example.invalid"},
            {"type": "sha256", "value": "a" * 64},
        ]}
    })

    assert converted["urls"] == [{"value": "https://example.invalid/a"}]
    assert converted["domains"] == [{"value": "mail.example.invalid"}]
    assert converted["file_hashes"] == [{"value": "a" * 64, "algorithm": "SHA-256"}]
    bundle = build_stix_bundle(converted, case_id="CS-ABCDEF123456", created_at="2026-12-08T10:05:00Z")
    kinds = [item["type"] for item in bundle["objects"]]
    indicators = [item for item in bundle["objects"] if item["type"] == "indicator"]
    assert "observed-data" not in kinds
    assert len(indicators) == 3
    assert all("Source case: CS-ABCDEF123456" in item["description"] for item in indicators)


@pytest.mark.parametrize("confidence", [-1, 101, True, 50.5])
def test_confidence_must_be_an_integer_from_zero_to_one_hundred(confidence):
    with pytest.raises(ValueError, match="confidence must be an integer"):
        build_stix_bundle(extract_iocs("https://example.invalid"), confidence=confidence)


def test_observation_time_requires_timezone_and_valid_tlp():
    iocs = extract_iocs("https://example.invalid")

    with pytest.raises(ValueError, match="include a timezone"):
        build_stix_bundle(iocs, observed_at="2026-12-08T10:00:00")
    with pytest.raises(ValueError, match="TLP must be one of"):
        build_stix_bundle(iocs, tlp="TLP:AMBER+STRICT")
