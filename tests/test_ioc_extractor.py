"""Offline tests for IOC extraction and safe exports."""

import csv
import hashlib
import io
import json

from analyzers.ioc_extractor import extract_iocs
from utils.defang import defang_indicator, refang_indicator


def test_extracts_common_indicator_groups_from_synthetic_text() -> None:
    text = (
        "Please review https://login.example.invalid/verify and contact responder@example.invalid. "
        "Infra: 192.0.2.10 and 2001:db8::1. "
        f"Hashes {('a' * 32)} {('b' * 40)} {('c' * 64)} {('d' * 128)}"
    )
    result = extract_iocs(text)

    assert [item.value for item in result.urls] == ["https://login.example.invalid/verify"]
    assert "login.example.invalid" in [item.value for item in result.domains]
    assert "example.invalid" in [item.value for item in result.domains]
    assert [item.value for item in result.ipv4_addresses] == ["192.0.2.10"]
    assert [item.value for item in result.ipv6_addresses] == ["2001:db8::1"]
    assert [item.value for item in result.email_addresses] == ["responder@example.invalid"]
    assert [item.algorithm for item in result.file_hashes] == ["MD5", "SHA-1", "SHA-256", "SHA-512"]
    assert result.suspicious_hostnames[0].hostname == "login.example.invalid"


def test_extracts_defanged_urls_and_domains_without_network_use() -> None:
    result = extract_iocs("Indicator: hxxps://verify[.]example[.]invalid/path and host bad[.]invalid")

    assert "https://verify.example.invalid/path" in [item.value for item in result.urls]
    assert "hxxps://verify[.]example[.]invalid/path" == result.urls[0].defanged_value
    assert "bad.invalid" in [item.value for item in result.domains]


def test_extracts_html_anchor_destinations_without_rendering() -> None:
    result = extract_iocs(
        '<html><body><a href="https://target.invalid/a">https://display.invalid</a>'
        '<form action="https://submit.invalid/post"></form></body></html>'
    )

    assert "https://target.invalid/a" in [item.value for item in result.urls]
    assert "https://submit.invalid/post" in [item.value for item in result.urls]
    assert "https://display.invalid" in [item.value for item in result.urls]


def test_computes_hashes_from_explicit_binary_bytes() -> None:
    result = extract_iocs("", file_bytes=b"synthetic attachment")

    assert {item.algorithm: item.value for item in result.computed_file_hashes} == {
        "MD5": hashlib.md5(b"synthetic attachment", usedforsecurity=False).hexdigest(),
        "SHA-1": hashlib.sha1(b"synthetic attachment", usedforsecurity=False).hexdigest(),
        "SHA-256": hashlib.sha256(b"synthetic attachment").hexdigest(),
    }
    assert result.limitations[0].startswith("No text was supplied")


def test_deduplicates_values_and_normalizes_hash_case() -> None:
    sha256 = "A" * 64
    result = extract_iocs(f"https://example.invalid/ https://example.invalid/ {sha256} {sha256.lower()}")

    assert len(result.urls) == 1
    assert len(result.file_hashes) == 1
    assert result.file_hashes[0].value == sha256.lower()


def test_suspicious_hostname_reasons_are_contextual_not_verdicts() -> None:
    result = extract_iocs("https://xn--paypa1-4ve.invalid/login/ https://a.b.c.d.e.f.example.invalid/")

    findings = {item.hostname: item.reasons for item in result.suspicious_hostnames}
    assert any("Punycode" in reason for reasons in findings.values() for reason in reasons)
    assert any("8 labels" in reason for reasons in findings.values() for reason in reasons)
    assert all(isinstance(reason, str) for reasons in findings.values() for reason in reasons)


def test_empty_malformed_and_oversized_inputs_are_bounded() -> None:
    empty = extract_iocs("")
    assert not empty.urls
    assert any("No text" in message for message in empty.limitations)

    huge = extract_iocs("x" * (2_000_001))
    assert huge.input_truncated
    assert huge.input_characters_analyzed == 2_000_000
    assert any("truncated" in message.lower() for message in huge.limitations)

    bad_binary_arg = extract_iocs("text", file_bytes="not-bytes")  # type: ignore[arg-type]
    assert not bad_binary_arg.computed_file_hashes
    assert any("must be a bytes" in message for message in bad_binary_arg.limitations)


def test_defang_refang_helpers_round_trip_common_iocs() -> None:
    url = "https://example.invalid/login"
    email = "analyst@example.invalid"
    assert defang_indicator(url, "url") == "hxxps://example[.]invalid/login"
    assert defang_indicator(email, "email") == "analyst[@]example[.]invalid"
    assert refang_indicator("hxxps://example[.]invalid/a") == "https://example.invalid/a"


def test_json_and_csv_export_support_safe_defanging() -> None:
    result = extract_iocs("hxxps://example[.]invalid/a analyst@example.invalid =cmd@example.invalid")

    safe_json = json.loads(result.to_json(defang=True))
    assert safe_json["urls"][0]["value"] == "hxxps://example[.]invalid/a"

    rows = list(csv.DictReader(io.StringIO(result.to_csv(defang=True))))
    url_row = next(row for row in rows if row["type"] == "url")
    formula_like_email = next(row for row in rows if row["type"] == "email" and "cmd" in row["value"])
    assert url_row["value"] == "hxxps://example[.]invalid/a"
    assert formula_like_email["value"].startswith("'")
    assert formula_like_email["defanged_value"].startswith("'")


def test_safe_json_includes_limitations_and_defanged_values() -> None:
    report = extract_iocs("hxxp://example.invalid/a").to_dict(defang=True)

    assert report["urls"][0]["value"] == "hxxp://example[.]invalid/a"
    assert report["limitations"]
