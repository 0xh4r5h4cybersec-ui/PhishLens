"""Synthetic and offline tests for bounded batch IOC analysis."""

import csv
import json

import pytest

from analyzers.batch_analyzer import analyze_batch, analyze_batch_input, parse_batch_input


def test_batch_deduplicates_scores_urls_and_summarizes_repeated_domains():
    result = analyze_batch([
        "https://paypa1.invalid/login",
        "https://paypa1.invalid/login",
        "https://example.invalid/a",
        "https://example.invalid/b",
        "malformed value",
    ])

    assert result.submitted_count == 5
    assert result.total_indicators == 4
    assert result.duplicate_count == 1
    assert result.successfully_analyzed == 3
    assert result.invalid_indicators == 1
    typo = next(item for item in result.results if item.indicator.startswith("https://paypa1"))
    assert typo.risk.score == 54
    assert typo.risk.classification == "High"
    assert result.repeated_domains == (("example.invalid", 2),)
    assert result.high_risk_count == 1
    assert result.risk_distribution["High"] == 1


def test_text_input_extracts_multiple_ioc_types_and_preserves_single_urls():
    source = (
        "https://example.invalid/login\n"
        "192.0.2.10\n"
        "analyst@example.invalid\n"
        + "a" * 64
    )
    parsed = parse_batch_input(source, filename="synthetic.txt")
    result = analyze_batch_input(source, filename="synthetic.txt")

    assert parsed == (
        "https://example.invalid/login",
        "192.0.2.10",
        "analyst@example.invalid",
        "a" * 64,
    )
    assert {item.indicator_type for item in result.results} == {"url", "ipv4", "email", "sha256"}
    assert result.successfully_analyzed == 4


def test_csv_header_and_multiple_cells_are_supported():
    source = b"indicator,notes\r\nhttps://example.invalid/a,synthetic\r\n192.0.2.5,lab\r\n"
    result = analyze_batch_input(source, filename="synthetic.csv")

    assert [item.indicator for item in result.results] == ["https://example.invalid/a", "192.0.2.5"]


def test_json_and_csv_downloads_defang_values_and_protect_formulas():
    result = analyze_batch(["https://example.invalid/path", "=1+2"])
    payload = json.loads(result.to_json())
    csv_rows = list(csv.DictReader(result.to_csv().splitlines()))

    assert payload["results"][0]["indicator"].startswith("hxxps://")
    assert csv_rows[0]["indicator"].startswith("hxxps://")
    assert csv_rows[1]["indicator"].startswith("'=")
    assert payload["summary"]["invalid_indicators"] == 1


def test_csv_download_defangs_indicator_evidence():
    result = analyze_batch(["https://paypa1.invalid/login"])
    payload = json.loads(result.to_json(defang=True))

    assert payload["results"][0]["indicator"] == "hxxps://paypa1[.]invalid/login"
    assert "https://paypa1.invalid/login" not in json.dumps(payload)


def test_empty_invalid_utf8_oversized_and_unsupported_files_are_bounded():
    assert analyze_batch_input("").total_indicators == 0
    with pytest.raises(ValueError, match="UTF-8"):
        parse_batch_input(b"\xff", filename="bad.txt")
    with pytest.raises(ValueError, match="byte limit"):
        parse_batch_input("x" * 20, filename="large.txt", max_bytes=10)
    with pytest.raises(ValueError, match="byte limit"):
        parse_batch_input("é" * 6, filename="unicode.txt", max_bytes=10)
    with pytest.raises(ValueError, match=".txt or .csv"):
        parse_batch_input("x", filename="data.xlsx")


def test_indicator_count_and_maximum_settings_are_enforced():
    with pytest.raises(ValueError, match="2-indicator limit"):
        analyze_batch(["https://a.example.invalid", "https://b.example.invalid", "https://c.example.invalid"], max_items=2)
    with pytest.raises(ValueError, match="between 1 and 100"):
        analyze_batch([], max_items=101)


def test_url_paths_are_not_collapsed_as_duplicates_and_oversize_indicator_is_invalid():
    result = analyze_batch(["https://example.invalid/A", "https://example.invalid/a", "x" * 9000])

    assert result.total_indicators == 3
    assert result.duplicate_count == 0
    assert result.invalid_indicators == 1
    assert len(result.results[-1].indicator) == 8192
