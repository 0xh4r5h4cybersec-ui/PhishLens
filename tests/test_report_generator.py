"""Offline tests for complete, safe-to-download case reports."""

import csv
import io
import json

from analyzers.attachment_analyzer import analyze_attachment
from analyzers.email_analyzer import analyze_email
from analyzers.ioc_extractor import extract_iocs
from analyzers.url_analyzer import Finding, analyze_url
from detection.risk_scoring import score_findings
from intelligence.common import result as intel_result
from reports.report_generator import build_report, generate_csv, generate_html, generate_json


def test_url_report_contains_case_risk_iocs_and_recommended_steps():
    analysis_result = analyze_url("https://paypa1.invalid/login")
    report = build_report(
        "url",
        {"case_id": "PL-012345ABCDEF", "timestamp": "2026-12-08T10:00:00+00:00",
         "result": analysis_result, "risk": score_findings(analysis_result.findings)},
        generated_at="2026-12-08T10:01:00+00:00",
    )

    assert report["case_id"] == "PL-012345ABCDEF"
    assert report["analysis_date"] == "2026-12-08T10:00:00+00:00"
    assert report["analysis_type"] == "url"
    assert report["submitted_indicator_or_file"]["url"] == "https://paypa1.invalid/login"
    assert report["risk_score"] == 54
    assert report["risk_classification"] == "High"
    assert report["analysis_findings"]
    assert report["recommended_next_steps"]
    assert report["extracted_iocs"]["urls"][0]["value"] == "https://paypa1.invalid/login"
    assert report["threat_intelligence_results"][0]["status"] == "not_linked"
    assert any("did not resolve" in item for item in report["analysis_limitations"])


def test_email_report_includes_extracted_iocs_but_not_raw_body():
    private_body = (
        "Synthetic private body phrase. Visit https://login.example.invalid/verify, "
        "call 192.0.2.45, contact responder@example.invalid, and compare " + "a" * 64
    )
    result = analyze_email(
        "From: Sender <sender@example.invalid>\n"
        "To: Analyst <analyst@example.invalid>\n"
        "Subject: Synthetic investigation\n\n" + private_body
    )
    report = build_report("email", {"case_id": "PL-AABBCCDDEEFF", "result": result,
                                     "risk": score_findings(result.findings)})
    payload = json.dumps(report)

    assert report["submitted_indicator_or_file"]["from"] == "sender@example.invalid"
    assert any(item["value"] == "https://login.example.invalid/verify" for item in report["extracted_iocs"]["urls"])
    assert any(item["value"] == "192.0.2.45" for item in report["extracted_iocs"]["ipv4_addresses"])
    assert any(item["value"] == "a" * 64 for item in report["extracted_iocs"]["file_hashes"])
    assert private_body not in payload
    assert "original email body" in " ".join(report["analysis_limitations"]).lower()


def test_attachment_and_ioc_reports_include_file_information_and_hashes():
    attachment = analyze_attachment("notes.txt", b"synthetic attachment bytes")
    attachment_report = build_report("attachment", {
        "case_id": "PL-111111111111", "result": attachment,
        "risk": score_findings(attachment.findings),
    })
    ioc_result = extract_iocs("Review hxxps://verify[.]example[.]invalid and 203.0.113.20")
    ioc_report = build_report("ioc", {
        "case_id": "PL-222222222222", "result": ioc_result,
        "risk": score_findings((), ioc_report=ioc_result),
    })

    assert attachment_report["submitted_indicator_or_file"]["filename"] == "notes.txt"
    assert attachment_report["submitted_indicator_or_file"]["hashes"]["sha256"] == attachment.hashes["sha256"]
    assert attachment_report["extracted_iocs"]["computed_file_hashes"][0]["value"] == attachment.hashes["md5"]
    assert "synthetic attachment bytes" not in json.dumps(attachment_report)
    assert ioc_report["extracted_iocs"]["ipv4_addresses"][0]["value"] == "203.0.113.20"
    assert ioc_report["extracted_iocs"]["urls"][0]["defanged_value"].startswith("hxxps://")


def test_matching_intelligence_result_is_reported_with_source_and_disclosure():
    analysis_result = analyze_url("https://example.invalid/path")
    intelligence = intel_result(
        source="VirusTotal", indicator_type="url", indicator="https://example.invalid/path",
        status="not_found", summary="No VirusTotal report was available for this indicator.",
        disclosure="The URL was sent for a read-only lookup.", disclosed=True,
    )
    report = build_report("url", {"result": analysis_result, "risk": score_findings(analysis_result.findings)},
                          threat_intelligence=intelligence)

    assert report["threat_intelligence_results"][0]["source"] == "VirusTotal"
    assert report["threat_intelligence_results"][0]["status"] == "not_found"
    assert report["threat_intelligence_results"][0]["disclosed_to_provider"] is True


def test_history_only_report_marks_unretained_details_instead_of_inventing_them():
    report = build_report("email", {
        "case_id": "PL-333333333333", "created_at": "2026-12-08T10:00:00+00:00",
        "risk_score": 25, "classification": "Medium", "findings": [],
    }, history_only=True)

    assert report["submitted_indicator_or_file"]["retention"] == "not_retained"
    assert report["extracted_iocs"]["urls"] == []
    assert report["threat_intelligence_results"][0]["status"] == "not_linked"
    assert any("not retained in SQLite" in item for item in report["analysis_limitations"])


def test_json_csv_and_html_exports_are_structured_and_safe():
    finding = Finding("Synthetic finding", "medium", "=1+1", "A synthetic <script>alert(1)</script> string.", "Review safely.")
    report = build_report("url", {
        "case_id": "PL-444444444444",
        "result": {"submitted_url": "<script>alert(1)</script>", "valid": False},
        "risk": score_findings((finding,)),
    })
    json_value = json.loads(generate_json(report))
    csv_rows = list(csv.DictReader(io.StringIO(generate_csv(report))))
    html_value = generate_html(report)
    finding_row = next(row for row in csv_rows if row["record_type"] == "finding")

    assert json_value["case_id"] == "PL-444444444444"
    assert finding_row["evidence"] == "'=1+1"
    assert "<script>" not in html_value
    assert "&lt;script&gt;" in html_value
    assert "<img" not in html_value
