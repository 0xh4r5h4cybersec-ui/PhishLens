"""SQLite history tests use isolated temporary files and synthetic indicators."""

import json

import pytest

from analyzers.url_analyzer import Finding
from database.db import (
    create_analysis,
    delete_analysis,
    get_analysis,
    initialize_database,
    list_analyses,
    redact_sensitive_text,
)
from detection.risk_scoring import score_findings


def _assessment(evidence: str = "synthetic evidence"):
    finding = Finding(
        title="Synthetic investigation finding",
        severity="high",
        evidence=evidence,
        explanation="Review the evidence and validate it with trusted sources.",
        next_step="Compare with a known-good reference.",
    )
    return score_findings((finding,))


def test_initializes_schema_with_private_database_file(tmp_path):
    path = initialize_database(tmp_path / "history.sqlite3")

    assert path.is_file()
    assert path.stat().st_mode & 0o777 == 0o600
    assert list_analyses(db_path=path) == []


def test_create_get_and_list_store_redacted_findings_only(tmp_path):
    db_path = tmp_path / "history.sqlite3"
    evidence = (
        "https://private.example.invalid/reset?token=case-secret, "
        "analyst.private@example.invalid 203.0.113.77 "
        "d41d8cd98f00b204e9800998ecf8427e /tmp/customer-report.pdf"
    )

    record = create_analysis("url", _assessment(evidence), db_path=db_path)
    loaded = get_analysis(record["case_id"], db_path=db_path)
    serialized = json.dumps(loaded)
    raw_db = db_path.read_bytes()

    assert record["case_id"].startswith("PL-")
    assert record["analysis_type"] == "url"
    assert record["risk_score"] == 50
    assert record["classification"] == "High"
    assert "URL analysis: 1 finding(s), classified High." == record["summary"]
    assert loaded == record
    assert record["findings"][0]["evidence_redacted"] is True
    assert "[URL redacted]" in serialized
    assert "[URL authority redacted]" in serialized
    assert "[IP redacted]" in serialized
    assert "[hash redacted]" in serialized
    assert "private.example.invalid" not in serialized
    assert "analyst.private@example.invalid" not in serialized
    assert b"case-secret" not in raw_db
    assert b"customer-report.pdf" not in raw_db
    assert b"analyst.private@example.invalid" not in raw_db
    assert len(list_analyses(analysis_type="url", db_path=db_path)) == 1
    assert list_analyses(analysis_type="email", db_path=db_path) == []


def test_email_history_never_persists_body_evidence(tmp_path):
    private_phrase = "synthetic-private-email-body-reference-8291"
    record = create_analysis("email", _assessment(private_phrase), db_path=tmp_path / "history.sqlite3")

    assert record["findings"][0]["evidence"] == "Original email evidence is not retained in local history."
    assert private_phrase not in json.dumps(record)


def test_sensitive_filename_finding_evidence_is_replaced(tmp_path):
    finding = Finding(
        title="Multiple filename extensions",
        severity="medium",
        evidence="customer-payroll.pdf.exe",
        explanation="Multiple extensions can obscure the final file type.",
        next_step="Inspect the filename safely.",
    )
    record = create_analysis("attachment", score_findings((finding,)), db_path=tmp_path / "history.sqlite3")

    assert record["findings"][0]["evidence"] == "Filename metadata redacted before storage."
    assert record["findings"][0]["evidence_redacted"] is True


def test_brand_typosquatting_evidence_does_not_persist_domain_label(tmp_path):
    finding = Finding(
        title="Possible brand typosquatting",
        severity="high",
        evidence="paypa1 is one edit from paypal",
        explanation="The domain label resembles a commonly impersonated brand.",
        next_step="Check ownership through trusted sources.",
    )
    record = create_analysis("url", score_findings((finding,)), db_path=tmp_path / "history.sqlite3")

    assert record["findings"][0]["evidence"] == "Domain similarity evidence redacted before storage."
    assert "paypa1" not in json.dumps(record)


def test_parameterized_filters_and_case_id_validation(tmp_path):
    path = tmp_path / "history.sqlite3"
    record = create_analysis("url", _assessment(), db_path=path)

    with pytest.raises(ValueError):
        list_analyses(analysis_type="url' OR 1=1 --", db_path=path)
    assert get_analysis("PL-' OR 1=1 --", db_path=path) is None
    assert delete_analysis("PL-' OR 1=1 --", db_path=path) is False
    assert get_analysis(record["case_id"], db_path=path) is not None


def test_delete_removes_only_selected_record(tmp_path):
    path = tmp_path / "history.sqlite3"
    first = create_analysis("url", _assessment(), db_path=path)
    second = create_analysis("ioc", score_findings(()), db_path=path)

    assert delete_analysis(first["case_id"], db_path=path) is True
    assert delete_analysis(first["case_id"], db_path=path) is False
    assert get_analysis(first["case_id"], db_path=path) is None
    assert get_analysis(second["case_id"], db_path=path) is not None


@pytest.mark.parametrize("analysis_type", ["", "mail", "../url", "all"])
def test_rejects_unrecognized_analysis_types(tmp_path, analysis_type):
    with pytest.raises(ValueError):
        create_analysis(analysis_type, score_findings(()), db_path=tmp_path / "history.sqlite3")


def test_redactor_handles_defanged_domains_and_leaves_non_ip_numbers():
    safe, was_redacted = redact_sensitive_text(
        "hxxps://login[.]example[.]invalid, alice:session-secret@attacker.invalid:8443, "
        "xn--bcher-kva.xn--p1ai, café.example, and 999.2.3.4"
    )

    assert "login[.]example[.]invalid" not in safe
    assert "session-secret" not in safe
    assert "xn--bcher-kva.xn--p1ai" not in safe
    assert "café.example" not in safe
    assert "999.2.3.4" in safe
    assert was_redacted is True
