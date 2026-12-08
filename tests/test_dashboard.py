"""Headless Streamlit smoke tests; all analyzer inputs are synthetic."""

import pytest
from streamlit.testing.v1 import AppTest


@pytest.fixture(autouse=True)
def isolated_history_database(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHLENS_DB_PATH", str(tmp_path / "history.sqlite3"))


def overview_page():
    from ui.dashboard import render_overview

    render_overview()


def url_page():
    from ui.dashboard import render_url_analyzer

    render_url_analyzer()


def email_page():
    from ui.dashboard import render_email_analyzer

    render_email_analyzer()


def ioc_page():
    from ui.dashboard import render_ioc_extractor

    render_ioc_extractor()


def intel_page():
    from ui.dashboard import render_threat_intelligence

    render_threat_intelligence()


def attachment_page():
    from ui.dashboard import render_attachment_analyzer

    render_attachment_analyzer()


def settings_page():
    from ui.dashboard import render_settings

    render_settings()


def history_page():
    from ui.dashboard import render_history

    render_history()


def reports_page():
    from ui.dashboard import render_reports

    render_reports()


def reports_with_session_case_page():
    import streamlit as st

    from analyzers.url_analyzer import analyze_url
    from detection.risk_scoring import score_findings
    from ui.dashboard import render_reports

    result = analyze_url("https://paypa1.invalid/login")
    st.session_state["analysis_url"] = {
        "analysis_type": "url",
        "case_id": "PL-012345ABCDEF",
        "timestamp": "2026-12-08T10:00:00+00:00",
        "result": result,
        "risk": score_findings(result.findings),
    }
    render_reports()


def test_dashboard_entrypoint_loads_overview_without_exceptions() -> None:
    from pathlib import Path

    app = AppTest.from_file(Path(__file__).resolve().parents[1] / "app.py", default_timeout=20).run()

    assert not app.exception
    assert [item.value for item in app.title] == ["PhishLens"]


def test_url_page_analyzes_synthetic_indicator_and_shows_explanation() -> None:
    import json

    from database.db import list_analyses

    app = AppTest.from_function(url_page, default_timeout=20).run()
    app.text_area[0].set_value("https://paypa1.invalid/login")
    app.button[0].click().run()

    assert not app.exception
    assert any(item.value == "54 / 100" for item in app.metric)
    assert any("Possible brand typosquatting" in item.label for item in app.expander)
    records = list_analyses(analysis_type="url")
    assert len(records) == 1
    assert "paypa1.invalid" not in json.dumps(records[0])


def test_email_page_renders_body_only_input_without_external_calls() -> None:
    import json

    from database.db import list_analyses

    app = AppTest.from_function(email_page, default_timeout=20).run()
    app.radio[0].set_value("Paste body only")
    app.run()
    body = next(item for item in app.text_area if item.key == "email_body_only")
    body.set_value("URGENT: Your account will be suspended. Verify your account.")
    button = next(item for item in app.button if item.key == "analyze_email_body")
    button.click().run()

    assert not app.exception
    assert any("Threatening or suspension language" in item.label for item in app.expander)
    record = list_analyses(analysis_type="email")[0]
    assert "URGENT: Your account will be suspended" not in json.dumps(record)


def test_ioc_page_extracts_and_offers_defanged_downloads() -> None:
    app = AppTest.from_function(ioc_page, default_timeout=20).run()
    next(item for item in app.text_area if item.key == "ioc_text").set_value("https://login.example.invalid and 192.0.2.10")
    next(item for item in app.button if item.key == "extract_ioc_button").click().run()

    assert not app.exception
    assert {item.label for item in app.download_button} >= {"Download JSON", "Download CSV"}


def test_threat_intelligence_page_requires_indicator_scoped_consent() -> None:
    app = AppTest.from_function(intel_page, default_timeout=20).run()

    assert not app.exception
    lookup_button = next(item for item in app.button if item.key == "intel_lookup_button")
    assert lookup_button.disabled
    consent = next(item for item in app.checkbox if item.label.startswith("I understand this indicator"))
    consent.set_value(True).run()
    lookup_button = next(item for item in app.button if item.key == "intel_lookup_button")
    assert not lookup_button.disabled
    app.text_input[0].set_value("https://different.example.invalid").run()
    assert next(item for item in app.button if item.key == "intel_lookup_button").disabled


def test_attachment_and_settings_pages_load_without_starting_scans() -> None:
    attachment = AppTest.from_function(attachment_page, default_timeout=20).run()
    settings = AppTest.from_function(settings_page, default_timeout=20).run()

    assert not attachment.exception
    assert not settings.exception
    assert len(attachment.file_uploader) == 1
    assert len(settings.dataframe) == 1


def test_history_and_reports_pages_handle_empty_state() -> None:
    history = AppTest.from_function(history_page, default_timeout=20).run()
    reports = AppTest.from_function(reports_page, default_timeout=20).run()

    assert not history.exception
    assert not reports.exception
    assert any("Run an analysis" in item.value for item in history.info)
    assert any("No completed analyses" in item.value for item in reports.info)


def test_reports_page_offers_all_formats_for_a_current_session_case() -> None:
    app = AppTest.from_function(reports_with_session_case_page, default_timeout=20).run()

    assert not app.exception
    assert {item.label for item in app.download_button} >= {"Download JSON", "Download CSV", "Download HTML"}
    assert any(item.value == "54 / 100" for item in app.metric)


def test_reports_page_can_export_a_redacted_history_only_case() -> None:
    from analyzers.url_analyzer import Finding
    from database.db import create_analysis
    from detection.risk_scoring import score_findings

    finding = Finding("Synthetic finding", "low", "safe example evidence", "A synthetic observation.", "Review context.")
    create_analysis("url", score_findings((finding,)))
    app = AppTest.from_function(reports_page, default_timeout=20).run()

    assert not app.exception
    assert {item.label for item in app.download_button} >= {"Download JSON", "Download CSV", "Download HTML"}
    assert any("source indicators and intelligence results were not retained" in item.value for item in app.caption)


def test_history_page_requires_confirmation_before_deleting_a_case() -> None:
    from analyzers.url_analyzer import Finding
    from database.db import create_analysis, get_analysis
    from detection.risk_scoring import score_findings

    finding = Finding(
        "Synthetic finding", "medium", "https://private.example.invalid/path",
        "A synthetic URL was provided.", "Check it using approved sources.",
    )
    record = create_analysis("url", score_findings((finding,)))
    app = AppTest.from_function(history_page, default_timeout=20).run()

    assert not app.exception
    assert record["case_id"] in next(item for item in app.selectbox if item.key == "history_selected_case").options
    delete_button = next(item for item in app.button if item.key == f"delete_case_{record['case_id']}")
    assert delete_button.disabled

    next(item for item in app.checkbox if item.key == f"confirm_delete_{record['case_id']}").set_value(True).run()
    delete_button = next(item for item in app.button if item.key == f"delete_case_{record['case_id']}")
    assert not delete_button.disabled
    delete_button.click().run()

    assert not app.exception
    assert get_analysis(record["case_id"]) is None
