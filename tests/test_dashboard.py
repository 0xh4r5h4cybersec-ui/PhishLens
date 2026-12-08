"""Headless Streamlit smoke tests; all analyzer inputs are synthetic."""

import pytest
from streamlit.testing.v1 import AppTest


@pytest.fixture(autouse=True)
def isolated_history_database(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHLENS_DB_PATH", str(tmp_path / "history.sqlite3"))
    monkeypatch.setenv("PHISHLENS_MODE", "local")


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


def webpage_page():
    from ui.dashboard import render_webpage_source_analyzer

    render_webpage_source_analyzer()


def batch_page():
    from ui.dashboard import render_batch_investigation

    render_batch_investigation()


def graph_page():
    import streamlit as st
    from analyzers.url_analyzer import analyze_url
    from detection.risk_scoring import score_findings
    from ui.dashboard import render_ioc_relationship_graph

    result = analyze_url("https://example.invalid/login")
    st.session_state["analysis_url"] = {
        "analysis_type": "url",
        "case_id": "PL-123456ABCDEF",
        "timestamp": "2026-12-08T10:00:00+00:00",
        "result": result,
        "risk": score_findings(result.findings),
    }
    render_ioc_relationship_graph()


def intel_page():
    from ui.dashboard import render_threat_intelligence

    render_threat_intelligence()


def attachment_page():
    from ui.dashboard import render_attachment_analyzer

    render_attachment_analyzer()


def settings_page():
    from ui.dashboard import render_settings

    render_settings()


def configured_app():
    from ui.dashboard import configure_app

    configure_app()


def history_page():
    from ui.dashboard import render_history

    render_history()


def reports_page():
    from ui.dashboard import render_reports

    render_reports()


def case_management_page():
    from ui.case_management import render_case_management

    render_case_management()


def attack_page():
    import streamlit as st
    from analyzers.url_analyzer import Finding
    from ui.attack_page import render_attack_page
    from detection.risk_scoring import score_findings

    st.session_state["analysis_email"] = {
        "analysis_type": "email", "case_id": "PL-ABCDEF123456",
        "risk": score_findings((Finding("Displayed link destination does not match hyperlink", "high", "example.invalid", "Mismatch", "Inspect"),)),
        "result": type("Email", (), {"extracted_urls": ("https://example.invalid/",)})(),
    }
    render_attack_page()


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
    assert any("LOCAL INVESTIGATION WORKSPACE" in item.value for item in app.markdown)


def test_url_page_analyzes_synthetic_indicator_and_shows_explanation() -> None:
    import json

    from database.db import list_analyses

    app = AppTest.from_function(url_page, default_timeout=20).run()
    app.text_area[0].set_value("https://paypa1.invalid/login")
    app.button[0].click().run()

    assert not app.exception
    assert any("MODULE 01" in item.value for item in app.markdown)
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


def test_email_page_displays_received_header_timeline():
    app = AppTest.from_function(email_page, default_timeout=20).run()
    app.radio[0].set_value("Paste raw email").run()
    raw = next(item for item in app.text_area if item.key == "raw_email_text")
    raw.set_value(
        "From: Analyst <analyst@example.invalid>\n"
        "Received: from mx.example.invalid by edge.example.invalid; Tue, 08 Dec 2026 10:00:00 +0000\n\n"
        "Synthetic note"
    )
    next(item for item in app.button if item.key == "analyze_raw_email").click().run()

    assert not app.exception
    assert any("Received-header timeline" in item.value for item in app.subheader)
    assert app.dataframe


def test_webpage_source_page_is_static_and_shows_separate_urls_and_domains(monkeypatch):
    import ui.dashboard as dashboard

    monkeypatch.setattr(dashboard, "create_analysis", lambda *args, **kwargs: pytest.fail("webpage source was persisted unexpectedly"))
    app = AppTest.from_function(webpage_page, default_timeout=20).run()
    next(item for item in app.text_area if item.key == "webpage_source_text").set_value(
        '<title>Account login</title><form action="https://collect.example.invalid/post">'
        '<input type="password"></form><iframe src="https://frame.example.invalid" hidden></iframe>'
    )
    next(item for item in app.button if item.key == "analyze_webpage_source").click().run()

    assert not app.exception
    assert any("Password input in source" in item.label for item in app.expander)
    assert any("Extracted URLs" in item.value for item in app.subheader)
    assert any("Extracted domains" in item.value for item in app.subheader)
    assert any("Session-only source analysis" in item.value for item in app.caption)


def test_batch_page_analyzes_indicators_and_offers_safe_exports():
    app = AppTest.from_function(batch_page, default_timeout=20).run()
    next(item for item in app.text_area if item.key == "batch_text").set_value(
        "https://paypa1.invalid/login\nhttps://example.invalid/path\n192.0.2.10"
    )
    next(item for item in app.button if item.key == "analyze_batch_button").click().run()

    assert not app.exception
    assert app.dataframe
    assert any(item.value == "1 / 0" for item in app.metric)
    assert {item.label for item in app.download_button} >= {"Download batch JSON", "Download batch CSV"}
    assert all("https://paypa1.invalid" not in item.value for item in app.code)


def test_relationship_graph_page_renders_session_evidence_and_filters():
    app = AppTest.from_function(graph_page, default_timeout=20).run()

    assert not app.exception
    assert app.dataframe
    assert app.selectbox


def test_ioc_page_extracts_and_offers_defanged_downloads() -> None:
    app = AppTest.from_function(ioc_page, default_timeout=20).run()
    next(item for item in app.text_area if item.key == "ioc_text").set_value("https://login.example.invalid and 192.0.2.10")
    next(item for item in app.button if item.key == "extract_ioc_button").click().run()

    assert not app.exception
    assert {item.label for item in app.download_button} >= {"Download JSON", "Download CSV", "Download STIX 2.1 bundle"}


def test_threat_intelligence_page_requires_indicator_scoped_consent(monkeypatch) -> None:
    import ui.dashboard as dashboard

    monkeypatch.setattr(dashboard, "lookup_domain_intelligence", lambda *args, **kwargs: pytest.fail("domain lookup ran without explicit consent"))
    app = AppTest.from_function(intel_page, default_timeout=20).run()

    assert not app.exception
    lookup_button = next(item for item in app.button if item.key == "intel_lookup_button")
    assert lookup_button.disabled
    assert next(item for item in app.button if item.key == "domain_intel_lookup_button").disabled
    consent = next(item for item in app.checkbox if item.label.startswith("I understand this indicator"))
    consent.set_value(True).run()
    lookup_button = next(item for item in app.button if item.key == "intel_lookup_button")
    assert not lookup_button.disabled
    app.text_input[0].set_value("https://different.example.invalid").run()
    assert next(item for item in app.button if item.key == "intel_lookup_button").disabled


def test_domain_lookup_consent_is_bound_to_the_domain_and_click(monkeypatch):
    from intelligence.domain_intelligence import DNS_TYPES, DomainIntelligenceResult
    import ui.dashboard as dashboard

    calls = []

    def fake_lookup(domain, *, consent_to_share):
        calls.append((domain, consent_to_share))
        return DomainIntelligenceResult(
            domain=domain,
            status="partial",
            rdap_status="not_found",
            rdap_provider=None,
            rdap_data={},
            dns_provider="Mock provider",
            dns_records={record: () for record in DNS_TYPES},
            dns_status={record: "no_records" for record in DNS_TYPES},
            sources=("Mocked synthetic provider",),
        )

    monkeypatch.setattr(dashboard, "lookup_domain_intelligence", fake_lookup)
    app = AppTest.from_function(intel_page, default_timeout=20).run()
    next(item for item in app.text_input if item.key == "domain_intel_input").set_value("example.invalid").run()
    consent = next(item for item in app.checkbox if item.label.startswith("I consent to send this domain"))
    assert not consent.value
    assert next(item for item in app.button if item.key == "domain_intel_lookup_button").disabled

    consent.set_value(True).run()
    assert not next(item for item in app.button if item.key == "domain_intel_lookup_button").disabled
    next(item for item in app.text_input if item.key == "domain_intel_input").set_value("other.example.invalid").run()
    assert next(item for item in app.button if item.key == "domain_intel_lookup_button").disabled
    assert calls == []

    next(item for item in app.checkbox if item.label.startswith("I consent to send this domain")).set_value(True).run()
    next(item for item in app.button if item.key == "domain_intel_lookup_button").click().run()
    assert calls == [("other.example.invalid", True)]
    assert not app.exception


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
    assert any("No individual analyses are available yet" in item.value for item in reports.info)


def test_reports_page_offers_all_formats_for_a_current_session_case() -> None:
    app = AppTest.from_function(reports_with_session_case_page, default_timeout=20).run()

    assert not app.exception
    assert {item.label for item in app.download_button} >= {"Download JSON", "Download CSV", "Download HTML", "Download STIX 2.1 bundle"}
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
    assert any("no IOC data to export" in item.value for item in app.info)


def test_public_demo_url_analysis_keeps_results_in_session_only(tmp_path, monkeypatch):
    import ui.dashboard as dashboard

    monkeypatch.setenv("PHISHLENS_MODE", "demo")
    monkeypatch.setenv("PHISHLENS_DB_PATH", str(tmp_path / "must-not-be-created.sqlite3"))
    monkeypatch.setattr(dashboard, "create_analysis", lambda *args, **kwargs: pytest.fail("demo mode wrote to SQLite"))
    app = AppTest.from_function(url_page, default_timeout=20).run()
    app.text_area[0].set_value("https://example.invalid/login")
    app.button[0].click().run()

    assert not app.exception
    assert any("Session-only demo analysis" in item.value for item in app.caption)
    assert not (tmp_path / "must-not-be-created.sqlite3").exists()


def test_public_demo_blocks_external_lookup_and_persistent_history(monkeypatch):
    import ui.dashboard as dashboard

    monkeypatch.setenv("PHISHLENS_MODE", "demo")
    monkeypatch.setattr(dashboard, "virustotal_lookup", lambda *args, **kwargs: pytest.fail("demo made an external lookup"))
    monkeypatch.setattr(dashboard, "urlhaus_lookup", lambda *args, **kwargs: pytest.fail("demo made an external lookup"))
    monkeypatch.setattr(dashboard, "list_analyses", lambda *args, **kwargs: pytest.fail("demo read persistent history"))

    intel = AppTest.from_function(intel_page, default_timeout=20).run()
    history = AppTest.from_function(history_page, default_timeout=20).run()

    assert not intel.exception
    assert not history.exception
    assert not intel.text_input
    assert any("disabled outside Local Mode" in item.value for item in intel.info)
    assert any("Persistent analysis history is disabled" in item.value for item in history.info)


def test_private_mode_is_gated_before_dashboard_pages_render(monkeypatch):
    monkeypatch.setenv("PHISHLENS_MODE", "private")
    app = AppTest.from_function(configured_app, default_timeout=20).run()

    assert not app.exception
    assert any("Private Mode is currently disabled" in item.value for item in app.error)
    assert not app.title


def test_dashboard_defaults_to_public_demo_and_shows_privacy_notice(monkeypatch):
    monkeypatch.delenv("PHISHLENS_MODE", raising=False)
    app = AppTest.from_function(configured_app, default_timeout=20).run()

    assert not app.exception
    assert any("Public Demo Mode" in item.value for item in app.warning)
    assert any("do not enter private email" in item.value for item in app.warning)


def test_case_management_page_can_create_a_local_case():
    app = AppTest.from_function(case_management_page, default_timeout=20).run()
    assert not app.exception
    next(item for item in app.text_input if item.key == "case_create_title").set_value("Synthetic investigation").run()
    next(item for item in app.button if item.key == "case_create_button").click().run()
    assert not app.exception
    assert any("Created case CS-" in item.value for item in app.success)
    assert any("Synthetic investigation" in item.value for item in app.subheader)


def test_attack_page_shows_supported_session_mapping():
    app = AppTest.from_function(attack_page, default_timeout=20).run()
    assert not app.exception
    assert any("MITRE ATT&CK" in item.value for item in app.title)
    assert any("T1566.002" in item.label for item in app.expander)


def test_reports_page_offers_complete_local_case_downloads():
    from database.case_manager import add_case_indicator, add_case_note, create_case

    case = create_case("Synthetic report case", owner_id="local")
    add_case_indicator(case["case_id"], "domain", "example.invalid", evidence="Synthetic fixture observation", owner_id="local")
    add_case_note(case["case_id"], "Review reserved-domain evidence.", owner_id="local")
    app = AppTest.from_function(reports_page, default_timeout=20).run()

    assert not app.exception
    labels = {item.label for item in app.download_button}
    assert {"Download case JSON", "Download case CSV", "Download case HTML"} <= labels
    assert any("No individual analyses are available yet" in item.value for item in app.info)


def test_case_management_is_disabled_in_public_demo(monkeypatch, tmp_path):
    monkeypatch.setenv("PHISHLENS_MODE", "demo")
    monkeypatch.setenv("PHISHLENS_DB_PATH", str(tmp_path / "unwritten.sqlite3"))
    app = AppTest.from_function(case_management_page, default_timeout=20).run()
    assert not app.exception
    assert any("Persistent cases are available in Local Mode only" in item.value for item in app.info)
    assert not (tmp_path / "unwritten.sqlite3").exists()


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


@pytest.mark.parametrize("label", ["paypa1", "p4ypa1"])
def test_url_dashboard_lookalike_breakdown(label):
    app = AppTest.from_function(url_page, default_timeout=20).run()
    app.text_area[0].set_value(f"http://{label}.invalid/login/verify")
    app.button[0].click().run()
    assert not app.exception
    assert any(metric.value == "55 / 100" for metric in app.metric)
    labels = [item.label for item in app.expander]
    for title, points in [("Possible brand typosquatting", 50),
                          ("Credential, verification, or payment wording", 4),
                          ("Unencrypted HTTP scheme", 1)]:
        assert any(f"{title} · +{points} points" in text for text in labels)


@pytest.mark.parametrize("url, expected_status", [
    ("https://login.example.com/signin", "Ran"),
    ("http://192.0.2.1/", "Skipped"),
    ("missing-scheme.invalid", "Skipped"),
])
def test_url_coverage_lists_domain_and_external_checks(url, expected_status):
    app = AppTest.from_function(url_page, default_timeout=20).run()
    app.text_area[0].set_value(url)
    app.button(key="analyze_url_button").click().run()
    assert not app.exception
    coverage = app.dataframe[0].value.set_index("Check")["Status"].to_dict()
    assert coverage["Domain and brand comparison"] == expected_status
    assert coverage["Reputation"] == coverage["DNS and registration"] == "Skipped"


@pytest.mark.parametrize("mode", ["demo", "local"])
def test_overview_sample_walkthrough(mode, monkeypatch):
    from ui import dashboard

    monkeypatch.setenv("PHISHLENS_MODE", mode)
    monkeypatch.setattr(dashboard, "create_analysis", lambda *a, **k: pytest.fail("Demo wrote history"))
    app = AppTest.from_function(overview_page, default_timeout=20).run()
    app.button(key="run_demo_investigation").click().run()

    assert not app.exception
    assert "analysis_email" not in app.session_state
    assert any("Reply-To differs" in item.label for item in app.expander)
    assert any("Displayed link destination does not match" in item.label for item in app.expander)
    assert app.get("plotly_chart")
    assert app.get("download_button")[0].proto.label == "Download sample investigation report"


def test_local_history_feedback_and_fixture_review():
    from database.db import create_analysis, get_analysis_feedback

    analysis = create_analysis("url", {"score": 5, "classification": "Low"})
    app = AppTest.from_function(history_page, default_timeout=20).run()
    app.selectbox[2].select("Missed detection")
    app.text_area[0].set_value("Expected a brand lookalike finding")
    next(button for button in app.button if button.label == "Save feedback").click().run()
    assert get_analysis_feedback(analysis["case_id"])["disposition"] == "Missed detection"

    app.text_input(key=f"fixture_url_{analysis['case_id']}").set_value("https://example.invalid/login").run()
    assert app.get("download_button")[0].proto.disabled
    next(item for item in app.checkbox if "synthetic data" in item.label).check().run()
    assert not app.exception
    assert not app.get("download_button")[0].proto.disabled
