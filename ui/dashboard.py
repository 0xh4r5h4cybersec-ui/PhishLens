"""Streamlit pages and shared rendering for the PhishLens workbench."""

from __future__ import annotations

import hashlib
from html import escape
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

import streamlit as st

from analyzers.batch_analyzer import BatchAnalysis, analyze_batch_input
from analyzers.attachment_analyzer import analyze_attachment
from analyzers.document_analyzer import DOCUMENT_EXTENSIONS, analyze_document
from analyzers.email_analyzer import analyze_email, analyze_email_content
from analyzers.ioc_extractor import IOCReport, extract_iocs
from analyzers.url_analyzer import Finding, URLAnalysis, analyze_url
from analyzers.webpage_analyzer import WebpageAnalysis, analyze_webpage_source
from database.db import create_analysis, delete_analysis, list_analyses
from detection.risk_scoring import RiskAssessment, score_findings
from intelligence.urlhaus import DISCLOSURE as URLHAUS_DISCLOSURE
from intelligence.urlhaus import lookup_url as urlhaus_lookup
from intelligence.domain_intelligence import DNS_TYPES, DomainIntelligenceResult, lookup_domain_intelligence
from intelligence.virustotal import HASH_DISCLOSURE, URL_DISCLOSURE
from intelligence.virustotal import lookup_file_hash, lookup_url as virustotal_lookup
from reports.report_generator import build_case_report, build_report, generate_csv, generate_html, generate_json
from reports.stix_export import case_iocs_for_stix, generate_stix_json
from utils.app_config import AppMode, InputLimits, MIB, limits_for_mode, resolve_mode, resolve_secret
from utils.defang import defang_indicator
from utils.rate_limit import consume_session_request
from utils.validators import validate_text_length
from visualization.ioc_graph import MAX_GRAPH_ANALYSES, build_ioc_graph, build_plotly_figure, filter_ioc_graph, graph_node_detail
from ui.analyst_feedback import render_analyst_feedback
from ui.attack_page import render_attack_page
from ui.case_management import render_case_management

MAX_EMAIL_BYTES = 2_000_000
MAX_TEXT_CHARS = 2_000_000
MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024
REPORT_IOC_GROUPS = (
    "urls", "domains", "ipv4_addresses", "ipv6_addresses", "email_addresses",
    "file_hashes", "suspicious_hostnames", "computed_file_hashes",
)


def _streamlit_secrets() -> Any:
    try:
        return st.secrets
    except Exception:
        return {}


def _mode_selection():
    return resolve_mode(secrets=_streamlit_secrets())


def _app_mode() -> AppMode:
    return _mode_selection().mode


def _input_limits() -> InputLimits:
    return limits_for_mode(_app_mode())


def _allow_session_action() -> bool:
    limits = _input_limits()
    allowed, retry_after = consume_session_request(
        st.session_state,
        limit=limits.requests_per_minute,
    )
    if not allowed:
        st.warning(f"This browser session reached its analysis limit. Try again in about {retry_after} seconds.")
    return allowed


def _save_result(key: str, result: Any, findings: Iterable[Finding] | None = None,
                 *, risk: RiskAssessment | None = None) -> None:
    """Keep the analyzer result in-session and save only redacted risk details."""
    if risk is None:
        risk = score_findings(findings or ())
    saved: dict[str, Any] = {
        "analysis_type": key,
        "result": result,
        "risk": risk,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    if _app_mode() is AppMode.LOCAL:
        try:
            record = create_analysis(key, risk)
            saved["case_id"] = record["case_id"]
            saved["timestamp"] = record["created_at"]
        except Exception:
            saved["case_id"] = f"PL-{uuid.uuid4().hex[:12].upper()}"
            saved["history_saved"] = False
        else:
            saved["history_saved"] = True
    else:
        saved["case_id"] = f"PL-{uuid.uuid4().hex[:12].upper()}"
        saved["history_saved"] = False
    st.session_state[f"analysis_{key}"] = saved
    if saved["history_saved"]:
        st.caption(f"Saved redacted findings to local history · Case {saved['case_id']}")
    elif _app_mode() is AppMode.DEMO:
        st.caption("Session-only demo analysis · no shared history record was written.")
    else:
        st.warning("Analysis completed, but the local history record could not be saved.")


def _last_result(key: str) -> dict[str, Any] | None:
    value = st.session_state.get(f"analysis_{key}")
    return value if isinstance(value, dict) else None


def _safe_error(message: str = "Analysis could not be completed. Check the input and try again.") -> None:
    st.error(message)


def _text_limit_ok(value: object, maximum: int, field_name: str, *, max_bytes: int | None = None) -> bool:
    """Enforce text limits in the server script, even if a client bypasses widgets."""
    try:
        validate_text_length(value, maximum, field_name=field_name, max_bytes=max_bytes)
    except ValueError:
        st.warning(f"{field_name} exceeds its configured input limit. Shorten it and try again.")
        return False
    return True


def _render_header(eyebrow: str, title: str, description: str) -> None:
    st.markdown(
        f"<div class='section-eyebrow'>{escape(eyebrow.upper())}</div>",
        unsafe_allow_html=True,
    )
    st.title(title)
    st.write(description)


def _analysis_type_label(value: str) -> str:
    return {"url": "URL", "email": "Email", "attachment": "Attachment", "ioc": "IOC", "webpage": "Webpage source"}.get(value, value.title())


def _render_risk(risk: RiskAssessment, timestamp: str | None = None, case_id: str | None = None) -> None:
    score_col, classification_col = st.columns([1, 2])
    with score_col:
        st.metric("Estimated risk", f"{risk.score} / 100")
    with classification_col:
        st.metric("Classification", risk.classification)
    st.progress(risk.score / 100, text=f"{risk.classification} · heuristic estimate")
    if timestamp:
        suffix = f" · case {case_id}" if case_id else ""
        st.caption(f"Analyzed at {timestamp}{suffix} · full analyzer output remains in this session")
    if risk.category_points:
        st.caption("Points by category (after category caps)")
        st.bar_chart({name: points for name, points in risk.category_points.items()}, horizontal=True)
    with st.expander("How to read this score", expanded=False):
        st.write("The score summarizes weighted findings and configured caps. It is an estimate, not a definitive phishing or malware verdict.")
        for limitation in risk.limitations:
            st.caption(f"• {limitation}")


def _render_findings(findings: Iterable[Finding | Any]) -> None:
    items = tuple(findings)
    if not items:
        st.success("No configured heuristic findings were produced.")
        st.caption("A low or empty result does not establish that the indicator is safe.")
        return
    st.subheader("Findings and evidence")
    for index, item in enumerate(items, start=1):
        title = str(getattr(item, "title", "Finding"))
        severity = str(getattr(item, "severity", "info")).upper()
        points = f" · +{item.contribution} points" if hasattr(item, "contribution") else ""
        with st.expander(f"{severity} · {title}{points}", expanded=index == 1):
            st.markdown("**Evidence**")
            st.code(str(getattr(item, "evidence", "")), language=None)
            st.markdown("**Why it matters**")
            st.write(str(getattr(item, "explanation", "")))
            st.markdown("**Suggested next step**")
            st.write(str(getattr(item, "next_step", "")))
            if hasattr(item, "contribution"):
                st.caption(f"Risk contribution: {item.contribution} points (base {item.base_points}; category: {item.category})")


def _render_stix_download(
    iocs: Any,
    *,
    case_id: str | None,
    observed_at: str | None,
    key_prefix: str,
) -> None:
    """Render a local STIX download with explicit handling metadata."""
    tlp_labels = {
        "TLP:AMBER (organization)": "TLP:AMBER",
        "TLP:GREEN (community)": "TLP:GREEN",
        "TLP:CLEAR (public; STIX 2.1 legacy WHITE)": "TLP:CLEAR",
        "TLP:RED (named recipients)": "TLP:RED",
    }
    confidence_values = {
        "Not assessed": None,
        "Low (15)": 15,
        "Medium (50)": 50,
        "High (85)": 85,
    }
    st.subheader("STIX 2.1 export")
    st.warning(
        "This bundle contains refanged indicators and may expose sensitive investigation data. "
        "Review its contents and handling marking before sharing."
    )
    st.caption(
        "The file contains refanged indicator values for machine matching. It is created locally and is not sent to a provider. "
        "The observed time records this extraction from supplied material; it is not an Internet first-seen time. "
        "Confidence is separate from the PhishLens risk score."
    )
    safe_key = "".join(char for char in key_prefix.lower() if char.isalnum() or char in "-_") or "case"
    selected_tlp_label = st.selectbox(
        "TLP handling marking",
        tuple(tlp_labels),
        index=0,
        key=f"stix_tlp_{safe_key}",
    )
    selected_confidence = st.selectbox(
        "Confidence in extracted data",
        tuple(confidence_values),
        index=0,
        key=f"stix_confidence_{safe_key}",
        help="This is an analyst assessment of indicator extraction correctness, not a maliciousness verdict or risk score.",
    )
    try:
        payload = generate_stix_json(
            iocs,
            case_id=case_id,
            observed_at=observed_at,
            confidence=confidence_values[selected_confidence],
            tlp=tlp_labels[selected_tlp_label],
        )
    except ValueError as exc:
        st.info(str(exc))
        return
    filename_case = safe_key[:64] or "case"
    st.download_button(
        "Download STIX 2.1 bundle",
        payload,
        file_name=f"phishlens_{filename_case}.stix.json",
        mime="application/stix+json;version=2.1",
        key=f"download_stix_{safe_key}",
    )


def _show_url_details(result: URLAnalysis) -> None:
    with st.expander("Parsed URL details", expanded=False):
        st.write({
            "valid": result.valid,
            "scheme": result.scheme,
            "hostname": result.hostname,
            "registrable_domain": result.registrable_domain,
            "subdomains": list(result.subdomains),
            "domain_registration_status": result.domain_registration_status,
        })


def _show_provider_result(result: Any) -> None:
    status = result.status
    if status == "listed":
        st.error(result.summary)
    elif status in {"not_listed", "not_found", "no_detections"}:
        st.info(result.summary)
    elif status in {"unavailable", "rate_limited", "error"}:
        st.warning(result.summary)
    elif status in {"not_configured", "consent_required", "invalid_input"}:
        st.info(result.summary)
    else:
        st.info(result.summary)
    st.caption(f"Source: {result.source} · Status: {status} · Result time: {result.checked_at}")
    st.caption(result.disclosure)
    if result.retry_after_seconds is not None:
        st.caption(f"Provider requested a retry delay of {result.retry_after_seconds} seconds. PhishLens does not retry automatically.")
    if result.details:
        with st.expander("Provider details", expanded=False):
            st.json(dict(result.details))


def _render_demo_investigation() -> None:
    st.subheader("Try a sample investigation")
    if st.button("Analyze sample email", key="run_demo_investigation"):
        if _allow_session_action():
            try:
                sample_path = Path(__file__).resolve().parents[1] / "sample_data" / "demo_investigation.eml"
                result = analyze_email(sample_path.read_bytes())
                st.session_state["demo_investigation"] = {
                    "analysis_type": "email",
                    "case_id": f"PL-{uuid.uuid4().hex[:12].upper()}",
                    "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "result": result,
                    "risk": score_findings(result.findings),
                }
            except Exception:
                _safe_error("The sample investigation could not be loaded.")
    demo = st.session_state.get("demo_investigation")
    if not demo:
        return

    st.markdown("**1. Review the sender and link evidence**")
    _render_risk(demo["risk"], demo["timestamp"], demo["case_id"])
    _render_findings(demo["risk"].findings)

    st.markdown("**2. Explore the extracted indicators**")
    graph = build_ioc_graph([demo])
    st.plotly_chart(build_plotly_figure(graph.graph), width="stretch", key="demo_investigation_graph")
    st.dataframe(graph.edge_rows(), hide_index=True, width="stretch")

    st.markdown("**3. Take the report with you**")
    report = build_report("email", demo)
    st.download_button("Download sample investigation report", generate_html(report),
                       "phishlens-sample-investigation.html", "text/html", key="demo_report_download")


def _render_url_coverage(result: URLAnalysis) -> None:
    domain_available = bool(result.registrable_domain)
    with st.expander("Which checks ran?", expanded=True):
        st.dataframe([
            {"Check": "HTTP(S) URL syntax", "Status": "Ran",
             "Details": "Parsed successfully" if result.valid else "Input did not parse as a supported URL"},
            {"Check": "Host and URL text", "Status": "Ran" if result.valid else "Skipped",
             "Details": "IP, shortener, Unicode, scheme, port, URL shape, encoding, and path wording"
             if result.valid else "Requires a valid URL"},
            {"Check": "Domain and brand comparison", "Status": "Ran" if domain_available else "Skipped",
             "Details": "Subdomain depth and a limited brand list" if domain_available
             else "No registrable domain was identified"},
            {"Check": "DNS and registration", "Status": "Skipped",
             "Details": "Requires separate opt-in domain enrichment"},
            {"Check": "Reputation", "Status": "Skipped",
             "Details": "Requires a separate consented provider lookup"},
            {"Check": "Page content, redirects, and live TLS", "Status": "Skipped",
             "Details": "Passive analysis reads the URL as text"},
        ], hide_index=True, width="stretch")


def render_overview() -> None:
    mode = _app_mode()
    eyebrow = "Public demo workspace" if mode is AppMode.DEMO else "Local investigation workspace"
    _render_header(eyebrow, "PhishLens", "Explainable phishing analysis for URLs, email, attachments, and indicators.")
    st.markdown(
        "<div class='hero-panel'><div class='hero-mark'>PHISHLENS / DEFENSIVE ANALYSIS</div>"
        "<div class='hero-title'>Investigate the evidence.<br>Keep the context.</div>"
        "<div class='hero-copy'>Static first-pass checks, transparent findings, and optional consent-based reputation lookups.</div></div>",
        unsafe_allow_html=True,
    )
    session_count = sum(key.startswith("analysis_") for key in st.session_state.keys())
    first, second, third = st.columns(3)
    first.metric("Investigation tools", "6", help="URL, email, attachment, IOC, webpage source, and batch analysis")
    second.metric("External lookups", "Disabled" if mode is AppMode.DEMO else "Opt-in",
                  help="Public Demo blocks providers; Local Mode requires consent for each lookup")
    third.metric("Shared history", "Disabled" if mode is AppMode.DEMO else "SQLite · local",
                 help="Public Demo does not access SQLite. Local Mode stores redacted findings on this machine.")

    st.subheader("Start an investigation")
    guide = st.columns(4)
    guide[0].markdown("**01 · URL**\n\nParse domains and identify suspicious patterns without visiting the link.")
    guide[1].markdown("**02 · Email**\n\nReview headers, reported authentication results, message language, and hyperlinks.")
    guide[2].markdown("**03 · Attachment**\n\nIdentify signatures and hashes without launching or extracting the file.")
    guide[3].markdown("**04 · IOCs**\n\nExtract indicators and export defanged JSON or CSV for safe sharing.")

    if session_count:
        st.caption(f"{session_count} analyzer result(s) are currently held in this browser session.")
    if mode is AppMode.DEMO:
        st.info("Public Demo privacy: analysis is held only in this browser session, shared SQLite history is disabled, and external intelligence lookups are unavailable. Never enter private email or sensitive indicators here.")
    else:
        st.info("Submitted URLs are never opened. Original email bodies and attachment bytes are not saved; Local Mode history contains redacted findings and generic summaries.")

    _render_demo_investigation()


def render_url_analyzer() -> None:
    _render_header("Module 01", "URL analyzer", "Inspect a suspicious URL as text. PhishLens does not resolve the hostname, open the URL, or follow redirects.")
    st.caption("Use a synthetic or authorized indicator when learning. An external reputation lookup is a separate, consent-gated action on the Threat Intelligence page.")
    limits = _input_limits()
    url_text = st.text_area("Suspicious URL", max_chars=limits.max_url_characters, height=100,
                            placeholder="https://login.example.invalid/account/verify", key="url_input")
    if st.button("Analyze URL", type="primary", key="analyze_url_button"):
        if _text_limit_ok(url_text, limits.max_url_characters, "URL input") and _allow_session_action():
            try:
                with st.spinner("Inspecting URL text locally…"):
                    result = analyze_url(url_text)
                    risk = score_findings(result.findings)
                    _save_result("url", result, risk=risk)
            except Exception:
                _safe_error()

    stored = _last_result("url")
    if stored:
        result: URLAnalysis = stored["result"]
        _show_url_details(result)
        _render_url_coverage(result)
        _render_risk(stored["risk"], stored["timestamp"], stored.get("case_id"))
        _render_findings(stored["risk"].findings)


def render_email_analyzer() -> None:
    _render_header("Module 02", "Email analyzer", "Review headers and content as data. Authentication outcomes are reported from the message and are not independently verified.")
    limits = _input_limits()
    st.caption(f"Email inputs are limited to {limits.max_email_bytes / MIB:g} MB. The full message is analyzed in memory and is not stored by the dashboard.")
    mode = st.radio("Input type", ("Upload .eml", "Paste raw email", "Paste headers and body", "Paste body only"), horizontal=True, key="email_mode")
    result = None

    if mode == "Upload .eml":
        uploaded = st.file_uploader("Choose an .eml message", type=["eml"], max_upload_size=max(1, limits.max_email_bytes // MIB), key="email_upload")
        if st.button("Analyze email", type="primary", key="analyze_uploaded_email"):
            if uploaded is None:
                st.warning("Choose an .eml file first.")
            elif uploaded.size > limits.max_email_bytes:
                st.warning(f"The .eml file exceeds the {limits.max_email_bytes / MIB:g} MB limit for this mode.")
            elif not _allow_session_action():
                pass
            else:
                try:
                    with st.spinner("Parsing message headers and body locally…"):
                        result = analyze_email(uploaded.getvalue())
                except Exception:
                    _safe_error()
    elif mode == "Paste raw email":
        raw_email = st.text_area("Raw email source", max_chars=limits.max_text_characters, height=260,
                                 placeholder="From: ...\nTo: ...\nSubject: ...\n\nMessage body…", key="raw_email_text")
        if st.button("Analyze email", type="primary", key="analyze_raw_email"):
            if _text_limit_ok(raw_email, limits.max_text_characters, "Email text", max_bytes=limits.max_email_bytes) and _allow_session_action():
                try:
                    with st.spinner("Parsing message headers and body locally…"):
                        result = analyze_email(raw_email)
                except Exception:
                    _safe_error()
    elif mode == "Paste headers and body":
        header_limit = min(500_000, limits.max_text_characters // 4)
        body_limit = limits.max_text_characters - header_limit
        headers = st.text_area("Raw headers", max_chars=header_limit, height=170, key="email_headers_text",
                               placeholder="From: sender@example.invalid\nReply-To: ...\nAuthentication-Results: ...")
        body = st.text_area("Email body", max_chars=body_limit, height=200, key="email_body_text")
        if st.button("Analyze headers and body", type="primary", key="analyze_headers_body"):
            email_text = headers.rstrip("\r\n") + "\r\n\r\n" + body
            if _text_limit_ok(email_text, limits.max_text_characters, "Email text", max_bytes=limits.max_email_bytes) and _allow_session_action():
                try:
                    with st.spinner("Parsing message headers and body locally…"):
                        result = analyze_email(email_text)
                except Exception:
                    _safe_error()
    else:
        body = st.text_area("Email body text or HTML", max_chars=limits.max_text_characters, height=260, key="email_body_only")
        if st.button("Analyze body", type="primary", key="analyze_email_body"):
            if _text_limit_ok(body, limits.max_text_characters, "Email body", max_bytes=limits.max_email_bytes) and _allow_session_action():
                try:
                    with st.spinner("Inspecting email text locally…"):
                        result = analyze_email_content(body)
                except Exception:
                    _safe_error()

    if result is not None:
        _save_result("email", result, result.findings)
    stored = _last_result("email")
    if stored:
        result = stored["result"]
        details = {
            "Subject": result.subject,
            "From": result.from_address,
            "Reply-To": list(result.reply_to),
            "Return-Path": result.return_path,
            "Recipients": list(result.recipients),
            "Sender domain": result.sender_domain,
            "Date": result.date,
            "Message-ID": result.message_id,
            "Received header count": result.received_header_count,
            "Reported authentication results": result.authentication_results_reported,
            "Independent verification": result.authentication_independent_verification,
        }
        with st.expander("Parsed header summary", expanded=False):
            st.json(details)
        st.subheader("Received-header timeline")
        st.caption("Headers are shown in supplied order, which is commonly newest-first. Received fields are untrusted until matched to a trusted mail gateway; timestamps and hosts are parsed from the supplied text only.")
        if result.received_headers:
            st.dataframe([{
                "Header order": hop.header_order,
                "Reported timestamp": hop.received_at or "Unparsed",
                "Reported from host": hop.from_host or "—",
                "Reported by host": hop.by_host or "—",
                "Reported IP addresses": ", ".join(hop.ip_addresses) or "—",
                "Hostnames": ", ".join(hop.hostnames) or "—",
            } for hop in result.received_headers], hide_index=True, width="stretch")
            with st.expander("Supplied Received header text", expanded=False):
                for hop in result.received_headers:
                    st.caption(f"Header {hop.header_order}")
                    st.code(hop.raw_header, language=None)
        else:
            st.info("No Received headers were supplied.")
        _render_risk(stored["risk"], stored["timestamp"], stored.get("case_id"))
        _render_findings(stored["risk"].findings)
        if result.extracted_urls:
            st.subheader("Extracted URLs · passive analysis")
            rows = []
            for analysis in result.url_analyses:
                rows.append({
                    "URL": analysis.submitted_url,
                    "Hostname": analysis.hostname or "—",
                    "Registrable domain": analysis.registrable_domain or "—",
                    "Findings": len(analysis.findings),
                })
            st.dataframe(rows, hide_index=True, width="stretch")


def render_webpage_source_analyzer() -> None:
    _render_header("Module 05", "Webpage source analyzer", "Inspect saved HTML as text. PhishLens never renders the page, executes JavaScript, opens URLs, or follows redirects.")
    limits = _input_limits()
    source_limit = min(limits.max_text_characters, limits.max_attachment_bytes, 2 * MIB)
    page_url = st.text_input(
        "Optional page URL for domain comparison",
        max_chars=limits.max_url_characters,
        placeholder="https://www.example.invalid/login",
        help="This value is parsed as text only and is never opened or resolved.",
        key="webpage_context_url",
    )
    input_kind = st.radio("HTML source input", ("Paste source", "Upload .html or .htm"), horizontal=True, key="webpage_input_kind")
    source_value: str | bytes | None = None
    if input_kind == "Paste source":
        source_value = st.text_area("Saved HTML source", max_chars=limits.max_text_characters, height=280,
                                    placeholder="Paste static HTML source here. It will not be displayed as rendered content.", key="webpage_source_text")
    else:
        upload = st.file_uploader("Choose saved HTML source", type=["html", "htm"],
                                  max_upload_size=max(1, source_limit // MIB), key="webpage_source_upload")
        if upload is not None:
            source_value = upload.getvalue()
    st.caption(f"Source cap for this mode: {source_limit / MIB:g} MB. The analyzer parses bounded text and returns extracted indicators; original source is not saved to the database.")

    if st.button("Analyze saved source", type="primary", key="analyze_webpage_source"):
        if source_value is None:
            st.warning("Paste HTML source or choose an HTML file first.")
        elif isinstance(source_value, str) and not _text_limit_ok(source_value, limits.max_text_characters, "HTML source", max_bytes=source_limit):
            pass
        elif isinstance(source_value, bytes) and len(source_value) > source_limit:
            st.warning("The HTML source exceeds the configured size limit.")
        elif not _text_limit_ok(page_url, limits.max_url_characters, "Page URL"):
            pass
        elif _allow_session_action():
            try:
                with st.spinner("Parsing saved HTML source locally…"):
                    result = analyze_webpage_source(source_value, page_url=page_url or None, max_bytes=source_limit)
                risk = score_findings(result.findings)
                st.session_state["analysis_webpage"] = {
                    "analysis_type": "webpage",
                    "case_id": f"PL-{uuid.uuid4().hex[:12].upper()}",
                    "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "result": result,
                    "risk": risk,
                }
            except Exception:
                _safe_error()

    stored = _last_result("webpage")
    if not stored:
        return
    result: WebpageAnalysis = stored["result"]
    st.caption(f"Session-only source analysis · {stored['timestamp']} · {stored['case_id']}. This source type is not stored in SQLite yet.")
    st.metric("Source size", f"{result.source_size_bytes:,} bytes" if result.source_size_bytes is not None else "Over limit")
    if result.title:
        st.text(f"Parsed title: {result.title}")
    _render_risk(stored["risk"], stored["timestamp"], stored["case_id"])
    _render_findings(stored["risk"].findings)
    st.subheader(f"Extracted URLs · {len(result.extracted_urls)}")
    if result.extracted_urls:
        analysis_by_url = {item.submitted_url.casefold(): item for item in result.url_analyses}
        st.dataframe([{
            "URL (defanged)": defang_indicator(value, "url"),
            "Hostname": defang_indicator(analysis_by_url[value.casefold()].hostname or "", "domain") if value.casefold() in analysis_by_url else "—",
            "URL findings": len(analysis_by_url[value.casefold()].findings) if value.casefold() in analysis_by_url else 0,
        } for value in result.extracted_urls], hide_index=True, width="stretch")
    else:
        st.info("No absolute HTTP or HTTPS URLs were extracted.")
    st.subheader(f"Extracted domains · {len(result.extracted_domains)}")
    if result.extracted_domains:
        st.dataframe([{"Domain (defanged)": defang_indicator(value, "domain")} for value in result.extracted_domains], hide_index=True, width="stretch")
    else:
        st.info("No domains were extracted.")
    with st.expander("Static analysis limitations", expanded=False):
        for limitation in result.limitations:
            st.write(f"• {limitation}")


def render_batch_investigation() -> None:
    _render_header("Module 06", "Batch investigation", "Analyze bounded TXT, CSV, or pasted IOC lists offline. Batch mode never performs external lookups.")
    limits = _input_limits()
    max_batch_bytes = min(2 * MIB, limits.max_text_characters)
    st.caption(f"This mode accepts at most {limits.max_batch_items} indicators and {max_batch_bytes / MIB:g} MB of UTF-8 input. Duplicate indicators are counted and analyzed once.")
    input_kind = st.radio("Batch input", ("Paste indicators", "Upload TXT or CSV"), horizontal=True, key="batch_input_kind")
    pasted = ""
    upload = None
    filename = "indicators.txt"
    if input_kind == "Paste indicators":
        pasted = st.text_area("One or more URLs or IOCs", max_chars=limits.max_text_characters, height=240,
                              placeholder="https://example.invalid/login\n192.0.2.10\nanalyst@example.invalid", key="batch_text")
    else:
        upload = st.file_uploader("Choose a .txt or .csv file", type=["txt", "csv"],
                                  max_upload_size=max(1, max_batch_bytes // MIB), key="batch_upload")
        if upload is not None:
            filename = upload.name
    defang_download = st.checkbox("Defang indicators in downloads", value=True, key="batch_defang_download")

    if st.button("Analyze batch", type="primary", key="analyze_batch_button"):
        if input_kind == "Upload TXT or CSV" and upload is None:
            st.warning("Choose a TXT or CSV file first.")
        elif upload is not None and upload.size > max_batch_bytes:
            st.warning("The batch file exceeds the configured size limit.")
        elif input_kind == "Paste indicators" and not _text_limit_ok(pasted, limits.max_text_characters, "Batch input", max_bytes=max_batch_bytes):
            pass
        elif _allow_session_action():
            try:
                source = upload.getvalue() if upload is not None else pasted
                with st.spinner("Analyzing indicators locally…"):
                    result = analyze_batch_input(
                        source,
                        filename=filename,
                        max_items=limits.max_batch_items,
                        max_bytes=max_batch_bytes,
                    )
                st.session_state["batch_analysis"] = result
                st.session_state["batch_analysis_case_id"] = f"PL-{uuid.uuid4().hex[:12].upper()}"
                st.session_state["batch_analysis_timestamp"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
            except ValueError as exc:
                # Parser messages contain only limits/types, never submitted values.
                st.warning(str(exc))
            except Exception:
                _safe_error("The batch could not be analyzed. Check the input format and try again.")

    result: BatchAnalysis | None = st.session_state.get("batch_analysis")
    if result is None:
        return
    st.subheader("Batch summary")
    summary_columns = st.columns(5)
    summary_columns[0].metric("Unique indicators", result.total_indicators)
    summary_columns[1].metric("Analyzed", result.successfully_analyzed)
    summary_columns[2].metric("Invalid", result.invalid_indicators)
    summary_columns[3].metric("Duplicates", result.duplicate_count)
    summary_columns[4].metric("High / Critical", f"{result.high_risk_count} / {result.critical_count}")
    st.bar_chart(result.risk_distribution, horizontal=True)
    if result.repeated_domains:
        st.subheader("Repeated domains in this batch")
        st.dataframe([{"Domain (defanged)": defang_indicator(domain, "domain"), "Indicator count": count}
                      for domain, count in result.repeated_domains], hide_index=True, width="stretch")
        st.caption("Repeated strings are a pivot for review; they do not establish common ownership or campaign attribution.")
    st.subheader("Highest-risk indicators")
    indicator_column = "Indicator (defanged)" if defang_download else "Indicator"
    st.dataframe([{
        indicator_column: defang_indicator(item.indicator, item.indicator_type) if defang_download else item.indicator,
        "Type": item.indicator_type,
        "Valid syntax": item.valid,
        "Risk score": item.risk.score,
        "Classification": item.risk.classification,
        "Domain": defang_indicator(item.domain, "domain") if defang_download and item.domain else item.domain or "—",
    } for item in result.highest_risk], hide_index=True, width="stretch")
    st.subheader("All findings")
    for item in result.results:
        label = defang_indicator(item.indicator, item.indicator_type) if defang_download else item.indicator
        with st.expander(f"{item.risk.classification} · {label}", expanded=False):
            st.write(f"Type: {item.indicator_type} · Valid syntax: {item.valid} · Estimated score: {item.risk.score}/100")
            for finding in item.to_dict(defang=True)["findings"]:
                st.markdown(f"**{finding['severity'].upper()} · {finding['title']}**")
                st.markdown("**Evidence**")
                st.code(finding["evidence"], language=None)
                st.markdown("**Why it matters**")
                st.write(finding["explanation"])
                st.markdown("**Suggested next step**")
                st.write(finding["next_step"])
    st.download_button("Download batch JSON", result.to_json(defang=defang_download),
                       file_name="phishlens_batch.json", mime="application/json", key="batch_json_download")
    st.download_button("Download batch CSV", result.to_csv(defang=defang_download),
                       file_name="phishlens_batch.csv", mime="text/csv", key="batch_csv_download")
    with st.expander("Batch analysis limitations", expanded=False):
        for limitation in result.limitations:
            st.write(f"• {limitation}")


def render_attachment_analyzer() -> None:
    _render_header("Module 03", "Attachment analyzer", "Inspect file signatures, names, and hashes without executing, launching, or extracting the attachment.")
    limits = _input_limits()
    is_demo = _app_mode() is AppMode.DEMO
    st.caption(f"The upload stays in memory and is limited to {limits.max_attachment_bytes // MIB} MB. Optional YARA and ClamAV run locally only in Local Mode.")
    allowed = ["pdf", "docx", "docm", "doc", "xlsx", "xlsm", "xls", "pptx", "pptm", "zip", "exe", "dll", "txt", "html", "htm", "js"]
    uploaded = st.file_uploader("Choose one attachment", type=allowed, max_upload_size=max(1, limits.max_attachment_bytes // MIB), key="attachment_upload")
    yara_enabled = st.checkbox("Run the bundled YARA rule (requires yara-python)", value=False, disabled=is_demo, key="attachment_yara")
    clamav_enabled = st.checkbox("Run the local ClamAV scanner", value=False, disabled=is_demo, key="attachment_clamav")
    if st.button("Analyze attachment", type="primary", key="analyze_attachment_button"):
        if uploaded is None:
            st.warning("Choose an attachment first.")
        elif uploaded.size > limits.max_attachment_bytes:
            st.warning(f"The attachment exceeds the {limits.max_attachment_bytes // MIB} MB limit for this mode.")
        elif not _allow_session_action():
            pass
        else:
            try:
                rules_path = str(Path(__file__).resolve().parent.parent / "rules" / "custom_rules.yar") if yara_enabled else None
                with st.spinner("Identifying and hashing file bytes locally…"):
                    file_bytes = uploaded.getvalue()
                    if Path(uploaded.name).suffix.casefold() in DOCUMENT_EXTENSIONS:
                        result = analyze_document(uploaded.name, file_bytes,
                                                  yara_rules_path=rules_path, run_clamav=clamav_enabled)
                    else:
                        result = analyze_attachment(uploaded.name, file_bytes,
                                                    yara_rules_path=rules_path, run_clamav=clamav_enabled)
                _save_result("attachment", result, result.findings)
            except Exception:
                _safe_error()

    stored = _last_result("attachment")
    if stored:
        result = stored["result"]
        columns = st.columns(3)
        columns[0].metric("Detected type", result.detected_type)
        columns[1].metric("Size", f"{result.size_bytes:,} bytes")
        columns[2].metric("MIME", result.mime_type)
        st.subheader("Hashes")
        st.dataframe([{"Algorithm": name.upper(), "Digest": digest} for name, digest in result.hashes.items()], hide_index=True, width="stretch")
        if result.metadata:
            with st.expander("Static metadata", expanded=False):
                st.json(result.metadata)
        document_details = result.metadata.get("document_analysis") if isinstance(result.metadata, dict) else None
        if isinstance(document_details, dict):
            if document_details.get("urls"):
                st.subheader("Document URL indicators · passive analysis")
                st.dataframe([{
                    "URL (defanged)": defang_indicator(value, "url"),
                    "Hostname": defang_indicator(urlsplit(value).hostname or "", "domain") if urlsplit(value).hostname else "—",
                } for value in document_details["urls"]], hide_index=True, width="stretch")
            if document_details.get("limitations"):
                st.caption("Document inspection limitations: " + " · ".join(document_details["limitations"]))
        st.caption(f"YARA: {result.yara_scan.status} · ClamAV: {result.clamav_scan.status}")
        if result.yara_scan.detail:
            st.caption(result.yara_scan.detail)
        if result.clamav_scan.detail:
            st.caption(result.clamav_scan.detail)
        _render_risk(stored["risk"], stored["timestamp"], stored.get("case_id"))
        _render_findings(stored["risk"].findings)


def render_ioc_extractor() -> None:
    _render_header("Module 04", "IOC extractor", "Extract URLs, domains, IP addresses, email addresses, and hash-shaped strings from text or HTML.")
    limits = _input_limits()
    source_text = st.text_area("Email, message, or investigation notes", max_chars=limits.max_text_characters, height=240,
                               placeholder="Paste text or HTML. You can include defanged indicators such as hxxps://host[.]invalid.", key="ioc_text")
    hash_upload = st.file_uploader("Optional attachment to hash only", max_upload_size=max(1, limits.max_attachment_bytes // MIB), key="ioc_hash_upload",
                                   help="Only MD5, SHA-1, and SHA-256 are computed. The file is not decoded, scanned, or sent.")
    defang_export = st.checkbox("Defang indicators in downloadable exports", value=True, key="ioc_defang_export")
    if st.button("Extract indicators", type="primary", key="extract_ioc_button"):
        if not _text_limit_ok(source_text, limits.max_text_characters, "IOC text"):
            pass
        elif hash_upload is not None and hash_upload.size > limits.max_attachment_bytes:
            st.warning(f"The file exceeds the {limits.max_attachment_bytes // MIB} MB limit for this mode.")
        elif _allow_session_action():
            try:
                file_bytes = hash_upload.getvalue() if hash_upload is not None else None
                with st.spinner("Extracting indicators locally…"):
                    result = extract_iocs(source_text, file_bytes=file_bytes)
                    risk = score_findings((), ioc_report=result)
                    _save_result("ioc", result, risk=risk)
            except Exception:
                _safe_error()

    stored = _last_result("ioc")
    if not stored:
        return
    result: IOCReport = stored["result"]
    _render_risk(stored["risk"], stored["timestamp"], stored.get("case_id"))
    groups = (
        ("URLs", result.urls), ("Domains", result.domains),
        ("IPv4", result.ipv4_addresses), ("IPv6", result.ipv6_addresses),
        ("Email addresses", result.email_addresses),
    )
    for label, values in groups:
        with st.expander(f"{label} · {len(values)}", expanded=bool(values)):
            if values:
                st.dataframe([{
                    "Indicator": item.defanged_value if defang_export else item.value,
                    "Defanged display": item.defanged_value,
                } for item in values], hide_index=True, width="stretch")
            else:
                st.caption("No indicators of this type were extracted.")
    if result.file_hashes or result.computed_file_hashes:
        with st.expander("File hashes", expanded=True):
            st.dataframe([item.to_dict() for item in (*result.file_hashes, *result.computed_file_hashes)], hide_index=True, width="stretch")
    if result.suspicious_hostnames:
        with st.expander(f"Suspicious hostname candidates · {len(result.suspicious_hostnames)}", expanded=True):
            st.dataframe([{
                "Hostname": item.defanged_hostname if defang_export else item.hostname,
                "Heuristic reasons": "; ".join(item.reasons),
            } for item in result.suspicious_hostnames], hide_index=True, width="stretch")
    st.download_button("Download JSON", result.to_json(defang=defang_export), file_name="phishlens_iocs.json",
                       mime="application/json", key="download_ioc_json")
    st.download_button("Download CSV", result.to_csv(defang=defang_export), file_name="phishlens_iocs.csv",
                       mime="text/csv", key="download_ioc_csv")
    _render_stix_download(
        result.to_dict(defang=False),
        case_id=stored.get("case_id"),
        observed_at=stored.get("timestamp"),
        key_prefix="ioc-extractor",
    )
    with st.expander("Extraction limitations", expanded=False):
        for limitation in result.limitations:
            st.write(f"• {limitation}")


def render_ioc_relationship_graph() -> None:
    _render_header("Module 08", "IOC relationship graph", "Explore evidence-backed relationships from active analyses and locally recorded cases.")
    records: list[dict[str, Any]] = []
    for key in ("analysis_url", "analysis_email", "analysis_attachment", "analysis_ioc", "analysis_webpage"):
        record = st.session_state.get(key)
        if isinstance(record, dict) and record.get("result") is not None:
            records.append(record)
    batch = st.session_state.get("batch_analysis")
    if isinstance(batch, BatchAnalysis):
        records.append({
            "analysis_type": "batch",
            "case_id": st.session_state.get("batch_analysis_case_id", "Session batch"),
            "timestamp": st.session_state.get("batch_analysis_timestamp"),
            "result": batch,
        })
    domain_record = st.session_state.get("domain_intelligence_session")
    if isinstance(domain_record, dict) and domain_record.get("result") is not None:
        records.append(domain_record)

    if _app_mode() is AppMode.LOCAL:
        try:
            from database.case_manager import get_case, list_cases

            remaining_slots = max(0, MAX_GRAPH_ANALYSES - len(records))
            case_summaries = list_cases(owner_id="local", limit=remaining_slots) if remaining_slots else ()
            for summary in case_summaries:
                case_record = get_case(summary["case_id"], owner_id="local")
                if case_record:
                    case_record["analysis_type"] = "case"
                    records.append(case_record)
        except Exception:
            st.caption("Local case graph records could not be loaded; active session analyses remain available.")

    if not records:
        st.info("No analysis results are available in this browser session yet. Run a URL, email, attachment, webpage, IOC, batch, or domain-context analysis first.")
        st.caption("This graph uses active session data only. Redacted SQLite history does not retain enough original indicators to reconstruct relationship edges.")
        return

    case_labels = {
        str(record.get("case_id", "")): (
            f"Case · {record.get('title', 'Investigation')} · {record.get('case_id', 'session')}"
            if record.get("analysis_type") == "case" else
            f"{record.get('analysis_type', 'analysis').replace('_', ' ').title()} · {record.get('case_id', 'session')}"
        )
        for record in records
    }
    case_ids = list(case_labels)
    selected_cases = st.multiselect(
        "Cases to include",
        options=case_ids,
        default=case_ids,
        format_func=lambda value: case_labels.get(value, value),
        key="ioc_graph_case_filter",
    )
    selected_model = build_ioc_graph(records, selected_case_ids=selected_cases)
    node_types = [value for value in selected_model.node_types if value != "case"]
    selected_types = st.multiselect("IOC types to display", options=node_types, default=node_types, key="ioc_graph_type_filter")
    display_graph = filter_ioc_graph(selected_model, selected_types)
    if selected_model.truncated:
        st.warning(f"Graph size reached a display limit ({selected_model.node_count} nodes / {selected_model.edge_count} edges); some records or edges were omitted.")
    st.caption("Node color and shape show type. A red outline marks an indicator with a supporting high-or-higher analysis result. Lines are observed relationships; no shared-IP ownership or campaign attribution is inferred.")
    st.plotly_chart(build_plotly_figure(display_graph), width="stretch", key="ioc_relationship_graph_plot")

    st.subheader("Relationship evidence")
    display_model = type(selected_model)(display_graph, truncated=selected_model.truncated, limitations=selected_model.limitations)
    edge_rows = display_model.edge_rows()
    if edge_rows:
        st.dataframe(edge_rows, hide_index=True, width="stretch")
    else:
        st.info("No relationships match the selected filters.")

    node_rows = display_model.node_rows()
    if node_rows:
        st.subheader("Node details")
        labels = {
            row["id"]: f"{row['type'].replace('_', ' ').title()} · {row['indicator']}"
            for row in node_rows
        }
        chosen = st.selectbox("Select a graph node", options=list(labels), format_func=lambda value: labels[value], key="ioc_graph_node_details")
        detail = graph_node_detail(display_model, chosen)
        if detail:
            st.json(detail)
    for limitation in selected_model.limitations:
        st.caption(limitation)


def render_threat_intelligence() -> None:
    _render_header("Module 07", "Threat intelligence", "Optional reputation lookups. Every lookup requires explicit consent before an indicator leaves this machine.")
    if _app_mode() is not AppMode.LOCAL:
        st.info("External threat-intelligence lookups are disabled outside Local Mode. No indicator will be sent to VirusTotal or URLhaus from this deployment.")
        return

    secrets = _streamlit_secrets()
    vt_key = resolve_secret("VIRUSTOTAL_API_KEY", secrets=secrets)
    urlhaus_key = resolve_secret("URLHAUS_AUTH_KEY", secrets=secrets)
    limits = limits_for_mode(AppMode.LOCAL)
    provider = st.selectbox("Provider", ("VirusTotal", "URLhaus"), key="intel_provider")
    if provider == "VirusTotal":
        indicator_type = st.radio("Indicator type", ("URL", "File hash"), horizontal=True, key="vt_indicator_type")
        if indicator_type == "URL":
            value = st.text_input("URL indicator", placeholder="https://example.invalid/path",
                                  max_chars=limits.max_url_characters, key="vt_url")
            disclosure = URL_DISCLOSURE
        else:
            value = st.text_input("MD5, SHA-1, or SHA-256", max_chars=128, key="vt_hash")
            disclosure = HASH_DISCLOSURE
        configured = bool(vt_key)
    else:
        indicator_type = "URL"
        value = st.text_input("URL indicator", placeholder="https://example.invalid/path",
                              max_chars=limits.max_url_characters, key="urlhaus_url")
        disclosure = URLHAUS_DISCLOSURE
        configured = bool(urlhaus_key)

    st.info(disclosure)
    st.caption(f"Provider key configured: {'yes' if configured else 'no'} · keys are read from local environment variables or Streamlit secrets and never shown.")
    consent_scope = hashlib.sha256(f"{provider}\0{indicator_type}\0{value}".encode("utf-8", errors="replace")).hexdigest()[:16]
    consent = st.checkbox(
        "I understand this indicator will be sent to the selected provider for a read-only lookup.",
        value=False,
        key=f"intel_consent_{consent_scope}",
    )
    if st.button("Look up indicator", type="primary", disabled=not consent, key="intel_lookup_button"):
        max_indicator_length = 128 if provider == "VirusTotal" and indicator_type == "File hash" else limits.max_url_characters
        if _text_limit_ok(value, max_indicator_length, "Indicator") and _allow_session_action():
            try:
                with st.spinner(f"Querying {provider}…"):
                    if provider == "VirusTotal" and indicator_type == "URL":
                        result = virustotal_lookup(value, consent_to_share=True, api_key=vt_key)
                    elif provider == "VirusTotal":
                        result = lookup_file_hash(value, consent_to_share=True, api_key=vt_key)
                    else:
                        result = urlhaus_lookup(value, consent_to_share=True, auth_key=urlhaus_key)
                st.session_state["last_intelligence_result"] = result
            except Exception:
                _safe_error("The provider lookup could not be completed. Check provider availability and configuration.")

    result = st.session_state.get("last_intelligence_result")
    if result:
        st.divider()
        st.caption("Indicator from the most recent lookup")
        st.code(result.indicator, language=None)
        _show_provider_result(result)

    st.divider()
    st.subheader("Optional domain registration and DNS context")
    domain_value = st.text_input("Domain name", max_chars=253, placeholder="example.com", key="domain_intel_input")
    st.info(
        "After consent, PhishLens uses IANA's RDAP bootstrap list to select a TLD registry; the full domain is sent to that registry's RDAP endpoint. "
        "The full domain is also sent to Cloudflare DNS-over-HTTPS for A, AAAA, MX, NS, and TXT lookups. "
        "PhishLens does not open the domain or fetch its webpage."
    )
    domain_scope = hashlib.sha256(domain_value.strip().casefold().encode("utf-8", errors="replace")).hexdigest()[:16]
    domain_consent = st.checkbox(
        "I consent to send this domain to the disclosed RDAP and DNS providers for read-only enrichment.",
        value=False,
        key=f"domain_intel_consent_{domain_scope}",
    )
    if st.button("Look up domain context", type="primary", disabled=not domain_consent, key="domain_intel_lookup_button"):
        if _text_limit_ok(domain_value, 253, "Domain name") and _allow_session_action():
            try:
                with st.spinner("Querying RDAP and DNS providers after consent…"):
                    domain_result = lookup_domain_intelligence(domain_value, consent_to_share=True)
                st.session_state["domain_intelligence_session"] = {
                    "analysis_type": "domain_intelligence",
                    "case_id": f"PL-{uuid.uuid4().hex[:12].upper()}",
                    "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "result": domain_result,
                }
            except ValueError as exc:
                st.warning(str(exc))
            except Exception:
                _safe_error("Domain context could not be retrieved. Check provider availability and try again.")

    domain_session = st.session_state.get("domain_intelligence_session")
    if isinstance(domain_session, dict) and isinstance(domain_session.get("result"), DomainIntelligenceResult):
        domain_result = domain_session["result"]
        st.caption(f"{domain_session['timestamp']} · Status: {domain_result.status} · This enrichment is held in the current session only.")
        if domain_result.status in {"partial", "unavailable", "no_records"}:
            st.warning("Domain intelligence was partial, unavailable, or returned no records. This is not a clean reputation result.")
        st.write("Sources: " + " · ".join(domain_result.sources))
        rdap_view = {key: value for key, value in domain_result.rdap_data.items() if value not in (None, [], "")}
        st.subheader("RDAP registration data")
        st.json({"status": domain_result.rdap_status, "provider": domain_result.rdap_provider or "Unavailable", **rdap_view})
        st.subheader("DNS responses")
        st.dataframe([{
            "Record type": record_type,
            "Provider": domain_result.dns_provider,
            "Status": domain_result.dns_status.get(record_type, "unavailable"),
            "Answers": "; ".join(domain_result.dns_records.get(record_type, ())) or "—",
        } for record_type in DNS_TYPES], hide_index=True, width="stretch")
        if domain_result.errors:
            with st.expander("Provider status details", expanded=False):
                for error in domain_result.errors:
                    st.write(error)
        for limitation in domain_result.limitations:
            st.caption(limitation)


def render_history() -> None:
    _render_header("Workspace", "Analysis history", "Search local case summaries, review redacted findings, and delete individual records.")
    if _app_mode() is not AppMode.LOCAL:
        st.info("Persistent analysis history is disabled in this mode. Results exist only in the current browser session.")
        return
    st.caption("History is stored in a local SQLite database. It excludes original email bodies and attachment bytes; evidence text is redacted before saving.")
    filters = st.columns([1, 2])
    kind = filters[0].selectbox("Analysis type", ("All", "URL", "Email", "Attachment", "IOC"), key="history_type_filter")
    query = filters[1].text_input("Filter by case ID or summary", key="history_search").strip().casefold()
    try:
        records = list_analyses(analysis_type=kind.lower(), limit=1000)
    except Exception:
        st.error("Local history could not be read. Check the configured database path and file permissions.")
        return
    if query:
        records = [record for record in records if query in record["case_id"].casefold() or query in record["summary"].casefold()]
    if not records:
        st.info("No analysis records match this filter. Run an analysis to create a local case.")
        return

    st.dataframe([{
        "Case ID": record["case_id"],
        "Date (UTC)": record["created_at"],
        "Type": _analysis_type_label(record["analysis_type"]),
        "Risk": record["risk_score"],
        "Classification": record["classification"],
        "Summary": record["summary"],
    } for record in records], hide_index=True, width="stretch")
    selected_id = st.selectbox("Review case", [record["case_id"] for record in records], key="history_selected_case")
    selected = next((record for record in records if record["case_id"] == selected_id), None)
    if selected is None:
        return
    st.subheader(selected["summary"])
    st.caption(f"{selected['case_id']} · {selected['created_at']} · {_analysis_type_label(selected['analysis_type'])} analysis")
    score_col, class_col = st.columns(2)
    score_col.metric("Estimated risk", f"{selected['risk_score']} / 100")
    class_col.metric("Classification", selected["classification"])
    if selected["findings"]:
        st.subheader("Stored findings")
        for index, finding in enumerate(selected["findings"], start=1):
            with st.expander(f"{str(finding.get('severity', 'info')).upper()} · {finding.get('title', 'Finding')}", expanded=index == 1):
                st.markdown("**Evidence**")
                st.code(finding.get("evidence", ""), language=None)
                st.markdown("**Why it matters**")
                st.write(finding.get("explanation", ""))
                st.markdown("**Suggested next step**")
                st.write(finding.get("next_step", ""))
                if finding.get("evidence_redacted"):
                    st.caption("Sensitive indicator or filename evidence was redacted before storage.")
    else:
        st.caption("No findings were recorded for this case.")

    st.divider()
    render_analyst_feedback(selected_id, selected["analysis_type"])
    confirm_key = f"confirm_delete_{selected_id}"
    confirmed = st.checkbox("I confirm permanent deletion of this case record.", key=confirm_key)
    if st.button("Delete selected case", disabled=not confirmed, key=f"delete_case_{selected_id}"):
        try:
            removed = delete_analysis(selected_id)
        except Exception:
            st.error("The case could not be deleted. Check the local database permissions.")
        else:
            if removed:
                st.success("Case deleted from local history.")
                st.session_state.pop(confirm_key, None)
                st.rerun()
            else:
                st.info("This case was already removed.")


def _report_indicator_values(report: dict[str, Any]) -> set[str]:
    values: set[str] = set()

    def collect(value: Any) -> None:
        if isinstance(value, dict):
            for key in ("url", "value", "hostname", "indicator"):
                item = value.get(key)
                if isinstance(item, str) and item:
                    values.add(item.strip().casefold())
            for nested in value.values():
                if isinstance(nested, (dict, list, tuple)):
                    collect(nested)
        elif isinstance(value, (list, tuple)):
            for nested in value:
                collect(nested)

    collect(report.get("submitted_indicator_or_file", {}))
    collect(report.get("extracted_iocs", {}))
    return values


def render_reports() -> None:
    _render_header("Workspace", "Reports", "Export individual analyses or complete local investigation cases.")
    st.warning("Downloads may contain submitted URLs, email header metadata, extracted indicators and short finding evidence excerpts, or attachment filenames and hashes. They never include a complete email body or attachment bytes; handle and share reports deliberately.")

    cases: dict[str, tuple[str, dict[str, Any], bool]] = {}
    for analysis_type in ("url", "email", "attachment", "ioc", "webpage"):
        stored = _last_result(analysis_type)
        if stored:
            case_id = str(stored.get("case_id") or f"PL-{uuid.uuid4().hex[:12].upper()}")
            cases[case_id] = (analysis_type, stored, False)
    if _app_mode() is AppMode.LOCAL:
        try:
            history = list_analyses(limit=1000)
        except Exception:
            history = []
            if not cases:
                st.error("Neither active case results nor local history could be read. Check the local database path and permissions.")
                return
            st.caption("Local history could not be read; reports are available for active session results only.")
    else:
        history = []
    for record in history:
        case_id = record["case_id"]
        if case_id not in cases:
            cases[case_id] = (record["analysis_type"], record, True)

    if _app_mode() is AppMode.LOCAL:
        st.divider()
        st.subheader("Complete local case report")
        st.caption("Includes linked redacted analyses, recorded IOCs, timeline events, notes, dispositions, evidence references, and supported ATT&CK mappings. It does not invent an aggregate risk score or recover omitted source content.")
        try:
            from database.case_manager import get_case, list_cases

            case_summaries = list_cases(owner_id="local", limit=500)
            full_cases = [record for summary in case_summaries if (record := get_case(summary["case_id"], owner_id="local"))]
        except Exception:
            full_cases = []
            st.caption("Complete case records could not be read from local SQLite.")
        if full_cases:
            selected_case_id = st.selectbox(
                "Select investigation case", [item["case_id"] for item in full_cases],
                format_func=lambda value: next((f"{item['case_id']} · {item['title']} · {item['status']}" for item in full_cases if item["case_id"] == value), value),
                key="complete_case_report_select",
            )
            selected_case = next(item for item in full_cases if item["case_id"] == selected_case_id)
            try:
                case_report = build_case_report(selected_case)
            except Exception:
                st.error("The complete case report could not be generated.")
            else:
                c1, c2, c3 = st.columns(3)
                c1.metric("Linked analyses", len(case_report["linked_analyses"]))
                c2.metric("Recorded indicators", len(case_report["extracted_iocs"].get("case_indicators", [])))
                c3.metric("ATT&CK mappings", len(case_report["mitre_attack_mappings"]))
                with st.expander("Preview complete case report", expanded=False):
                    st.json(case_report)
                case_json, case_csv, case_html = st.columns(3)
                file_slug = selected_case_id.lower()
                case_json.download_button("Download case JSON", generate_json(case_report), file_name=f"phishlens_case_{file_slug}.json", mime="application/json", key=f"case_report_json_{file_slug}")
                case_csv.download_button("Download case CSV", generate_csv(case_report), file_name=f"phishlens_case_{file_slug}.csv", mime="text/csv", key=f"case_report_csv_{file_slug}")
                case_html.download_button("Download case HTML", generate_html(case_report), file_name=f"phishlens_case_{file_slug}.html", mime="text/html", key=f"case_report_html_{file_slug}")
                try:
                    case_iocs = case_iocs_for_stix(case_report)
                except ValueError:
                    st.info("This case does not contain supported indicators for a STIX export.")
                else:
                    _render_stix_download(
                        case_iocs,
                        case_id=selected_case_id,
                        observed_at=None,
                        key_prefix=f"case-report-{file_slug}",
                    )
        else:
            st.info("No local investigation cases are available for a complete case report.")

    if not cases:
        st.info("No individual analyses are available yet. A complete local case report may still be exported above if a case exists.")
        return

    labels = {
        case_id: f"{case_id} · {_analysis_type_label(kind)} · {'full session details' if not history_only else 'redacted history only'}"
        for case_id, (kind, _, history_only) in cases.items()
    }
    selected_id = st.selectbox("Choose a case", list(cases), format_func=lambda value: labels[value], key="report_case_select")
    analysis_type, source, history_only = cases[selected_id]
    intel = None
    try:
        report = build_report(analysis_type, source, history_only=history_only)
        if not history_only:
            candidate = st.session_state.get("last_intelligence_result")
            if candidate is not None and str(getattr(candidate, "indicator", "")).strip().casefold() in _report_indicator_values(report):
                intel = candidate
                report = build_report(analysis_type, source, threat_intelligence=intel)
    except Exception:
        _safe_error("The report could not be generated from this case.")
        return

    score_col, classification_col, findings_col, ioc_col = st.columns(4)
    score_col.metric("Risk score", f"{report['risk_score']} / 100")
    classification_col.metric("Classification", report["risk_classification"])
    findings_col.metric("Findings", len(report["analysis_findings"]))
    ioc_count = sum(len(report["extracted_iocs"].get(group, [])) for group in REPORT_IOC_GROUPS)
    ioc_col.metric("IOC records", ioc_count)
    if intel is not None:
        st.caption(f"A matching, already-consented lookup is included: {intel.source} · {intel.status}.")
    elif history_only:
        st.caption("This case is from persistent history; source indicators and intelligence results were not retained.")
    else:
        st.caption("No matching consented intelligence lookup is attached to this case.")

    attack_mappings = report.get("mitre_attack_mappings", [])
    st.subheader(f"MITRE ATT&CK associations · {len(attack_mappings)}")
    if attack_mappings:
        st.dataframe([{
            "Technique": f"{item['technique_id']} · {item['technique_name']}",
            "Tactic": item["tactic"], "Confidence": item["confidence"],
            "Dataset": f"{item['dataset']} {item['dataset_version']}",
        } for item in attack_mappings], hide_index=True, width="stretch")
        for item in attack_mappings:
            with st.expander(f"{item['technique_id']} evidence and interpretation"):
                st.write(item["explanation"])
                st.dataframe(item["supporting_findings"], hide_index=True, width="stretch")
                st.caption(item["relationship_note"])
                st.markdown(f"[MITRE reference]({item['reference']})")
    else:
        st.caption("No technique mapping met the configured evidence requirements. This is not proof of benign activity.")

    with st.expander("Preview report contents", expanded=False):
        st.json(report)
    json_data = generate_json(report)
    csv_data = generate_csv(report)
    html_data = generate_html(report)
    columns = st.columns(3)
    columns[0].download_button("Download JSON", json_data, file_name=f"phishlens_{selected_id.lower()}.json",
                               mime="application/json", key=f"report_json_{selected_id}")
    columns[1].download_button("Download CSV", csv_data, file_name=f"phishlens_{selected_id.lower()}.csv",
                               mime="text/csv", key=f"report_csv_{selected_id}")
    columns[2].download_button("Download HTML", html_data, file_name=f"phishlens_{selected_id.lower()}.html",
                               mime="text/html", key=f"report_html_{selected_id}")
    if history_only:
        st.subheader("STIX 2.1 export")
        st.info("This history-only case does not retain its original indicators, so there is no IOC data to export.")
    else:
        _render_stix_download(
            report["extracted_iocs"],
            case_id=report["case_id"],
            observed_at=report["analysis_date"],
            key_prefix=f"report-{selected_id}",
        )


def render_settings() -> None:
    _render_header("Workspace", "Settings", "Local processing and integration status.")
    selection = _mode_selection()
    mode = selection.mode
    limits = limits_for_mode(mode)
    if not selection.valid:
        st.warning("PHISHLENS_MODE is invalid. PhishLens is using the session-only Public Demo configuration.")
    st.subheader("Operating mode")
    st.write(f"Current mode: **{mode.value.title()}**")
    if mode is AppMode.DEMO:
        st.info("Public Demo stores no shared history and disables all external intelligence lookups. Per-session limits reduce accidental load but are not a multi-instance denial-of-service control.")
    elif mode is AppMode.LOCAL:
        st.info("Local Mode enables redacted SQLite history and optional, consent-gated threat-intelligence lookups.")
    else:
        st.warning("Private Mode is disabled. Authenticated, user-scoped case access has not been implemented or verified.")
    st.subheader("Privacy and processing")
    st.write("• URLs are parsed as text and are never opened or resolved by local analysis.")
    st.write("• Original email bodies and attachment bytes are not saved to disk by this dashboard.")
    st.write("• Local SQLite history stores generic summaries and redacted finding text; it does not store submitted URLs, sender addresses, filenames, or raw content by default.")
    st.write("• Full analyzer results remain in Streamlit session memory until the session ends.")
    st.write("• Threat-intelligence lookups are Local Mode only and require a per-lookup consent checkbox.")
    st.write("• Optional ClamAV and YARA run locally only when enabled by the analyst.")
    st.subheader("Configured providers")
    secret_store = _streamlit_secrets()
    st.dataframe([
        {"Provider": "VirusTotal", "Key variable": "VIRUSTOTAL_API_KEY", "Configured": bool(resolve_secret("VIRUSTOTAL_API_KEY", secrets=secret_store))},
        {"Provider": "URLhaus", "Key variable": "URLHAUS_AUTH_KEY", "Configured": bool(resolve_secret("URLHAUS_AUTH_KEY", secrets=secret_store))},
    ], hide_index=True, width="stretch")
    st.caption("Key values are never displayed. Local Mode reads keys from environment variables or Streamlit secrets. Public Demo Mode ignores provider keys.")
    st.subheader("Limits")
    st.write(f"Email input: {limits.max_email_bytes / MIB:g} MB · Attachment input: {limits.max_attachment_bytes // MIB} MB · Text: {limits.max_text_characters:,} characters · URL input: {limits.max_url_characters:,} characters")
    st.write(f"Analysis actions: {limits.requests_per_minute} per browser session per rolling minute.")
    st.write("Dark theme, CORS/XSRF project settings, and Streamlit's global upload ceiling are in `.streamlit/config.toml`.")


def _apply_styles() -> None:
    st.markdown(
        """<style>
        .block-container {max-width: 1440px; padding-top: 2rem; padding-bottom: 3rem;}
        [data-testid="stSidebar"] {border-right: 1px solid rgba(148,163,184,.14);}
        .section-eyebrow {display:block; box-sizing:border-box; min-height:1.35rem; padding:.12rem 0;
          margin:0 0 .35rem 0; overflow:visible; font-size:.75rem; font-weight:700;
          line-height:1.5; letter-spacing:.14em; color:#35d0ba;}
        .hero-panel {padding: 1.7rem 2rem; margin: .5rem 0 1.5rem 0; border: 1px solid rgba(53,208,186,.28); border-radius: 18px;
          background: radial-gradient(circle at 82% 16%, rgba(53,208,186,.14), transparent 34%), linear-gradient(125deg,#101b2c,#111827 60%,#0c1726);}
        .hero-mark {font: 700 .72rem ui-monospace,monospace; letter-spacing: .14em; color: #35d0ba;}
        .hero-title {font-size: clamp(2rem,4vw,3.35rem); line-height: 1.06; font-weight: 750; margin: 1rem 0 .8rem 0; color: #edf4ff;}
        .hero-copy {max-width: 42rem; color: #a8b6c8; font-size: 1.05rem;}
        [data-testid="stMetric"] {background: rgba(148,163,184,.045); padding: .8rem 1rem; border: 1px solid rgba(148,163,184,.12); border-radius: 12px;}
        div.stButton > button[kind="primary"] {border: 1px solid rgba(53,208,186,.5);}
        </style>""",
        unsafe_allow_html=True,
    )


def configure_app() -> None:
    """Configure the entrypoint and run the selected dashboard page."""
    st.set_page_config(page_title="PhishLens", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")
    _apply_styles()
    selection = _mode_selection()
    if not selection.valid:
        st.warning("PHISHLENS_MODE is invalid. PhishLens has fallen back to session-only Public Demo Mode.")
    if selection.mode is AppMode.PRIVATE:
        st.error("Private Mode is currently disabled. PhishLens does not yet have verified OIDC authentication and per-user case isolation.")
        st.info("Choose Local Mode for a private workstation or Public Demo Mode for a session-only deployment. No analysis pages are available in Private Mode.")
        return
    if selection.mode is AppMode.DEMO:
        st.warning("Public Demo Mode · do not enter private email, internal indicators, credentials, or sensitive investigation data. Results remain in this browser session only.")
    with st.sidebar:
        st.markdown("### 🛡️ PhishLens")
        st.caption("DEFENSIVE INVESTIGATION")
        st.divider()
        st.caption("Public Demo · session only" if selection.mode is AppMode.DEMO else "Local Mode · consent before lookup")

    pages = {
        "Investigate": [
            st.Page(render_overview, title="Overview", icon=":material/dashboard:", default=True),
            st.Page(render_url_analyzer, title="URL Analyzer", icon=":material/link:"),
            st.Page(render_email_analyzer, title="Email Analyzer", icon=":material/mail:"),
            st.Page(render_attachment_analyzer, title="Attachment Analyzer", icon=":material/attach_file:"),
            st.Page(render_ioc_extractor, title="IOC Extractor", icon=":material/troubleshoot:"),
            st.Page(render_webpage_source_analyzer, title="Webpage Source Analyzer", icon=":material/code:"),
            st.Page(render_batch_investigation, title="Batch Investigation", icon=":material/table_rows:"),
            st.Page(render_ioc_relationship_graph, title="IOC Relationship Graph", icon=":material/hub:"),
            st.Page(render_threat_intelligence, title="Threat Intelligence", icon=":material/public:"),
        ],
        "Workspace": [
            st.Page(render_case_management, title="Case Management", icon=":material/folder_open:"),
            st.Page(render_attack_page, title="MITRE ATT&CK", icon=":material/account_tree:"),
            st.Page(render_history, title="Analysis History", icon=":material/history:"),
            st.Page(render_reports, title="Reports", icon=":material/description:"),
            st.Page(render_settings, title="Settings", icon=":material/settings:"),
        ],
    }
    page = st.navigation(pages, position="sidebar", expanded=True)
    page.run()
