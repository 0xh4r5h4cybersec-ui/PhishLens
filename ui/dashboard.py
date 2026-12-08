"""Streamlit pages and shared rendering for the PhishLens workbench."""

from __future__ import annotations

import hashlib
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import streamlit as st

from analyzers.attachment_analyzer import analyze_attachment
from analyzers.email_analyzer import analyze_email, analyze_email_content, analyze_headers
from analyzers.ioc_extractor import IOCReport, extract_iocs
from analyzers.url_analyzer import Finding, URLAnalysis, analyze_url
from database.db import create_analysis, delete_analysis, list_analyses
from detection.risk_scoring import RiskAssessment, score_findings
from intelligence.urlhaus import DISCLOSURE as URLHAUS_DISCLOSURE
from intelligence.urlhaus import lookup_url as urlhaus_lookup
from intelligence.virustotal import HASH_DISCLOSURE, URL_DISCLOSURE
from intelligence.virustotal import lookup_file_hash, lookup_url as virustotal_lookup
from reports.report_generator import build_report, generate_csv, generate_html, generate_json

MAX_EMAIL_BYTES = 2_000_000
MAX_TEXT_CHARS = 2_000_000
MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024
REPORT_IOC_GROUPS = (
    "urls", "domains", "ipv4_addresses", "ipv6_addresses", "email_addresses",
    "file_hashes", "suspicious_hostnames", "computed_file_hashes",
)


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
    try:
        record = create_analysis(key, risk)
        saved["case_id"] = record["case_id"]
        saved["timestamp"] = record["created_at"]
    except Exception:
        saved["case_id"] = f"PL-{uuid.uuid4().hex[:12].upper()}"
        saved["history_saved"] = False
    else:
        saved["history_saved"] = True
    st.session_state[f"analysis_{key}"] = saved
    if saved["history_saved"]:
        st.caption(f"Saved redacted findings to local history · Case {saved['case_id']}")
    else:
        st.warning("Analysis completed, but the local history record could not be saved.")


def _last_result(key: str) -> dict[str, Any] | None:
    value = st.session_state.get(f"analysis_{key}")
    return value if isinstance(value, dict) else None


def _safe_error(message: str = "Analysis could not be completed. Check the input and try again.") -> None:
    st.error(message)


def _render_header(eyebrow: str, title: str, description: str) -> None:
    st.caption(eyebrow.upper())
    st.title(title)
    st.write(description)


def _analysis_type_label(value: str) -> str:
    return {"url": "URL", "email": "Email", "attachment": "Attachment", "ioc": "IOC"}.get(value, value.title())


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
        with st.expander(f"{severity} · {title}", expanded=index == 1):
            st.markdown("**Evidence**")
            st.code(str(getattr(item, "evidence", "")), language=None)
            st.markdown("**Why it matters**")
            st.write(str(getattr(item, "explanation", "")))
            st.markdown("**Suggested next step**")
            st.write(str(getattr(item, "next_step", "")))
            if hasattr(item, "contribution"):
                st.caption(f"Risk contribution: {item.contribution} points (base {item.base_points}; category: {item.category})")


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


def render_overview() -> None:
    _render_header("Local investigation workspace", "PhishLens", "Explainable phishing analysis for URLs, email, attachments, and indicators.")
    st.markdown(
        "<div class='hero-panel'><div class='hero-mark'>PHISHLENS / DEFENSIVE ANALYSIS</div>"
        "<div class='hero-title'>Investigate the evidence.<br>Keep the context.</div>"
        "<div class='hero-copy'>Static first-pass checks, transparent findings, and optional consent-based reputation lookups.</div></div>",
        unsafe_allow_html=True,
    )
    session_count = sum(key.startswith("analysis_") for key in st.session_state.keys())
    first, second, third = st.columns(3)
    first.metric("Analysis types", "4", help="URL, email, attachment, and IOC extraction")
    second.metric("External lookups", "Opt-in", help="No indicator is sent without explicit consent")
    third.metric("Local history", "SQLite", help="Redacted case summaries and findings are stored locally")

    st.subheader("Start an investigation")
    guide = st.columns(4)
    guide[0].markdown("**01 · URL**\n\nParse domains and identify suspicious patterns without visiting the link.")
    guide[1].markdown("**02 · Email**\n\nReview headers, reported authentication results, message language, and hyperlinks.")
    guide[2].markdown("**03 · Attachment**\n\nIdentify signatures and hashes without launching or extracting the file.")
    guide[3].markdown("**04 · IOCs**\n\nExtract indicators and export defanged JSON or CSV for safe sharing.")

    if session_count:
        st.caption(f"{session_count} analyzer result(s) are currently held in this browser session.")
    st.info("Submitted URLs are never opened. Original email bodies and attachment bytes are not saved; local history contains redacted findings and generic summaries.")


def render_url_analyzer() -> None:
    _render_header("Module 01", "URL analyzer", "Inspect a suspicious URL as text. PhishLens does not resolve the hostname, open the URL, or follow redirects.")
    st.caption("Use a synthetic or authorized indicator when learning. An external reputation lookup is a separate, consent-gated action on the Threat Intelligence page.")
    url_text = st.text_area("Suspicious URL", max_chars=8192, height=100,
                            placeholder="https://login.example.invalid/account/verify", key="url_input")
    if st.button("Analyze URL", type="primary", key="analyze_url_button"):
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
        _render_risk(stored["risk"], stored["timestamp"], stored.get("case_id"))
        _render_findings(stored["risk"].findings)


def render_email_analyzer() -> None:
    _render_header("Module 02", "Email analyzer", "Review headers and content as data. Authentication outcomes are reported from the message and are not independently verified.")
    st.caption("Uploaded messages are limited to 2 MB. The full message is analyzed in memory and is not stored by the dashboard.")
    mode = st.radio("Input type", ("Upload .eml", "Paste raw email", "Paste headers and body", "Paste body only"), horizontal=True, key="email_mode")
    result = None

    if mode == "Upload .eml":
        uploaded = st.file_uploader("Choose an .eml message", type=["eml"], max_upload_size=2, key="email_upload")
        if st.button("Analyze email", type="primary", key="analyze_uploaded_email"):
            if uploaded is None:
                st.warning("Choose an .eml file first.")
            elif uploaded.size > MAX_EMAIL_BYTES:
                st.warning("The .eml file exceeds the 2 MB analyzer limit.")
            else:
                try:
                    with st.spinner("Parsing message headers and body locally…"):
                        result = analyze_email(uploaded.getvalue())
                except Exception:
                    _safe_error()
    elif mode == "Paste raw email":
        raw_email = st.text_area("Raw email source", max_chars=MAX_TEXT_CHARS, height=260,
                                 placeholder="From: ...\nTo: ...\nSubject: ...\n\nMessage body…", key="raw_email_text")
        if st.button("Analyze email", type="primary", key="analyze_raw_email"):
            try:
                with st.spinner("Parsing message headers and body locally…"):
                    result = analyze_email(raw_email)
            except Exception:
                _safe_error()
    elif mode == "Paste headers and body":
        headers = st.text_area("Raw headers", max_chars=500_000, height=170, key="email_headers_text",
                               placeholder="From: sender@example.invalid\nReply-To: ...\nAuthentication-Results: ...")
        body = st.text_area("Email body", max_chars=1_500_000, height=200, key="email_body_text")
        if st.button("Analyze headers and body", type="primary", key="analyze_headers_body"):
            try:
                with st.spinner("Parsing message headers and body locally…"):
                    result = analyze_email(headers.rstrip("\r\n") + "\r\n\r\n" + body)
            except Exception:
                _safe_error()
    else:
        body = st.text_area("Email body text or HTML", max_chars=MAX_TEXT_CHARS, height=260, key="email_body_only")
        if st.button("Analyze body", type="primary", key="analyze_email_body"):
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


def render_attachment_analyzer() -> None:
    _render_header("Module 03", "Attachment analyzer", "Inspect file signatures, names, and hashes without executing, launching, or extracting the attachment.")
    st.caption("The upload stays in memory and is limited to 25 MB. Optional local YARA and ClamAV scans run only when selected.")
    allowed = ["pdf", "docx", "doc", "xlsx", "xls", "zip", "exe", "dll", "txt", "html", "htm", "js"]
    uploaded = st.file_uploader("Choose one attachment", type=allowed, max_upload_size=25, key="attachment_upload")
    yara_enabled = st.checkbox("Run the bundled YARA rule (requires yara-python)", value=False, key="attachment_yara")
    clamav_enabled = st.checkbox("Run the local ClamAV scanner", value=False, key="attachment_clamav")
    if st.button("Analyze attachment", type="primary", key="analyze_attachment_button"):
        if uploaded is None:
            st.warning("Choose an attachment first.")
        elif uploaded.size > MAX_ATTACHMENT_BYTES:
            st.warning("The attachment exceeds the 25 MB limit.")
        else:
            try:
                rules_path = str(Path(__file__).resolve().parent.parent / "rules" / "custom_rules.yar") if yara_enabled else None
                with st.spinner("Identifying and hashing file bytes locally…"):
                    result = analyze_attachment(uploaded.name, uploaded.getvalue(),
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
        st.caption(f"YARA: {result.yara_scan.status} · ClamAV: {result.clamav_scan.status}")
        if result.yara_scan.detail:
            st.caption(result.yara_scan.detail)
        if result.clamav_scan.detail:
            st.caption(result.clamav_scan.detail)
        _render_risk(stored["risk"], stored["timestamp"], stored.get("case_id"))
        _render_findings(stored["risk"].findings)


def render_ioc_extractor() -> None:
    _render_header("Module 04", "IOC extractor", "Extract URLs, domains, IP addresses, email addresses, and hash-shaped strings from text or HTML.")
    source_text = st.text_area("Email, message, or investigation notes", max_chars=MAX_TEXT_CHARS, height=240,
                               placeholder="Paste text or HTML. You can include defanged indicators such as hxxps://host[.]invalid.", key="ioc_text")
    hash_upload = st.file_uploader("Optional attachment to hash only", max_upload_size=25, key="ioc_hash_upload",
                                   help="Only MD5, SHA-1, and SHA-256 are computed. The file is not decoded, scanned, or sent.")
    defang_export = st.checkbox("Defang indicators in downloadable exports", value=True, key="ioc_defang_export")
    if st.button("Extract indicators", type="primary", key="extract_ioc_button"):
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
    with st.expander("Extraction limitations", expanded=False):
        for limitation in result.limitations:
            st.write(f"• {limitation}")


def render_threat_intelligence() -> None:
    _render_header("Module 05", "Threat intelligence", "Optional reputation lookups. Every lookup requires explicit consent before an indicator leaves this machine.")
    provider = st.selectbox("Provider", ("VirusTotal", "URLhaus"), key="intel_provider")
    if provider == "VirusTotal":
        indicator_type = st.radio("Indicator type", ("URL", "File hash"), horizontal=True, key="vt_indicator_type")
        if indicator_type == "URL":
            value = st.text_input("URL indicator", placeholder="https://example.invalid/path", key="vt_url")
            disclosure = URL_DISCLOSURE
        else:
            value = st.text_input("MD5, SHA-1, or SHA-256", key="vt_hash")
            disclosure = HASH_DISCLOSURE
        configured = bool(os.getenv("VIRUSTOTAL_API_KEY"))
    else:
        indicator_type = "URL"
        value = st.text_input("URL indicator", placeholder="https://example.invalid/path", key="urlhaus_url")
        disclosure = URLHAUS_DISCLOSURE
        configured = bool(os.getenv("URLHAUS_AUTH_KEY"))

    st.info(disclosure)
    st.caption(f"Provider key configured: {'yes' if configured else 'no'} · keys are read from environment variables and never shown.")
    consent_scope = hashlib.sha256(f"{provider}\0{indicator_type}\0{value}".encode("utf-8", errors="replace")).hexdigest()[:16]
    consent = st.checkbox(
        "I understand this indicator will be sent to the selected provider for a read-only lookup.",
        value=False,
        key=f"intel_consent_{consent_scope}",
    )
    if st.button("Look up indicator", type="primary", disabled=not consent, key="intel_lookup_button"):
        try:
            with st.spinner(f"Querying {provider}…"):
                if provider == "VirusTotal" and indicator_type == "URL":
                    result = virustotal_lookup(value, consent_to_share=True)
                elif provider == "VirusTotal":
                    result = lookup_file_hash(value, consent_to_share=True)
                else:
                    result = urlhaus_lookup(value, consent_to_share=True)
            st.session_state["last_intelligence_result"] = result
        except Exception:
            _safe_error("The provider lookup could not be completed. Check provider availability and configuration.")

    result = st.session_state.get("last_intelligence_result")
    if result:
        st.divider()
        st.caption("Indicator from the most recent lookup")
        st.code(result.indicator, language=None)
        _show_provider_result(result)


def render_history() -> None:
    _render_header("Workspace", "Analysis history", "Search local case summaries, review redacted findings, and delete individual records.")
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
    _render_header("Workspace", "Reports", "Export a complete case from this session or a redacted case from local history.")
    st.warning("Downloads may contain submitted URLs, email header metadata, extracted indicators and short finding evidence excerpts, or attachment filenames and hashes. They never include a complete email body or attachment bytes; handle and share reports deliberately.")

    cases: dict[str, tuple[str, dict[str, Any], bool]] = {}
    for analysis_type in ("url", "email", "attachment", "ioc"):
        stored = _last_result(analysis_type)
        if stored:
            case_id = str(stored.get("case_id") or f"PL-{uuid.uuid4().hex[:12].upper()}")
            cases[case_id] = (analysis_type, stored, False)
    try:
        history = list_analyses(limit=1000)
    except Exception:
        history = []
        if not cases:
            st.error("Neither active case results nor local history could be read. Check the local database path and permissions.")
            return
        st.caption("Local history could not be read; reports are available for active session results only.")
    for record in history:
        case_id = record["case_id"]
        if case_id not in cases:
            cases[case_id] = (record["analysis_type"], record, True)

    if not cases:
        st.info("No completed analyses are available yet. Analyze a URL, email, attachment, or IOC to create a report.")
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


def render_settings() -> None:
    _render_header("Workspace", "Settings", "Local processing and integration status.")
    st.subheader("Privacy and processing")
    st.write("• URLs are parsed as text and are never opened or resolved by local analysis.")
    st.write("• Original email bodies and attachment bytes are not saved to disk by this dashboard.")
    st.write("• Local SQLite history stores generic summaries and redacted finding text; it does not store submitted URLs, sender addresses, filenames, or raw content by default.")
    st.write("• Full analyzer results remain in Streamlit session memory until the session ends.")
    st.write("• Threat-intelligence calls require a per-lookup consent checkbox.")
    st.write("• Optional ClamAV and YARA run locally only when enabled by the analyst.")
    st.subheader("Configured providers")
    st.dataframe([
        {"Provider": "VirusTotal", "Key variable": "VIRUSTOTAL_API_KEY", "Configured": bool(os.getenv("VIRUSTOTAL_API_KEY"))},
        {"Provider": "URLhaus", "Key variable": "URLHAUS_AUTH_KEY", "Configured": bool(os.getenv("URLHAUS_AUTH_KEY"))},
    ], hide_index=True, width="stretch")
    st.caption("Key values are not displayed. Place them in the local environment; `.env` is excluded by `.gitignore`.")
    st.subheader("Limits")
    st.write("Email input: 2 MB · Attachment input: 25 MB · IOC text: 2 million characters · URL input: 8192 characters")
    st.write("Dark theme and upload limits are set in `.streamlit/config.toml`.")


def _apply_styles() -> None:
    st.markdown(
        """<style>
        .block-container {max-width: 1440px; padding-top: 2rem; padding-bottom: 3rem;}
        [data-testid="stSidebar"] {border-right: 1px solid rgba(148,163,184,.14);}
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
    with st.sidebar:
        st.markdown("### 🛡️ PhishLens")
        st.caption("DEFENSIVE INVESTIGATION")
        st.divider()
        st.caption("Local analysis · consent before lookup")

    pages = {
        "Investigate": [
            st.Page(render_overview, title="Overview", icon=":material/dashboard:", default=True),
            st.Page(render_url_analyzer, title="URL Analyzer", icon=":material/link:"),
            st.Page(render_email_analyzer, title="Email Analyzer", icon=":material/mail:"),
            st.Page(render_attachment_analyzer, title="Attachment Analyzer", icon=":material/attach_file:"),
            st.Page(render_ioc_extractor, title="IOC Extractor", icon=":material/troubleshoot:"),
            st.Page(render_threat_intelligence, title="Threat Intelligence", icon=":material/public:"),
        ],
        "Workspace": [
            st.Page(render_history, title="Analysis History", icon=":material/history:"),
            st.Page(render_reports, title="Reports", icon=":material/description:"),
            st.Page(render_settings, title="Settings", icon=":material/settings:"),
        ],
    }
    page = st.navigation(pages, position="sidebar", expanded=True)
    page.run()
