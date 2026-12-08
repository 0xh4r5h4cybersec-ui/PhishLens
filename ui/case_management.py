"""Local analyst case-management page."""

from __future__ import annotations

from typing import Any

import streamlit as st

from database.case_manager import (
    CASE_STATUSES,
    DISPOSITIONS,
    INDICATOR_TYPES,
    add_case_indicator,
    add_case_note,
    add_evidence_reference,
    create_case,
    delete_case,
    get_case,
    list_cases,
    link_analysis,
    set_finding_disposition,
    update_case,
)
from database.db import list_analyses
from intelligence.campaign_correlation import correlate_cases
from utils.app_config import AppMode, resolve_mode
from utils.defang import defang_indicator

_LOCAL_OWNER = "local"


def _mode() -> AppMode:
    try:
        secrets = st.secrets
    except Exception:
        secrets = {}
    return resolve_mode(secrets=secrets).mode


def _defanged_indicators(case: dict[str, Any]) -> list[dict[str, Any]]:
    return [{
        "Type": item["indicator_type"],
        "Indicator": defang_indicator(item["indicator_value"], "domain" if item["indicator_type"] == "sender_domain" else item["indicator_type"]),
        "Evidence": item["evidence"],
        "Source analysis": item["source_analysis_id"] or "Manual case entry",
        "Recorded": item["created_at"],
    } for item in case.get("indicators", [])]


def render_case_management() -> None:
    st.markdown("<div class='section-eyebrow'>WORKSPACE</div>", unsafe_allow_html=True)
    st.title("Case management")
    st.write("Group redacted analysis records, IOC evidence, notes, analyst dispositions, and a case timeline.")
    mode = _mode()
    if mode is not AppMode.LOCAL:
        st.info("Persistent cases are available in Local Mode only. Public Demo stays session-only, and Private Mode remains disabled until verified OIDC authentication and user isolation are complete.")
        return
    st.warning("Cases may contain sensitive indicators and analyst-entered notes. Store only approved investigation data. Do not paste complete private emails or upload attachment bytes. Cases are stored locally in SQLite.")

    with st.expander("Create an investigation case", expanded=True):
        title = st.text_input("Case title", max_chars=200, key="case_create_title")
        description = st.text_area("Description", max_chars=5000, key="case_create_description")
        tags_text = st.text_input("Tags (comma separated)", max_chars=1000, key="case_create_tags")
        confidence_label = st.selectbox("Analyst confidence", ("Not assessed", "Low · 25%", "Moderate · 50%", "High · 75%", "Very high · 90%"), key="case_create_confidence")
        if st.button("Create case", type="primary", key="case_create_button"):
            confidence = {"Not assessed": None, "Low · 25%": 25, "Moderate · 50%": 50, "High · 75%": 75, "Very high · 90%": 90}[confidence_label]
            try:
                record = create_case(title, owner_id=_LOCAL_OWNER, description=description,
                                     tags=[tag.strip() for tag in tags_text.split(",") if tag.strip()],
                                     analyst_confidence=confidence)
            except Exception:
                st.error("The case could not be created. Check that the title and tags meet their limits.")
            else:
                st.success(f"Created case {record['case_id']}.")

    try:
        cases = []
        for summary in list_cases(owner_id=_LOCAL_OWNER, limit=500):
            full = get_case(summary["case_id"], owner_id=_LOCAL_OWNER)
            if full:
                cases.append(full)
        analyses = list_analyses(limit=1000, owner_id=_LOCAL_OWNER)
    except Exception:
        st.error("Local cases could not be read. Check the database path and permissions.")
        return

    if not cases:
        st.info("No local cases yet. Create one, then attach analysis records and evidence-backed indicators.")
        return
    st.subheader("Investigation cases")
    st.dataframe([{
        "Case ID": item["case_id"], "Title": item["title"], "Status": item["status"],
        "Tags": ", ".join(item["tags"]), "Analyses": len(item["analyses"]),
        "Indicators": len(item["indicators"]), "Updated": item["updated_at"],
    } for item in cases], hide_index=True, width="stretch")
    selected_id = st.selectbox("Open case", [item["case_id"] for item in cases],
                               format_func=lambda item_id: next((f"{item_id} · {item['title']}" for item in cases if item["case_id"] == item_id), item_id),
                               key="case_management_selected")
    case = next((item for item in cases if item["case_id"] == selected_id), None)
    if case is None:
        return
    st.subheader(case["title"])
    st.caption(f"{case['case_id']} · created {case['created_at']} · updated {case['updated_at']}")
    if case["description"]:
        st.write(case["description"])
    status_col, confidence_col = st.columns(2)
    status_col.metric("Status", case["status"])
    confidence_col.metric("Analyst confidence", f"{case['analyst_confidence']}%" if case["analyst_confidence"] is not None else "Not assessed")
    if case["tags"]:
        st.caption("Tags: " + ", ".join(case["tags"]))

    with st.expander("Edit case details", expanded=False):
        with st.form(f"case_edit_{case['case_id']}"):
            edit_title = st.text_input("Title", value=case["title"], max_chars=200)
            edit_description = st.text_area("Description", value=case["description"], max_chars=5000)
            edit_status = st.selectbox("Status", CASE_STATUSES, index=CASE_STATUSES.index(case["status"]))
            edit_tags = st.text_input("Tags", value=", ".join(case["tags"]), max_chars=1000)
            edit_confidence = st.selectbox("Confidence", ("Keep current", "Not assessed", "25%", "50%", "75%", "90%", "100%"))
            edit_submitted = st.form_submit_button("Save case")
        if edit_submitted:
            confidence_values = {"Keep current": None, "Not assessed": -1, "25%": 25, "50%": 50, "75%": 75, "90%": 90, "100%": 100}
            confidence = confidence_values[edit_confidence]
            try:
                update_case(case["case_id"], owner_id=_LOCAL_OWNER, title=edit_title,
                            description=edit_description, status=edit_status,
                            tags=[tag.strip() for tag in edit_tags.split(",") if tag.strip()],
                            analyst_confidence=None if confidence in (None, -1) else confidence,
                            clear_analyst_confidence=confidence == -1)
                st.success("Case details updated.")
            except Exception:
                st.error("Case details were not updated. Review field limits and values.")

    linked_ids = {item["case_id"] for item in case["analyses"]}
    available_analyses = [item for item in analyses if item["case_id"] not in linked_ids]
    with st.expander("Associate an analysis", expanded=False):
        if available_analyses:
            selected_analysis = st.selectbox("Redacted analysis record", [item["case_id"] for item in available_analyses],
                format_func=lambda aid: next((f"{row['case_id']} · {row['analysis_type']} · {row['classification']} · {row['created_at']}" for row in available_analyses if row["case_id"] == aid), aid),
                key=f"case_link_select_{case['case_id']}")
            if st.button("Link analysis to case", key=f"case_link_{case['case_id']}"):
                if link_analysis(case["case_id"], selected_analysis, owner_id=_LOCAL_OWNER):
                    st.success("Analysis linked. The case stores only its redacted history record.")
                    st.rerun()
                else:
                    st.info("The analysis is already linked or unavailable.")
        else:
            st.info("No unlinked local history records are available.")

    if case["analyses"]:
        st.subheader("Linked analysis records")
        st.dataframe([{
            "Analysis ID": item["case_id"], "Type": item["analysis_type"],
            "Date": item["created_at"], "Risk": item["risk_score"],
            "Classification": item["classification"], "Redacted findings": len(item["findings"]),
        } for item in case["analyses"]], hide_index=True, width="stretch")
        finding_options = [(analysis, finding) for analysis in case["analyses"] for finding in analysis["findings"]]
        if finding_options:
            with st.expander("Set a finding disposition", expanded=False):
                chosen_index = st.selectbox("Finding", range(len(finding_options)),
                    format_func=lambda index: f"{finding_options[index][0]['case_id']} · {finding_options[index][1].get('title', 'Finding')}",
                    key=f"case_finding_select_{case['case_id']}")
                selected_analysis, selected_finding = finding_options[chosen_index]
                disposition = st.selectbox("Disposition", DISPOSITIONS, key=f"case_disposition_{case['case_id']}")
                disposition_note = st.text_input("Analyst note", max_chars=2000, key=f"case_disposition_note_{case['case_id']}")
                if st.button("Save disposition", key=f"case_disposition_save_{case['case_id']}"):
                    try:
                        set_finding_disposition(case["case_id"], selected_analysis["case_id"], selected_finding,
                                                disposition, analyst_note=disposition_note, owner_id=_LOCAL_OWNER)
                    except Exception:
                        st.error("The finding disposition could not be saved.")
                    else:
                        st.success("Finding disposition saved.")
                        st.rerun()

    with st.expander("Record an IOC with evidence", expanded=False):
        with st.form(f"case_ioc_form_{case['case_id']}"):
            ioc_type = st.selectbox("Indicator type", INDICATOR_TYPES, key=f"case_ioc_type_{case['case_id']}")
            ioc_value = st.text_input("Indicator value", max_chars=4096)
            ioc_evidence = st.text_input("Evidence source or observation", max_chars=1000)
            source_options = ["Manual case evidence", *[item["case_id"] for item in case["analyses"]]]
            source_analysis = st.selectbox("Source analysis", source_options, key=f"case_ioc_source_{case['case_id']}")
            ioc_submitted = st.form_submit_button("Add indicator")
        if ioc_submitted:
            try:
                added = add_case_indicator(case["case_id"], ioc_type, ioc_value, evidence=ioc_evidence,
                    owner_id=_LOCAL_OWNER, source_analysis_id=None if source_analysis == "Manual case evidence" else source_analysis)
            except Exception:
                st.error("Indicator was not added. Verify its type, syntax, and evidence description.")
            else:
                st.success("Indicator added." if added else "This indicator is already recorded in the case.")
                if added:
                    st.rerun()
    if case["indicators"]:
        st.subheader("Recorded indicators")
        st.dataframe(_defanged_indicators(case), hide_index=True, width="stretch")

    with st.expander("Record an evidence reference", expanded=False):
        with st.form(f"case_evidence_form_{case['case_id']}"):
            evidence_type = st.text_input("Evidence type", value="file-hash or log-reference", max_chars=64)
            evidence_ref = st.text_input("Reference", max_chars=1000, help="Record a local evidence reference or identifier; no bytes are uploaded.")
            evidence_hash = st.text_input("Evidence SHA-256 (optional)", max_chars=64)
            evidence_description = st.text_input("Description", max_chars=1000)
            evidence_submitted = st.form_submit_button("Add evidence reference")
        if evidence_submitted:
            try:
                added_id = add_evidence_reference(case["case_id"], evidence_type, evidence_ref,
                    description=evidence_description, sha256=evidence_hash or None, owner_id=_LOCAL_OWNER)
            except Exception:
                st.error("Evidence reference was not added. Review the reference and optional SHA-256 value.")
            else:
                if added_id:
                    st.success("Evidence reference recorded; no file bytes were copied.")
                    st.rerun()

    with st.expander("Analyst notes", expanded=False):
        with st.form(f"case_note_form_{case['case_id']}", clear_on_submit=True):
            note_value = st.text_area("Note", max_chars=10000, help="Do not paste full private email content or attachment bytes.")
            note_submitted = st.form_submit_button("Add note")
        if note_submitted:
            try:
                add_case_note(case["case_id"], note_value, owner_id=_LOCAL_OWNER)
            except Exception:
                st.error("Note was not saved. Check that the field is not empty and is within its limit.")
            else:
                st.success("Note added to the case timeline.")
                st.rerun()
        for note in reversed(case["notes"]):
            st.caption(note["created_at"])
            st.code(note["note"], language=None)

    with st.expander("Case timeline", expanded=False):
        if case["timeline"]:
            st.dataframe([{"Time": event["created_at"], "Event": event["event_type"],
                           "Summary": event["summary"], "Evidence reference": event["evidence"]}
                          for event in reversed(case["timeline"])], hide_index=True, width="stretch")
        else:
            st.info("No timeline events recorded.")

    st.subheader("Potential case correlations")
    correlations = correlate_cases(cases)
    case_correlations = [item for item in correlations if case["case_id"] in item["case_ids"]]
    if not case_correlations:
        st.info("No exact recorded IOC overlaps are currently supported between this case and another case.")
    for match in case_correlations:
        with st.expander(f"Potentially related · {' ↔ '.join(match['case_ids'])} · {len(match['shared_indicators'])} shared indicator(s)"):
            st.write(match["explanation"])
            st.dataframe([{
                "Type": item["indicator_type"], "Shared indicator": item["indicator_display"],
                "Case A evidence": item["case_a_evidence"], "Case B evidence": item["case_b_evidence"],
            } for item in match["shared_indicators"]], hide_index=True, width="stretch")

    with st.expander("Delete case", expanded=False):
        confirmed = st.checkbox("I understand this permanently deletes the selected local case and its notes, links, indicators, and references.", key=f"confirm_case_delete_{case['case_id']}")
        if st.button("Delete selected case", disabled=not confirmed, key=f"delete_case_{case['case_id']}"):
            if delete_case(case["case_id"], owner_id=_LOCAL_OWNER, confirmed=True):
                st.success("Case deleted.")
                st.rerun()
            else:
                st.error("Case could not be deleted.")
