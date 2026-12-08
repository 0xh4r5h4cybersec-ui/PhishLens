"""MITRE ATT&CK mapping view for active analyses and local investigation cases."""

from __future__ import annotations

from typing import Any

import streamlit as st

from database.case_manager import get_case, list_cases
from intelligence.mitre_attack import map_attack_techniques
from utils.app_config import AppMode, resolve_mode

_LOCAL_OWNER = "local"


def _mode() -> AppMode:
    try:
        secrets = st.secrets
    except Exception:
        secrets = {}
    return resolve_mode(secrets=secrets).mode


def _member(value: Any, name: str, default: Any = None) -> Any:
    if isinstance(value, dict):
        return value.get(name, default)
    return getattr(value, name, default)


def _session_records() -> dict[str, dict[str, Any]]:
    records: dict[str, dict[str, Any]] = {}
    for kind in ("email", "attachment", "url", "webpage", "ioc"):
        stored = st.session_state.get(f"analysis_{kind}")
        if not isinstance(stored, dict):
            continue
        risk = stored.get("risk")
        result = stored.get("result")
        records[f"session:{kind}"] = {
            "analysis_id": str(stored.get("case_id", f"session-{kind}")),
            "analysis_type": kind,
            "findings": list(_member(risk, "findings", ()) or ()),
            "urls": list(_member(result, "extracted_urls", ()) or ()),
        }
    return records


def _render_mappings(analyses: list[dict[str, Any]]) -> None:
    mappings = map_attack_techniques(analyses)
    if not mappings:
        st.info("No technique mappings met the configured evidence requirements. This does not establish that the analyzed material is benign.")
        return
    for mapping in mappings:
        with st.expander(f"{mapping.technique_id} · {mapping.technique_name} · {mapping.confidence.title()} mapping", expanded=True):
            st.markdown(f"**Tactic:** {mapping.tactic}")
            st.write(mapping.explanation)
            st.caption(f"Dataset: {mapping.dataset} v{mapping.dataset_version} · PhishLens mapping: {mapping.mapping_version} · Confidence: {mapping.confidence}")
            st.warning(mapping.relationship_note)
            st.markdown("**Supporting findings**")
            st.dataframe([{
                "Analysis": item["analysis_id"] or item["analysis_type"],
                "Finding": item["title"],
                "Rule ID": item["rule_id"] or "Unavailable for legacy record",
                "Evidence": item["evidence"],
            } for item in mapping.supporting_findings], hide_index=True, width="stretch")
            st.markdown(f"[MITRE ATT&CK reference]({mapping.reference})")
            st.caption("A technique mapping indicates relevance to the collected evidence. It is not proof of adversary activity.")


def render_attack_page() -> None:
    st.markdown("<div class='section-eyebrow'>INTELLIGENCE</div>", unsafe_allow_html=True)
    st.title("MITRE ATT&CK")
    st.write("Review conservative technique associations supported by specific findings. PhishLens does not infer an actor or declare an attack from these mappings.")
    session = _session_records()
    options = list(session)
    case_lookup: dict[str, dict[str, Any]] = {}
    if _mode() is AppMode.LOCAL:
        try:
            for summary in list_cases(owner_id=_LOCAL_OWNER, limit=500):
                key = f"case:{summary['case_id']}"
                case_lookup[key] = summary
                options.append(key)
        except Exception:
            st.error("Local case list is unavailable; session analyses remain available.")
    if not options:
        st.info("Analyze an email or saved webpage source, or create a local case with linked analyses to review evidence-backed mappings.")
        return
    selected = st.selectbox("Evidence scope", options,
        format_func=lambda value: (f"Session · {value.split(':', 1)[1].title()}" if value.startswith("session:") else f"Case · {case_lookup.get(value, {}).get('title', value)} · {value.split(':', 1)[1]}"),
        key="attack_evidence_scope")
    if selected.startswith("session:"):
        record = session[selected]
        st.caption(f"Session analysis {record['analysis_id']} · held in this browser session only.")
        _render_mappings([record])
    else:
        case_id = selected.split(":", 1)[1]
        case = get_case(case_id, owner_id=_LOCAL_OWNER)
        if case is None:
            st.warning("This case is unavailable to the current local workspace.")
            return
        st.caption(f"Case {case['case_id']} · {case['title']} · {len(case['analyses'])} linked analysis record(s).")
        if not case["analyses"]:
            st.info("Link redacted email and attachment analyses to the same case before checking for a possible spearphishing-attachment association.")
            return
        _render_mappings(case["analyses"])
