"""Local history feedback and separately reviewed fixture exports."""

import hashlib
import json

import streamlit as st

from database.db import FEEDBACK_DISPOSITIONS, get_analysis_feedback, save_analysis_feedback
from utils.regression_fixture import build_url_fixture


def render_analyst_feedback(analysis_id: str, analysis_type: str) -> None:
    with st.expander("Analyst feedback"):
        st.caption("Record why the result needs adjustment. Keep private indicators and secrets out of the reason.")
        try:
            feedback = get_analysis_feedback(analysis_id)
        except Exception:
            st.error("Local feedback could not be loaded.")
            return

        initial = FEEDBACK_DISPOSITIONS.index(feedback["disposition"]) if feedback else 0
        with st.form(f"feedback_{analysis_id}"):
            disposition = st.selectbox("Disposition", FEEDBACK_DISPOSITIONS, index=initial)
            reason = st.text_area("Reason", value=feedback["reason"] if feedback else "", max_chars=500)
            submitted = st.form_submit_button("Save feedback")
        if submitted:
            try:
                saved = save_analysis_feedback(analysis_id, disposition, reason)
            except ValueError as error:
                st.warning(str(error))
            except Exception:
                st.error("Local feedback could not be saved.")
            else:
                if saved:
                    st.success("Feedback saved locally.")
                    feedback = {"disposition": disposition}
                else:
                    st.warning("The analysis is no longer in local history.")
        if not feedback:
            return

        st.caption(f"Saved disposition · {feedback['disposition']}")
        if analysis_type != "url":
            return
        st.markdown("**Prepare a synthetic URL regression case**")
        synthetic_url = st.text_input("Rewritten URL", key=f"fixture_url_{analysis_id}", max_chars=2048)
        st.caption("Use a reserved domain and rewrite the path with invented text. The export contains only the rewritten URL and expected alert label.")
        if not synthetic_url:
            return
        try:
            fixture = build_url_fixture(synthetic_url, feedback["disposition"])
        except ValueError as error:
            st.warning(str(error))
            return
        preview = json.dumps(fixture, indent=2, ensure_ascii=True)
        st.code(preview, language="json")
        # Confirmation is specific to these exact exported bytes.
        preview_key = hashlib.sha256(preview.encode()).hexdigest()
        reviewed = st.checkbox("I reviewed this preview and it contains only synthetic data.",
                               key=f"fixture_review_{analysis_id}_{preview_key}")
        st.download_button("Download regression fixture", preview, "phishlens-url-fixture.json",
                           "application/json", disabled=not reviewed)
