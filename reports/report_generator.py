"""Build downloadable JSON, CSV, and escaped HTML investigation reports."""

from __future__ import annotations

import csv
import html
import io
import json
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from analyzers.ioc_extractor import extract_iocs

_ANALYSIS_TYPES = {"url", "email", "attachment", "ioc"}
_IOC_GROUPS = (
    "urls", "domains", "ipv4_addresses", "ipv6_addresses", "email_addresses",
    "file_hashes", "suspicious_hostnames", "computed_file_hashes",
)


def _value(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, Mapping):
        return item.get(key, default)
    return getattr(item, key, default)


def _plain(value: Any) -> Any:
    if isinstance(value, Mapping):
        return dict(value)
    if hasattr(value, "to_dict"):
        try:
            return value.to_dict()
        except TypeError:
            return value.to_dict(defang=False)
    return value


def _mapping(value: Any) -> dict[str, Any]:
    converted = _plain(value)
    return dict(converted) if isinstance(converted, Mapping) else {}


def _clean_unicode(value: Any) -> Any:
    """Replace invalid Unicode surrogates so reports always encode as UTF-8."""
    if isinstance(value, str):
        return value.encode("utf-8", errors="replace").decode("utf-8")
    if isinstance(value, Mapping):
        return {str(key): _clean_unicode(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean_unicode(item) for item in value]
    return value


def _empty_iocs(note: str) -> dict[str, Any]:
    payload: dict[str, Any] = {"input_characters_analyzed": 0, "input_truncated": False}
    payload.update({group: [] for group in _IOC_GROUPS})
    payload["limitations"] = [note]
    return payload


def _iocs_for(analysis_type: str, result: Any) -> dict[str, Any]:
    if analysis_type == "url":
        return extract_iocs(str(_value(result, "submitted_url", ""))).to_dict()
    if analysis_type == "email":
        report = _value(result, "extracted_iocs")
        if report is not None:
            return _mapping(report)
        parts = [
            *_value(result, "extracted_urls", ()),
            *_value(result, "extracted_email_addresses", ()),
            _value(result, "from_address", "") or "",
            *_value(result, "reply_to", ()),
            _value(result, "return_path", "") or "",
            *_value(result, "recipients", ()),
        ]
        return extract_iocs("\n".join(str(part) for part in parts)).to_dict()
    if analysis_type == "ioc":
        return _mapping(result)
    if analysis_type == "attachment":
        hashes = _value(result, "hashes", {}) or {}
        file_hashes = [
            {"value": str(digest), "defanged_value": str(digest), "algorithm": str(name).upper()}
            for name, digest in hashes.items()
        ] if isinstance(hashes, Mapping) else []
        return {
            "input_characters_analyzed": 0,
            "input_truncated": False,
            "urls": [], "domains": [], "ipv4_addresses": [], "ipv6_addresses": [],
            "email_addresses": [], "file_hashes": [], "suspicious_hostnames": [],
            "computed_file_hashes": file_hashes,
            "limitations": ["Only file hashes are included as IOCs for attachment analysis."],
        }
    return _empty_iocs("IOC extraction was unavailable for this analysis.")


def _submitted_data(analysis_type: str, result: Any, *, history_only: bool) -> dict[str, Any]:
    if history_only:
        return {
            "retention": "not_retained",
            "details": "Submitted indicators and full analyzer output were not retained in SQLite.",
        }
    if analysis_type == "url":
        return {
            "url": _value(result, "submitted_url"),
            "valid": _value(result, "valid"),
            "scheme": _value(result, "scheme"),
            "hostname": _value(result, "hostname"),
            "registrable_domain": _value(result, "registrable_domain"),
            "domain_registration_status": _value(result, "domain_registration_status"),
        }
    if analysis_type == "email":
        return {
            "subject": _value(result, "subject"),
            "from": _value(result, "from_address"),
            "reply_to": list(_value(result, "reply_to", ()) or ()),
            "return_path": _value(result, "return_path"),
            "recipients": list(_value(result, "recipients", ()) or ()),
            "sender_domain": _value(result, "sender_domain"),
            "date": _value(result, "date"),
            "message_id": _value(result, "message_id"),
            "received_header_count": _value(result, "received_header_count", 0),
            "reported_authentication_results": _plain(_value(result, "authentication_results_reported", {})),
            "authentication_independent_verification": _value(result, "authentication_independent_verification"),
        }
    if analysis_type == "attachment":
        return {
            "filename": _value(result, "basename") or _value(result, "original_filename"),
            "extension": _value(result, "extension"),
            "size_bytes": _value(result, "size_bytes"),
            "mime_type": _value(result, "mime_type"),
            "detected_type": _value(result, "detected_type"),
            "hashes": _plain(_value(result, "hashes", {})),
            "metadata": _plain(_value(result, "metadata", {})),
            "yara_scan": _plain(_value(result, "yara_scan")),
            "clamav_scan": _plain(_value(result, "clamav_scan")),
        }
    if analysis_type == "ioc":
        return {"input_characters_analyzed": _value(result, "input_characters_analyzed", 0),
                "input_truncated": _value(result, "input_truncated", False)}
    return {}


def _intel_results(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    values = list(value) if isinstance(value, Sequence) and not isinstance(value, (str, bytes, Mapping)) else [value]
    output = []
    for item in values:
        raw = _mapping(item)
        if not raw:
            continue
        # Provider objects contain no API credentials. Select expected fields
        # instead of copying arbitrary objects into a downloadable report.
        output.append({
            "source": raw.get("source"),
            "indicator_type": raw.get("indicator_type"),
            "indicator": raw.get("indicator"),
            "status": raw.get("status", "unknown"),
            "summary": raw.get("summary", ""),
            "checked_at": raw.get("checked_at"),
            "disclosed_to_provider": bool(raw.get("disclosed_to_provider", False)),
            "disclosure": raw.get("disclosure", ""),
            "details": raw.get("details", {}) if isinstance(raw.get("details", {}), Mapping) else {},
            "retry_after_seconds": raw.get("retry_after_seconds"),
        })
    return output


def _risk_data(analysis: Mapping[str, Any]) -> dict[str, Any]:
    risk = analysis.get("risk")
    if risk is not None:
        return _mapping(risk)
    findings = analysis.get("findings", [])
    return {
        "score": analysis.get("risk_score", 0),
        "classification": analysis.get("classification", "Low"),
        "category_points": {},
        "findings": list(findings) if isinstance(findings, Sequence) and not isinstance(findings, (str, bytes)) else [],
        "limitations": [],
    }


def build_report(
    analysis_type: str,
    analysis: Mapping[str, Any],
    *,
    threat_intelligence: Any = None,
    history_only: bool = False,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Build a complete report from session results or redacted history.

    The function never performs network requests. ``threat_intelligence`` must
    be a result already obtained through the consent-gated integration layer.
    """
    normalized_type = str(analysis_type).strip().lower()
    if normalized_type not in _ANALYSIS_TYPES:
        raise ValueError("Unsupported report analysis type.")
    result = analysis.get("result", {}) if not history_only else {}
    risk = _risk_data(analysis)
    findings = risk.get("findings", [])
    if not isinstance(findings, list):
        findings = []
    iocs = _empty_iocs("Indicator details were not retained with this history record.") if history_only else _iocs_for(normalized_type, result)
    limitations = [str(item) for item in risk.get("limitations", []) if item]
    limitations.extend(str(item) for item in iocs.get("limitations", []) if item)
    if history_only:
        limitations.extend((
            "Submitted indicators and full analyzer output were not retained in SQLite; this report contains redacted history findings only.",
            "Threat-intelligence results are not retained in SQLite.",
        ))
    elif normalized_type == "url":
        limitations.append("The URL was analyzed as text only; PhishLens did not resolve, visit, or follow it.")
    elif normalized_type == "email":
        limitations.extend((
            "The original email body is not included in this report.",
            "Email attachments are not analyzed by the email analyzer and should be reviewed separately.",
        ))
        if _value(result, "authentication_independent_verification"):
            limitations.append("SPF, DKIM, and DMARC outcomes are reported from message headers and are not independently verified.")
    elif normalized_type == "attachment":
        limitations.append("Static inspection only: the attachment was not executed, launched, or extracted.")
    else:
        limitations.append("IOC extraction is pattern-based; validate each indicator in its original context.")
    limitations = list(dict.fromkeys(limitations))

    recommendations = list(dict.fromkeys(
        str(_value(finding, "next_step", ""))
        for finding in findings
        if _value(finding, "next_step", "")
    ))
    score = risk.get("score", analysis.get("risk_score", 0))
    classification = risk.get("classification", analysis.get("classification", "Low"))
    case_id = analysis.get("case_id") or f"PL-{uuid.uuid4().hex[:12].upper()}"
    analysis_date = analysis.get("timestamp") or analysis.get("created_at")
    intel = _intel_results(threat_intelligence)
    if not intel:
        intel = [{
            "source": None,
            "indicator_type": None,
            "indicator": None,
            "status": "not_linked",
            "summary": "No matching consented intelligence lookup was available for this case.",
            "checked_at": None,
            "disclosed_to_provider": False,
            "disclosure": "",
            "details": {},
            "retry_after_seconds": None,
        }]

    report = {
        "case_id": str(case_id),
        "analysis_date": analysis_date or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "generated_at": generated_at or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "analysis_type": normalized_type,
        "submitted_indicator_or_file": _submitted_data(normalized_type, result, history_only=history_only),
        "extracted_iocs": iocs,
        "analysis_findings": [_mapping(item) for item in findings],
        "threat_intelligence_results": intel,
        "risk_score": score,
        "risk_classification": classification,
        "risk_details": {
            "score": score,
            "classification": classification,
            "category_points": risk.get("category_points", {}),
        },
        "recommended_next_steps": recommendations,
        "analysis_limitations": limitations,
    }
    return _clean_unicode(report)


def generate_json(report: Mapping[str, Any]) -> str:
    """Serialize a report as readable UTF-8 JSON."""
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False)


def _safe_csv_cell(value: Any) -> str:
    if value is None:
        return ""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list, tuple)) else str(value)
    if text.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def generate_csv(report: Mapping[str, Any]) -> str:
    """Create a normalized long-form CSV, protecting cells from formula execution."""
    fields = (
        "record_type", "case_id", "analysis_date", "analysis_type", "risk_score", "risk_classification",
        "summary", "title", "severity", "evidence", "explanation", "next_step", "indicator_type",
        "category", "base_points", "contribution", "cap_applied", "indicator_value", "defanged_value",
        "intelligence_source", "intelligence_status", "intelligence_summary", "intelligence_disclosed",
        "intelligence_disclosure", "retry_after_seconds", "details",
    )
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()

    def write_row(row: Mapping[str, Any]) -> None:
        writer.writerow({key: _safe_csv_cell(value) for key, value in row.items()})

    common = {
        "case_id": report.get("case_id", ""),
        "analysis_date": report.get("analysis_date", ""),
        "analysis_type": report.get("analysis_type", ""),
        "risk_score": report.get("risk_score", ""),
        "risk_classification": report.get("risk_classification", ""),
    }
    write_row({**common, "record_type": "case", "summary": "Investigation report",
               "details": {"submitted_indicator_or_file": report.get("submitted_indicator_or_file", {}),
                           "risk_details": report.get("risk_details", {})}})
    for finding in report.get("analysis_findings", []) or []:
        write_row({**common, "record_type": "finding", "title": finding.get("title", ""),
                   "severity": finding.get("severity", ""), "evidence": finding.get("evidence", ""),
                   "explanation": finding.get("explanation", ""), "next_step": finding.get("next_step", ""),
                   "category": finding.get("category", ""), "base_points": finding.get("base_points", ""),
                   "contribution": finding.get("contribution", ""), "cap_applied": finding.get("cap_applied", "")})
    iocs = report.get("extracted_iocs", {}) or {}
    for group in _IOC_GROUPS:
        for indicator in iocs.get(group, []) or []:
            if not isinstance(indicator, Mapping):
                continue
            value = indicator.get("value", indicator.get("hostname", ""))
            write_row({**common, "record_type": "ioc", "indicator_type": group,
                       "indicator_value": value,
                       "defanged_value": indicator.get("defanged_value", indicator.get("defanged_hostname", "")),
                       "details": {key: item for key, item in indicator.items() if key not in {"value", "defanged_value", "hostname", "defanged_hostname"}}})
    for intel in report.get("threat_intelligence_results", []) or []:
        write_row({**common, "record_type": "threat_intelligence",
                   "indicator_type": intel.get("indicator_type", ""),
                   "indicator_value": intel.get("indicator", ""),
                   "intelligence_source": intel.get("source", ""),
                   "intelligence_status": intel.get("status", ""),
                   "intelligence_summary": intel.get("summary", ""),
                   "intelligence_disclosed": intel.get("disclosed_to_provider", False),
                   "intelligence_disclosure": intel.get("disclosure", ""),
                   "retry_after_seconds": intel.get("retry_after_seconds", ""),
                   "details": intel.get("details", {})})
    for limitation in report.get("analysis_limitations", []) or []:
        write_row({**common, "record_type": "limitation", "details": limitation})
    return output.getvalue()


def generate_html(report: Mapping[str, Any]) -> str:
    """Create a self-contained HTML report with all report-supplied text escaped."""
    escape = lambda value: html.escape(str(value), quote=True)
    findings_html = "".join(
        "<article class='finding'><h3>" + escape(item.get("severity", "INFO")).upper() + " · " + escape(item.get("title", "Finding")) + "</h3>"
        "<p><strong>Evidence</strong><br>" + escape(item.get("evidence", "")) + "</p>"
        "<p><strong>Why it matters</strong><br>" + escape(item.get("explanation", "")) + "</p>"
        "<p><strong>Next step</strong><br>" + escape(item.get("next_step", "")) + "</p>"
        "<p><strong>Risk contribution</strong>: " + escape(item.get("contribution", "not scored")) + "</p></article>"
        for item in report.get("analysis_findings", []) or []
    ) or "<p>No findings were recorded.</p>"
    ioc_sections = []
    for group in _IOC_GROUPS:
        values = (report.get("extracted_iocs", {}) or {}).get(group, []) or []
        if not values:
            continue
        rows = []
        for item in values:
            if not isinstance(item, Mapping):
                continue
            value = item.get("value", item.get("hostname", ""))
            defanged = item.get("defanged_value", item.get("defanged_hostname", ""))
            rows.append(f"<tr><td>{escape(value)}</td><td>{escape(defanged)}</td></tr>")
        if rows:
            ioc_sections.append(f"<h3>{escape(group.replace('_', ' ').title())}</h3><table><thead><tr><th>Indicator</th><th>Defanged</th></tr></thead><tbody>{''.join(rows)}</tbody></table>")
    intel_html = "".join(
        "<article class='finding'><h3>" + escape(item.get("source") or "Threat intelligence") + " · " + escape(item.get("status", "unknown")) + "</h3>"
        "<p>" + escape(item.get("summary", "")) + "</p>"
        "<p><strong>Indicator</strong>: " + escape(item.get("indicator", "not linked")) + "</p>"
        "<p><strong>Checked</strong>: " + escape(item.get("checked_at") or "—") + "</p>"
        "<p><strong>Disclosure</strong>: " + escape(item.get("disclosure", "")) + "</p>"
        "<pre>" + html.escape(json.dumps(item.get("details", {}), ensure_ascii=False, indent=2), quote=True) + "</pre></article>"
        for item in report.get("threat_intelligence_results", []) or []
    )
    limitations = "".join(f"<li>{escape(item)}</li>" for item in report.get("analysis_limitations", []) or [])
    recommendations = "".join(f"<li>{escape(item)}</li>" for item in report.get("recommended_next_steps", []) or [])
    submitted = html.escape(json.dumps(report.get("submitted_indicator_or_file", {}), ensure_ascii=False, indent=2), quote=True)
    risk_details = html.escape(json.dumps(report.get("risk_details", {}), ensure_ascii=False, indent=2), quote=True)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>PhishLens Investigation Report · {escape(report.get('case_id', ''))}</title>
<style>
body{{font:16px/1.55 system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem;color:#172033;background:#f6f8fb}}
h1,h2{{color:#17304f}} .meta,.finding{{background:#fff;border:1px solid #dbe3ee;border-radius:10px;padding:1rem;margin:1rem 0}}
.score{{font-size:1.35rem;font-weight:700;color:#087f73}} pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#f2f5f9;padding:1rem;border-radius:8px}}
table{{border-collapse:collapse;width:100%;background:#fff}}th,td{{border:1px solid #dbe3ee;padding:.6rem;text-align:left;overflow-wrap:anywhere}}
</style></head><body>
<h1>PhishLens Investigation Report</h1>
<section class="meta"><p><strong>Case:</strong> {escape(report.get('case_id', ''))}</p>
<p><strong>Analysis date:</strong> {escape(report.get('analysis_date', ''))}</p>
<p><strong>Generated:</strong> {escape(report.get('generated_at', ''))}</p>
<p><strong>Type:</strong> {escape(report.get('analysis_type', ''))}</p>
<p class="score">Risk: {escape(report.get('risk_score', ''))}/100 · {escape(report.get('risk_classification', ''))}</p></section>
<h2>Risk details</h2><pre>{risk_details}</pre>
<h2>Submitted indicator or file</h2><pre>{submitted}</pre>
<h2>Extracted IOCs</h2>{''.join(ioc_sections) or '<p>No indicators were recorded.</p>'}
<h2>Findings and reasoning</h2>{findings_html}
<h2>Threat intelligence</h2>{intel_html or '<p>No linked lookup was available.</p>'}
<h2>Recommended next steps</h2><ul>{recommendations or '<li>No additional steps recorded.</li>'}</ul>
<h2>Limitations</h2><ul>{limitations or '<li>None recorded.</li>'}</ul>
</body></html>"""
