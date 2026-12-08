"""Static PDF and Office inspection layered on the existing attachment checks."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from analyzers.attachment_analyzer import AttachmentAnalysis, MAX_ATTACHMENT_BYTES, analyze_attachment
from analyzers.url_analyzer import Finding, analyze_url

DOCUMENT_EXTENSIONS = {".pdf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".pptx", ".pptm"}
OFFICE_EXTENSIONS = {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm"}
MACRO_ENABLED_EXTENSIONS = {".docm", ".xlsm", ".pptm"}
MAX_DOCUMENT_PARSE_SECONDS = 6
MAX_DOCUMENT_URLS = 100


def _finding(title: str, severity: str, evidence: str, explanation: str, next_step: str) -> Finding:
    return Finding(title, severity, evidence[:1000], explanation, next_step)


def _metadata_date(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    candidate = value.strip().replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(candidate)
    except ValueError:
        pass
    match = re.fullmatch(r"D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?.*", candidate)
    if not match:
        return None
    parts = [int(value or 1) for value in match.groups()]
    try:
        return datetime(*parts)
    except ValueError:
        return None


def _parse_in_worker(data: bytes, extension: str) -> tuple[dict[str, Any] | None, str | None]:
    worker = Path(__file__).with_name("document_worker.py")
    environment = {
        "PATH": os.defpath,
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PHISHLENS_DOCUMENT_EXTENSION": extension,
    }
    try:
        completed = subprocess.run(
            [sys.executable, str(worker)],
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=MAX_DOCUMENT_PARSE_SECONDS,
            close_fds=True,
            cwd=str(worker.parent.parent),
            env=environment,
        )
    except subprocess.TimeoutExpired:
        return None, f"Static parser exceeded the {MAX_DOCUMENT_PARSE_SECONDS}-second processing limit."
    except OSError:
        return None, "The isolated static parser could not be started."
    if completed.returncode != 0:
        return None, "The isolated static parser stopped before returning a report."
    try:
        report = json.loads(completed.stdout[:100_000].decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, "The isolated static parser returned an invalid or oversized result."
    return report if isinstance(report, dict) else None, None


def _url_list(values: Any) -> tuple[str, ...]:
    urls: list[str] = []
    if not isinstance(values, list):
        return ()
    for value in values:
        if not isinstance(value, str) or len(value) > 2048:
            continue
        try:
            parsed = urlsplit(value)
        except ValueError:
            continue
        if parsed.scheme.casefold() in {"http", "https"} and parsed.hostname:
            if value.casefold() not in {item.casefold() for item in urls}:
                urls.append(value)
        if len(urls) >= MAX_DOCUMENT_URLS:
            break
    return tuple(urls)


def _findings(report: dict[str, Any], extension: str) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    issues = report.get("parse_issues", [])
    if issues:
        findings.append(_finding(
            "Document inspection incomplete", "info", "; ".join(str(item) for item in issues[:8]),
            "A parser limit or malformed structure prevented complete document inspection. Missing results do not establish that the file is safe.",
            "Record the limitation and use an approved isolated document-analysis tool if additional coverage is required.",
        ))

    if report.get("format") == "pdf":
        signals = report.get("signals", {}) if isinstance(report.get("signals"), dict) else {}
        script_count = int(signals.get("JavaScript", 0) or 0)
        if script_count:
            findings.append(_finding(
                "PDF JavaScript indicators", "high", f"Found {script_count} raw /JavaScript or /JS marker(s)",
                "PDF JavaScript can automate document behavior and may be abused to deliver redirects or exploit vulnerable viewers. Marker scans can be incomplete and may match benign or compressed content.",
                "Inspect the PDF using a specialized static parser in an isolated analysis workflow. Do not open it in a desktop viewer.",
            ))
        action_names = ("OpenAction", "AdditionalActions", "LaunchAction", "SubmitForm", "ImportData")
        action_hits = {name: int(signals.get(name, 0) or 0) for name in action_names if int(signals.get(name, 0) or 0) > 0}
        if action_hits:
            findings.append(_finding(
                "PDF action indicators", "high" if action_hits.get("LaunchAction") else "medium",
                ", ".join(f"{name}: {count}" for name, count in action_hits.items()),
                "Automatic open actions, additional actions, launch actions, and form/data actions can cause a PDF viewer to perform extra behavior. Legitimate interactive documents may also use actions.",
                "Review action objects and their context with a PDF-focused static tool; do not launch the document.",
            ))
        embedded_count = int(signals.get("EmbeddedFile", 0) or 0)
        if embedded_count:
            findings.append(_finding(
                "PDF embedded-file indicators", "medium", f"Found {embedded_count} /EmbeddedFile(s) or /EmbeddedFiles marker(s)",
                "PDFs can carry attached files that are not obvious from the visible page. The marker count is heuristic and does not mean a payload was extracted.",
                "Inspect attachment objects with a bounded static parser; never extract or execute them on the workstation.",
            ))
        annotation_count = int(report.get("annotations_examined", 0) or 0)
        if annotation_count:
            findings.append(_finding(
                "PDF annotations inspected", "info", f"Static parser examined {annotation_count} annotation(s)",
                "Annotations may contain links, launch actions, or other interactive behavior. The analyzer does not activate annotations.",
                "Review extracted URL and action indicators alongside the page context.",
            ))
        if report.get("encrypted"):
            findings.append(_finding(
                "Encrypted PDF limits inspection", "info", "The document reports encryption",
                "Encrypted content may hide page objects or metadata. PhishLens did not request or attempt a password.",
                "Use the sender's approved password channel and a controlled analysis environment if access is authorized.",
            ))

    urls = report.get("urls", [])
    if urls:
        findings.append(_finding(
            "External URL references in document", "medium", "; ".join(str(value) for value in urls[:10]),
            "The static parser found web URLs in document bytes, PDF link annotations, or Office external relationships. Links may be legitimate; the analyzer did not resolve or fetch any destination.",
            "Review each URL as text and compare it with the message context using passive analysis.",
        ))

    if report.get("format") == "ooxml":
        macro_present = bool(report.get("vba_project_present"))
        if macro_present:
            findings.append(_finding(
                "Office VBA project present", "high", "Package includes a vbaProject.bin member",
                "The OOXML package contains a VBA project that could execute if a user opens and enables macros. PhishLens does not extract or run the project.",
                "Keep macros disabled and inspect the VBA project with an approved static-analysis tool in an isolated environment.",
            ))
        elif extension in MACRO_ENABLED_EXTENSIONS:
            findings.append(_finding(
                "Macro-enabled Office format", "low", f"Filename extension {extension} permits macro content; no VBA project member was found",
                "Macro-capable formats can contain VBA, but this bounded package scan did not find a VBA project. This does not rule out other active features.",
                "Confirm whether a macro-enabled format was expected and retain the package structure for further static review.",
            ))
        external = report.get("external_relationships", [])
        if external:
            findings.append(_finding(
                "Office external relationships", "medium", "; ".join(str(value) for value in external[:8]),
                "OOXML relationship files point outside the document package. External links can be legitimate but may reveal or retrieve remote content when the document is opened.",
                "Review each target and verify whether the linked resource is expected. PhishLens does not fetch these targets.",
            ))
        embedded = report.get("embedded_object_names", [])
        if embedded:
            findings.append(_finding(
                "Office embedded-object indicators", "medium", "; ".join(str(value) for value in embedded[:8]),
                "The package contains embedded-object paths, which may carry separate file content or active objects. No members were extracted.",
                "Inspect embedded-object metadata with a bounded parser and analyze any authorized export separately.",
            ))

    metadata = report.get("metadata", {}) if isinstance(report.get("metadata"), dict) else {}
    created = _metadata_date(metadata.get("created") or metadata.get("creationdate"))
    modified = _metadata_date(metadata.get("modified") or metadata.get("moddate"))
    created_utc = created.astimezone(timezone.utc).replace(tzinfo=None) if created and created.tzinfo else created
    modified_utc = modified.astimezone(timezone.utc).replace(tzinfo=None) if modified and modified.tzinfo else modified
    if created_utc and modified_utc and created_utc > modified_utc:
        findings.append(_finding(
            "Document metadata dates are inconsistent", "low", f"Creation timestamp is later than modification timestamp ({created.isoformat()} > {modified.isoformat()})",
            "The supplied metadata order is unusual and may result from editing, timezone handling, or malformed metadata. Timestamps are not independently trusted.",
            "Compare document metadata with acquisition and mail-gateway timestamps; do not infer maliciousness from metadata alone.",
        ))
    return tuple(findings)


def analyze_document(
    filename: str,
    data: bytes,
    *,
    yara_rules_path: str | None = None,
    run_clamav: bool = False,
) -> AttachmentAnalysis:
    """Reuse attachment hashing/signature checks, then parse supported docs in a limited child process."""
    base = analyze_attachment(filename, data, yara_rules_path=yara_rules_path, run_clamav=run_clamav)
    extension = base.extension
    if not base.valid or extension not in DOCUMENT_EXTENSIONS:
        return base
    if len(data) > MAX_ATTACHMENT_BYTES:
        return base
    if extension in {".doc", ".xls"}:
        details = {
            "status": "unsupported_legacy_format",
            "format": extension,
            "urls": [],
            "limitations": ["Legacy OLE DOC/XLS content parsing is not implemented. Only the existing signature and hash analysis was performed."],
        }
        return replace(base, metadata={**base.metadata, "document_analysis": details})

    expected_family = {
        ".docx": "Microsoft Word OOXML", ".docm": "Microsoft Word OOXML",
        ".xlsx": "Microsoft Excel OOXML", ".xlsm": "Microsoft Excel OOXML",
        ".pptx": "Microsoft PowerPoint OOXML", ".pptm": "Microsoft PowerPoint OOXML",
    }.get(extension)
    if extension != ".pdf" and not (expected_family and base.detected_type.startswith(expected_family)):
        finding = _finding(
            "Office package structure not validated", "info", f"extension={extension}; detected={base.detected_type}",
            "The attachment signature did not identify the expected OOXML document structure. Office-specific inspection was skipped.",
            "Treat the file as untrusted and confirm its structure with an approved format validator.",
        )
        return replace(base, findings=base.findings + (finding,), metadata={**base.metadata, "document_analysis": {
            "status": "structure_mismatch", "format": extension, "urls": [], "limitations": ["Expected OOXML structure was not confirmed."]
        }})

    report, worker_issue = _parse_in_worker(data, extension)
    if report is None:
        details = {"status": "unavailable", "format": extension, "urls": [], "limitations": [worker_issue or "Parser unavailable."]}
        finding = _finding(
            "Document inspection unavailable", "info", worker_issue or "Static parser unavailable",
            "Detailed document inspection did not complete. The base attachment analyzer still performed signature checks and hashing.",
            "Do not treat the incomplete document inspection as evidence that the file is safe.",
        )
        return replace(base, findings=base.findings + (finding,), metadata={**base.metadata, "document_analysis": details})

    report["status"] = "parsed" if not report.get("parse_issues") else "partial"
    urls = _url_list(report.get("urls"))
    report["urls"] = list(urls)
    report["url_analyses"] = [analyze_url(value).to_dict() for value in urls]
    report["limitations"] = [
        "Document content is inspected statically in a child process with CPU, memory, and wall-clock limits.",
        "No document bytes are written to disk; archive members are streamed in bounded memory and never extracted.",
        "JavaScript, VBA macros, links, and embedded objects are never executed or opened.",
        "Static document inspection is incomplete by design; missing findings do not establish safety.",
    ]
    findings = _findings(report, extension)
    return replace(
        base,
        findings=base.findings + findings,
        metadata={**base.metadata, "document_analysis": report},
    )
