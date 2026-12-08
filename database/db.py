"""Private local SQLite storage for redacted PhishLens analysis history.

Only score metadata and sanitized finding summaries are persisted. Callers pass
the structured risk assessment, never the submitted message or uploaded bytes.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "analysis_history.sqlite3"
_ALLOWED_TYPES = {"url", "email", "attachment", "ioc"}
_TYPE_LABELS = {"url": "URL", "email": "Email", "attachment": "Attachment", "ioc": "IOC"}
_ALLOWED_CLASSIFICATIONS = {"Low", "Medium", "High", "Critical"}
_MAX_FINDINGS = 1000

_URL_RE = re.compile(r"(?i)\b(?:https?|hxxps?)://[^\s<>\"']+")
_AUTHORITY_RE = re.compile(r"(?i)(?<![\w.-])(?:[^\s/@:]+(?::[^\s/@]*)?@)[^\s,;]+")
_EMAIL_RE = re.compile(r"(?i)\b[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@(?:[\w-]+\.)+[\w-]{2,63}\b")
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,}[0-9a-f:.]{0,39}(?![\w:])", re.I)
_HASH_RE = re.compile(r"(?i)(?<![a-f0-9])(?:[a-f0-9]{128}|[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})(?![a-f0-9])")
_DOMAIN_RE = re.compile(r"(?i)(?<![\w@.-])(?:[\w-]{1,63}\.)+[\w-]{2,63}(?![\w-])")
_DEFANGED_DOMAIN_RE = re.compile(r"(?i)(?<![\w@.-])(?:[\w-]+\[\.\]){1,}[\w-]{2,63}(?![\w-])")
_FILENAME_RE = re.compile(
    r"(?i)(?<![\w/\\])(?:[a-z0-9_-][a-z0-9_.-]{0,95})\.(?:pdf|docx?|xlsx?|zip|exe|dll|txt|html?|js)(?:\.(?:exe|dll|js))?(?![\w-])"
)
_SENSITIVE_FINDING_TITLES = {
    "Path components in supplied filename",
    "Control character in filename",
    "Multiple filename extensions",
    "Possible brand typosquatting",
}
_INVALID_ATTACHMENT_TITLES = {
    "Invalid attachment data",
    "Empty attachment",
    "Attachment exceeds size limit",
}


def get_database_path(db_path: str | Path | None = None) -> Path:
    """Return the configured history database path without creating it."""
    if db_path is not None:
        return Path(db_path).expanduser()
    configured = os.getenv("PHISHLENS_DB_PATH")
    return Path(configured).expanduser() if configured else DEFAULT_DB_PATH


def redact_sensitive_text(value: str) -> tuple[str, bool]:
    """Redact common indicators and filenames from persisted finding text."""
    text = str(value)
    redacted = False

    def replace(pattern: re.Pattern[str], replacement: str, *, valid_ip: bool = False) -> None:
        nonlocal text, redacted
        if valid_ip:
            def replace_ip(match: re.Match[str]) -> str:
                nonlocal redacted
                try:
                    ipaddress.ip_address(match.group(0))
                except ValueError:
                    return match.group(0)
                redacted = True
                return replacement
            text = pattern.sub(replace_ip, text)
        else:
            text, count = pattern.subn(replacement, text)
            redacted = redacted or bool(count)

    replace(_URL_RE, "[URL redacted]")
    replace(_AUTHORITY_RE, "[URL authority redacted]")
    replace(_EMAIL_RE, "[email redacted]")
    replace(_IPV4_RE, "[IP redacted]", valid_ip=True)
    replace(_IPV6_RE, "[IP redacted]", valid_ip=True)
    replace(_HASH_RE, "[hash redacted]")
    replace(_FILENAME_RE, "[filename redacted]")
    replace(_DEFANGED_DOMAIN_RE, "[domain redacted]")
    replace(_DOMAIN_RE, "[domain redacted]")
    return text[:4000], redacted


def _connect(path: Path) -> sqlite3.Connection:
    """Open the private local DB, creating a private project data directory."""
    path = path.expanduser().resolve()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=5.0)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 5000")
    return connection


def initialize_database(db_path: str | Path | None = None) -> Path:
    """Create the schema if needed and restrict the database file permissions."""
    path = get_database_path(db_path).resolve()
    with closing(_connect(path)) as connection:
        with connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS analyses (
                case_id TEXT PRIMARY KEY,
                analysis_type TEXT NOT NULL CHECK (analysis_type IN ('url', 'email', 'attachment', 'ioc')),
                created_at TEXT NOT NULL,
                risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
                classification TEXT NOT NULL CHECK (classification IN ('Low', 'Medium', 'High', 'Critical')),
                summary TEXT NOT NULL,
                findings_json TEXT NOT NULL
                )"""
            )
            connection.execute("CREATE INDEX IF NOT EXISTS idx_analyses_created_at ON analyses(created_at DESC)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_analyses_type ON analyses(analysis_type)")
    try:
        path.chmod(0o600)
    except OSError:
        # Some filesystems do not support POSIX permissions; private directory
        # creation and the OS account boundary still apply there.
        pass
    return path


def _risk_value(risk_assessment: Any, name: str) -> Any:
    if isinstance(risk_assessment, Mapping):
        return risk_assessment.get(name)
    return getattr(risk_assessment, name, None)


def _finding_value(finding: Any, name: str) -> Any:
    if isinstance(finding, Mapping):
        return finding.get(name)
    return getattr(finding, name, None)


def _stored_findings(risk_assessment: Any, analysis_type: str) -> list[dict[str, Any]]:
    raw_findings = _risk_value(risk_assessment, "findings") or ()
    stored: list[dict[str, Any]] = []
    for finding in list(raw_findings)[:_MAX_FINDINGS]:
        title = str(_finding_value(finding, "title") or "Finding")[:200]
        raw_evidence = str(_finding_value(finding, "evidence") or "")
        if analysis_type == "email":
            evidence, was_redacted = "Original email evidence is not retained in local history.", bool(raw_evidence)
        elif title in _SENSITIVE_FINDING_TITLES:
            if title == "Possible brand typosquatting":
                evidence = "Domain similarity evidence redacted before storage."
            else:
                evidence = "Filename metadata redacted before storage."
            was_redacted = True
        elif analysis_type == "attachment" and title in _INVALID_ATTACHMENT_TITLES:
            evidence, was_redacted = "Invalid attachment details redacted before storage.", True
        else:
            evidence, was_redacted = redact_sensitive_text(raw_evidence)
        explanation, _ = redact_sensitive_text(str(_finding_value(finding, "explanation") or ""))
        next_step, _ = redact_sensitive_text(str(_finding_value(finding, "next_step") or ""))
        item: dict[str, Any] = {
            "title": title,
            "severity": str(_finding_value(finding, "severity") or "info")[:20],
            "evidence": evidence,
            "explanation": explanation,
            "next_step": next_step,
            "evidence_redacted": was_redacted,
        }
        for name in ("category", "base_points", "contribution", "cap_applied"):
            value = _finding_value(finding, name)
            if value is not None:
                item[name] = value
        stored.append(item)
    return stored


def _record(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "case_id": row["case_id"],
        "analysis_type": row["analysis_type"],
        "created_at": row["created_at"],
        "risk_score": row["risk_score"],
        "classification": row["classification"],
        "summary": row["summary"],
        "findings": json.loads(row["findings_json"]),
    }


def create_analysis(
    analysis_type: str,
    risk_assessment: Any,
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Persist a generated case with redacted findings and a generic summary."""
    normalized_type = str(analysis_type).strip().lower()
    if normalized_type not in _ALLOWED_TYPES:
        raise ValueError("Unsupported analysis type.")
    score = _risk_value(risk_assessment, "score")
    classification = _risk_value(risk_assessment, "classification")
    if isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 100:
        raise ValueError("Risk score must be an integer from 0 to 100.")
    if classification not in _ALLOWED_CLASSIFICATIONS:
        raise ValueError("Unsupported risk classification.")

    findings = _stored_findings(risk_assessment, normalized_type)
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    case_id = f"PL-{uuid.uuid4().hex[:12].upper()}"
    summary = f"{_TYPE_LABELS[normalized_type]} analysis: {len(findings)} finding(s), classified {classification}."
    path = initialize_database(db_path)
    with closing(_connect(path)) as connection:
        with connection:
            connection.execute(
                """INSERT INTO analyses
               (case_id, analysis_type, created_at, risk_score, classification, summary, findings_json)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (case_id, normalized_type, created_at, score, classification, summary,
                 json.dumps(findings, ensure_ascii=False, separators=(",", ":"))),
            )
            row = connection.execute("SELECT * FROM analyses WHERE case_id = ?", (case_id,)).fetchone()
    return _record(row)


def list_analyses(
    *,
    analysis_type: str | None = None,
    limit: int = 200,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Return recent case summaries, optionally filtered by analysis type."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValueError("Limit must be between 1 and 1000.")
    clauses: list[str] = []
    parameters: list[Any] = []
    if analysis_type is not None and analysis_type != "all":
        normalized_type = str(analysis_type).strip().lower()
        if normalized_type not in _ALLOWED_TYPES:
            raise ValueError("Unsupported analysis type filter.")
        clauses.append("analysis_type = ?")
        parameters.append(normalized_type)
    where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    path = initialize_database(db_path)
    with closing(_connect(path)) as connection:
        with connection:
            rows = connection.execute(
                f"SELECT * FROM analyses{where} ORDER BY created_at DESC, case_id DESC LIMIT ?",
                (*parameters, limit),
            ).fetchall()
    return [_record(row) for row in rows]


def get_analysis(case_id: str, *, db_path: str | Path | None = None) -> dict[str, Any] | None:
    """Return one case by its generated ID, or ``None`` if it does not exist."""
    if not isinstance(case_id, str) or not re.fullmatch(r"PL-[A-F0-9]{12}", case_id):
        return None
    path = initialize_database(db_path)
    with closing(_connect(path)) as connection:
        with connection:
            row = connection.execute("SELECT * FROM analyses WHERE case_id = ?", (case_id,)).fetchone()
    return _record(row) if row else None


def delete_analysis(case_id: str, *, db_path: str | Path | None = None) -> bool:
    """Delete a single generated case ID; return whether a row was removed."""
    if not isinstance(case_id, str) or not re.fullmatch(r"PL-[A-F0-9]{12}", case_id):
        return False
    path = initialize_database(db_path)
    with closing(_connect(path)) as connection:
        with connection:
            cursor = connection.execute("DELETE FROM analyses WHERE case_id = ?", (case_id,))
    return cursor.rowcount == 1
