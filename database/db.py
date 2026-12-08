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
_SCHEMA_VERSION = 3
_OWNER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$")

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
    """Create or safely extend the local schema without replacing existing rows."""
    path = get_database_path(db_path).resolve()
    with closing(_connect(path)) as connection:
        with connection:
            current_version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if current_version > _SCHEMA_VERSION:
                raise RuntimeError("The local database schema is newer than this PhishLens version.")
            connection.execute(
                """CREATE TABLE IF NOT EXISTS analyses (
                case_id TEXT PRIMARY KEY,
                analysis_type TEXT NOT NULL CHECK (analysis_type IN ('url', 'email', 'attachment', 'ioc')),
                created_at TEXT NOT NULL,
                risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
                classification TEXT NOT NULL CHECK (classification IN ('Low', 'Medium', 'High', 'Critical')),
                summary TEXT NOT NULL,
                findings_json TEXT NOT NULL,
                analyzer_contract_version TEXT NOT NULL DEFAULT 'legacy',
                detection_ruleset_version TEXT NOT NULL DEFAULT 'legacy',
                scoring_config_id TEXT NOT NULL DEFAULT 'legacy'
                )"""
            )
            # Existing installations predate schema versioning. These additions
            # are idempotent and leave all previously stored analysis rows intact.
            analysis_columns = {
                row[1] for row in connection.execute("PRAGMA table_info(analyses)").fetchall()
            }
            if "owner_id" not in analysis_columns:
                connection.execute("ALTER TABLE analyses ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'local'")
            if "analyzer_contract_version" not in analysis_columns:
                connection.execute("ALTER TABLE analyses ADD COLUMN analyzer_contract_version TEXT NOT NULL DEFAULT 'legacy'")
            if "detection_ruleset_version" not in analysis_columns:
                connection.execute("ALTER TABLE analyses ADD COLUMN detection_ruleset_version TEXT NOT NULL DEFAULT 'legacy'")
            if "scoring_config_id" not in analysis_columns:
                connection.execute("ALTER TABLE analyses ADD COLUMN scoring_config_id TEXT NOT NULL DEFAULT 'legacy'")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_analyses_created_at ON analyses(created_at DESC)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_analyses_type ON analyses(analysis_type)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_analyses_owner ON analyses(owner_id, created_at DESC)")
            connection.execute(
                """CREATE TABLE IF NOT EXISTS cases (
                case_id TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL CHECK (status IN ('New', 'Under Investigation', 'Confirmed Malicious', 'False Positive', 'Closed')),
                tags_json TEXT NOT NULL DEFAULT '[]',
                analyst_confidence INTEGER CHECK (analyst_confidence IS NULL OR analyst_confidence BETWEEN 0 AND 100),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
                )"""
            )
            connection.execute("CREATE INDEX IF NOT EXISTS idx_cases_owner_updated ON cases(owner_id, updated_at DESC)")
            connection.execute(
                """CREATE TABLE IF NOT EXISTS case_analyses (
                case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
                analysis_id TEXT NOT NULL REFERENCES analyses(case_id) ON DELETE CASCADE,
                owner_id TEXT NOT NULL,
                linked_at TEXT NOT NULL,
                PRIMARY KEY (case_id, analysis_id)
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS case_notes (
                note_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
                owner_id TEXT NOT NULL,
                note TEXT NOT NULL,
                created_at TEXT NOT NULL
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS case_events (
                event_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
                owner_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                summary TEXT NOT NULL,
                evidence_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS case_indicators (
                indicator_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
                owner_id TEXT NOT NULL,
                indicator_type TEXT NOT NULL,
                indicator_value TEXT NOT NULL,
                evidence TEXT NOT NULL,
                source_analysis_id TEXT,
                created_at TEXT NOT NULL,
                UNIQUE (case_id, indicator_type, indicator_value)
                )"""
            )
            connection.execute("CREATE INDEX IF NOT EXISTS idx_case_indicators_value ON case_indicators(indicator_type, indicator_value)")
            connection.execute(
                """CREATE TABLE IF NOT EXISTS case_evidence (
                evidence_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
                owner_id TEXT NOT NULL,
                evidence_type TEXT NOT NULL,
                reference TEXT NOT NULL,
                sha256 TEXT,
                description TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS finding_dispositions (
                case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
                owner_id TEXT NOT NULL,
                analysis_id TEXT NOT NULL,
                finding_key TEXT NOT NULL,
                finding_title TEXT NOT NULL,
                disposition TEXT NOT NULL CHECK (disposition IN ('Undetermined', 'Malicious', 'Benign', 'Needs Review')),
                analyst_note TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL,
                PRIMARY KEY (case_id, analysis_id, finding_key)
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS analysis_feedback (
                analysis_id TEXT PRIMARY KEY REFERENCES analyses(case_id) ON DELETE CASCADE,
                disposition TEXT NOT NULL CHECK (disposition IN ('False positive', 'Missed detection')),
                reason TEXT NOT NULL,
                updated_at TEXT NOT NULL
                )"""
            )
            connection.execute("PRAGMA user_version = 3")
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
        for name in (
            "category", "base_points", "contribution", "cap_applied", "rule_id",
            "rule_version", "evidence_source", "detection_category",
        ):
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
        "owner_id": row["owner_id"] if "owner_id" in row.keys() else "local",
        "provenance": {
            "analyzer_contract_version": row["analyzer_contract_version"] if "analyzer_contract_version" in row.keys() else "legacy",
            "detection_ruleset_version": row["detection_ruleset_version"] if "detection_ruleset_version" in row.keys() else "legacy",
            "scoring_config_id": row["scoring_config_id"] if "scoring_config_id" in row.keys() else "legacy",
        },
    }


def create_analysis(
    analysis_type: str,
    risk_assessment: Any,
    *,
    owner_id: str = "local",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Persist a generated case with redacted findings and a generic summary."""
    normalized_type = str(analysis_type).strip().lower()
    if normalized_type not in _ALLOWED_TYPES:
        raise ValueError("Unsupported analysis type.")
    normalized_owner = _validate_owner_id(owner_id)
    score = _risk_value(risk_assessment, "score")
    classification = _risk_value(risk_assessment, "classification")
    if isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 100:
        raise ValueError("Risk score must be an integer from 0 to 100.")
    if classification not in _ALLOWED_CLASSIFICATIONS:
        raise ValueError("Unsupported risk classification.")

    findings = _stored_findings(risk_assessment, normalized_type)
    provenance = _risk_value(risk_assessment, "provenance") or {}
    analyzer_version = _risk_value(risk_assessment, "analyzer_contract_version") or (provenance.get("analyzer_contract_version") if isinstance(provenance, Mapping) else None) or "legacy"
    ruleset_version = _risk_value(risk_assessment, "detection_ruleset_version") or (provenance.get("detection_ruleset_version") if isinstance(provenance, Mapping) else None) or "legacy"
    scoring_config_id = _risk_value(risk_assessment, "scoring_config_id") or (provenance.get("scoring_config_id") if isinstance(provenance, Mapping) else None) or "legacy"
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    case_id = f"PL-{uuid.uuid4().hex[:12].upper()}"
    summary = f"{_TYPE_LABELS[normalized_type]} analysis: {len(findings)} finding(s), classified {classification}."
    path = initialize_database(db_path)
    with closing(_connect(path)) as connection:
        with connection:
            connection.execute(
                """INSERT INTO analyses
               (case_id, analysis_type, created_at, risk_score, classification, summary, findings_json, owner_id,
                analyzer_contract_version, detection_ruleset_version, scoring_config_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (case_id, normalized_type, created_at, score, classification, summary,
                 json.dumps(findings, ensure_ascii=False, separators=(",", ":")), normalized_owner,
                 str(analyzer_version)[:64], str(ruleset_version)[:64], str(scoring_config_id)[:128]),
            )
            row = connection.execute("SELECT * FROM analyses WHERE case_id = ?", (case_id,)).fetchone()
    return _record(row)


def list_analyses(
    *,
    analysis_type: str | None = None,
    limit: int = 200,
    owner_id: str = "local",
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Return recent case summaries, optionally filtered by analysis type."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValueError("Limit must be between 1 and 1000.")
    clauses: list[str] = ["owner_id = ?"]
    parameters: list[Any] = [_validate_owner_id(owner_id)]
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


def get_analysis(case_id: str, *, owner_id: str = "local", db_path: str | Path | None = None) -> dict[str, Any] | None:
    """Return one case by its generated ID, or ``None`` if it does not exist."""
    if not isinstance(case_id, str) or not re.fullmatch(r"PL-[A-F0-9]{12}", case_id):
        return None
    normalized_owner = _validate_owner_id(owner_id)
    path = initialize_database(db_path)
    with closing(_connect(path)) as connection:
        with connection:
            row = connection.execute("SELECT * FROM analyses WHERE case_id = ? AND owner_id = ?", (case_id, normalized_owner)).fetchone()
    return _record(row) if row else None


def delete_analysis(case_id: str, *, owner_id: str = "local", db_path: str | Path | None = None) -> bool:
    """Delete a single generated case ID; return whether a row was removed."""
    if not isinstance(case_id, str) or not re.fullmatch(r"PL-[A-F0-9]{12}", case_id):
        return False
    normalized_owner = _validate_owner_id(owner_id)
    path = initialize_database(db_path)
    with closing(_connect(path)) as connection:
        with connection:
            cursor = connection.execute("DELETE FROM analyses WHERE case_id = ? AND owner_id = ?", (case_id, normalized_owner))
    return cursor.rowcount == 1


def _validate_owner_id(owner_id: str) -> str:
    """Validate a trusted application-supplied owner identifier."""
    if not isinstance(owner_id, str) or not _OWNER_RE.fullmatch(owner_id):
        raise ValueError("A valid authenticated owner identifier is required.")
    return owner_id


FEEDBACK_DISPOSITIONS = ("False positive", "Missed detection")


def save_analysis_feedback(
    analysis_id: str, disposition: str, reason: str, *,
    owner_id: str = "local", db_path: str | Path | None = None,
) -> bool:
    """Save one analyst disposition for an owned history record."""
    owner = _validate_owner_id(owner_id)
    reason = reason.strip()
    if disposition not in FEEDBACK_DISPOSITIONS or not 1 <= len(reason) <= 500:
        raise ValueError("Choose a disposition and enter a reason of up to 500 characters.")
    reason, _ = redact_sensitive_text(reason)
    with closing(_connect(initialize_database(db_path))) as connection, connection:
        cursor = connection.execute(
            """INSERT INTO analysis_feedback (analysis_id, disposition, reason, updated_at)
               SELECT case_id, ?, ?, CURRENT_TIMESTAMP FROM analyses
               WHERE case_id = ? AND owner_id = ?
               ON CONFLICT(analysis_id) DO UPDATE SET disposition = excluded.disposition,
                   reason = excluded.reason, updated_at = excluded.updated_at""",
            (disposition, reason, analysis_id, owner),
        )
        return cursor.rowcount == 1


def get_analysis_feedback(
    analysis_id: str, *, owner_id: str = "local", db_path: str | Path | None = None,
) -> dict[str, str] | None:
    """Read feedback through the owning analysis."""
    owner = _validate_owner_id(owner_id)
    with closing(_connect(initialize_database(db_path))) as connection:
        row = connection.execute(
            """SELECT f.disposition, f.reason, f.updated_at FROM analysis_feedback f
               JOIN analyses a ON a.case_id = f.analysis_id
               WHERE a.case_id = ? AND a.owner_id = ?""",
            (analysis_id, owner),
        ).fetchone()
    return dict(row) if row else None
