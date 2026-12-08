"""Owner-scoped local investigation case management.

Case records may contain sensitive indicators and analyst notes. This module
is intentionally separate from session-only Public Demo storage. Private Mode
must not call these APIs until a trusted authentication identity is available.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from analyzers.url_analyzer import analyze_url
from database.db import _connect, get_analysis, initialize_database

CASE_STATUSES = ("New", "Under Investigation", "Confirmed Malicious", "False Positive", "Closed")
DISPOSITIONS = ("Undetermined", "Malicious", "Benign", "Needs Review")
INDICATOR_TYPES = ("url", "domain", "sender_domain", "ipv4", "ipv6", "email", "md5", "sha1", "sha256", "sha512")
_CASE_ID_RE = re.compile(r"^CS-[A-F0-9]{12}$")
_HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}
_EMAIL_RE = re.compile(r"^[^\s@<>]{1,254}@[^\s@<>.]+(?:\.[^\s@<>.]+)+$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _owner(owner_id: str) -> str:
    if not isinstance(owner_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}", owner_id):
        raise ValueError("A trusted owner identifier is required.")
    return owner_id


def _text(value: object, name: str, maximum: int, *, empty: bool = True) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be text.")
    clean = value.strip()
    if not empty and not clean:
        raise ValueError(f"{name} is required.")
    if len(clean) > maximum or any(ord(char) < 32 and char not in "\n\r\t" for char in clean):
        raise ValueError(f"{name} is invalid or exceeds its {maximum}-character limit.")
    return clean


def _tags(values: Iterable[str]) -> list[str]:
    if isinstance(values, (str, bytes)):
        raise ValueError("Tags must be a list of text values.")
    result: list[str] = []
    for value in values:
        tag = _text(value, "Tag", 64, empty=False)
        if tag not in result:
            result.append(tag)
        if len(result) > 30:
            raise ValueError("A case can have at most 30 tags.")
    return result


def _connection(db_path: str | Path | None) -> sqlite3.Connection:
    path = initialize_database(db_path)
    return _connect(path)


def _event(
    connection: sqlite3.Connection,
    case_id: str,
    owner_id: str,
    event_type: str,
    summary: str,
    evidence: Mapping[str, Any] | None = None,
) -> None:
    connection.execute(
        "INSERT INTO case_events (event_id, case_id, owner_id, event_type, summary, evidence_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (f"EV-{uuid.uuid4().hex[:12].upper()}", case_id, owner_id, event_type[:64], summary[:1000],
         json.dumps(dict(evidence or {}), ensure_ascii=False, separators=(",", ":")), _now()),
    )


def _owned_case(connection: sqlite3.Connection, case_id: str, owner_id: str) -> sqlite3.Row | None:
    if not isinstance(case_id, str) or not _CASE_ID_RE.fullmatch(case_id):
        return None
    return connection.execute("SELECT * FROM cases WHERE case_id = ? AND owner_id = ?", (case_id, owner_id)).fetchone()


def create_case(
    title: str,
    *,
    owner_id: str,
    description: str = "",
    tags: Iterable[str] = (),
    analyst_confidence: int | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Create a case owned by a trusted local/authenticated principal."""
    principal = _owner(owner_id)
    clean_title = _text(title, "Case title", 200, empty=False)
    clean_description = _text(description, "Case description", 5000)
    clean_tags = _tags(tags)
    if analyst_confidence is not None and (isinstance(analyst_confidence, bool) or not isinstance(analyst_confidence, int) or not 0 <= analyst_confidence <= 100):
        raise ValueError("Analyst confidence must be an integer from 0 to 100.")
    case_id = f"CS-{uuid.uuid4().hex[:12].upper()}"
    timestamp = _now()
    with closing(_connection(db_path)) as connection:
        with connection:
            connection.execute(
                "INSERT INTO cases (case_id, owner_id, title, description, status, tags_json, analyst_confidence, created_at, updated_at) VALUES (?, ?, ?, ?, 'New', ?, ?, ?, ?)",
                (case_id, principal, clean_title, clean_description, json.dumps(clean_tags, ensure_ascii=False), analyst_confidence, timestamp, timestamp),
            )
            _event(connection, case_id, principal, "case_created", "Case created.")
    return get_case(case_id, owner_id=principal, db_path=db_path) or {}


def list_cases(*, owner_id: str, limit: int = 200, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    """List case summaries for exactly one owner."""
    principal = _owner(owner_id)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValueError("Limit must be between 1 and 1000.")
    with closing(_connection(db_path)) as connection:
        with connection:
            rows = connection.execute(
                "SELECT * FROM cases WHERE owner_id = ? ORDER BY updated_at DESC, case_id DESC LIMIT ?",
                (principal, limit),
            ).fetchall()
    return [_case_row(row) for row in rows]


def _case_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "case_id": row["case_id"], "owner_id": row["owner_id"], "title": row["title"],
        "description": row["description"], "status": row["status"],
        "tags": json.loads(row["tags_json"]), "analyst_confidence": row["analyst_confidence"],
        "created_at": row["created_at"], "updated_at": row["updated_at"],
    }


def get_case(case_id: str, *, owner_id: str, db_path: str | Path | None = None) -> dict[str, Any] | None:
    """Return a case and its timeline, notes, indicators, evidence and linked redacted analyses."""
    principal = _owner(owner_id)
    with closing(_connection(db_path)) as connection:
        with connection:
            row = _owned_case(connection, case_id, principal)
            if row is None:
                return None
            result = _case_row(row)
            result["notes"] = [dict(item) for item in connection.execute(
                "SELECT note_id, note, created_at FROM case_notes WHERE case_id = ? AND owner_id = ? ORDER BY created_at, note_id",
                (case_id, principal),
            ).fetchall()]
            result["timeline"] = [
                {**dict(item), "evidence": json.loads(item["evidence_json"])}
                for item in connection.execute(
                    "SELECT event_id, event_type, summary, evidence_json, created_at FROM case_events WHERE case_id = ? AND owner_id = ? ORDER BY created_at, event_id",
                    (case_id, principal),
                ).fetchall()
            ]
            result["indicators"] = [dict(item) for item in connection.execute(
                "SELECT indicator_id, indicator_type, indicator_value, evidence, source_analysis_id, created_at FROM case_indicators WHERE case_id = ? AND owner_id = ? ORDER BY created_at, indicator_id",
                (case_id, principal),
            ).fetchall()]
            result["evidence_references"] = [dict(item) for item in connection.execute(
                "SELECT evidence_id, evidence_type, reference, sha256, description, created_at FROM case_evidence WHERE case_id = ? AND owner_id = ? ORDER BY created_at, evidence_id",
                (case_id, principal),
            ).fetchall()]
            result["dispositions"] = [dict(item) for item in connection.execute(
                "SELECT analysis_id, finding_key, finding_title, disposition, analyst_note, updated_at FROM finding_dispositions WHERE case_id = ? AND owner_id = ? ORDER BY updated_at DESC",
                (case_id, principal),
            ).fetchall()]
            links = connection.execute(
                "SELECT analysis_id FROM case_analyses WHERE case_id = ? AND owner_id = ? ORDER BY linked_at",
                (case_id, principal),
            ).fetchall()
    result["analyses"] = [record for link in links if (record := get_analysis(link["analysis_id"], owner_id=principal, db_path=db_path))]
    return result


def update_case(
    case_id: str,
    *,
    owner_id: str,
    title: str | None = None,
    description: str | None = None,
    status: str | None = None,
    tags: Iterable[str] | None = None,
    analyst_confidence: int | None = None,
    clear_analyst_confidence: bool = False,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Update supplied case fields and write a short timeline entry."""
    principal = _owner(owner_id)
    updates: dict[str, Any] = {}
    if title is not None:
        updates["title"] = _text(title, "Case title", 200, empty=False)
    if description is not None:
        updates["description"] = _text(description, "Case description", 5000)
    if status is not None:
        if status not in CASE_STATUSES:
            raise ValueError("Unsupported case status.")
        updates["status"] = status
    if tags is not None:
        updates["tags_json"] = json.dumps(_tags(tags), ensure_ascii=False)
    if analyst_confidence is not None and (isinstance(analyst_confidence, bool) or not isinstance(analyst_confidence, int) or not 0 <= analyst_confidence <= 100):
        raise ValueError("Analyst confidence must be an integer from 0 to 100.")
    if analyst_confidence is not None:
        updates["analyst_confidence"] = analyst_confidence
    elif clear_analyst_confidence:
        updates["analyst_confidence"] = None
    with closing(_connection(db_path)) as connection:
        with connection:
            current = _owned_case(connection, case_id, principal)
            if current is None:
                return None
            if updates:
                updates["updated_at"] = _now()
                assignments = ", ".join(f"{column} = ?" for column in updates)
                connection.execute(f"UPDATE cases SET {assignments} WHERE case_id = ? AND owner_id = ?", (*updates.values(), case_id, principal))
                _event(connection, case_id, principal, "case_updated", "Case details updated.", {"fields": sorted(updates)})
    return get_case(case_id, owner_id=principal, db_path=db_path)


def add_case_note(case_id: str, note: str, *, owner_id: str, db_path: str | Path | None = None) -> dict[str, Any] | None:
    """Add an analyst note. Notes are local data and must not contain raw message bodies or files."""
    principal = _owner(owner_id)
    clean_note = _text(note, "Analyst note", 10000, empty=False)
    note_id = f"NT-{uuid.uuid4().hex[:12].upper()}"
    with closing(_connection(db_path)) as connection:
        with connection:
            if _owned_case(connection, case_id, principal) is None:
                return None
            timestamp = _now()
            connection.execute("INSERT INTO case_notes (note_id, case_id, owner_id, note, created_at) VALUES (?, ?, ?, ?, ?)",
                               (note_id, case_id, principal, clean_note, timestamp))
            _event(connection, case_id, principal, "note_added", "Analyst note added.", {"note_id": note_id})
            connection.execute("UPDATE cases SET updated_at = ? WHERE case_id = ? AND owner_id = ?", (timestamp, case_id, principal))
    return get_case(case_id, owner_id=principal, db_path=db_path)


def link_analysis(case_id: str, analysis_id: str, *, owner_id: str, db_path: str | Path | None = None) -> bool:
    """Associate a redacted analysis only if both records belong to the same owner."""
    principal = _owner(owner_id)
    if get_analysis(analysis_id, owner_id=principal, db_path=db_path) is None:
        return False
    with closing(_connection(db_path)) as connection:
        with connection:
            if _owned_case(connection, case_id, principal) is None:
                return False
            cursor = connection.execute(
                "INSERT OR IGNORE INTO case_analyses (case_id, analysis_id, owner_id, linked_at) VALUES (?, ?, ?, ?)",
                (case_id, analysis_id, principal, _now()),
            )
            if cursor.rowcount:
                _event(connection, case_id, principal, "analysis_linked", "A redacted analysis was linked.", {"analysis_id": analysis_id})
                connection.execute("UPDATE cases SET updated_at = ? WHERE case_id = ? AND owner_id = ?", (_now(), case_id, principal))
            return cursor.rowcount == 1


def _validate_indicator(kind: str, value: str) -> str:
    normalized = kind.casefold().strip()
    if normalized not in INDICATOR_TYPES:
        raise ValueError("Unsupported indicator type.")
    clean = _text(value, "Indicator", 4096, empty=False)
    if normalized in _HASH_LENGTHS and not re.fullmatch(rf"[A-Fa-f0-9]{{{_HASH_LENGTHS[normalized]}}}", clean):
        raise ValueError("Indicator does not match the selected file-hash format.")
    if normalized in {"ipv4", "ipv6"}:
        try:
            address = ipaddress.ip_address(clean)
        except ValueError as exc:
            raise ValueError("Indicator is not a valid IP address.") from exc
        if (normalized == "ipv4") != (address.version == 4):
            raise ValueError("IP version does not match the selected indicator type.")
    if normalized in {"domain", "sender_domain"}:
        parsed = analyze_url("https://" + clean.strip(".\u3002") + "/")
        if not parsed.valid or parsed.hostname != clean.strip(".\u3002").casefold():
            raise ValueError("Indicator is not a valid domain name.")
    if normalized == "url":
        parsed = analyze_url(clean)
        if not parsed.valid:
            raise ValueError("Indicator is not a valid HTTP or HTTPS URL.")
    if normalized == "email" and not _EMAIL_RE.fullmatch(clean):
        raise ValueError("Indicator is not a valid email address.")
    return normalized


def add_case_indicator(
    case_id: str,
    indicator_type: str,
    indicator_value: str,
    *,
    evidence: str,
    owner_id: str,
    source_analysis_id: str | None = None,
    db_path: str | Path | None = None,
) -> bool:
    """Store a user-recorded IOC with its evidence provenance in a local case."""
    principal = _owner(owner_id)
    kind = _validate_indicator(indicator_type, indicator_value)
    value = _text(indicator_value, "Indicator", 4096, empty=False)
    evidence_text = _text(evidence, "Evidence description", 1000, empty=False)
    if source_analysis_id and get_analysis(source_analysis_id, owner_id=principal, db_path=db_path) is None:
        raise ValueError("The source analysis is unavailable for this owner.")
    with closing(_connection(db_path)) as connection:
        with connection:
            if _owned_case(connection, case_id, principal) is None:
                return False
            indicator_id = f"IOC-{uuid.uuid4().hex[:12].upper()}"
            timestamp = _now()
            cursor = connection.execute(
                "INSERT OR IGNORE INTO case_indicators (indicator_id, case_id, owner_id, indicator_type, indicator_value, evidence, source_analysis_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (indicator_id, case_id, principal, kind, value, evidence_text, source_analysis_id, timestamp),
            )
            if cursor.rowcount:
                _event(connection, case_id, principal, "indicator_added", f"A {kind} indicator was recorded.",
                       {"indicator_id": indicator_id, "indicator_type": kind, "source_analysis_id": source_analysis_id})
                connection.execute("UPDATE cases SET updated_at = ? WHERE case_id = ? AND owner_id = ?", (timestamp, case_id, principal))
            return cursor.rowcount == 1


def add_evidence_reference(
    case_id: str,
    evidence_type: str,
    reference: str,
    *,
    description: str = "",
    sha256: str | None = None,
    owner_id: str,
    db_path: str | Path | None = None,
) -> str | None:
    """Record an evidence pointer and optional integrity digest, never file bytes."""
    principal = _owner(owner_id)
    kind = _text(evidence_type, "Evidence type", 64, empty=False)
    ref = _text(reference, "Evidence reference", 1000, empty=False)
    note = _text(description, "Evidence description", 1000)
    if sha256 is not None and not re.fullmatch(r"(?i)[a-f0-9]{64}", sha256):
        raise ValueError("Evidence SHA-256 must contain 64 hexadecimal characters.")
    evidence_id = f"EVR-{uuid.uuid4().hex[:12].upper()}"
    with closing(_connection(db_path)) as connection:
        with connection:
            if _owned_case(connection, case_id, principal) is None:
                return None
            timestamp = _now()
            connection.execute(
                "INSERT INTO case_evidence (evidence_id, case_id, owner_id, evidence_type, reference, sha256, description, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (evidence_id, case_id, principal, kind, ref, sha256.lower() if sha256 else None, note, timestamp),
            )
            _event(connection, case_id, principal, "evidence_added", "An evidence reference was recorded.", {"evidence_id": evidence_id, "sha256": sha256})
            connection.execute("UPDATE cases SET updated_at = ? WHERE case_id = ? AND owner_id = ?", (timestamp, case_id, principal))
    return evidence_id


def set_finding_disposition(
    case_id: str,
    analysis_id: str,
    finding: Mapping[str, Any],
    disposition: str,
    *,
    analyst_note: str = "",
    owner_id: str,
    db_path: str | Path | None = None,
) -> str:
    """Save an analyst disposition against a linked finding, preserving its evidence digest."""
    principal = _owner(owner_id)
    if disposition not in DISPOSITIONS:
        raise ValueError("Unsupported finding disposition.")
    case = get_case(case_id, owner_id=principal, db_path=db_path)
    analysis = get_analysis(analysis_id, owner_id=principal, db_path=db_path)
    if case is None or analysis is None or analysis_id not in {item["case_id"] for item in case["analyses"]}:
        raise ValueError("The finding's analysis must be linked to the case and owned by the current user.")
    title = _text(finding.get("title", "Finding"), "Finding title", 200, empty=False)
    evidence = _text(finding.get("evidence", ""), "Finding evidence", 4000)
    note = _text(analyst_note, "Analyst note", 2000)
    rule_id = str(finding.get("rule_id", ""))[:80]
    key = hashlib.sha256(f"{rule_id}\0{title}\0{evidence}".encode("utf-8")).hexdigest()
    timestamp = _now()
    with closing(_connection(db_path)) as connection:
        with connection:
            connection.execute(
                "INSERT INTO finding_dispositions (case_id, owner_id, analysis_id, finding_key, finding_title, disposition, analyst_note, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(case_id, analysis_id, finding_key) DO UPDATE SET disposition = excluded.disposition, analyst_note = excluded.analyst_note, updated_at = excluded.updated_at",
                (case_id, principal, analysis_id, key, title, disposition, note, timestamp),
            )
            _event(connection, case_id, principal, "finding_disposition", f"Finding disposition set to {disposition}.",
                   {"analysis_id": analysis_id, "finding_key": key, "evidence_sha256": hashlib.sha256(evidence.encode("utf-8")).hexdigest()})
            connection.execute("UPDATE cases SET updated_at = ? WHERE case_id = ? AND owner_id = ?", (timestamp, case_id, principal))
    return key


def delete_case(case_id: str, *, owner_id: str, confirmed: bool = False, db_path: str | Path | None = None) -> bool:
    """Delete a case only after caller supplies explicit confirmation."""
    if not confirmed:
        return False
    principal = _owner(owner_id)
    if not isinstance(case_id, str) or not _CASE_ID_RE.fullmatch(case_id):
        return False
    with closing(_connection(db_path)) as connection:
        with connection:
            cursor = connection.execute("DELETE FROM cases WHERE case_id = ? AND owner_id = ?", (case_id, principal))
    return cursor.rowcount == 1
