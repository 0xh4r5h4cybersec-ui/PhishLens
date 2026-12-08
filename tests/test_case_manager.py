import sqlite3

import pytest

from analyzers.url_analyzer import Finding
from database.case_manager import (
    add_case_indicator,
    add_case_note,
    create_case,
    delete_case,
    get_case,
    link_analysis,
    set_finding_disposition,
    update_case,
)
from database.db import create_analysis
from detection.risk_scoring import score_findings


def _saved_analysis(path, owner_id="analyst-a"):
    risk = score_findings((Finding("Synthetic indicator finding", "medium", "example.invalid", "test evidence", "review"),))
    return create_analysis("url", risk, owner_id=owner_id, db_path=path)


def test_case_lifecycle_notes_linked_analysis_and_disposition(tmp_path):
    path = tmp_path / "history.sqlite3"
    analysis = _saved_analysis(path)
    case = create_case("Payment lure review", owner_id="analyst-a", description="Synthetic case", tags=("email", "triage"), db_path=path)
    assert link_analysis(case["case_id"], analysis["case_id"], owner_id="analyst-a", db_path=path)
    assert add_case_note(case["case_id"], "Compared the synthetic header with the supplied source.", owner_id="analyst-a", db_path=path)
    finding = analysis["findings"][0]
    disposition = set_finding_disposition(
        case["case_id"], analysis["case_id"], finding, "Needs Review",
        analyst_note="Awaiting gateway evidence.", owner_id="analyst-a", db_path=path,
    )
    updated = update_case(case["case_id"], owner_id="analyst-a", status="Under Investigation", analyst_confidence=40, db_path=path)

    assert updated["status"] == "Under Investigation"
    assert updated["analyst_confidence"] == 40
    assert updated["tags"] == ["email", "triage"]
    assert len(updated["analyses"]) == 1
    assert updated["notes"][0]["note"].startswith("Compared")
    assert updated["dispositions"][0]["finding_key"] == disposition
    assert any(event["event_type"] == "analysis_linked" for event in updated["timeline"])


def test_case_and_analysis_access_is_owner_scoped(tmp_path):
    path = tmp_path / "history.sqlite3"
    analysis = _saved_analysis(path, "analyst-a")
    case = create_case("Local case", owner_id="analyst-a", db_path=path)

    assert get_case(case["case_id"], owner_id="analyst-b", db_path=path) is None
    assert not link_analysis(case["case_id"], analysis["case_id"], owner_id="analyst-b", db_path=path)
    assert link_analysis(case["case_id"], analysis["case_id"], owner_id="analyst-a", db_path=path)
    assert get_case(case["case_id"], owner_id="analyst-a", db_path=path) is not None


def test_case_ioc_and_evidence_are_traceable_and_deduplicated(tmp_path):
    path = tmp_path / "history.sqlite3"
    case = create_case("IOC case", owner_id="analyst-a", db_path=path)
    assert add_case_indicator(
        case["case_id"], "domain", "example.invalid", evidence="Observed in synthetic email body",
        owner_id="analyst-a", db_path=path,
    )
    assert not add_case_indicator(
        case["case_id"], "domain", "example.invalid", evidence="Duplicate record",
        owner_id="analyst-a", db_path=path,
    )
    evidence_id = add_case_evidence(case["case_id"], path)
    loaded = get_case(case["case_id"], owner_id="analyst-a", db_path=path)
    assert loaded["indicators"][0]["evidence"] == "Observed in synthetic email body"
    assert loaded["evidence_references"][0]["evidence_id"] == evidence_id


def add_case_evidence(case_id, path):
    from database.case_manager import add_evidence_reference

    return add_evidence_reference(
        case_id, "synthetic-fixture", "fixture:example-case", description="Reserved example evidence",
        sha256="a" * 64, owner_id="analyst-a", db_path=path,
    )


def test_case_validation_and_confirmed_delete(tmp_path):
    path = tmp_path / "history.sqlite3"
    case = create_case("Delete me", owner_id="analyst-a", db_path=path)
    assert not delete_case(case["case_id"], owner_id="analyst-a", db_path=path)
    assert delete_case(case["case_id"], owner_id="analyst-a", confirmed=True, db_path=path)
    assert get_case(case["case_id"], owner_id="analyst-a", db_path=path) is None
    with pytest.raises(ValueError):
        create_case(" ", owner_id="analyst-a", db_path=path)
    with pytest.raises(ValueError):
        create_case("x", owner_id="analyst-a' OR 1=1 --", db_path=path)


def test_additive_migration_preserves_existing_analysis_rows(tmp_path):
    path = tmp_path / "legacy.sqlite3"
    connection = sqlite3.connect(path)
    connection.execute(
        """CREATE TABLE analyses (
        case_id TEXT PRIMARY KEY, analysis_type TEXT NOT NULL, created_at TEXT NOT NULL,
        risk_score INTEGER NOT NULL, classification TEXT NOT NULL, summary TEXT NOT NULL,
        findings_json TEXT NOT NULL)"""
    )
    connection.execute(
        "INSERT INTO analyses VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("PL-AAAAAAAAAAAA", "url", "2025-01-01T00:00:00+00:00", 5, "Low", "legacy record", "[]"),
    )
    connection.commit()
    connection.close()

    loaded = get_case("CS-AAAAAAAAAAAA", owner_id="analyst-a", db_path=path)
    assert loaded is None
    from database.db import get_analysis, initialize_database

    initialize_database(path)
    preserved = get_analysis("PL-AAAAAAAAAAAA", db_path=path)
    assert preserved["summary"] == "legacy record"
    assert preserved["owner_id"] == "local"
    with sqlite3.connect(path) as migrated:
        assert migrated.execute("PRAGMA user_version").fetchone()[0] == 3
        assert migrated.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 0


def test_finding_disposition_requires_case_link(tmp_path):
    path = tmp_path / "history.sqlite3"
    analysis = _saved_analysis(path)
    case = create_case("Case", owner_id="analyst-a", db_path=path)
    with pytest.raises(ValueError, match="linked"):
        set_finding_disposition(case["case_id"], analysis["case_id"], analysis["findings"][0], "Benign", owner_id="analyst-a", db_path=path)
