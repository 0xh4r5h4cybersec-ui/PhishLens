import pytest

from database.db import create_analysis, delete_analysis, get_analysis_feedback, save_analysis_feedback
from utils.regression_fixture import build_url_fixture


def test_feedback_is_owner_scoped_and_deleted_with_analysis(tmp_path):
    db_path = tmp_path / "history.sqlite3"
    case = create_analysis("url", {"score": 50, "classification": "High"}, owner_id="analyst", db_path=db_path)
    key = case["case_id"]
    assert not save_analysis_feedback(key, "False positive", "Expected", db_path=db_path)
    assert save_analysis_feedback(key, "False positive", "Compare https://private.invalid",
                                  owner_id="analyst", db_path=db_path)
    assert get_analysis_feedback(key, db_path=db_path) is None
    assert "private.invalid" not in get_analysis_feedback(key, owner_id="analyst", db_path=db_path)["reason"]
    assert save_analysis_feedback(key, "Missed detection", "Revised", owner_id="analyst", db_path=db_path)
    assert get_analysis_feedback(key, owner_id="analyst", db_path=db_path)["reason"] == "Revised"
    assert delete_analysis(key, owner_id="analyst", db_path=db_path)
    assert get_analysis_feedback(key, owner_id="analyst", db_path=db_path) is None


@pytest.mark.parametrize("value", [
    "https://production.com/login", "https://secret@example.com/",
    "https://example.com/?token=123", "https://example.com/#private",
])
def test_fixture_rejects_non_synthetic_or_unreviewable_urls(value):
    with pytest.raises(ValueError):
        build_url_fixture(value, "False positive")


def test_fixture_contains_only_the_rewritten_input_and_expected_label():
    fixture = build_url_fixture("https://example.invalid/login", "Missed detection")
    assert fixture == {"id": "url-replace-with-unique-id", "type": "url",
                       "label": "alert", "input": "https://example.invalid/login"}
