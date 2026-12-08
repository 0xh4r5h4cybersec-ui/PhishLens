"""Tests for the in-memory per-session action limiter."""

import pytest

from utils.rate_limit import consume_session_request


def test_session_limit_blocks_over_budget_then_recovers_after_window():
    state = {}

    assert consume_session_request(state, limit=2, now=100.0) == (True, 0)
    assert consume_session_request(state, limit=2, now=101.0) == (True, 0)
    allowed, wait = consume_session_request(state, limit=2, now=102.0)
    assert allowed is False
    assert wait == 58
    assert consume_session_request(state, limit=2, now=161.0) == (True, 0)


def test_session_limit_discards_malformed_state_and_keeps_storage_bounded():
    state = {"_phishlens_action_timestamps": "invalid"}

    assert consume_session_request(state, limit=3, now=500.0) == (True, 0)
    assert state["_phishlens_action_timestamps"] == [500.0]


def test_session_limit_discards_nonfinite_and_future_timestamps():
    state = {"_phishlens_action_timestamps": [float("inf"), float("nan"), 501.0, 499.0]}

    assert consume_session_request(state, limit=3, now=500.0) == (True, 0)
    assert state["_phishlens_action_timestamps"] == [499.0, 500.0]


@pytest.mark.parametrize("limit", [0, -1, True, 1.5])
def test_session_limit_requires_positive_integer(limit):
    with pytest.raises(ValueError, match="positive integer"):
        consume_session_request({}, limit=limit, now=0)


def test_session_limit_rejects_nonfinite_clock_values():
    with pytest.raises(ValueError, match="finite"):
        consume_session_request({}, limit=3, now=float("nan"))
