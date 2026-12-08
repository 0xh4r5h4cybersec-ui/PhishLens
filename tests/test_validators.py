"""Tests for bounded text input validation."""

import pytest

from utils.validators import validate_text_length


@pytest.mark.parametrize("value", ["", "a", "éé"])
def test_text_within_limit_is_returned_unchanged(value):
    assert validate_text_length(value, 2, field_name="URL") == value


def test_text_over_limit_is_rejected_without_echoing_content():
    private_text = "secret@example.invalid"

    with pytest.raises(ValueError, match="URL exceeds the 3-character limit") as error:
        validate_text_length(private_text, 3, field_name="URL")

    assert private_text not in str(error.value)


def test_multibyte_text_obeys_byte_limit_too():
    with pytest.raises(ValueError, match="Email exceeds the 3-byte limit"):
        validate_text_length("éé", 2, field_name="Email", max_bytes=3)


@pytest.mark.parametrize("value", [None, b"bytes", 123])
def test_non_text_values_are_rejected(value):
    with pytest.raises(ValueError, match="Email must be text"):
        validate_text_length(value, 10, field_name="Email")


@pytest.mark.parametrize("limit", [0, -1, True, 1.5])
def test_text_validator_requires_positive_integer_limit(limit):
    with pytest.raises(ValueError, match="positive integer"):
        validate_text_length("ok", limit)
