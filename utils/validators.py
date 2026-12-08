"""Small validators for untrusted dashboard input."""

from __future__ import annotations


def validate_text_length(
    value: object,
    maximum: int,
    *,
    field_name: str = "Text",
    max_bytes: int | None = None,
) -> str:
    """Return bounded text or raise a value error without retaining its contents."""
    if isinstance(maximum, bool) or not isinstance(maximum, int) or maximum < 1:
        raise ValueError("Text length limit must be a positive integer.")
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be text.")
    if len(value) > maximum:
        raise ValueError(f"{field_name} exceeds the {maximum:,}-character limit.")
    if max_bytes is not None:
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
            raise ValueError("Text byte limit must be a positive integer.")
        if len(value.encode("utf-8", errors="replace")) > max_bytes:
            raise ValueError(f"{field_name} exceeds the {max_bytes:,}-byte limit.")
    return value
