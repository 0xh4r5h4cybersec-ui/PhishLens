"""Shared provider result and safe read-only HTTP helpers."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping


@dataclass(frozen=True)
class IntelResult:
    source: str
    indicator_type: str
    indicator: str
    status: str
    summary: str
    checked_at: str
    disclosed_to_provider: bool
    disclosure: str
    details: Mapping[str, Any]
    retry_after_seconds: int | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "indicator_type": self.indicator_type,
            "indicator": self.indicator,
            "status": self.status,
            "summary": self.summary,
            "checked_at": self.checked_at,
            "disclosed_to_provider": self.disclosed_to_provider,
            "disclosure": self.disclosure,
            "details": dict(self.details),
            "retry_after_seconds": self.retry_after_seconds,
        }


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_retry_after(headers: Mapping[str, str]) -> int | None:
    raw_value = headers.get("Retry-After") or headers.get("retry-after")
    if raw_value is None:
        return None
    try:
        seconds = int(raw_value)
    except (TypeError, ValueError):
        return None
    return max(0, min(seconds, 86_400))


def result(
    *,
    source: str,
    indicator_type: str,
    indicator: str,
    status: str,
    summary: str,
    disclosure: str,
    details: Mapping[str, Any] | None = None,
    disclosed: bool = False,
    retry_after: int | None = None,
) -> IntelResult:
    return IntelResult(
        source=source,
        indicator_type=indicator_type,
        indicator=indicator,
        status=status,
        summary=summary,
        checked_at=utc_now(),
        disclosed_to_provider=disclosed,
        disclosure=disclosure,
        details=details or {},
        retry_after_seconds=retry_after,
    )
