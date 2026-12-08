"""Small per-Streamlit-session action limiter.

This guard reduces accidental or single-session resource spikes. It is not a
replacement for a reverse-proxy/WAF limit and does not coordinate between app
instances or browser sessions.
"""

from __future__ import annotations

import time
import math
from collections.abc import MutableMapping
from typing import Any

_STATE_KEY = "_phishlens_action_timestamps"
_WINDOW_SECONDS = 60.0


def consume_session_request(
    session_state: MutableMapping[str, Any],
    *,
    limit: int,
    now: float | None = None,
) -> tuple[bool, int]:
    """Consume one action token; return `(allowed, retry_after_seconds)`."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("Per-session request limit must be a positive integer.")
    current = time.monotonic() if now is None else float(now)
    if not math.isfinite(current):
        raise ValueError("Current time must be finite.")
    timestamps = session_state.get(_STATE_KEY, ())
    if not isinstance(timestamps, (list, tuple)):
        timestamps = ()
    active = [
        float(stamp) for stamp in timestamps
        if isinstance(stamp, (int, float))
        and math.isfinite(float(stamp))
        and 0 <= current - float(stamp) < _WINDOW_SECONDS
    ][-limit:]
    if len(active) >= limit:
        wait_seconds = max(1, int(_WINDOW_SECONDS - (current - active[0]) + 0.999))
        session_state[_STATE_KEY] = active
        return False, wait_seconds
    active.append(current)
    session_state[_STATE_KEY] = active
    return True, 0
