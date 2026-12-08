"""Evidence-backed, conservative correlation between analyst cases."""

from __future__ import annotations

from itertools import combinations
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit, urlunsplit

from utils.defang import defang_indicator

_SHAREABLE_TYPES = {"url", "domain", "sender_domain", "ipv4", "ipv6", "md5", "sha1", "sha256", "sha512", "email"}


def _normalize(kind: str, value: str) -> str:
    clean = str(value).strip()
    normalized_type = kind.casefold()
    if normalized_type in {"domain", "sender_domain", "email", "ipv4", "ipv6", "md5", "sha1", "sha256", "sha512"}:
        return clean.rstrip(".").casefold()
    if normalized_type == "url":
        try:
            parsed = urlsplit(clean)
            host = (parsed.hostname or "").casefold()
            if parsed.port:
                host = f"{host}:{parsed.port}"
            return urlunsplit((parsed.scheme.casefold(), host, parsed.path, parsed.query, parsed.fragment))
        except ValueError:
            return clean
    return clean


def correlate_cases(cases: Iterable[Mapping[str, Any]]) -> tuple[dict[str, Any], ...]:
    """Find case pairs sharing exact recorded IOCs, with per-case evidence.

    Only indicators explicitly recorded in each case are compared. This does
    not infer co-ownership, campaign identity, DNS relationships, or causality.
    """
    normalized_cases: list[tuple[str, list[dict[str, Any]]]] = []
    for case in cases:
        case_id = str(case.get("case_id", ""))
        indicators = []
        for item in case.get("indicators", ()) or ():
            if not isinstance(item, Mapping):
                continue
            kind = str(item.get("indicator_type", "")).casefold()
            value = str(item.get("indicator_value", ""))
            if kind not in _SHAREABLE_TYPES or not value:
                continue
            indicators.append({**dict(item), "indicator_type": kind, "_normalized": _normalize(kind, value)})
        normalized_cases.append((case_id, indicators))

    correlated: list[dict[str, Any]] = []
    for (left_id, left_items), (right_id, right_items) in combinations(normalized_cases, 2):
        if not left_id or not right_id or left_id == right_id:
            continue
        right_lookup: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for item in right_items:
            right_lookup.setdefault((item["indicator_type"], item["_normalized"]), []).append(item)
        shared: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for left in left_items:
            key = (left["indicator_type"], left["_normalized"])
            if key in seen:
                continue
            seen.add(key)
            for right in right_lookup.get(key, ()):
                shared.append({
                    "indicator_type": key[0],
                    "indicator_display": defang_indicator(key[1], "domain" if key[0] == "sender_domain" else key[0]),
                    "case_a_evidence": str(left.get("evidence", "")),
                    "case_a_source_analysis_id": left.get("source_analysis_id"),
                    "case_b_evidence": str(right.get("evidence", "")),
                    "case_b_source_analysis_id": right.get("source_analysis_id"),
                })
        if shared:
            correlated.append({
                "case_ids": [left_id, right_id],
                "label": "Potentially related cases",
                "confidence": "low",
                "shared_indicators": shared,
                "explanation": "These cases contain at least one exact, explicitly recorded indicator in common. Shared infrastructure alone does not establish common ownership, a campaign, or attacker identity.",
            })
    return tuple(correlated)
