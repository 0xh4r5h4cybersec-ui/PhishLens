"""Stable identifiers and pipeline provenance for generated findings."""

from __future__ import annotations

import hashlib
import re
import unicodedata

ANALYZER_CONTRACT_VERSION = "1.0.0"
DETECTION_RULESET_VERSION = "1.1.0"
DEFAULT_SCORING_CONFIG_ID = "phishlens-default-v1"


def rule_identifier(rule_name: str) -> str:
    """Generate a stable identifier from a rule's normalized display name.

    Rule names are API identifiers once published. Renaming a rule intentionally
    creates a new ID; behavioral changes without a rename require a ruleset
    version increment.
    """
    normalized = unicodedata.normalize("NFKC", str(rule_name)).casefold().strip()
    normalized = re.sub(r"\s+", " ", normalized)
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:12].upper()
    return f"PLH-{digest}"


def evidence_source(rule_name: str) -> str:
    """Describe the source class without implying independent verification."""
    normalized = rule_name.casefold()
    if normalized.startswith("reported ") or "authentication-results" in normalized:
        return "supplied email header; not independently verified"
    if "received" in normalized:
        return "supplied email routing headers; untrusted until gateway validation"
    if any(token in normalized for token in ("virustotal", "urlhaus", "reputation lookup")):
        return "external intelligence provider result"
    return "static analysis of analyst-supplied content"
