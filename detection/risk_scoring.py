"""Configurable, explainable risk scoring for PhishLens findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Mapping

from analyzers.url_analyzer import Finding
from detection.provenance import (
    ANALYZER_CONTRACT_VERSION,
    DEFAULT_SCORING_CONFIG_ID,
    DETECTION_RULESET_VERSION,
    evidence_source,
    rule_identifier,
)

_SEVERITIES = {"info", "low", "medium", "high", "critical"}
_CLASSIFICATION_THRESHOLDS = ((75, "Critical"), (50, "High"), (25, "Medium"), (0, "Low"))


@dataclass(frozen=True)
class ScoringConfig:
    """Weights and limits. Callers may override any mapping for local policy."""

    severity_points: Mapping[str, int] = field(default_factory=lambda: {
        "info": 0, "low": 5, "medium": 25, "high": 50, "critical": 75,
    })
    finding_point_overrides: Mapping[str, int] = field(default_factory=lambda: {
        "Unencrypted HTTP scheme": 1,
        "Domain registration age not checked": 0,
        "Authentication-Results header absent": 0,
        "Received routing headers present": 0,
        "No recognizable email headers": 0,
        "Urgent language": 2,
        "Payment-themed wording": 3,
        "Password reset request wording": 3,
        "Possible brand impersonation": 12,
        "Credential, verification, or payment wording": 4,
        "IOC suspicious hostname heuristic": 5,
    })
    finding_total_caps: Mapping[str, int] = field(default_factory=lambda: {
        "Unencrypted HTTP scheme": 2,
        "Urgent language": 5,
        "Payment-themed wording": 5,
        "Password reset request wording": 5,
        "Domain registration age not checked": 0,
        "Authentication-Results header absent": 0,
        "Received routing headers present": 0,
        "No recognizable email headers": 0,
    })
    category_caps: Mapping[str, int] = field(default_factory=lambda: {
        "url": 80,
        "webpage": 80,
        "email_authentication": 80,
        "email_identity": 80,
        "email_content": 80,
        "attachment": 85,
        "ioc": 35,
        "other": 75,
    })
    max_score: int = 100
    classification_thresholds: tuple[tuple[int, str], ...] = _CLASSIFICATION_THRESHOLDS
    config_id: str = DEFAULT_SCORING_CONFIG_ID


@dataclass(frozen=True)
class ScoredFinding:
    title: str
    severity: str
    evidence: str
    explanation: str
    next_step: str
    category: str
    base_points: int
    contribution: int
    cap_applied: bool
    rule_id: str
    rule_version: str
    evidence_source: str

    def to_dict(self) -> dict[str, object]:
        return {
            "title": self.title,
            "severity": self.severity,
            "evidence": self.evidence,
            "explanation": self.explanation,
            "next_step": self.next_step,
            "category": self.category,
            "base_points": self.base_points,
            "contribution": self.contribution,
            "cap_applied": self.cap_applied,
            "rule_id": self.rule_id,
            "rule_name": self.title,
            "rule_version": self.rule_version,
            "detection_category": self.category,
            "description": self.explanation,
            "detection_rationale": self.explanation,
            "evidence_source": self.evidence_source,
        }


@dataclass(frozen=True)
class RiskAssessment:
    score: int
    classification: str
    category_points: dict[str, int]
    findings: tuple[ScoredFinding, ...]
    limitations: tuple[str, ...]
    analyzer_contract_version: str = ANALYZER_CONTRACT_VERSION
    detection_ruleset_version: str = DETECTION_RULESET_VERSION
    scoring_config_id: str = DEFAULT_SCORING_CONFIG_ID

    def to_dict(self) -> dict[str, object]:
        return {
            "score": self.score,
            "classification": self.classification,
            "category_points": dict(self.category_points),
            "findings": [finding.to_dict() for finding in self.findings],
            "limitations": list(self.limitations),
            "provenance": {
                "analyzer_contract_version": self.analyzer_contract_version,
                "detection_ruleset_version": self.detection_ruleset_version,
                "scoring_config_id": self.scoring_config_id,
            },
        }


def _field(finding: Finding | Mapping[str, object], name: str, default: str = "") -> str:
    if isinstance(finding, Mapping):
        value = finding.get(name, default)
    else:
        value = getattr(finding, name, default)
    return str(value) if value is not None else default


def _category(title: str) -> str:
    normalized = title.lower()
    if any(token in normalized for token in (
        "page source", "webpage", "iframe", "javascript reference", "javascript marker",
        "form submits", "credential-like form in source", "password input in source",
        "meta refresh", "data uri", "resource urls", "brand name in title",
        "hidden hyperlink in source", "executable link scheme",
    )):
        return "webpage"
    if normalized == "ioc suspicious hostname heuristic" or normalized.startswith("ioc "):
        return "ioc"
    if any(token in normalized for token in ("spf", "dkim", "dmarc", "authentication-results")):
        return "email_authentication"
    if any(token in normalized for token in ("reply-to", "return-path", "sender", "received routing")):
        return "email_identity"
    if any(token in normalized for token in ("attachment", "archive", "clamav", "yara", "extension", "pdf", "file identification", "office", "embedded object", "document")):
        return "attachment"
    if any(token in normalized for token in (
        "urgent", "threatening", "payment-themed", "password reset", "confidential",
        "html form", "hidden hyperlink", "displayed link", "brand impersonation",
        "sender address unavailable",
    )):
        return "email_content"
    if any(token in normalized for token in (
        "url", "hostname", "domain", "http", "user-info", "subdomain", "punycode", "shortener",
        "port", "special character", "encoding", "typosquatting", "credential, verification",
    )):
        return "url"
    if "file type" in normalized:
        return "attachment"
    return "other"


def _classification(score: int, thresholds: tuple[tuple[int, str], ...]) -> str:
    for boundary, label in sorted(thresholds, key=lambda item: item[0], reverse=True):
        if score >= boundary:
            return label
    return "Low"


def _coerce_ioc_findings(ioc_report: object | None) -> list[Finding]:
    """Translate heuristic hostname candidates into explicitly weak findings."""
    if ioc_report is None:
        return []
    suspects = getattr(ioc_report, "suspicious_hostnames", ())
    findings: list[Finding] = []
    for suspect in suspects:
        hostname = str(getattr(suspect, "hostname", ""))
        reasons = tuple(getattr(suspect, "reasons", ()))
        if not hostname or not reasons:
            continue
        findings.append(Finding(
            title="IOC suspicious hostname heuristic",
            severity="low",
            evidence=f"{hostname}: {'; '.join(str(reason) for reason in reasons)}",
            explanation="The hostname matches one or more lexical triage heuristics. This is weak contextual evidence and does not indicate that the hostname is malicious.",
            next_step="Review the hostname in message context and verify the registrable domain through a trusted source.",
        ))
    return findings


def score_findings(
    findings: Iterable[Finding | Mapping[str, object]],
    *,
    config: ScoringConfig | None = None,
    ioc_report: object | None = None,
) -> RiskAssessment:
    """Score analyzer findings while retaining evidence and explaining points.

    Duplicate findings with the same title/severity/evidence are counted once.
    Per-title and per-category caps limit repeated weak signals. Categories are
    allocated strongest-first so input order cannot change the final score.
    """
    policy = config or ScoringConfig()
    collected = list(findings) + _coerce_ioc_findings(ioc_report)
    prepared: list[dict[str, object]] = []
    seen: set[tuple[str, str, str]] = set()

    for item in collected:
        title = _field(item, "title", "Untitled finding")
        severity = _field(item, "severity", "info").lower()
        if severity not in _SEVERITIES:
            severity = "info"
        evidence = _field(item, "evidence")
        explanation = _field(item, "explanation")
        next_step = _field(item, "next_step")
        duplicate_key = (title, severity, evidence)
        duplicate = duplicate_key in seen
        seen.add(duplicate_key)
        base_points = int(policy.finding_point_overrides.get(title, policy.severity_points.get(severity, 0)))
        base_points = max(0, min(policy.max_score, base_points))
        prepared.append({
            "title": title,
            "severity": severity,
            "evidence": evidence,
            "explanation": explanation,
            "next_step": next_step,
            "category": _category(title),
            "base_points": base_points,
            "duplicate": duplicate,
        })

    contributions = [0] * len(prepared)
    cap_applied = [False] * len(prepared)
    title_totals: dict[str, int] = {}
    category_totals: dict[str, int] = {}
    indices = sorted(
        range(len(prepared)),
        key=lambda index: (
            -int(prepared[index]["base_points"]),
            str(prepared[index]["category"]),
            str(prepared[index]["title"]),
            str(prepared[index]["evidence"]),
        ),
    )

    remaining_total = max(0, int(policy.max_score))
    for index in indices:
        item = prepared[index]
        title = str(item["title"])
        category = str(item["category"])
        base = int(item["base_points"])
        if bool(item["duplicate"]) or base <= 0:
            cap_applied[index] = bool(item["duplicate"])
            continue
        category_limit = max(0, int(policy.category_caps.get(category, policy.category_caps.get("other", policy.max_score))))
        title_limit = max(0, int(policy.finding_total_caps.get(title, policy.max_score)))
        remaining_category = max(0, category_limit - category_totals.get(category, 0))
        remaining_title = max(0, title_limit - title_totals.get(title, 0))
        contribution = min(base, remaining_category, remaining_title, remaining_total)
        contributions[index] = contribution
        category_totals[category] = category_totals.get(category, 0) + contribution
        title_totals[title] = title_totals.get(title, 0) + contribution
        cap_applied[index] = contribution < base
        remaining_total -= contribution

    total = min(max(0, int(policy.max_score)), sum(contributions))
    scored = tuple(
        ScoredFinding(
            title=str(item["title"]),
            severity=str(item["severity"]),
            evidence=str(item["evidence"]),
            explanation=str(item["explanation"]),
            next_step=str(item["next_step"]),
            category=str(item["category"]),
            base_points=int(item["base_points"]),
            contribution=contributions[index],
            cap_applied=cap_applied[index],
            rule_id=rule_identifier(str(item["title"])),
            rule_version=DETECTION_RULESET_VERSION,
            evidence_source=evidence_source(str(item["title"])),
        )
        for index, item in enumerate(prepared)
    )
    return RiskAssessment(
        score=total,
        classification=_classification(total, policy.classification_thresholds),
        category_points=dict(sorted(category_totals.items())),
        findings=scored,
        limitations=(
            "Risk scores are heuristic estimates, not a definitive phishing or malware verdict.",
            "Signals may be missing, spoofed, or context-dependent; validate evidence and investigate through trusted sources.",
            "A clean or low score does not establish that an indicator or file is safe.",
        ),
        analyzer_contract_version=ANALYZER_CONTRACT_VERSION,
        detection_ruleset_version=DETECTION_RULESET_VERSION,
        scoring_config_id=policy.config_id,
    )
