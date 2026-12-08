"""Bounded, offline batch parsing and analysis for URLs and common IOCs."""

from __future__ import annotations

import csv
import itertools
import ipaddress
import io
import json
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit
from typing import Any

from analyzers.ioc_extractor import extract_iocs
from analyzers.url_analyzer import Finding, analyze_url
from detection.risk_scoring import RiskAssessment, score_findings
from utils.defang import defang_indicator, refang_indicator

MAX_BATCH_ITEMS = 100
MAX_BATCH_INPUT_BYTES = 2 * 1024 * 1024
MAX_INDICATOR_CHARS = 8192
_HEX_HASH_RE = re.compile(r"(?i)(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})")
_EMAIL_RE = re.compile(r"(?i)[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+")
_CSV_HEADERS = {"indicator", "ioc", "url", "domain", "email", "hash", "value"}


@dataclass(frozen=True)
class BatchItemResult:
    """Analysis outcome for one unique submitted IOC."""

    indicator: str
    indicator_type: str
    valid: bool
    risk: RiskAssessment
    domain: str | None = None

    def to_dict(self, *, defang: bool = False) -> dict[str, Any]:
        value = defang_indicator(self.indicator, self.indicator_type) if defang else self.indicator
        finding_records = []
        for finding in self.risk.findings:
            evidence = finding.evidence
            if defang and evidence:
                evidence_iocs = extract_iocs(evidence)
                replacements = [
                    (item.value, item.defanged_value)
                    for group in (
                        evidence_iocs.urls, evidence_iocs.domains, evidence_iocs.ipv4_addresses,
                        evidence_iocs.ipv6_addresses, evidence_iocs.email_addresses,
                    )
                    for item in group
                ]
                for raw, defanged in sorted(replacements, key=lambda pair: len(pair[0]), reverse=True):
                    evidence = evidence.replace(raw, defanged)
            finding_records.append({
                "title": finding.title,
                "severity": finding.severity,
                "evidence": evidence,
                "explanation": finding.explanation,
                "next_step": finding.next_step,
                "category": finding.category,
                "base_points": finding.base_points,
                "contribution": finding.contribution,
                "cap_applied": finding.cap_applied,
            })
        return {
            "indicator": value,
            "indicator_type": self.indicator_type,
            "valid": self.valid,
            "risk_score": self.risk.score,
            "classification": self.risk.classification,
            "domain": defang_indicator(self.domain, "domain") if defang and self.domain else self.domain,
            "findings": finding_records,
        }


@dataclass(frozen=True)
class BatchAnalysis:
    """Deduplicated batch results and deterministic summary counts."""

    submitted_count: int
    duplicate_count: int
    results: tuple[BatchItemResult, ...]
    repeated_domains: tuple[tuple[str, int], ...]
    risk_distribution: dict[str, int]
    limitations: tuple[str, ...]

    @property
    def total_indicators(self) -> int:
        return len(self.results)

    @property
    def successfully_analyzed(self) -> int:
        return sum(item.valid for item in self.results)

    @property
    def invalid_indicators(self) -> int:
        return sum(not item.valid for item in self.results)

    @property
    def high_risk_count(self) -> int:
        return sum(item.risk.score >= 50 for item in self.results)

    @property
    def critical_count(self) -> int:
        return sum(item.risk.score >= 75 for item in self.results)

    @property
    def highest_risk(self) -> tuple[BatchItemResult, ...]:
        return tuple(sorted(self.results, key=lambda item: (-item.risk.score, item.indicator.casefold()))[:10])

    def to_dict(self, *, defang: bool = False) -> dict[str, Any]:
        return {
            "summary": {
                "submitted_count": self.submitted_count,
                "total_indicators": self.total_indicators,
                "successfully_analyzed": self.successfully_analyzed,
                "invalid_indicators": self.invalid_indicators,
                "duplicate_indicators": self.duplicate_count,
                "high_risk_indicators": self.high_risk_count,
                "critical_indicators": self.critical_count,
                "risk_distribution": dict(self.risk_distribution),
            },
            "results": [item.to_dict(defang=defang) for item in self.results],
            "highest_risk": [item.to_dict(defang=defang) for item in self.highest_risk],
            "repeated_domains": [
                {"domain": defang_indicator(domain, "domain") if defang else domain, "count": count}
                for domain, count in self.repeated_domains
            ],
            "limitations": list(self.limitations),
        }

    def to_json(self, *, defang: bool = True, indent: int = 2) -> str:
        return json.dumps(self.to_dict(defang=defang), indent=indent, ensure_ascii=False)

    def to_csv(self, *, defang: bool = True) -> str:
        """Export result rows with formula-like values protected for spreadsheets."""
        output = io.StringIO(newline="")
        fields = ("indicator", "indicator_type", "valid", "risk_score", "classification", "domain", "finding_titles")
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()

        def safe(value: object) -> str:
            text = str(value)
            if text.startswith(("=", "+", "-", "@", "\t", "\r")):
                return "'" + text
            return text

        for item in self.results:
            row = item.to_dict(defang=defang)
            writer.writerow({
                "indicator": safe(row["indicator"]),
                "indicator_type": safe(row["indicator_type"]),
                "valid": str(row["valid"]).lower(),
                "risk_score": row["risk_score"],
                "classification": safe(row["classification"]),
                "domain": safe(row["domain"] or ""),
                "finding_titles": safe("; ".join(finding.title for finding in item.risk.findings)),
            })
        return output.getvalue()


def _validated_limit(max_items: int) -> int:
    if isinstance(max_items, bool) or not isinstance(max_items, int) or not 1 <= max_items <= MAX_BATCH_ITEMS:
        raise ValueError(f"max_items must be between 1 and {MAX_BATCH_ITEMS}.")
    return max_items


def _utf8_fits_limit(value: str, maximum: int) -> bool:
    if len(value) > maximum:
        return False
    total = 0
    for offset in range(0, len(value), 4096):
        total += len(value[offset:offset + 4096].encode("utf-8", errors="replace"))
        if total > maximum:
            return False
    return True


def _extract_candidates(value: str) -> list[str]:
    """Keep a single IOC intact, otherwise extract indicators from a text cell."""
    candidate = refang_indicator(value.strip())
    if not candidate:
        return []
    lowered = candidate.casefold()
    if lowered.startswith(("http://", "https://")):
        return [candidate]
    if _HEX_HASH_RE.fullmatch(candidate) or _EMAIL_RE.fullmatch(candidate):
        return [candidate]
    try:
        ipaddress.ip_address(candidate)
        return [candidate]
    except ValueError:
        pass

    # A plain domain is a first-class batch input; bare values with a path,
    # punctuation, or prose are handled by IOC extraction below.
    ioc = extract_iocs(candidate)
    if len(ioc.domains) == 1 and ioc.domains[0].value.casefold() == candidate.rstrip(".").casefold():
        return [candidate]

    extracted: list[str] = []
    url_domains: set[str] = set()
    email_domains: set[str] = set()
    for item in ioc.urls:
        extracted.append(item.value)
        try:
            host = urlsplit(item.value).hostname
        except ValueError:
            host = None
        if host:
            url_domains.add(host.casefold())
    for item in ioc.email_addresses:
        extracted.append(item.value)
        email_domains.add(item.value.rsplit("@", 1)[-1].casefold())
    extracted.extend(item.value for item in ioc.ipv4_addresses)
    extracted.extend(item.value for item in ioc.ipv6_addresses)
    extracted.extend(item.value for item in ioc.file_hashes)
    extracted.extend(
        item.value for item in ioc.domains
        if item.value.casefold() not in url_domains | email_domains
    )
    return list(dict.fromkeys(extracted)) or [candidate]


def parse_batch_input(
    source: str | bytes,
    *,
    filename: str = "indicators.txt",
    max_items: int = MAX_BATCH_ITEMS,
    max_bytes: int = MAX_BATCH_INPUT_BYTES,
) -> tuple[str, ...]:
    """Parse bounded TXT or CSV input into at most ``max_items`` indicators."""
    limit = _validated_limit(max_items)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1 <= max_bytes <= MAX_BATCH_INPUT_BYTES:
        raise ValueError(f"max_bytes must be between 1 and {MAX_BATCH_INPUT_BYTES}.")
    if isinstance(source, bytes):
        if len(source) > max_bytes:
            raise ValueError(f"Batch input exceeds the {max_bytes:,}-byte limit.")
        try:
            text = source.decode("utf-8-sig", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("Batch files must contain UTF-8 text.") from exc
    elif isinstance(source, str):
        text = source
        if not _utf8_fits_limit(text, max_bytes):
            raise ValueError(f"Batch input exceeds the {max_bytes:,}-byte limit.")
    else:
        raise TypeError("Batch input must be text or bytes.")
    if not isinstance(filename, str) or not filename.casefold().endswith((".txt", ".csv")):
        raise ValueError("Batch input must be a .txt or .csv file.")

    if filename.casefold().endswith(".csv"):
        rows = csv.reader(io.StringIO(text, newline=""))
        first_row = next(rows, None)
        header_indexes = [
            index for index, item in enumerate(first_row or ())
            if item.strip().casefold() in _CSV_HEADERS
        ]
        if header_indexes:
            cells: Iterable[str] = (
                row[index] for row in rows for index in header_indexes if index < len(row)
            )
        else:
            cells = itertools.chain(first_row or (), (cell for row in rows for cell in row))
    else:
        cells = text.splitlines()

    indicators: list[str] = []
    scanned_cells = 0
    for cell in cells:
        scanned_cells += 1
        if scanned_cells > limit * 10:
            raise ValueError(f"Batch input contains more than {limit * 10} rows or cells.")
        for item in _extract_candidates(cell):
            if len(indicators) >= limit:
                raise ValueError(f"Batch contains more than the {limit}-indicator limit.")
            indicators.append(item[: MAX_INDICATOR_CHARS + 1])
    return tuple(indicators)


def _invalid_result(indicator: str) -> BatchItemResult:
    finding = Finding(
        "Indicator syntax could not be validated", "info", indicator[:500],
        "The supplied value did not match a supported URL, domain, IP address, email address, or file-hash format.",
        "Check for copy/paste errors and identify the indicator type before correlating it with other evidence.",
    )
    return BatchItemResult(indicator, "unknown", False, score_findings((finding,)))


def _analyze_item(value: str) -> BatchItemResult:
    normalized = refang_indicator(value.strip())
    display_value = normalized[:MAX_INDICATOR_CHARS]
    if len(normalized) > MAX_INDICATOR_CHARS:
        return _invalid_result(display_value)
    if not normalized:
        return _invalid_result("")

    lowered = normalized.casefold()
    if lowered.startswith(("http://", "https://")):
        result = analyze_url(normalized)
        if not result.valid:
            return BatchItemResult(display_value, "url", False, score_findings(result.findings))
        return BatchItemResult(
            display_value, "url", True, score_findings(result.findings),
            result.registrable_domain or result.hostname,
        )

    try:
        address = ipaddress.ip_address(normalized)
    except ValueError:
        address = None
    if address is not None:
        return BatchItemResult(display_value, "ipv4" if address.version == 4 else "ipv6", True, score_findings(()))

    if _HEX_HASH_RE.fullmatch(normalized):
        algorithm = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}[len(normalized)]
        return BatchItemResult(display_value, algorithm, True, score_findings(()))

    ioc_report = extract_iocs(normalized)
    if any(item.value.casefold() == normalized.casefold() for item in ioc_report.email_addresses):
        return BatchItemResult(display_value, "email", True, score_findings(()))
    if any(item.value.casefold() == normalized.casefold() for item in ioc_report.domains):
        # URL parsing is reused only for hostname heuristics. The submitted IOC
        # remains a domain and no synthetic URL is presented as user evidence.
        url_result = analyze_url(f"https://{normalized}/")
        findings = tuple(item for item in url_result.findings if item.title != "Domain registration age not checked")
        return BatchItemResult(display_value, "domain", True, score_findings(findings), url_result.registrable_domain or url_result.hostname)
    return _invalid_result(display_value)


def analyze_batch(
    indicators: Iterable[str],
    *,
    max_items: int = MAX_BATCH_ITEMS,
) -> BatchAnalysis:
    """Analyze a bounded collection offline, removing exact duplicate IOCs."""
    limit = _validated_limit(max_items)
    submitted: list[str] = []
    for item in indicators:
        if len(submitted) >= limit:
            raise ValueError(f"Batch contains more than the {limit}-indicator limit.")
        if not isinstance(item, str):
            raise ValueError("Each batch indicator must be text.")
        submitted.append(item[: MAX_INDICATOR_CHARS + 1])

    results: list[BatchItemResult] = []
    seen: set[str] = set()
    duplicates = 0
    for raw in submitted:
        normalized = refang_indicator(raw.strip())
        if normalized.casefold().startswith(("http://", "https://")):
            try:
                parts = urlsplit(normalized)
                key = f"{parts.scheme.casefold()}://{parts.netloc.casefold()}{parts.path}?{parts.query}#{parts.fragment}"
            except ValueError:
                key = normalized
        else:
            key = normalized.casefold()
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        results.append(_analyze_item(normalized))

    domain_counts = Counter(item.domain.casefold() for item in results if item.valid and item.domain)
    domain_names = {item.domain.casefold(): item.domain for item in results if item.valid and item.domain}
    repeated_domains = tuple(
        sorted(((domain_names[key], count) for key, count in domain_counts.items() if count > 1), key=lambda pair: pair[0].casefold())
    )
    risk_distribution = {
        level: sum(item.risk.classification == level for item in results)
        for level in ("Low", "Medium", "High", "Critical")
    }
    return BatchAnalysis(
        submitted_count=len(submitted),
        duplicate_count=duplicates,
        results=tuple(results),
        repeated_domains=repeated_domains,
        risk_distribution=risk_distribution,
        limitations=(
            "Batch analysis is local and passive; no indicator is sent to an external provider.",
            "Non-URL IOC risk scores reflect only configured local heuristics. A low score or missing intelligence result does not establish safety.",
            "Repeated domains show an observed string overlap in this submitted batch; they do not establish common ownership or campaign attribution.",
        ),
    )


def analyze_batch_input(
    source: str | bytes,
    *,
    filename: str = "indicators.txt",
    max_items: int = MAX_BATCH_ITEMS,
    max_bytes: int = MAX_BATCH_INPUT_BYTES,
) -> BatchAnalysis:
    """Parse and analyze one bounded pasted text or TXT/CSV batch input."""
    indicators = parse_batch_input(source, filename=filename, max_items=max_items, max_bytes=max_bytes)
    return analyze_batch(indicators, max_items=max_items)
