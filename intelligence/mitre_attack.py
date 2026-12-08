"""Evidence-gated mapping from PhishLens findings to MITRE ATT&CK.

This is a local, versioned relevance mapping. It does not query ATT&CK at
runtime and never treats a mapped technique as confirmation of adversary action.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

MAPPING_FILE = Path(__file__).resolve().parent.parent / "rules" / "mitre_attack_mappings.v1.json"


@dataclass(frozen=True)
class TechniqueMapping:
    technique_id: str
    technique_name: str
    tactic: str
    explanation: str
    supporting_findings: tuple[dict[str, str], ...]
    confidence: str
    reference: str
    dataset: str
    dataset_version: str
    mapping_version: str
    relationship_note: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "tactic": self.tactic,
            "explanation": self.explanation,
            "supporting_findings": [dict(item) for item in self.supporting_findings],
            "confidence": self.confidence,
            "reference": self.reference,
            "dataset": self.dataset,
            "dataset_version": self.dataset_version,
            "mapping_version": self.mapping_version,
            "relationship_note": self.relationship_note,
            "confirmed_adversary_activity": False,
        }


def _read_catalog(path: str | Path = MAPPING_FILE) -> dict[str, Any]:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("The local ATT&CK mapping catalog is unavailable or invalid.") from exc
    if not isinstance(value, dict) or not isinstance(value.get("mappings"), list):
        raise RuntimeError("The local ATT&CK mapping catalog has an invalid structure.")
    return value


def _field(value: Any, name: str, default: Any = "") -> Any:
    if isinstance(value, Mapping):
        return value.get(name, default)
    if hasattr(value, "to_dict"):
        try:
            encoded = value.to_dict()
            if isinstance(encoded, Mapping):
                return encoded.get(name, default)
        except (TypeError, ValueError):
            pass
    return getattr(value, name, default)


def _analysis(record: Mapping[str, Any]) -> dict[str, Any]:
    analysis_type = str(record.get("analysis_type", record.get("type", ""))).casefold()
    if analysis_type == "webpage_source":
        analysis_type = "webpage"
    findings = record.get("findings", ()) or ()
    normalized = []
    for finding in findings:
        title = str(_field(finding, "title", "Finding"))[:200]
        evidence = str(_field(finding, "evidence", ""))[:1000]
        normalized.append({"title": title, "evidence": evidence, "rule_id": str(_field(finding, "rule_id", ""))[:80]})
    urls = record.get("urls", record.get("extracted_urls", ())) or ()
    if isinstance(urls, str):
        urls = (urls,)
    return {"analysis_type": analysis_type, "findings": normalized, "urls": tuple(urls), "analysis_id": str(record.get("analysis_id", record.get("case_id", "")))}


def map_attack_techniques(
    analyses: Iterable[Mapping[str, Any]],
    *,
    mapping_path: str | Path = MAPPING_FILE,
) -> tuple[TechniqueMapping, ...]:
    """Map only explicit evidence combinations in the supplied investigation.

    Each analysis must provide ``analysis_type`` and ``findings``; email records
    may provide ``urls``. A cross-analysis mapping (such as email plus an
    attachment) is emitted only when both are supplied together, typically
    because an analyst associated them with one case.
    """
    records = [_analysis(record) for record in analyses]
    catalog = _read_catalog(mapping_path)
    output: list[TechniqueMapping] = []
    for mapping in catalog["mappings"]:
        requirements = mapping.get("requirements", [])
        matched: list[dict[str, str]] = []
        all_satisfied = bool(requirements)
        for requirement in requirements:
            candidate = next((
                record for record in records
                if record["analysis_type"] == requirement.get("analysis_type")
            ), None)
            if candidate is None:
                all_satisfied = False
                break
            titles = {item["title"] for item in candidate["findings"]}
            required_all = requirement.get("requires_all_finding_titles", [])
            required_any = requirement.get("any_finding_titles", [])
            if any(title not in titles for title in required_all):
                all_satisfied = False
                break
            matched_titles = list(required_all)
            if required_any:
                available = [title for title in required_any if title in titles]
                if not available:
                    all_satisfied = False
                    break
                matched_titles.extend(available)
            if requirement.get("requires_urls") and not candidate["urls"]:
                all_satisfied = False
                break
            for item in candidate["findings"]:
                if item["title"] in matched_titles:
                    matched.append({
                        "analysis_id": candidate["analysis_id"],
                        "analysis_type": candidate["analysis_type"],
                        "rule_id": item["rule_id"],
                        "title": item["title"],
                        "evidence": item["evidence"],
                    })
        if not all_satisfied or not matched:
            continue
        output.append(TechniqueMapping(
            technique_id=str(mapping["technique_id"]),
            technique_name=str(mapping["technique_name"]),
            tactic=str(mapping["tactic"]),
            explanation=str(mapping["explanation"]),
            supporting_findings=tuple(matched),
            confidence=str(mapping.get("confidence", "low")),
            reference=str(mapping["reference"]),
            dataset=str(catalog.get("dataset", "MITRE ATT&CK")),
            dataset_version=str(catalog.get("dataset_version", "unknown")),
            mapping_version=str(catalog.get("mapping_version", "unknown")),
            relationship_note=(
                "This cross-analysis association relies on an analyst-supplied case link; it is not confirmation that the attachment arrived with that email."
                if len(requirements) > 1 else
                "Technique relevance is a hypothesis based on supplied evidence; this mapping is not confirmation of adversary activity."
            ),
        ))
    return tuple(output)
