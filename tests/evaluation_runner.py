"""Offline evaluation of deterministic PhishLens heuristics on synthetic data."""

from __future__ import annotations

import argparse
import io
import json
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from pypdf import PdfWriter

from analyzers.attachment_analyzer import analyze_attachment
from analyzers.batch_analyzer import analyze_batch_input
from analyzers.document_analyzer import analyze_document
from analyzers.email_analyzer import analyze_email
from analyzers.ioc_extractor import extract_iocs
from analyzers.url_analyzer import analyze_url
from analyzers.webpage_analyzer import analyze_webpage_source
from detection.risk_scoring import score_findings

DEFAULT_DATASET = Path(__file__).parent / "fixtures" / "evaluation_dataset.json"
ALERT_LABELS = {"alert", "no_alert"}


def _document_bytes(recipe: Mapping[str, Any]) -> bytes:
    """Build harmless in-memory PDF or OOXML structures from recipe data."""
    if recipe.get("format") == "pdf":
        writer = PdfWriter()
        writer.add_blank_page(width=200, height=200)
        metadata = recipe.get("metadata", {})
        if not isinstance(metadata, Mapping):
            raise ValueError("PDF evaluation metadata must be an object.")
        writer.add_metadata({str(key): str(value) for key, value in metadata.items()})
        output = io.BytesIO()
        writer.write(output)
        return output.getvalue()
    if recipe.get("format") != "ooxml":
        raise ValueError("Unsupported synthetic document recipe.")

    members = {
        "[Content_Types].xml": (
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            "</Types>"
        ).encode(),
        "word/document.xml": (
            '<document xmlns="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "</document>"
        ).encode(),
    }
    if recipe.get("macro_marker"):
        # This is an inert text marker in a ZIP member, not a VBA project.
        members["word/vbaProject.bin"] = b"synthetic evaluation marker only"
    target = recipe.get("external_target")
    if isinstance(target, str) and target:
        members["word/_rels/document.xml.rels"] = (
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
            f'Target="{target}" TargetMode="External"/></Relationships>'
        ).encode()
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, payload in members.items():
            archive.writestr(name, payload)
    return output.getvalue()


def _analyze_case(case: Mapping[str, Any]) -> tuple[int, tuple[str, ...]]:
    kind = case.get("type")
    value = case.get("input")
    if kind == "url" and isinstance(value, str):
        result = analyze_url(value)
    elif kind == "email" and isinstance(value, str):
        result = analyze_email(value)
    elif kind == "webpage" and isinstance(value, str):
        result = analyze_webpage_source(value)
    elif kind == "attachment":
        filename = case.get("filename")
        content = case.get("content")
        if not isinstance(filename, str) or not isinstance(content, str):
            raise ValueError("Attachment fixture requires a filename and text content.")
        result = analyze_attachment(filename, content.encode("utf-8"))
    elif kind == "document":
        filename = case.get("filename")
        recipe = case.get("recipe")
        if not isinstance(filename, str) or not isinstance(recipe, Mapping):
            raise ValueError("Document fixture requires a filename and synthetic document recipe.")
        result = analyze_document(filename, _document_bytes(recipe))
    else:
        raise ValueError(f"Unsupported or malformed evaluation case type: {kind!r}.")

    risk = score_findings(result.findings)
    titles = tuple(str(item.title) for item in result.findings)
    required = case.get("expected_findings", [])
    if not isinstance(required, list) or any(not isinstance(item, str) for item in required):
        raise ValueError("Expected findings must be a list of titles.")
    missing = sorted(set(required) - set(titles))
    if missing:
        raise AssertionError(f"Evaluation sample {case.get('id')} did not produce expected finding(s): {', '.join(missing)}")
    return risk.score, titles


def _ratio(numerator: int, denominator: int) -> float:
    return numerator / denominator if denominator else 0.0


def _metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(row["expected"] == "alert" and row["predicted"] == "alert" for row in rows)
    fp = sum(row["expected"] == "no_alert" and row["predicted"] == "alert" for row in rows)
    tn = sum(row["expected"] == "no_alert" and row["predicted"] == "no_alert" for row in rows)
    fn = sum(row["expected"] == "alert" and row["predicted"] == "no_alert" for row in rows)
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = _ratio(2 * precision * recall, precision + recall)
    return {
        "samples": len(rows), "true_positives": tp, "false_positives": fp,
        "true_negatives": tn, "false_negatives": fn,
        "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
    }


def evaluate_dataset(dataset_path: str | Path = DEFAULT_DATASET, *, threshold: int | None = None) -> dict[str, Any]:
    """Run all labeled samples plus IOC and batch sanity examples offline."""
    data = json.loads(Path(dataset_path).read_text(encoding="utf-8"))
    if not isinstance(data, Mapping) or not isinstance(data.get("cases"), list):
        raise ValueError("Evaluation dataset must contain a cases list.")
    configured_threshold = data.get("alert_threshold", 25)
    score_threshold = configured_threshold if threshold is None else threshold
    if isinstance(score_threshold, bool) or not isinstance(score_threshold, int) or not 0 <= score_threshold <= 100:
        raise ValueError("Alert threshold must be an integer from 0 to 100.")

    rows: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for case in data["cases"]:
        if not isinstance(case, Mapping):
            raise ValueError("Each evaluation case must be an object.")
        case_id = case.get("id")
        label = case.get("label")
        if not isinstance(case_id, str) or not case_id or case_id in seen_ids:
            raise ValueError("Evaluation case IDs must be non-empty and unique.")
        if label not in ALERT_LABELS:
            raise ValueError(f"Evaluation case {case_id} must use label alert or no_alert.")
        seen_ids.add(case_id)
        score, titles = _analyze_case(case)
        rows.append({
            "id": case_id,
            "type": str(case.get("type")),
            "expected": label,
            "predicted": "alert" if score >= score_threshold else "no_alert",
            "risk_score": score,
            "finding_titles": list(titles),
        })

    ioc_example = data.get("ioc_collection_example", {})
    if not isinstance(ioc_example, Mapping) or not isinstance(ioc_example.get("input"), str):
        raise ValueError("Dataset IOC collection example is malformed.")
    ioc_report = extract_iocs(ioc_example["input"])
    ioc_counts = {name: len(getattr(ioc_report, name)) for name in (ioc_example.get("minimum_counts", {}))}
    for name, minimum in ioc_example.get("minimum_counts", {}).items():
        if ioc_counts.get(name, 0) < minimum:
            raise AssertionError(f"IOC collection example did not meet the minimum count for {name}.")

    batch_example = data.get("batch_example", {})
    if not isinstance(batch_example, Mapping) or not isinstance(batch_example.get("input"), str):
        raise ValueError("Dataset batch example is malformed.")
    batch = analyze_batch_input(batch_example["input"], filename=str(batch_example.get("filename", "evaluation.txt")))
    batch_summary = {
        "submitted_count": batch.submitted_count,
        "unique_count": batch.total_indicators,
        "duplicate_count": batch.duplicate_count,
        "successfully_analyzed": batch.successfully_analyzed,
        "invalid_count": batch.invalid_indicators,
    }
    expected_batch = {
        "submitted_count": batch_example.get("expected_submitted_count"),
        "unique_count": batch_example.get("expected_unique_count"),
        "duplicate_count": batch_example.get("expected_duplicate_count"),
    }
    if any(batch_summary[key] != expected for key, expected in expected_batch.items()):
        raise AssertionError("Batch evaluation example did not match its expected counts.")

    return {
        "dataset": str(data.get("dataset_name", "synthetic")),
        "dataset_version": str(data.get("dataset_version", "unknown")),
        "alert_threshold": score_threshold,
        "limitation": "Synthetic examples measure deterministic rule behavior only; these metrics do not estimate real-world phishing detection accuracy.",
        "metrics": _metrics(rows),
        "case_results": rows,
        "ioc_collection_example": {"counts": ioc_counts, "passed": True},
        "batch_example": {**batch_summary, "passed": True},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--threshold", type=int, help="Override the score cutoff; default is dataset metadata.")
    args = parser.parse_args()
    print(json.dumps(evaluate_dataset(args.dataset, threshold=args.threshold), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
