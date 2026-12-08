"""Unit tests for explainable risk scoring and configurable boundaries."""

from analyzers.ioc_extractor import extract_iocs
from analyzers.url_analyzer import Finding
from detection.risk_scoring import ScoringConfig, score_findings


def finding(title: str, severity: str, evidence: str = "synthetic evidence") -> Finding:
    return Finding(title, severity, evidence, "synthetic explanation", "synthetic follow-up")  # type: ignore[arg-type]


def test_empty_input_scores_zero_and_low() -> None:
    result = score_findings([])

    assert result.score == 0
    assert result.classification == "Low"
    assert result.findings == ()
    assert result.limitations


def test_default_severity_weights_map_to_documented_classes() -> None:
    cases = (
        ("low", 5, "Low"),
        ("medium", 25, "Medium"),
        ("high", 50, "High"),
        ("critical", 75, "Critical"),
    )
    for severity, score, classification in cases:
        result = score_findings([finding(f"Finding {severity}", severity)])
        assert (result.score, result.classification) == (score, classification)


def test_classification_threshold_boundaries_are_inclusive_and_configurable() -> None:
    point_values = (0, 24, 25, 49, 50, 74, 75, 100)
    overrides = {f"point-{value}": value for value in point_values}
    config = ScoringConfig(
        finding_point_overrides=overrides,
        category_caps={"other": 100},
        max_score=100,
    )
    expected = {
        0: "Low", 24: "Low", 25: "Medium", 49: "Medium",
        50: "High", 74: "High", 75: "Critical", 100: "Critical",
    }

    for points, classification in expected.items():
        result = score_findings([finding(f"point-{points}", "info")], config=config)
        assert result.score == points
        assert result.classification == classification


def test_weak_http_signal_is_small_even_when_repeated() -> None:
    items = [finding("Unencrypted HTTP scheme", "low", f"http link {index}") for index in range(12)]
    result = score_findings(items)

    assert result.score == 2
    assert result.classification == "Low"
    assert all(item.contribution in {0, 1} for item in result.findings)
    assert sum(item.contribution for item in result.findings) == 2


def test_unqueried_or_missing_metadata_does_not_raise_risk() -> None:
    findings = [
        finding("Domain registration age not checked", "info"),
        finding("Authentication-Results header absent", "info"),
        finding("Received routing headers present", "info"),
    ]
    assert score_findings(findings).score == 0


def test_duplicates_are_counted_once_but_preserved_in_output() -> None:
    item = finding("Filename extension and detected type mismatch", "high", "extension=.exe")
    result = score_findings([item, item])

    assert result.score == 50
    assert len(result.findings) == 2
    assert sorted(entry.contribution for entry in result.findings) == [0, 50]
    assert any(entry.cap_applied for entry in result.findings)


def test_category_caps_limit_repeated_strong_findings_without_order_bias() -> None:
    items = [
        finding("Possible brand typosquatting", "high", "a.invalid"),
        finding("User-info marker in URL authority", "high", "b.invalid@c.invalid"),
    ]
    first = score_findings(items)
    reversed_result = score_findings(list(reversed(items)))

    assert first.category_points == {"url": 80}
    assert first.score == reversed_result.score == 80
    assert first.classification == "Critical"
    assert {entry.title: entry.contribution for entry in first.findings} == {
        entry.title: entry.contribution for entry in reversed_result.findings
    }


def test_multiple_independent_categories_can_reach_critical_but_remain_capped() -> None:
    items = [
        finding("Displayed link destination does not match hyperlink", "high", "destination mismatch"),
        finding("Reported SPF result: fail", "high", "reported failure"),
        finding("Archive metadata safety concern", "high", "unsafe path"),
    ]
    result = score_findings(items)

    assert result.score == 100
    assert result.classification == "Critical"
    assert sum(result.category_points.values()) <= 100


def test_unrecognized_severity_is_treated_as_informational() -> None:
    result = score_findings([finding("Unknown severity", "urgent")])

    assert result.score == 0
    assert result.findings[0].severity == "info"
    assert result.findings[0].contribution == 0


def test_mapping_findings_and_evidence_are_supported() -> None:
    result = score_findings([{
        "title": "Suspicious file type",
        "severity": "medium",
        "evidence": "MIME does not match .pdf",
        "explanation": "Synthetic explanation",
        "next_step": "Inspect signature",
    }])

    scored = result.findings[0]
    assert scored.category == "attachment"
    assert scored.evidence == "MIME does not match .pdf"
    assert scored.contribution == 25


def test_ioc_hostname_candidates_add_only_weak_contextual_points() -> None:
    iocs = extract_iocs("https://login.example.invalid/verify")
    result = score_findings([], ioc_report=iocs)

    assert result.score == 5
    assert result.classification == "Low"
    assert result.findings[0].category == "ioc"
    assert "does not indicate" in result.findings[0].explanation


def test_webpage_source_findings_use_their_own_category_cap():
    result = score_findings([finding("Password input in source", "high")])

    assert result.findings[0].category == "webpage"
    assert result.score == 50
    assert result.category_points == {"webpage": 50}


def test_serialization_keeps_the_explanation_of_each_contribution() -> None:
    result = score_findings([finding("HTML form embedded in email", "high", "https://submit.invalid")])
    encoded = result.to_dict()

    assert encoded["score"] == 50
    assert encoded["findings"][0]["base_points"] == 50
    assert encoded["findings"][0]["contribution"] == 50
    assert encoded["findings"][0]["next_step"] == "synthetic follow-up"
    assert "estimate" in encoded["limitations"][0]
    item = encoded["findings"][0]
    assert item["rule_id"].startswith("PLH-")
    assert item["rule_version"] == encoded["provenance"]["detection_ruleset_version"]
    assert item["evidence_source"] == "static analysis of analyst-supplied content"
    assert encoded["provenance"]["scoring_config_id"] == "phishlens-default-v1"
