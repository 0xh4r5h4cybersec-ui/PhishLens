"""Synthetic evaluation runner and metric tests; network is never used."""

from tests.evaluation_runner import _metrics, evaluate_dataset


def test_confusion_metrics_are_calculated_deterministically():
    result = _metrics([
        {"expected": "alert", "predicted": "alert"},
        {"expected": "alert", "predicted": "no_alert"},
        {"expected": "no_alert", "predicted": "alert"},
        {"expected": "no_alert", "predicted": "no_alert"},
    ])

    assert result == {
        "samples": 4, "true_positives": 1, "false_positives": 1,
        "true_negatives": 1, "false_negatives": 1,
        "precision": 0.5, "recall": 0.5, "f1": 0.5,
    }


def test_synthetic_dataset_runs_offline_and_reports_limitations():
    result = evaluate_dataset()
    metrics = result["metrics"]

    assert metrics["false_negatives"] == 0
    assert {row["id"] for row in result["case_results"] if row["expected"] != row["predicted"]} == {
        "url-benign-shortener-false-positive-example"
    }
    assert metrics["samples"] == 20
    assert metrics["true_positives"] + metrics["false_negatives"] == 11
    assert metrics["true_negatives"] + metrics["false_positives"] == 9
    assert result["ioc_collection_example"]["passed"] is True
    assert result["batch_example"]["passed"] is True
    assert "do not estimate real-world" in result["limitation"]
    assert all("input" not in row for row in result["case_results"])
