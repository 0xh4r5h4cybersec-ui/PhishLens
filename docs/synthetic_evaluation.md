# Synthetic Evaluation Dataset

`tests/fixtures/evaluation_dataset.json` and `tests/evaluation_runner.py` provide deterministic, offline checks over synthetic URL, email, webpage-source, attachment, PDF, Office, IOC extraction, and batch examples. Indicator domains use reserved `.example` or `.invalid` names; IPs use documentation ranges. The document recipes are assembled in memory and never executed or opened.

Run the evaluation from the repository root:

```bash
python -m tests.evaluation_runner
```

The binary task is deliberately narrow: a sample is predicted `alert` when the PhishLens risk score is at least 25, matching the start of the Medium classification band. Dataset labels describe whether the synthetic sample is expected to cross that alert threshold. They do not claim that an artifact is truly malicious or safe. A benign URL-shortener example is expected to produce a false positive, and a weak PDF metadata anomaly is expected to remain below the alert threshold.

The runner prints confusion counts, precision, recall, and F1, plus safe finding titles and scores. It also checks expected IOC extraction and batch deduplication counts. It does not print submitted example content, make provider requests, visit URLs, run attachments, execute JavaScript/macros, or send data outside the process.

This fixture set is small and intentionally synthetic. Metrics verify deterministic rule behavior and catch regressions in examples; they do not estimate production accuracy, generalize to real phishing campaigns, or establish a safe verdict. Add independently reviewed, privacy-approved examples before using the evaluation for anything beyond regression testing.

## Review analyst feedback as a regression case

In Local Mode, choose a URL analysis in **Analysis History** and save a disposition under **Analyst feedback**. Rewrite the URL using a reserved domain and a synthetic path, review the JSON preview, and download the fixture. The disposition maps to `no_alert` for a false positive or `alert` for a missed detection.

Replace the placeholder ID with a unique descriptive ID and add the reviewed object to the fixture dataset’s `cases` list. Rerun the evaluation and update the dataset expectations in the tests when you intentionally revise the dataset. Feedback is a local analyst judgment. Importing a fixture is a separate manual review step.
