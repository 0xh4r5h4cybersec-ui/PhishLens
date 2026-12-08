# Local Analysis History (Phase 10)

PhishLens stores a small record after a URL, email, attachment, or IOC analysis completes. History supports case review across Streamlit sessions and deletion of a single case.

## Stored fields

Each row contains:

- A generated `PL-` case ID.
- Analysis type and UTC timestamp.
- Risk score and classification.
- A generic summary such as `URL analysis: 2 finding(s), classified Medium.`
- Finding title, severity, explanation, recommended next step, and redacted evidence.

Email evidence is replaced with a generic note before storage so excerpts from message bodies and headers are not retained. Attachment bytes, original email bodies, full analyzer results, submitted URL objects, sender/recipient fields, and upload bytes are not passed to the SQLite layer. URL/domain/email/IP/hash-shaped strings, URL authority credentials, and common attachment filenames are redacted from persisted finding text. Findings remain useful for reviewing the detection rationale, while the current session is open.

## Local path and permissions

By default, the database is `data/analysis_history.sqlite3`. Git ignores this file and SQLite sidecars. Set `PHISHLENS_DB_PATH` in the app's environment to select another path, for example:

```bash
export PHISHLENS_DB_PATH="$PWD/data/analyst-history.sqlite3"
streamlit run app.py
```

PhishLens creates a missing parent directory with owner-only permissions and restricts the database file to owner read/write permissions on POSIX filesystems. SQLite statements use bound parameters for case and filter values. The dashboard requires confirmation before deleting an individual case.

## Privacy limits

The database is local but is not encrypted by PhishLens. Protect the user's account and disk; use full-disk encryption when the workstation may contain sensitive investigations. Text redaction is a defensive layer, not a guarantee against every possible custom identifier. Avoid putting private content into untrusted external providers, and delete case records when retention is no longer needed.

Threat-intelligence lookup results are not added to history. Full JSON, CSV, and HTML reports can include a matching result from the active session; history-only reports identify that those results were not retained. See [report_generation.md](report_generation.md).

## Schema version 2 and analyst cases

The database now uses additive migrations tracked by `PRAGMA user_version`. Existing analysis records are retained; missing provenance columns receive the value `legacy` rather than being attributed to a current analyzer. New analysis rows record analyzer-contract, detection-ruleset, and scoring-config versions. New case tables store owner-scoped cases, links to analysis records, notes, timeline events, case IOCs with evidence, evidence references, and finding dispositions. See [case_management.md](case_management.md) for the fields and ownership boundary.

History remains redacted and does not recover the source IOCs removed during ingestion. Analysts may explicitly record an IOC in a local case; that action persists the indicator value and its evidence description. Public Demo does not initialize or query SQLite case tables.

## Schema version 3 and analyst feedback

Version 3 adds one feedback record per history analysis. It stores the latest disposition, a short reason with common indicators redacted, and the last update time. Saving again updates that record. Deleting the analysis removes its feedback. Feedback is available through Local Mode history. Avoid including private content in reasons, since automatic redaction covers common indicator patterns only.
