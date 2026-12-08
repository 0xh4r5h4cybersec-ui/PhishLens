# Investigation Reports (Phase 11)

The Reports page turns an analysis result into a case document for analyst review and handoff. `reports/report_generator.py` builds one normalized report object, then serializes it to JSON, long-form CSV, or a self-contained HTML file.

## Report contents

Each report contains:

- Case ID, analysis date, generation time, and analysis type.
- Submitted indicator or file metadata available to that analysis.
- Extracted URLs, domains, IPv4/IPv6 addresses, email addresses, file hashes, and suspicious hostnames where available. Indicators include defanged display values.
- Findings with severity, evidence, explanation, next step, and risk contribution.
- Risk score, classification, and category totals.
- Threat-intelligence source, status, summary, disclosure, and provider details when a matching result already exists in the active session.
- Deduplicated investigation steps and analysis limitations.

Email analysis extracts IOCs from parsed message text, hyperlink destinations, and selected headers without retaining the original body. Email reports include parsed header metadata and extracted indicators, plus short matched evidence excerpts where findings require them; they do not include the complete original body or attachment bytes. Attachment reports include static file information and hashes only.

## Active session and saved history

An active session has the structured analyzer result, so its report can include submitted URL text, email header fields and matched evidence excerpts, attachment filename and hashes, or extracted IOCs. A matching consented reputation result is attached only when its indicator exactly matches an indicator in that case; report generation never makes a network request.

SQLite intentionally does not retain the submitted indicator, full analyzer result, or intelligence response. Reports built from older history therefore state that those details were not retained and export only the redacted findings and case metadata. They do not imply the missing information is clean or unavailable from external sources.

The download warning is deliberate: a full report may contain information the analyst entered, such as an email address, URL, filename, or file hash. The app streams the generated data to the browser download and does not write report files to disk.

## Export safety

- JSON is UTF-8, readable, and preserves nested case structure.
- CSV uses one row per case, finding, IOC, intelligence result, or limitation. Formula-like cells are prefixed before export to reduce spreadsheet formula injection risk.
- HTML is generated from a fixed template; all report-supplied values are escaped. No report content is rendered as trusted HTML inside the dashboard.

The API is intentionally local and deterministic:

- `build_report(...)` assembles the report and performs no provider request.
- `generate_json(report)`, `generate_csv(report)`, and `generate_html(report)` create the downloadable formats.

Risk scores remain heuristic estimates. Analysts should validate each finding and preserve reports according to their organization's evidence-handling policy.
