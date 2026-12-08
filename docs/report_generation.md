# Investigation Reports (Phase 11)

The Reports page turns an analysis result into a case document for analyst review and handoff. `reports/report_generator.py` builds one normalized report object, then serializes it to JSON, long-form CSV, or a self-contained HTML file. `reports/stix_export.py` builds STIX 2.1 bundles with the maintained `stix2` library and validates serialized bundles through the library parser before download.

## Report contents

Each report contains:

- Case ID, analysis date, generation time, and analysis type.
- Submitted indicator or file metadata available to that analysis.
- Extracted URLs, domains, IPv4/IPv6 addresses, email addresses, file hashes, and suspicious hostnames where available. Indicators include defanged display values.
- Findings with severity, evidence, explanation, next step, and risk contribution.
- Risk score, classification, and category totals.
- Threat-intelligence source, status, summary, disclosure, and provider details when a matching result already exists in the active session.
- Per-finding rule IDs, rule versions, evidence-source labels, and analyzer/scoring provenance; applicable ATT&CK mappings include their supporting findings and dataset version.
- Deduplicated investigation steps and analysis limitations.

Email analysis extracts IOCs from parsed message text, hyperlink destinations, and selected headers without retaining the original body. Email reports include parsed header metadata and extracted indicators, plus short matched evidence excerpts where findings require them; they do not include the complete original body or attachment bytes. Attachment reports include static file information and hashes only.

## Active session and saved history

An active session has the structured analyzer result, so its report can include submitted URL text, email header fields and matched evidence excerpts, attachment filename and hashes, or extracted IOCs. A matching consented reputation result is attached only when its indicator exactly matches an indicator in that case; report generation never makes a network request.

SQLite intentionally does not retain the submitted indicator, full analyzer result, or intelligence response. Reports built from older history therefore state that those details were not retained and export only the redacted findings and case metadata. They do not imply the missing information is clean or unavailable from external sources.

The download warning is deliberate: a full report may contain information the analyst entered, such as an email address, URL, filename, or file hash. The app streams the generated data to the browser download and does not write report files to disk.

## Complete local case reports

`build_case_report(...)` exports the retained case record, linked redacted analyses with their individual scores/provenance, case-recorded IOCs, notes, timeline, evidence references, finding dispositions, and evidence-gated ATT&CK mappings. It intentionally does not calculate an aggregate risk score across analyses. The full case download includes analyst-entered notes and raw case indicator values (with defanged display values alongside them), so treat it as sensitive. It cannot restore original email bodies, uploaded files, or indicators omitted from analysis history.

## Export safety

- JSON is UTF-8, readable, and preserves nested case structure.
- CSV uses one row per case, finding, IOC, intelligence result, or limitation. Formula-like cells are prefixed before export to reduce spreadsheet formula injection risk.
- HTML is generated from a fixed template; all report-supplied values are escaped. No report content is rendered as trusted HTML inside the dashboard.

## STIX 2.1 IOC export

The IOC Extractor and Reports pages export STIX 2.1 JSON bundles containing a PhishLens Identity, Cyber-observable Objects, pattern-based Indicators, and a selected TLP marking. When an observation timestamp is supplied, the bundle also includes `observed-data` and `based-on` Relationships. The implementation uses `stix2` typed objects and validates its serialized bundle with `stix2.parse(..., version="2.1")`. Export is local and does not contact a provider.

For an individual analysis, the supplied observation timestamp is the PhishLens extraction time from the analyst-provided material. It is not a domain registration time, network telemetry time, or Internet first-seen time. If no observation timestamp is known, the bundle omits `observed-data` and its related edges rather than inventing one. Indicator `valid_from` is set to the bundle's creation timestamp and is kept distinct from any supplied observation time. PhishLens does not add a `malicious-activity` indicator type; extraction alone is not a maliciousness verdict.

Analyst confidence is optional and applies to confidence in the correctness of the extracted data. It is not copied from the risk score and does not indicate maliciousness. If confidence is not assessed, the STIX `confidence` property is omitted. TLP is selected for each download and defaults to TLP:AMBER. STIX 2.1's predefined marking for the public-sharing TLP label uses the legacy name TLP:WHITE, which is shown in the UI as the TLP:CLEAR equivalent.

STIX patterns contain refanged, machine-matchable values. Review the report's privacy warning before sharing the file. Bundle generation accepts up to 5,000 unique indicators and values up to 8,192 characters; malformed values are rejected. History-only analysis reports cannot create a STIX bundle because original indicators are intentionally not retained in SQLite. Complete local case reports can export the supported case-recorded indicators; case record timestamps are not treated as observation times. External references are omitted when no real provider or evidence reference exists.

Useful API entry points are `build_stix_bundle(...)`, `case_iocs_for_stix(...)`, and `generate_stix_json(...)`. The `stix2` package performs object and pattern validation against STIX 2.1. The UI identifies the PhishLens source, case ID where available, extraction labels, created timestamps, optional caller-supplied observation time, optional analyst confidence, and the selected TLP marking. It never copies the PhishLens risk score into STIX confidence. TLP handling semantics follow [FIRST TLP 2.0](https://www.first.org/tlp/); STIX 2.1's predefined public-sharing marking retains the legacy TLP:WHITE identifier for the UI's TLP:CLEAR choice.

The API is intentionally local and deterministic:

- `build_report(...)` assembles the report and performs no provider request.
- `generate_json(report)`, `generate_csv(report)`, and `generate_html(report)` create the downloadable formats.

Risk scores remain heuristic estimates. Analysts should validate each finding and preserve reports according to their organization's evidence-handling policy.
