# Detection Rule Provenance

Every scored finding includes a stable `PLH-...` rule identifier derived from the normalized finding title, the rule name, severity, category, explanation/rationale, evidence, recommended next step, rule version, and evidence-source class. Finding titles are stable identifiers once published. Renaming a rule creates a new ID; behavioral changes require incrementing `DETECTION_RULESET_VERSION` in `detection/provenance.py`.

The analysis report records:

- Analyzer contract version.
- Detection ruleset version.
- Scoring configuration ID.
- Per-finding rule ID/version and source category.

Authentication results are labeled as supplied, unverified headers. Received fields are labeled untrusted until gateway validation. Static heuristics are distinguished from provider intelligence results and analyst case interpretation. A heuristic score remains an estimate; it is not an ATT&CK confirmation or malware verdict.

Local history migrations mark pre-existing rows as `legacy` provenance because the earlier scoring version cannot be reconstructed reliably. New rows persist the selected provenance fields alongside redacted findings. A report should not rewrite legacy records to claim a newer analyzer or scoring profile.
