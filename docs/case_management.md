# Local Case Management

The case-management page is available in Local Mode only. Public Demo remains session-only, and Private Mode remains blocked until supported authentication and authorization are implemented. The page uses the fixed local owner `local`; no client-supplied or forwarded identity is trusted.

## Stored fields

Cases store a title, description, status, tags, optional analyst confidence, timestamps, linked analysis IDs, evidence-backed IOC values, evidence references, analyst notes, finding dispositions, and a timeline. Allowed statuses are New, Under Investigation, Confirmed Malicious, False Positive, and Closed. Finding dispositions are Undetermined, Malicious, Benign, and Needs Review.

The database does not store original email bodies or uploaded attachment bytes. Linked analyses reuse the existing redacted history rows. Case IOC values, references, descriptions, and analyst notes are retained locally and may be sensitive; the UI displays a warning and defangs indicators in tables. Avoid recording full private messages in notes. PhishLens does not encrypt SQLite at rest.

Evidence references can contain a local pointer and an optional SHA-256 digest. They do not copy files. Disposition records use the rule ID/title plus evidence digest to identify a finding without storing a second full evidence excerpt.

## Database migration and access

`database/db.py` applies additive SQLite changes with `PRAGMA user_version` and schema version 2. Existing `analyses` rows and tables are preserved; missing columns and case tables are created transactionally. The migration refuses a database version newer than the app rather than attempting a downgrade.

Case and analysis APIs require an owner ID and include it in reads, updates, linking, and deletion predicates. Linking also checks analysis ownership. This is a defense-in-depth boundary, not a substitute for authentication. Only the local workstation principal is currently used by the app. Private Mode must remain disabled until an OIDC subject is verified and threaded through every database path.

Case deletion requires an explicit confirmation argument at the API layer and a checkbox in the UI; it deletes the selected case and its child notes, links, indicators, evidence references, events, and dispositions. Deleting a linked analysis removes only that association via the foreign-key cascade.
