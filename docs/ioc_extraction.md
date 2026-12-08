# IOC Extraction (Phase 6)

`extract_iocs(text)` scans up to 2,000,000 characters of plain text or HTML without network access. HTML is parsed as text; selected `href`, `src`, and `action` values are inspected without rendering. Common defanged forms such as `hxxps://host[.]invalid` are restored only in local memory for recognition.

The report separates:

- HTTP(S) URLs
- Domains, including URL hostnames and email domains
- IPv4 and IPv6 addresses (normalized through Python's `ipaddress` module)
- Email addresses
- Textual MD5, SHA-1, SHA-256, and SHA-512 hash-shaped strings
- Suspicious hostname candidates with their heuristic reasons
- MD5, SHA-1, and SHA-256 hashes computed from separately supplied `file_bytes`

To compute hashes for an attachment, pass its bytes explicitly: `extract_iocs(email_text, file_bytes=attachment_bytes)`. The bytes are hashed only; they are not decoded as text, executed, stored, or sent to a provider. Inputs over 25 MB are not hashed.

Every network indicator includes a raw value and a defanged value. `to_json(defang=True)` and `to_csv(defang=True)` place the defanged value in the exported `value` field. CSV export prefixes formula-like cells to reduce spreadsheet formula injection risk. JSON defaults to raw values for machine interoperability; choose `defang=True` when creating a shareable copy.

The `suspicious_hostnames` group is a triage aid, not a verdict. It flags contextual wording such as `login` or `verify`, Punycode labels, unusually deep label chains, or number-heavy labels. Legitimate service hostnames often match these patterns. Extraction does not establish ownership, liveness, reputation, or maliciousness; review indicators with message context and approved intelligence sources.

The IOC Extractor and Reports pages can export STIX 2.1 bundles. `reports/stix_export.py` builds typed objects using the maintained `stix2` library, then parses the serialized bundle with that library before returning it. Supported observables include URLs, domains, IPv4/IPv6 addresses, email addresses, and MD5/SHA-1/SHA-256/SHA-512 file hashes. Complete local case reports also export supported case-recorded indicators. See [report_generation.md](report_generation.md) for timestamp, confidence, marking, and privacy semantics.
