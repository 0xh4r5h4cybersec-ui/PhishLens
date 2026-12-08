# PhishLens

**[Open the browser URL Analyzer](https://0xh4r5h4cybersec-ui.github.io/PhishLens/)** · [Preview a case on GitHub](#try-an-investigation) · [Run locally](#run-locally) · [See screenshots](#screenshots)

PhishLens is a defensive phishing investigation workbench with Local Mode for workstation use and a session-only Public Demo Mode for public hosting. It analyzes suspicious URLs, emails, attachments, and indicators of compromise, then explains the evidence and suggested follow-up for each finding.

PhishLens is designed for learning and first-pass investigation. Its heuristic score is an estimate, not a verdict, and analysts should validate findings in context.

## Try an investigation

<details>
<summary>Open the invoice verification case · 77/100 Critical</summary>

The sample message urges the recipient to verify an invoice. PhishLens found these signals:

| Points | Finding | Evidence |
|--:|---|---|
| 50 | Displayed link and destination differ | The message displays `billing.example/invoice` and points to `review.invalid/login/verify`. |
| 25 | Reply-To differs from the sender domain | The sender uses `notices.example` and replies go to `support.invalid`. |
| 2 | Urgent language | The message threatens account suspension. |

Verify the invoice through a known billing channel. Authentication results were absent from the supplied headers.

[Inspect the synthetic email](sample_data/demo_investigation.eml) · [Compare more examples in the browser demo](https://0xh4r5h4cybersec-ui.github.io/PhishLens/)

</details>

The browser URL Analyzer checks your own URL inputs without contacting their destinations. It uses a smaller rule set than the Python analyzer. Use the [local workbench](#run-locally) for email and attachment analysis, case management, and optional intelligence lookups.

## Features

- **URL analysis:** validates and parses URLs as text; checks IP destinations, shorteners, subdomain depth, unusual characters and encoding, user-info markers, internationalized hostnames, ports, suspicious wording, and possible brand typosquatting. It never resolves or opens a submitted URL.
- **Email analysis:** parses `.eml` messages, raw headers, or pasted content; reviews sender fields and reported SPF/DKIM/DMARC results; identifies common social-engineering language, suspicious HTML, and mismatched or hidden links; extracts links for passive URL analysis. Authentication results are not independently verified.
- **Received-header review:** summarizes supplied `Received` headers as an untrusted routing timeline, including parseable timestamps, reported hosts, and IP addresses. The header sequence is not independently verified.
- **Saved webpage source analysis:** inspects pasted or uploaded HTML statically for credential forms, form destinations, hidden frames and links, remote resources, script markers, redirects, and brand/title context. It does not render HTML, execute JavaScript, or visit extracted links.
- **Batch investigation:** parses bounded TXT/CSV or pasted indicator lists, deduplicates indicators, scores supported URLs and domains, summarizes repeated domains and risk distribution, and provides defanged JSON/CSV downloads. Batch processing never performs external lookups.
- **IOC relationship graph:** interactively visualizes cases, email identities, URLs, domains, IPs, and attachment SHA-256 links with source evidence on each edge. It combines selected active session analyses and does not infer ownership or campaign attribution.
- **Attachment analysis:** inspects bounded uploads in memory; records MD5, SHA-1, and SHA-256; identifies file signatures; and checks filename/type mismatches. Optional YARA and ClamAV scans are local. Files are never executed, opened, written to disk, or extracted. ZIP and Office package inspection is metadata-only.
- **PDF and Office document analysis:** uses a time- and memory-limited child process to inspect PDF actions, metadata, annotations, URLs, OOXML macros, external relationships, and embedded-object indicators. Archive members are read only as bounded XML in memory; macros and embedded content are never executed or extracted.
- **IOC extraction and interoperability:** extracts URLs, domains, IP addresses, email addresses, file hashes, and suspicious hostnames. Defanged JSON/CSV and library-validated STIX 2.1 bundles are available; CSV output is protected against spreadsheet formulas.
- **Offline synthetic evaluation:** a labeled fixture set measures threshold behavior across URL, email, webpage, attachment, PDF, and Office examples and checks IOC/batch outputs. It demonstrates false positives and does not estimate real-world accuracy.
- **Risk scoring:** combines findings with configurable weights and category caps. Each finding retains evidence, an explanation, severity, and a suggested next step.
- **Detection provenance:** scored findings carry stable `PLH-...` rule IDs, ruleset versions, evidence-source labels, and the analyzer/scoring contract version used for the result.
- **MITRE ATT&CK mapping:** maps only configured evidence combinations to Enterprise techniques, shows supporting findings and mapping confidence, and labels associations as hypotheses rather than confirmed activity.
- **Local case management:** organizes redacted analyses, analyst notes, tags, status, confidence, IOCs with source evidence, evidence references, finding dispositions, and a timeline.
- **Potential case correlation:** identifies exact shared IOCs across local cases, displays evidence recorded for both cases, and avoids campaign or actor attribution.
- **Optional threat intelligence:** provides consent-gated VirusTotal and URLhaus lookups. Provider failures and missing results remain distinct from clean results; lookups do not submit files or email content.
- **Optional domain context:** after separate consent, obtains RDAP registration data through IANA's TLD bootstrap and registry RDAP service, plus A/AAAA/MX/NS/TXT DNS answers through Cloudflare DoH. The page discloses providers and never opens the domain.
- **Local history and reports:** stores redacted analysis history and separate analyst case records in SQLite. Individual analyses and complete cases export as JSON, CSV, or HTML. Complete case reports do not invent an aggregate risk score.
- **Streamlit dashboard:** provides URL, email, attachment, webpage, batch, IOC, graph, intelligence, ATT&CK, case management, history, reports, and settings pages with a dark theme.
- **Deployment modes:** Local Mode enables redacted SQLite history and consent-gated lookups; Public Demo disables shared history and external lookups; Private Mode is blocked until OIDC authentication and per-user case authorization are verified.

## Architecture

```mermaid
flowchart TD
    UI[Streamlit dashboard] --> V[Input validation]
    V --> U[URL analyzer]
    V --> E[Email analyzer]
    V --> A[Attachment analyzer]
    V --> I[IOC extractor]
    V --> W[Static webpage source analyzer]
    V --> B[Offline batch analyzer]
    V --> D[RDAP / DNS enrichment after consent]
    B --> G[Evidence-backed IOC graph]
    D --> G
    E --> U
    E --> I
    W --> U
    U --> R[Risk scoring]
    E --> R
    A --> R
    I --> R
    W --> R
    B --> R
    D --> R
    R --> H[Redacted SQLite history]
    H --> C[Local analyst cases]
    C --> CO[Potential case correlation]
    C --> MT[Evidence-gated ATT&CK mapping]
    R --> P[JSON / CSV / HTML reports]
    I --> S[Validated STIX 2.1 export]
    U -. explicit consent .-> T[Optional threat intelligence]
    T --> P
```

See [architecture](docs/architecture.md), [case management](docs/case_management.md), [case correlation](docs/campaign_correlation.md), [ATT&CK mapping](docs/mitre_attack.md), and [detection provenance](docs/detection_provenance.md) for implementation boundaries. Detection behavior and limitations are described in the module-specific documents under [`docs/`](docs/).

## Technology stack

| Area | Technology |
|---|---|
| Application | Python 3, Streamlit |
| Email parsing | Python standard `email` library, BeautifulSoup |
| URL handling | `urllib`, `tldextract` |
| Attachment analysis | `hashlib`, `python-magic`; optional `yara-python` and ClamAV |
| External lookups | Requests, VirusTotal API, URLhaus API, IANA RDAP bootstrap, Cloudflare DNS-over-HTTPS |
| Document parsing | pypdf, defusedxml; bounded standard-library ZIP/XML handling |
| Relationship visualization | NetworkX, Plotly |
| History and case management | SQLite with additive schema migrations |
| Technique mapping | Versioned local MITRE ATT&CK Enterprise catalog |
| Reports | Python standard `json`, `csv`, and HTML escaping |
| STIX interoperability | `stix2` library with parse-time validation |
| Tests | Pytest; synthetic and offline |
| Static quality checks | Ruff, Bandit, compile checks, and local-link documentation validation in GitHub Actions |
| Version control | Git |

YARA and ClamAV are optional and are not required for the core application or test suite.

## Installation on Kali Linux

Install the system packages needed for a Python virtual environment and `python-magic`:

```bash
sudo apt install python3 python3-venv libmagic1
```

Clone the repository, create an isolated environment, and install the project requirements:

```bash
git clone https://github.com/0xh4r5h4cybersec-ui/PhishLens.git
cd PhishLens
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

The virtual environment keeps project dependencies separate from Kali's system Python.

## Run locally

From the project directory with `.venv` active:

```bash
PHISHLENS_MODE=local streamlit run app.py --server.address=127.0.0.1 --server.port=8501
```

Open `http://127.0.0.1:8501`. Local Mode is for one analyst on a trusted workstation. Cases are local SQLite records and may contain sensitive analyst notes and indicators. With no mode configured, PhishLens uses the session-only Public Demo Mode. Private Mode remains disabled until supported authentication is verified.

See [docs/deployment.md](docs/deployment.md) for Public Demo configuration on Streamlit Community Cloud, secrets, Docker, and health checks. GitHub Pages cannot host a Python Streamlit application. No cloud deployment has been completed or verified as part of this repository change.

## Command-line examples

The analyzer modules can also be called directly. These examples use reserved or synthetic indicators and make no network requests:

```bash
python -c 'from analyzers.url_analyzer import analyze_url; print(analyze_url("https://example.com/login").to_dict())'
python -c 'from analyzers.email_analyzer import analyze_email; r=analyze_email(open("sample_data/sample_email.eml", "rb").read()); print(r.to_dict())'
python -c 'from analyzers.attachment_analyzer import analyze_attachment; print(analyze_attachment("notes.txt", b"synthetic example text").to_dict())'
python -c 'from analyzers.ioc_extractor import extract_iocs; print(extract_iocs("https://example.invalid/help 192.0.2.10").to_json(defang=True))'
```

Submitted URLs are parsed as strings only: PhishLens does not visit them, resolve them, or follow redirects. Email bodies and attachment bytes are analyzed in memory and are not saved to history.

Saved HTML is parsed as bounded source text only. The application never renders the HTML or executes scripts, forms, embedded content, or extracted URLs. Batch results stay in the active session and all indicators are analyzed locally without provider lookups.

PDF and OOXML parsing runs in a child process with CPU, memory, and wall-clock limits. Document outputs remain in the current session; local history records only sanitized findings. Domain intelligence is unavailable in Public Demo Mode and requires a separate consent action in Local Mode. RDAP/DNS context is not a reputation verdict.

## Screenshots

The screenshots below were captured from a local Public Demo Mode session using synthetic data. The URL example uses the reserved `.invalid` domain and was analyzed as text; it was never opened or sent to an external provider.

![PhishLens overview in Public Demo Mode](docs/screenshots/overview.png)

![Synthetic URL analysis showing evidence and risk explanation](docs/screenshots/synthetic-url-analysis.png)

## Example analysis reports

The repository includes a synthetic URL case using the reserved `.invalid` domain. The bundled report has a fixed demonstration timestamp and makes no external lookup:

- [Example JSON report](sample_data/example_url_report.json)
- [Example CSV report](sample_data/example_url_report.csv)
- [Example HTML report](sample_data/example_url_report.html)

The dashboard generates reports from current session analyses and redacted history. Full session reports can contain submitted values; review them before sharing. History-only reports state which details were not retained.

## Optional integrations

### VirusTotal and URLhaus

External lookups are disabled until the analyst explicitly consents for the selected indicator. A URL lookup can disclose the full URL to the provider; VirusTotal file lookups send only a hash. PhishLens never uploads attachments or email content.

For local configuration, copy the example file and add your own keys. `.env` is ignored by Git, and the application reads keys from environment variables rather than displaying them in the dashboard. Streamlit secrets are also supported; see [deployment instructions](docs/deployment.md#local-secrets):

```bash
cp .env.example .env
${EDITOR:-nano} .env
set -a
source .env
set +a
```

The example file contains blank values only. Read [docs/threat_intelligence.md](docs/threat_intelligence.md) for provider request details, consent, rate limits, and result status meanings. A `not_found`, `not_listed`, or no-detections result does not prove an indicator is safe.

### YARA and ClamAV

YARA is optional. Install `yara-python` in the virtual environment and select a local rule file. The bundled rule is a training heuristic, not a malware signature. ClamAV is also optional; install its `clamscan` executable and maintain its local definitions if you enable scanning. Scanner absence or errors are reported as unavailable/incomplete, not clean.

## Testing

Install test dependencies and run the synthetic offline suite from the project directory:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m tests.evaluation_runner
python scripts/check_docs.py
```

The suite does not visit submitted indicators or contact live threat-intelligence providers. Provider and optional YARA/ClamAV responses are mocked, so those tools and API keys are not needed to run the tests. See [synthetic evaluation](docs/synthetic_evaluation.md) for the alert threshold, confusion metrics, and dataset limitations. GitHub Actions runs tests, the evaluation, compilation, Ruff, Bandit, dependency consistency, and local documentation-link checks on Python 3.11–3.13 without provider secrets.

## Analysis history and privacy

In Local Mode, SQLite stores redacted analysis history and separate analyst cases. Case records can include titles, notes, tags, status, confidence, IOC values and evidence descriptions, references, dispositions, and timeline events. Original email bodies and uploaded attachment bytes are not saved by the analyzer workflow. The database defaults to `data/analysis_history.sqlite3`; set `PHISHLENS_DB_PATH` to use another local path. Public Demo does not read or write that database. The local database is not encrypted by PhishLens, so protect it using the workstation's normal disk and account safeguards. See [case management](docs/case_management.md) for schema and retention details.

## Limitations

- Heuristics can produce false positives and false negatives. Scores are estimates and do not establish that content is safe or malicious.
- URL analysis is passive. Domain age, DNS, redirects, page content, and live reputation are not checked by the default analyzer.
- SPF, DKIM, and DMARC results are read from supplied email headers and are not independently verified.
- Attachment analysis is static and bounded. It does not execute files or extract archives; file-type and metadata support is best-effort.
- PDF/Office parsing is intentionally incomplete and bounded; parser limits, encryption, malformed packages, and unsupported legacy Office formats can prevent inspection. A missing indicator does not establish safety.
- The IOC graph uses active session results and locally recorded case indicators. It cannot reconstruct IOC relationships that were not retained in redacted history or explicitly recorded in a case.
- ATT&CK associations are deliberately narrow and evidence-gated. They do not prove that an adversary acted or establish attribution.
- Case notes, indicator values, and evidence references are local and are not encrypted by PhishLens. Review them and downloaded case reports before sharing.
- Reputation results depend on provider coverage and availability. External lookup can disclose an indicator and requires explicit consent.
- Local history redacts common sensitive values but is not a substitute for an evidence retention policy or encrypted storage.

## Future enhancements

- Additional attachment metadata and signature formats, with parser limits retained.
- Additional synthetic investigation examples for regression coverage.
- Expand supported STIX external references only when provider evidence supplies a real source reference.

## Security disclaimer

PhishLens is a defensive analysis and learning tool. Never execute suspicious attachments or visit suspicious URLs to verify a finding. External lookups disclose indicators to third parties only after explicit consent. Do not commit API keys, real private emails, private attachments, or live malicious samples. See [SECURITY.md](SECURITY.md) for vulnerability reporting guidance.

## License

Released under the [MIT License](LICENSE).
