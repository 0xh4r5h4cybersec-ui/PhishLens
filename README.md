# PhishLens

PhishLens is a local, defensive phishing investigation workbench. It analyzes suspicious URLs, emails, attachments, and indicators of compromise, then explains the evidence and suggested follow-up for each finding.

PhishLens is designed for learning and first-pass investigation. Its heuristic score is an estimate, not a verdict, and analysts should validate findings in context.

## Features

- **URL analysis:** validates and parses URLs as text; checks IP destinations, shorteners, subdomain depth, unusual characters and encoding, user-info markers, internationalized hostnames, ports, suspicious wording, and possible brand typosquatting. It never resolves or opens a submitted URL.
- **Email analysis:** parses `.eml` messages, raw headers, or pasted content; reviews sender fields and reported SPF/DKIM/DMARC results; identifies common social-engineering language, suspicious HTML, and mismatched or hidden links; extracts links for passive URL analysis. Authentication results are not independently verified.
- **Attachment analysis:** inspects bounded uploads in memory; records MD5, SHA-1, and SHA-256; identifies file signatures; and checks filename/type mismatches. Optional YARA and ClamAV scans are local. Files are never executed, opened, written to disk, or extracted. ZIP and Office package inspection is metadata-only.
- **IOC extraction:** extracts URLs, domains, IP addresses, email addresses, file hashes, and suspicious hostnames from text and email analysis. JSON and CSV exports support defanged values; CSV output is protected against spreadsheet formulas.
- **Risk scoring:** combines findings with configurable weights and category caps. Each finding retains evidence, an explanation, severity, and a suggested next step.
- **Optional threat intelligence:** provides consent-gated VirusTotal and URLhaus lookups. Provider failures and missing results remain distinct from clean results; lookups do not submit files or email content.
- **Local history and reports:** stores redacted case summaries in SQLite and exports investigation reports as JSON, CSV, or HTML.
- **Streamlit dashboard:** provides URL, email, attachment, IOC, threat intelligence, history, reports, and settings pages with a dark theme.

## Architecture

```mermaid
flowchart TD
    UI[Streamlit dashboard] --> V[Input validation]
    V --> U[URL analyzer]
    V --> E[Email analyzer]
    V --> A[Attachment analyzer]
    V --> I[IOC extractor]
    E --> U
    E --> I
    U --> R[Risk scoring]
    E --> R
    A --> R
    I --> R
    R --> H[Redacted SQLite history]
    R --> P[JSON / CSV / HTML reports]
    U -. explicit consent .-> T[Optional threat intelligence]
    T --> P
```

See [docs/architecture.md](docs/architecture.md) for component boundaries and data flow. Detection behavior and limitations are described in the module-specific documents under [`docs/`](docs/).

## Technology stack

| Area | Technology |
|---|---|
| Application | Python 3, Streamlit |
| Email parsing | Python standard `email` library, BeautifulSoup |
| URL handling | `urllib`, `tldextract` |
| Attachment analysis | `hashlib`, `python-magic`; optional `yara-python` and ClamAV |
| External lookups | Requests, VirusTotal API, URLhaus API |
| History | SQLite |
| Reports | Python standard `json`, `csv`, and HTML escaping |
| Tests | Pytest; synthetic and offline |
| Version control | Git |

YARA and ClamAV are optional and are not required for the core application or test suite.

## Installation on Kali Linux

Install the system packages needed for a Python virtual environment and `python-magic`:

```bash
sudo apt install python3 python3-venv libmagic1
```

Clone the repository, create an isolated environment, and install the pinned project requirements:

```bash
git clone https://github.com/your-user/PhishLens.git
cd PhishLens
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Replace `your-user` with the repository owner's GitHub account. The virtual environment keeps project dependencies separate from Kali's system Python.

## Run the dashboard

From the project directory with `.venv` active:

```bash
streamlit run app.py
```

Open the local address printed by Streamlit. The bundled configuration binds to `127.0.0.1` and disables Streamlit usage statistics. The dashboard pages are **Overview**, **URL Analyzer**, **Email Analyzer**, **Attachment Analyzer**, **IOC Extractor**, **Threat Intelligence**, **Analysis History**, **Reports**, and **Settings**.

## Command-line examples

The analyzer modules can also be called directly. These examples use reserved or synthetic indicators and make no network requests:

```bash
python -c 'from analyzers.url_analyzer import analyze_url; print(analyze_url("https://example.com/login").to_dict())'
python -c 'from analyzers.email_analyzer import analyze_email; r=analyze_email(open("sample_data/sample_email.eml", "rb").read()); print(r.to_dict())'
python -c 'from analyzers.attachment_analyzer import analyze_attachment; print(analyze_attachment("notes.txt", b"synthetic example text").to_dict())'
python -c 'from analyzers.ioc_extractor import extract_iocs; print(extract_iocs("https://example.invalid/help 192.0.2.10").to_json(defang=True))'
```

Submitted URLs are parsed as strings only: PhishLens does not visit them, resolve them, or follow redirects. Email bodies and attachment bytes are analyzed in memory and are not saved to history.

## Screenshots

The dashboard uses a dark Streamlit theme. Screenshots are not included in this source snapshot; capture them from a local run before publishing portfolio images. Use synthetic data and avoid showing real email addresses, private indicators, API keys, or case information.

## Example analysis reports

The repository includes a synthetic URL case using the reserved `.invalid` domain. The bundled report has a fixed demonstration timestamp and makes no external lookup:

- [Example JSON report](sample_data/example_url_report.json)
- [Example CSV report](sample_data/example_url_report.csv)
- [Example HTML report](sample_data/example_url_report.html)

The dashboard generates reports from current session analyses and redacted history. Full session reports can contain submitted values; review them before sharing. History-only reports state which details were not retained.

## Optional integrations

### VirusTotal and URLhaus

External lookups are disabled until the analyst explicitly consents for the selected indicator. A URL lookup can disclose the full URL to the provider; VirusTotal file lookups send only a hash. PhishLens never uploads attachments or email content.

For local configuration, copy the example file and add your own keys. `.env` is ignored by Git, and the application reads keys from environment variables rather than displaying them in the dashboard:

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

Run the synthetic offline suite from the project directory:

```bash
python -m pytest -q
```

The suite does not visit submitted indicators or contact live threat-intelligence providers. Provider and optional YARA/ClamAV responses are mocked, so those tools and API keys are not needed to run the tests.

## Analysis history and privacy

SQLite stores a generated case ID, timestamp, analysis type, risk score, classification, generic summary, and redacted findings. Original email bodies, submitted URLs, attachment bytes, and full analyzer results are not saved. The database defaults to `data/analysis_history.sqlite3`; set `PHISHLENS_DB_PATH` to use another local path. The local database is not encrypted by PhishLens, so protect it using the workstation's normal disk and account safeguards.

## Limitations

- Heuristics can produce false positives and false negatives. Scores are estimates and do not establish that content is safe or malicious.
- URL analysis is passive. Domain age, DNS, redirects, page content, and live reputation are not checked by the default analyzer.
- SPF, DKIM, and DMARC results are read from supplied email headers and are not independently verified.
- Attachment analysis is static and bounded. It does not execute files or extract archives; file-type and metadata support is best-effort.
- Reputation results depend on provider coverage and availability. External lookup can disclose an indicator and requires explicit consent.
- Local history redacts common sensitive values but is not a substitute for an evidence retention policy or encrypted storage.

## Future enhancements

- Optional, consent-gated domain registration and DNS context from documented data sources.
- Additional attachment metadata and signature formats, with parser limits retained.
- STIX-compatible IOC export and richer analyst case annotations.
- Automated documentation checks and continuous integration for the offline test suite.
- Sanitized dashboard screenshots and additional synthetic investigation examples.

## Security disclaimer

PhishLens is a defensive analysis and learning tool. Never execute suspicious attachments or visit suspicious URLs to verify a finding. External lookups disclose indicators to third parties only after explicit consent. Do not commit API keys, real private emails, private attachments, or live malicious samples. See [SECURITY.md](SECURITY.md) for vulnerability reporting guidance.

## License

Released under the [MIT License](LICENSE).
