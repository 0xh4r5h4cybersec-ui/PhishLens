# Investigation Dashboard

Run Local Mode with `PHISHLENS_MODE=local streamlit run app.py --server.address=127.0.0.1 --server.port=8501`. With no mode configured, the dashboard uses Public Demo Mode. The project configuration keeps CORS/XSRF enabled, sets a 25 MB global upload ceiling, uses a dark palette, hides detailed client errors, and disables usage statistics. See [deployment.md](deployment.md) for hosting configuration.

## Pages

- **Overview:** workflow summary and privacy boundaries.
- **URL Analyzer:** local syntax/domain/heuristic checks and risk explanation. The submitted URL is never opened or resolved.
- **Email Analyzer:** `.eml` upload or pasted raw email, headers/body, or body-only analysis. Message bodies remain in memory.
- **Received-header timeline:** displays bounded sender/receiver hosts, IPs, and parseable timestamps from supplied `Received` fields. Values are untrusted and are not checked against a trusted gateway.
- **Attachment Analyzer:** bounded in-memory upload with type/hash findings and optional, explicitly enabled local YARA/ClamAV checks.
- **PDF/Office inspection:** PDF and DOCX/DOCM/XLSX/XLSM/PPTX/PPTM inputs are inspected in a CPU-, memory-, and time-limited child process. The UI shows bounded metadata and defanged extracted URLs; macros and embedded members are not executed or extracted.
- **Webpage Source Analyzer:** parses pasted or uploaded HTML as source text. It reports credential forms, suspicious destinations, hidden content, script markers, and extracted URLs/domains without rendering or executing the page.
- **Batch Investigation:** analyzes up to the configured number of URLs and IOCs from pasted text or TXT/CSV input, then summarizes duplicates, syntax validity, repeated domains, and risk distribution. JSON/CSV downloads defang indicators by default and batch lookups remain disabled.
- **IOC Relationship Graph:** filters active session analyses and local cases by case and IOC type, displays interactive nodes and evidence-backed edges, highlights supported higher-risk indicators, and lists source evidence for each edge. Local case IOCs appear only if explicitly recorded; older redacted analysis rows cannot reconstruct omitted indicators.
- **IOC Extractor:** grouped indicators and defanged JSON/CSV export. CSV cells are protected from spreadsheet-formula injection.
- **Threat Intelligence:** provider and indicator selection, provider disclosure, and consent bound to the selected provider, type, and exact indicator. The lookup button stays disabled until consent is given.
- **Domain context within Threat Intelligence:** requires a separate domain-specific consent checkbox. It queries IANA RDAP bootstrap to select a registry, then sends the domain to that registry and Cloudflare DoH. Redirects are not followed; provider and record status are shown.
- **Analysis History:** local SQLite analysis list with type/search filters, redacted finding details, provenance, and a per-record delete confirmation.
- **MITRE ATT&CK:** maps specific email-link, static credential-form, or analyst-linked attachment findings to a pinned local Enterprise catalog. Each association shows evidence, mapping confidence, and a reference; it is not confirmation of activity.
- **Case Management:** Local Mode only. Create and edit cases, link redacted analyses, add IOC evidence, notes, tags, statuses and confidence, set finding dispositions, view a timeline, and delete only after confirmation.
- **Reports:** downloadable JSON, long-form CSV, and escaped HTML reports for active session analyses, redacted history entries, or complete local cases. Case reports show individual linked scores and do not create an aggregate score.
- **Settings:** upload limits and provider-key presence. Secret values are never displayed.

## Session and privacy behavior

Full analyzer results are retained in Streamlit session memory so the selected page can render its output. Analysis history stores generic summaries and redacted findings. Local case management additionally stores analyst-selected notes, case indicator values, evidence references, statuses, and links; those values are sensitive and not encrypted by PhishLens. Raw email bodies and attachment bytes are not persisted by the analysis workflow. A complete case report includes retained case notes and indicators, so review it before sharing. A report generated from an older history record states that source indicators and intelligence results were not retained. Provider lookups are never triggered automatically and require separate consent for each indicator/provider pair. See [analysis_history.md](analysis_history.md), [case_management.md](case_management.md), and [report_generation.md](report_generation.md) for handling and retention details.

Public Demo Mode keeps results only in the active Streamlit session, does not read or write SQLite, blocks case management and provider lookups, and displays a privacy notice. Its request limiter is per session and per process, not a distributed traffic defense. Private Mode displays a blocking notice and exposes no investigation pages until authentication and user-level authorization are implemented.

Webpage and batch analyses remain in session state only and are not written to SQLite by the current schema. Batch results are limited by mode-specific input and indicator counts. HTML is parsed as inert text; no output is rendered as untrusted markup.

Document results also stay in the active session. A local history record contains only the base attachment findings after sensitive-value redaction; the original metadata, external targets, macro information, and file bytes are not persisted. Domain enrichment responses are likewise session-only.

The Streamlit upload extension filter is only a user-interface convenience. The analyzer still checks actual file signatures and size limits. Dashboard errors avoid displaying parser exceptions or provider response bodies.

## Phase 10 walkthrough

Run `streamlit run app.py`, analyze the synthetic URL `https://paypa1.invalid/login`, then open **Analysis History**. The result gets a generated `PL-...` case ID with its score, classification, and sanitized findings. Search by the case ID or filter by analysis type. The delete button stays disabled until the per-case confirmation checkbox is selected.

## Investigation walkthrough and URL coverage

On **Overview**, select **Analyze sample email** to inspect the bundled synthetic EML. Review the Reply-To and hyperlink mismatches, explore the evidence in the IOC graph, then download the HTML report. The walkthrough uses separate session state and creates no analysis history record.

After a URL analysis, open **Which checks ran?** to see which passive checks applied. The table shows why registration, DNS, reputation, page content, redirects, and live TLS checks are outside the current analysis. **Analysis History → Analyst feedback** lets a Local Mode analyst record a false positive or missed detection.
