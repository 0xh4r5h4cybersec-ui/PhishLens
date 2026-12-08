# Investigation Dashboard (Phases 9–10)

Run the UI from the project directory with `streamlit run app.py`. The project configuration binds Streamlit to `127.0.0.1`, sets a 25 MB upload ceiling, uses a dark palette, and disables usage statistics.

## Pages

- **Overview:** workflow summary and privacy boundaries.
- **URL Analyzer:** local syntax/domain/heuristic checks and risk explanation. The submitted URL is never opened or resolved.
- **Email Analyzer:** `.eml` upload or pasted raw email, headers/body, or body-only analysis. Message bodies remain in memory.
- **Attachment Analyzer:** bounded in-memory upload with type/hash findings and optional, explicitly enabled local YARA/ClamAV checks.
- **IOC Extractor:** grouped indicators and defanged JSON/CSV export. CSV cells are protected from spreadsheet-formula injection.
- **Threat Intelligence:** provider and indicator selection, provider disclosure, and consent bound to the selected provider, type, and exact indicator. The lookup button stays disabled until consent is given.
- **Analysis History:** local SQLite case list with type/search filters, redacted finding details, and a per-case delete confirmation.
- **Reports:** downloadable JSON, long-form CSV, and escaped HTML reports for active session analyses or redacted history cases.
- **Settings:** upload limits and provider-key presence. Secret values are never displayed.

## Session and privacy behavior

Full analyzer results are retained in Streamlit session memory so the selected page can render its output. SQLite history stores only case metadata and redacted findings. Original email evidence is omitted from history; raw email bodies and attachment bytes are never passed to the history layer. A report generated from an active session may contain the submitted URL, email header metadata, attachment filename and hashes, extracted IOCs, short evidence excerpts, and a matching consented lookup result. Reports never include the complete original email body or attachment bytes. A report generated from an older history record states that source indicators and intelligence results were not retained. Provider lookups are never triggered automatically and require a separate consent control for each indicator/provider pair. See [analysis_history.md](analysis_history.md) and [report_generation.md](report_generation.md) for handling and retention details.

The Streamlit upload extension filter is only a user-interface convenience. The analyzer still checks actual file signatures and size limits. Dashboard errors avoid displaying parser exceptions or provider response bodies.

## Phase 10 walkthrough

Run `streamlit run app.py`, analyze the synthetic URL `https://paypa1.invalid/login`, then open **Analysis History**. The result gets a generated `PL-...` case ID with its score, classification, and sanitized findings. Search by the case ID or filter by analysis type. The delete button stays disabled until the per-case confirmation checkbox is selected.
