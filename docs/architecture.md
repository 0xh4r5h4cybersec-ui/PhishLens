# PhishLens Architecture

PhishLens is a local, defensive investigation workbench. Each analysis module returns structured findings and evidence; the shared scoring and reporting layers turn these into consistent case results.

```mermaid
flowchart TD
    UI[Streamlit dashboard] --> U[Input validation and safe helpers]
    U --> A[URL analyzer]
    U --> E[Email analyzer]
    U --> F[Attachment analyzer]
    U --> I[IOC extractor]
    E --> A
    E --> I
    F --> I
    A --> R[Risk scoring]
    E --> R
    F --> R
    I --> R
    R --> T[Optional threat intelligence]
    R --> H[SQLite history]
    R --> P[JSON / CSV / HTML reports]
```

## Responsibilities

- `app.py` and `ui/`: Streamlit entry point, navigation, and dashboard pages.
- `analyzers/`: Static URL, email, attachment, and IOC analysis. These modules must not visit URLs or execute uploaded content.
- `intelligence/`: Explicitly consented reputation lookups. Provider failures and unavailable results remain distinct from clean results.
- `detection/`: Explainable heuristics and centralized risk scoring.
- `database/`: Parameterized SQLite operations. By default, store case summaries and findings, not original private content.
- `reports/`: Export structured investigation results without unsafe HTML rendering.
- `utils/`: Input validation, safe display/defanging, and common helpers.
- `tests/`: Synthetic, offline unit tests using reserved example domains.
- `sample_data/`: Synthetic demonstration inputs only.
- `rules/`: Optional local YARA signatures; do not place malware samples here.
- `docs/`: Architecture and detection rationale for analysts and contributors.

## Data flow and safety boundaries

1. The dashboard accepts user-provided text or bounded uploads and validates input before dispatching analysis.
2. Analyzers perform static inspection and return findings containing a title, severity, evidence, explanation, and recommended next step. Attachment bytes are analyzed in memory; archive support reads metadata only and extracts nothing.
3. Email analysis can pass extracted links into the URL analyzer without opening those links.
4. The IOC extractor normalizes indicators for presentation and export; defanged display and formula-safe CSV output are available for safe sharing.
5. The scoring layer computes an estimate from configured finding weights. It is not a definitive verdict.
6. External reputation lookups are separate, opt-in operations. The application must disclose what indicator is sent and to which provider before making a request.
7. History stores generated case IDs, timestamps, risk metadata, generic summaries, and redacted findings. Email evidence is omitted from persistent history; raw email bodies and attachment bytes are never passed to the database layer.
8. Reports export the case result, its evidence, intelligence source/status, limitations, and analyst follow-up steps.

The dashboard binds only to the local loopback interface by default. Full analyzer results remain in session memory; selected redacted findings persist in a local SQLite database with individual deletion controls. See [analysis_history.md](analysis_history.md) for storage boundaries and schema.

## Dependency policy

Keep the core lightweight. Add a dependency only in the phase that implements the feature requiring it, and install it inside `.venv`. Prefer Python's standard library when it meets the need. Optional integrations such as YARA, ClamAV, and external intelligence providers must not block local analysis.
