# PhishLens Architecture

PhishLens is a defensive investigation workbench with Local and session-only Demo modes. Each analysis module returns structured findings and evidence; the shared scoring and reporting layers turn these into consistent case results.

```mermaid
flowchart TD
    UI[Streamlit dashboard] --> U[Input validation and safe helpers]
    U --> A[URL analyzer]
    U --> E[Email analyzer]
    U --> F[Attachment analyzer]
    U --> D[Bounded document analyzer]
    U --> I[IOC extractor]
    U --> W[Static webpage source analyzer]
    U --> B[Offline batch analyzer]
    U --> V[IOC graph visualization]
    E --> A
    E --> I
    F --> I
    D --> F
    W --> A
    A --> R[Risk scoring]
    E --> R
    F --> R
    I --> R
    W --> R
    B --> R
    D --> R
    R --> T[Optional threat intelligence]
    R --> H[SQLite history]
    R --> P[JSON / CSV / HTML reports]
    H --> C[Owner-scoped local cases]
    C --> M[Potential case correlation]
    C --> ATTACK[Evidence-gated ATT&CK mappings]
    I --> S[STIX 2.1 export using stix2]
    B --> V
    D --> V
```

## Responsibilities

- `app.py` and `ui/`: Streamlit entry point, navigation, and dashboard pages.
- `analyzers/`: Static URL, email, attachment, webpage source, batch, document, and IOC analysis. These modules must not visit URLs or execute uploaded content.
- `visualization/`: Bounded, session-scoped graphs whose relationship edges include explicit source evidence.
- `intelligence/`: Explicitly consented reputation lookups, versioned ATT&CK mapping, and exact-indicator case correlation. Provider failures remain distinct from clean results.
- `detection/`: Explainable heuristics, stable finding provenance, and centralized risk scoring.
- `database/`: Parameterized SQLite operations and additive schema migrations. Analysis history is redacted; local analyst cases may store IOCs, notes, and evidence references.
- `reports/`: Export individual analyses or complete local case reports without unsafe HTML rendering or an invented aggregate risk score.
- `ui/`: Streamlit analysis pages plus local case-management and ATT&CK views.
- `utils/`: Input validation, safe display/defanging, and common helpers.
- `tests/`: Synthetic, offline unit tests using reserved example domains.
- `sample_data/`: Synthetic demonstration inputs only.
- `rules/`: Optional local YARA signatures; do not place malware samples here.
- `docs/`: Architecture and detection rationale for analysts and contributors.

## Data flow and safety boundaries

1. The dashboard accepts user-provided text or bounded uploads and validates input before dispatching analysis.
2. Analyzers perform static inspection and return findings containing a title, severity, evidence, explanation, and recommended next step. Attachment bytes are analyzed in memory; archive support reads metadata only and extracts nothing.
3. Email and saved webpage source analysis can pass extracted links into the URL analyzer without opening those links.
4. The IOC extractor normalizes indicators for presentation and export; defanged display and formula-safe CSV output are available for safe sharing.
5. The scoring layer computes an estimate from configured finding weights. It is not a definitive verdict.
6. External reputation lookups are separate, opt-in operations. The application must disclose what indicator is sent and to which provider before making a request.
7. In Local Mode, history stores generated case IDs, timestamps, risk metadata, generic summaries, and redacted findings. Demo Mode does not access SQLite; raw email bodies and attachment bytes are never passed to the database layer.
8. Reports export the case result, its evidence, intelligence source/status, limitations, and analyst follow-up steps. STIX output is constructed and parsed by the maintained `stix2` library before download; an observation object is included only when the caller has an observation timestamp.

9. Batch analysis accepts bounded text or CSV, removes duplicates, analyzes supported URL/domain heuristics, and calculates syntax-only outcomes for other supported IOC types. It is offline, session-only, and does not establish safety for low-scoring indicators.
10. Webpage source analysis uses bounded BeautifulSoup parsing on submitted source text. It does not render HTML, execute JavaScript, or fetch referenced resources. A supplied page URL is comparison context only.
11. PDF/Office analysis reuses the attachment signature and hash checks, then runs pypdf/defusedxml inspection in a child process with CPU, address-space, output, and wall-clock limits. Office members stay in memory and no executable content is launched.
12. RDAP/DNS enrichment is an explicit Local Mode action. The domain is sent to its discovered RDAP registry and Cloudflare DoH only after domain-scoped consent; results remain session-only. Graph DNS edges are created only from returned A/AAAA/MX/NS evidence.
13. The relationship graph combines selected active session analyses. Redacted SQLite summaries do not retain enough IOC data to reconstruct older graphs; persistent case graphs are a later case-management milestone.
14. Local cases add explicitly recorded IOC/evidence edges to the graph. These edges record what the analyst placed in the case; they do not infer shared ownership or campaign identity.
15. SQLite schema version 2 adds owner-scoped case tables and provenance columns through additive migrations. Existing analysis rows are retained and marked `legacy` where scoring provenance is unknown.
16. ATT&CK mapping uses a versioned local Enterprise v20.1 catalog; only specific evidence combinations trigger a mapping. Cross-analysis spearphishing-attachment mapping relies on an analyst's explicit case association.
17. Campaign correlation compares exact case-recorded indicator values and shows supporting observations for each case. It labels overlap as potential and never infers an actor.

Full analyzer results remain in Streamlit session memory. Local Mode persists selected redacted findings and separate analyst cases in SQLite with owner-scoped access and deletion controls; Public Demo does not access shared history/cases and disables external intelligence. Case notes, IOC values, and evidence references may contain sensitive data and are not encrypted by PhishLens. Deployment binding is controlled by the runtime: local instructions bind to loopback, while hosted platforms or the Docker entry point provide the address needed by their server. CORS and XSRF protections are enabled in the checked-in Streamlit configuration. Private Mode is blocked until supported authentication and user-scoped authorization are implemented. See [analysis_history.md](analysis_history.md), [case_management.md](case_management.md), and [deployment.md](deployment.md).

## Dependency policy

Keep the core lightweight. Add a dependency only in the phase that implements the feature requiring it, and install it inside `.venv`. Prefer Python's standard library when it meets the need. Optional integrations such as YARA, ClamAV, and external intelligence providers must not block local analysis.
