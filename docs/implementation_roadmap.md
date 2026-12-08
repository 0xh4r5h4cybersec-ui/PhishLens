# PhishLens Enhancement Roadmap

Last reviewed: 2026-12-08

## Repository audit

- Branch: `main`
- Latest committed revision: `41a03b7` (`Prepare PhishLens for GitHub`)
- Existing uncommitted work was present before this roadmap: dashboard heading styling fixes, and an in-progress STIX exporter with tests/documentation. These changes are preserved and have not been committed or pushed.
- The committed test baseline is **97 passed** using `.venv/bin/python -m pytest -q --ignore=tests/test_stix_export.py` (the ignore is needed because that new STIX test file is untracked work-in-progress).
- At audit start, the full working-tree suite reported **108 passed, 1 failed**. The failure was an assertion expecting a raw backslash in a URL even though URL normalization percent-encodes it as `%5C`. The expectation has been corrected to match the URI normalization performed by the in-progress exporter; STIX library validation remains part of Phase 5.
- After Phase 1 implementation, the complete working-tree suite reports **140 passed**. Phase 2 now reports **158 passed, 0 failed, 0 skipped**. No tests are skipped.
- The working tree also contains an ignored local SQLite database at `data/analysis_history.sqlite3`; it has not been read, modified, or removed by this audit.

## Existing implementation map

| Area | Existing implementation | Audit notes |
|---|---|---|
| URL analysis | `analyzers/url_analyzer.py` | Passive parsing, heuristic findings, typo-similarity checks; does not open submitted URLs. |
| Email analysis | `analyzers/email_analyzer.py` | Standard-library email parsing, reported authentication-result parsing, social-engineering and link checks; it explicitly says SPF/DKIM/DMARC are not independently verified. |
| Attachments | `analyzers/attachment_analyzer.py` | In-memory signature checks and hashes; ZIP metadata only; optional YARA and ClamAV; ClamAV input is passed on stdin with a timeout. No uploaded file is executed or extracted. |
| IOC extraction | `analyzers/ioc_extractor.py` | Bounded local text/HTML extraction; emits raw and defanged indicators and formula-protected CSV. |
| Risk scoring | `detection/risk_scoring.py` | Central configurable weights, per-finding/category caps, evidence-preserving findings; weak HTTP and language signals are intentionally low weight. |
| Threat intelligence | `intelligence/virustotal.py`, `urlhaus.py` | Separate request functions, explicit consent argument, timeouts, no redirects; the UI reads provider credentials from environment variables or Streamlit secrets and gates requests to Local Mode. |
| Dashboard | `ui/dashboard.py` | Streamlit pages for current analyzers, intelligence, history, and reports. Persistence/provider access is mode-gated; Public Demo uses session state only. |
| History | `database/db.py` | SQLite records with redacted findings and parameterized queries. Schema creation is idempotent, but there is no versioned migration framework yet. |
| Reports | `reports/report_generator.py` | JSON, CSV, escaped HTML; uses current session data or redacted history. |
| Configuration | `.streamlit/config.toml`, `.env.example`, `packages.txt` | Dark theme, enabled CORS/XSRF, bounded upload/message size, hidden error details, and Linux `libmagic1` metadata. Local server binding is specified in local run commands; hosted binding is left to the runtime. API keys are not committed. |
| Tests/docs | `tests/`, `docs/`, `README.md`, `SECURITY.md` | Synthetic offline suite; initial audit had no CI workflow or deployment guide. Phase 1 adds deployment guidance; CI remains Phase 6. |

The existing architecture is suitable for extension: analyzers return structured data independently from the Streamlit layer; intelligence requests and SQLite history are separate modules; reports are built from already-produced analysis data. New analyzers should follow those boundaries.

## Milestones

### Phase 1 – Existing project audit and deployment security

Status: **Complete**

- [x] Record branch, commit, working-tree state, repository structure, and committed test baseline.
- [x] Map existing analyzers, scoring, intelligence, dashboard, storage, reports, and safeguards.
- [x] Add explicit Local, Public Demo, and disabled Private operating modes.
- [x] Default unspecified deployments to Public Demo; ensure it does not write shared SQLite history or use external intelligence.
- [x] Add bounded demo limits and per-session request throttling; document that in-memory controls do not coordinate across instances.
- [x] Add Streamlit Secrets support for locally enabled provider keys without displaying or logging them.
- [x] Update Streamlit configuration, Linux dependency metadata, and deployment documentation while retaining CORS/XSRF settings in project configuration.
- [x] Verify mode isolation, limits, secret resolution, throttle behavior, compilation, and app startup paths with offline tests.

Phase 1 implementation adds mode-aware session persistence and provider controls, server-side text and byte limits, bounded uploads, per-session action throttling, hidden Streamlit client error details, deployment configuration, Community Cloud guidance, and a non-root optional Docker image. Private Mode remains blocked. The full offline test suite passed 140 tests after implementation.

Private mode remains unavailable until authenticated access and user-scoped case authorization are implemented and verified. No homemade authentication will be introduced.

### Phase 2 – Investigation enhancements

Status: **Complete**

- [x] Add static webpage source inspection using bounded, non-rendering HTML parsing and existing IOC/URL analysis.
- [x] Add a 100-item-limited batch URL/IOC analyzer with deduplication, per-item scoring, aggregate summaries, and safe CSV/JSON exports.
- [x] Add explicit email identity comparison and a Received-header timeline while preserving reported-versus-verified authentication semantics.

Phase 2 adds two standalone analyzers and dashboard pages. HTML is parsed as bounded text and never rendered or executed; extracted links remain passive. Batch parsing is bounded to 100 items and 2 MiB by default, deduplicates indicators, provides local URL/domain heuristic scoring, syntax-checks other supported IOC types, and exports defanged JSON/CSV with formula protection. Batch finding evidence and indicators display defanged in the dashboard. The email page now includes bounded Received-header parsing and an untrusted routing timeline. The phase added no dependency because the existing BeautifulSoup and URL/IOC/scoring components were reused. Verification: focused Phase 2 tests pass; full suite **158 passed, 0 failed, 0 skipped**; compileall and `git diff --check` pass.

### Phase 3 – Advanced threat analysis

Status: **Complete**

- [x] Add a provenance-aware IOC relationship graph; only draw relationships supported by supplied or explicitly enriched evidence.
- [x] Extend static PDF and OOXML inspection with bounded in-memory reads and safe XML parsing; never execute or extract uploaded content.
- [x] Add opt-in RDAP/DNS enrichment with disclosure, timeouts, provider attribution, and disabled-by-default demo behavior.

Phase 3 implementation is **Complete**. Added NetworkX/Plotly for the session-only graph, pypdf and defusedxml for bounded document inspection, and a child-process parser with CPU/address-space/wall-clock limits. Added consent-gated IANA-bootstrap RDAP and Cloudflare DoH lookups with bounded responses, disabled redirects, provider/status attribution, and a bounded five-minute cache for complete results. Graph relationships require explicit analysis or enrichment evidence; no DNS edge is inferred from a URL. Domain and document results remain session-only. Verification: full suite **176 passed, 0 failed, 0 skipped**; compileall and `git diff --check` pass.

### Phase 4 – Intelligence and analyst workflows

Status: **Complete**

- [x] Add versioned MITRE ATT&CK mappings tied to supporting findings.
- [x] Add a backward-compatible SQLite migration framework and analyst case management without persisting original message bodies or attachments.
- [x] Add evidence-backed potential campaign correlation, explicitly avoiding unsupported attribution.
- [x] Add stable rule IDs/versions and analysis/scoring provenance.

Phase 4 adds a local ATT&CK Enterprise v20.1 catalog with evidence gates for T1566.002, T1056.003, and cross-analysis T1566.001. SQLite schema version 2 adds owner-scoped case tables and provenance columns additively; existing rows are preserved and old rows are marked `legacy`. Private Mode remains blocked because no verified OIDC authentication has been enabled. Local analysts can create cases, notes, tags, dispositions, evidence references and IOCs; case links are owner-checked. Potential campaign correlation uses exact case-recorded IOC overlaps and displays evidence for each case. The relationship graph now supports session analyses and selected local cases. Complete case reports include retained case data and individual analysis scores without calculating a synthetic aggregate. Verification: full suite **196 passed, 0 failed, 0 skipped**; compileall and `git diff --check` pass.

### Phase 5 – Interoperability

Status: **Complete**

- Added `stix2` as a runtime dependency and replaced manual STIX object dictionaries with typed library objects.
- Validate every generated STIX 2.1 bundle by serializing and parsing it with `stix2`, including indicator patterns and TLP markings.
- Added individual analysis, IOC extractor, and complete local case STIX downloads; historical redacted analyses still omit unavailable IOC data.
- Bundle exports identify PhishLens as source, label extracted indicators, support optional confidence and TLP marking, and include observation objects only when an observation time is explicitly supplied. Case record time is not treated as observation time.
- Added tests for library parsing, all supported indicator classes, case conversion, timestamp semantics, TLP, confidence, malformed data, and defanged input. Focused STIX suite: **14 passed**; full regression: **198 passed, 0 failed, 0 skipped**. `compileall`, `git diff --check`, and the local Streamlit health check pass.

### Phase 6 – Quality assurance

Status: **Complete**

- Added a labeled synthetic fixture set for benign and suspicious URLs, typosquatting, IP URLs, shorteners, synthetic emails, credential-form HTML, attachments, PDF metadata, Office structures, IOC collections, and batch inputs.
- Added an offline evaluation runner using the configured 25-point alert threshold. Current synthetic run: **6 TP, 1 FP, 5 TN, 0 FN; precision 0.8571, recall 1.0, F1 0.9231**. This is a regression measurement, not real-world accuracy.
- Added GitHub Actions for Python 3.11–3.13, dependency checks, tests, evaluation, compile checks, Ruff, Bandit, and local Markdown-link validation. No API secrets or live threat indicators are used.
- Final local validation: **200 passed, 0 failed, 0 skipped**; evaluation: **6 TP, 1 FP, 5 TN, 0 FN**; Ruff, high-severity/high-confidence Bandit, `pip check`, compileall, documentation-link validation, and `git diff --check` pass. GitHub Actions was added but has not been run on GitHub because no push was made.

### Phase 7 – Final presentation

Status: **Complete**

- Reviewed dashboard navigation and current user-facing descriptions against the implemented pages and privacy boundaries.
- Updated README and technical docs to describe verified features, limitations, installation, local use, Public Demo deployment, and synthetic evaluation.
- Added two sanitized screenshots captured in Public Demo Mode using only synthetic content and the reserved `.invalid` domain.
- Confirmed deployment guidance defaults public hosting to Public Demo Mode, documents health checks and limits, and does not claim a live cloud deployment.
- GitHub readiness checks pass locally. Branch `main` and all pre-existing edits are preserved; no commit or push was made.

## Final verification

- Repository branch: `main`; latest commit remains `41a03b7` (`Prepare PhishLens for GitHub`).
- Full test suite: **200 passed, 0 failed, 0 skipped**.
- Synthetic evaluation: **12 samples; 6 TP, 1 FP, 5 TN, 0 FN; precision 0.8571, recall 1.0, F1 0.9231**. This is not a real-world performance estimate.
- Static and consistency checks: compileall, isolated Ruff `E4,E7,E9,F`, high-severity/high-confidence Bandit, `pip check`, documentation links, and `git diff --check` all pass.
- The Community Cloud instructions are prepared but cloud deployment has not been performed or verified. Private Mode remains intentionally disabled pending supported OIDC and end-to-end user-scoped authorization.

## Working rules

- Complete and verify one milestone before moving to the next.
- Preserve all existing user changes and local data.
- Prefer standard-library code where it is sufficient; add dependencies only when the milestone requires them.
- Do not visit indicators, execute uploads, send data externally without per-action consent, or claim unsupported relationships.
- Keep unimplemented items marked Planned or In progress in this roadmap and in project-facing documentation.
