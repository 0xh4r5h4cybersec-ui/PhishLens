# IOC Relationship Graph

The graph is generated from current Streamlit-session analyses and optional consented domain-intelligence results. It is not stored in SQLite. Analysts can choose which active cases and IOC types to display, zoom/pan in the Plotly graph, hover over nodes, inspect a node's details, and review the relationship evidence table.

## Nodes and observed edges

| Relationship | Evidence source |
|---|---|
| Case → analyzed object | Session analysis record and generated case ID |
| Sender address → email message | Parsed `From` field |
| Email message → Reply-To / Return-Path address | Supplied email header |
| Email message → URL | Email analyzer's extracted URL list |
| URL → domain/IP hostname | Passive URL parser result |
| Attachment → SHA-256 hash | Local hash calculation over uploaded bytes |
| Case → extracted IOC | IOC extractor or analyst-supplied batch input |
| Domain → A/AAAA/MX/NS answer | A recorded, consented Cloudflare DNS response |

Each edge records a relationship name, source, evidence text, and an `observed` status. The graph does not resolve a hostname to an IP unless a domain-intelligence result explicitly supplies the DNS answer. Shared nodes mean the same indicator string appeared in the selected results; they do not prove shared infrastructure ownership, attacker identity, or a campaign.

Node type controls color and shape. A red outline marks an indicator with a corresponding high-or-higher local analysis score; this is a triage cue, not attribution. Indicator labels and relationship evidence are defanged in the graph and evidence table. Node IDs are one-way hashes of type/value pairs.

## Scope and limitations

The current graph combines selected analyses retained in the active session. Local SQLite history intentionally stores redacted findings rather than original URLs, email addresses, and file hashes, so older records cannot be reconstructed into a complete graph. Phase 4 case management can add structured, consented relationships without persisting original private content.

Graph construction is bounded to 100 analyses, 400 nodes, and 800 edges per view. A warning is displayed if the input exceeds those bounds. URL parsing and graph construction are passive; no DNS or web requests are made by this module.
