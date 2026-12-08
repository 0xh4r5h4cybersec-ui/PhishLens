# URL Detection Logic (Phase 3)

The URL analyzer inspects submitted text with Python's URL parser and a local-only `tldextract` configuration. It performs no DNS lookup, HTTP request, redirect following, browser launch, or external reputation check.

| Check | What it detects | Why it matters | Common false positives / analyst follow-up |
|---|---|---|---|
| Syntax | Missing or malformed HTTP(S) scheme, host, authority, or port | Parsing errors can hide what a link means | Copy/paste truncation; verify the original message's raw link text |
| Host and subdomains | Parsed hostname, registrable domain, and unusually deep subdomain chain | The registrable domain identifies the domain owner; a long prefix can visually bury it | Complex enterprise hosts are normal; read the hostname from right to left |
| Literal IP | IPv4/IPv6 host rather than a domain | Removes familiar organizational domain cues | Internal tools and appliance interfaces may intentionally use IPs; validate ownership |
| Shortener | Known shortening-service host | The final destination is concealed until redirection | Marketing links commonly use shorteners; use an approved isolated expansion workflow |
| URL shape | Long URL, unusual special characters, user-info `@`, and suspicious encoding | These can obscure the effective destination or confuse a reader/parser | Tracking parameters and application-specific encodings are common; review each component as text |
| Internationalized hostname | Unicode labels or ASCII Punycode (`xn--`) | Lookalike characters can imitate a trusted brand | Internationalized domains can be legitimate; compare Unicode and ASCII forms and scripts |
| Scheme and port | HTTP or a non-standard port | HTTP lacks transport encryption; unexpected ports may indicate an unfamiliar service | HTTP and alternate ports are not proof of phishing; verify expected service configuration |
| Wording | Selected account, login, payment, password, and verification terms in path/query | These terms frequently appear in social-engineering links | Normal sign-in and billing pages use them too; compare against message context and known-good domain |
| Typosquatting heuristic | Registrable label one ASCII edit from a listed brand, or an exact match after selected digit/Cyrillic lookalike substitutions | One-character substitutions can create convincing impersonation domains | Small brand list and edit distance can miss attacks or flag legitimate names; verify through official channels |
| Brand in subdomain | Exact brand label before a different registrable label | Readers may mistake a subdomain for the controlling domain | Check for legitimate partner or tenant portals |
| Registration metadata | Explicitly marked as not queried | Domain age can provide context but needs an external source | Absence of registration data is not a clean reputation result; use a consented RDAP/CTI provider if needed |

Findings are observations, not a definitive phishing verdict. Severity describes investigation priority for that individual signal. The centralized scoring engine applies configurable weights and caps and keeps weak signals such as HTTP usage from acting as proof by themselves; see [risk_scoring.md](risk_scoring.md).

Every finding receives a stable rule ID and version in the scoring/reporting layer. ATT&CK mappings require their own title/evidence combinations and are not assigned from URL risk score alone; see [detection_provenance.md](detection_provenance.md) and [mitre_attack.md](mitre_attack.md).

A Unicode hostname alone contributes 5 points. Brand similarity is checked separately, including on decoded Punycode labels. An exact brand spelling alone yields no typo finding. This comparison covers a small explicit character table.
