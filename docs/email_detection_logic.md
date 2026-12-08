# Email Detection Logic (Phase 4)

Email parsing uses Python's standard `email` package. HTML is inspected with BeautifulSoup as data; it is never rendered. HTTP(S) links are extracted and passed into the passive URL analyzer. The body is kept in memory only, bounded to 2 MB input / 1 MB analyzed text, and excluded from `EmailAnalysis` results.

| Check | What it detects | Why it matters | False positives / analyst follow-up |
|---|---|---|---|
| From / Reply-To | Parsed sender and reply destinations; differing domains | A reply can be routed away from the displayed sender | Mailing services and support workflows use separate reply domains; verify via trusted contact |
| Return-Path | Bounce address domain compared with From | A mismatch can add context about delivery infrastructure | Bulk senders commonly use a separate bounce domain; check the expected mail provider |
| Received timeline | Bounded parse of supplied `Received` fields into header order, reported timestamp, from/by hosts, and IPs | Helps an analyst examine the route a message claims to have taken | Header fields can be forged before reaching the trusted boundary; compare the earliest trusted gateway-added header with mail-server logs. The displayed header order is the supplied order, commonly newest-first, and is not proof of transit |
| Authentication-Results | Reported SPF, DKIM, and DMARC statuses | Failures can indicate spoofing or sender misconfiguration | Header values are untrusted input here; PhishLens does not query DNS, verify signatures, or independently validate these results |
| Urgency / threats | Deadlines, account suspension, legal threats | Pressure can reduce careful review | Real service notices may use urgency; confirm via the official service independently |
| Payment / password wording | Invoice, payment failure, reset, or credential requests | Payment and account lures commonly lead to credential theft or fraud | Legitimate billing and reset messages use the same terms; check if the action was expected |
| Confidential information requests | Requests for passwords, codes, financial data, or recovery phrases | Requests to disclose authentication secrets are high-risk | Verify the exact request with the organization; never share authentication secrets by email |
| Brand impersonation | Known brand in the subject while sender/link domains do not contain it | The text may claim an affiliation the domains do not support | Organizations use third-party email providers; verify with official communications and gateway logs |
| HTML forms / hidden links | `<form>` elements and links hidden using common markup/CSS attributes | Can solicit data or conceal destinations | Some templates contain hidden tracking or layout elements; inspect raw markup and plain-text alternative |
| Displayed link mismatch | URL-like anchor text has a different registrable domain than its href | The visible label can misrepresent the actual destination | Internationalized domains and display formatting complicate comparisons; treat the href as the destination and inspect it safely |
| URL extraction | HTTP(S) strings and anchor hrefs, deduplicated | Lets the URL module inspect links consistently | Only literal HTTP(S) links are extracted in this phase; no link is opened or expanded |

All authentication statuses are labeled as reported metadata. Missing results are unknown, never treated as a clean outcome. Content and headers are not logged or persisted by this module.

The timeline parser reads at most 100 `Received` headers and caps each displayed raw header at 4 KiB. Parsed dates are shown only when a timezone is present. Host and IP extraction uses the submitted header text; it performs no DNS or network verification. See [email_header_timeline.md](email_header_timeline.md) for interpretation guidance.
