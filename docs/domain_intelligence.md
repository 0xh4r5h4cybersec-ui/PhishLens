# Optional Domain Registration and DNS Context

Domain enrichment is available only in Local Mode and remains a separate, explicit action. The interface tells the analyst which services receive the domain before enabling the lookup button.

## Providers and disclosure

1. PhishLens requests IANA's RDAP DNS bootstrap file to map the domain's top-level domain to an RDAP service. This bootstrap request contains the IANA file URL, not the queried domain.
2. PhishLens sends the normalized domain to the HTTPS RDAP server selected from that bootstrap data. RDAP may return registration date, expiration date, registrar, nameservers, and status codes.
3. PhishLens sends the domain to Cloudflare's DNS-over-HTTPS JSON endpoint for A, AAAA, MX, NS, and TXT records.

The RDAP bootstrap uses [IANA's official RDAP DNS registry](https://www.iana.org/assignments/rdap-dns), which points to its machine-readable [bootstrap JSON](https://data.iana.org/rdap/dns.json). The DNS lookups use Cloudflare's documented [DNS-over-HTTPS JSON endpoint](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/). Cloudflare documents that the queried domain is visible to the resolver; treat this as an external disclosure.

## Safety controls

- Every query requires a checkbox scoped to the exact input domain and an explicit button click.
- The UI is available only in Local Mode. Public Demo Mode does not render the lookup controls or call the provider layer.
- HTTPS certificate validation remains enabled; request redirects are disabled.
- Request timeouts are bounded to at most 10 seconds. Provider response bodies are capped at 2 MiB for bootstrap/RDAP and 64 KiB for DNS JSON.
- Only successful complete results are cached in process memory for five minutes; the cache is bounded to 128 domains. Consent is checked before reading the cache.
- Results remain in the active session and are not written to SQLite.
- No queried domain is opened as a web page, and no redirect is followed.

## Result interpretation

RDAP and DNS have separate statuses. `unavailable`, `rate_limited`, `redirect_not_followed`, `not_found`, `unsupported_tld`, and DNS `no_records` are not clean reputation results. DNS may return multiple providers' internal cache snapshots over time; results are point-in-time context. TXT values can include verification or mail-policy records and should be treated as untrusted data.

An RDAP registration date can be used to calculate a rough age at lookup time when a timezone-bearing registration event is present. Privacy redaction, thin registry data, unsupported TLDs, and missing events are common. The module does not query a webpage, infer maliciousness from age, or resolve ownership beyond provider-returned fields.
