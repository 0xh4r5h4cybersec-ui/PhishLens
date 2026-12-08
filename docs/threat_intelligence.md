# Threat Intelligence Lookups (Phase 8)

Threat-intelligence functions are read-only lookups and are separate from the analyzers. They never upload email bodies or attachment bytes. URL and hash values can still be sensitive: a provider can associate an indicator lookup with an account, so each call requires explicit `consent_to_share=True`.

## Providers

| Provider | Lookup | Request content | Environment key |
|---|---|---|---|
| VirusTotal API v3 | Existing URL report (`GET /api/v3/urls/{id}`) | The full URL is encoded as a URL-safe Base64 path identifier; no URL scan/submit endpoint is used | `VIRUSTOTAL_API_KEY` |
| VirusTotal API v3 | Existing file report (`GET /api/v3/files/{hash}`) | Hash only; no file bytes | `VIRUSTOTAL_API_KEY` |
| URLhaus | Existing URL record (`POST /v1/url/`) | The URL in form data; no malware report submission | `URLHAUS_AUTH_KEY` |

Both integrations use HTTPS, fixed provider hostnames, bounded connect/read timeouts, and disabled redirects. Credentials are read from environment variables, are not returned in results, and should never be committed. `.env.example` contains blank names only; `.env` is ignored by Git.

URLhaus focuses on URLs distributing malware. Its own policy says phishing-only URLs are outside its collection scope; a no-match result must not be read as a phishing-safe result. VirusTotal's zero-detection result is also only a snapshot from available engines and sources.

## Result statuses

- `consent_required`: no request was sent.
- `not_configured`: consent was given but no key is configured; no request was sent.
- `invalid_input`: rejected locally; no request was sent.
- `listed`: a provider has a matching record / positive report.
- `no_detections`: VirusTotal returned analysis counts with zero malicious and suspicious votes; not a safety verdict.
- `not_listed`: URLhaus reports no matching record; not a safety verdict.
- `not_found`: VirusTotal has no report for the requested indicator; this is not a clean result.
- `rate_limited`: HTTP 429; PhishLens does not automatically retry. The response may include a bounded `Retry-After` value.
- `unavailable`: timeout, connection failure, or temporary provider outage.
- `error`: authentication failure, malformed response, or other unsuccessful response.

Every result carries its source, query indicator, timestamp, disclosure text, and a limited set of provider fields. Provider response bodies, credentials, and request exception strings are not exposed. No API tests contact the live providers.

## Example

```python
from intelligence.virustotal import lookup_url

result = lookup_url(
    "https://example.invalid/path",
    consent_to_share=True,  # the caller must first explain the disclosure and ask the analyst
)
print(result.to_dict())
```

The dashboard requires an explicit, indicator-scoped consent control before invoking these functions. Changing the selected indicator invalidates the prior consent, and the report records the provider and disclosure status for a matching result.
