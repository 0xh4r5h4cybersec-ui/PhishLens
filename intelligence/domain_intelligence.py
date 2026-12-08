"""Optional, consent-gated registration and DNS context for domain indicators."""

from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlsplit

import requests

IANA_RDAP_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
CLOUDFLARE_DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"
DNS_TYPES = ("A", "AAAA", "MX", "NS", "TXT")
DNS_TYPE_CODES = {"A": 1, "AAAA": 28, "MX": 15, "NS": 2, "TXT": 16}
MAX_BOOTSTRAP_BYTES = 2 * 1024 * 1024
MAX_RDAP_BYTES = 2 * 1024 * 1024
MAX_DNS_RESPONSE_BYTES = 64 * 1024
MAX_RECORDS_PER_TYPE = 20
MAX_RECORD_LENGTH = 512
MAX_TIMEOUT_SECONDS = 10
_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.I)
_CACHE: dict[str, tuple[float, "DomainIntelligenceResult"]] = {}
_CACHE_LOCK = threading.RLock()
_CACHE_TTL_SECONDS = 300
_CACHE_LIMIT = 128


@dataclass(frozen=True)
class DomainIntelligenceResult:
    """Provider-attributed status and bounded RDAP/DNS values."""

    domain: str
    status: str
    rdap_status: str
    rdap_provider: str | None
    rdap_data: dict[str, Any]
    dns_provider: str
    dns_records: dict[str, tuple[str, ...]]
    dns_status: dict[str, str]
    errors: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()
    limitations: tuple[str, ...] = (
        "Registration and DNS values are external point-in-time data; availability and accuracy depend on each provider.",
        "Missing records or unavailable intelligence do not prove a domain is safe or malicious.",
        "PhishLens queried only RDAP and DNS APIs. It did not open the domain, resolve webpage content, or follow redirects.",
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "status": self.status,
            "rdap_status": self.rdap_status,
            "rdap_provider": self.rdap_provider,
            "rdap_data": dict(self.rdap_data),
            "dns_provider": self.dns_provider,
            "dns_records": {key: list(values) for key, values in self.dns_records.items()},
            "dns_status": dict(self.dns_status),
            "errors": list(self.errors),
            "sources": list(self.sources),
            "limitations": list(self.limitations),
        }


class _LookupFailure(Exception):
    """A sanitized provider/status condition; never carries response bodies."""

    def __init__(self, status: str, message: str):
        super().__init__(message)
        self.status = status


def _normalize_domain(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Enter a domain name as text.")
    candidate = value.strip().rstrip(".")
    if not candidate or len(candidate) > 253 or any(char.isspace() for char in candidate):
        raise ValueError("Enter a valid domain name without a URL scheme, path, or whitespace.")
    if any(char in candidate for char in "/?#@:"):
        raise ValueError("Enter only a domain name, without a URL scheme, port, or path.")
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        pass
    else:
        raise ValueError("Domain enrichment accepts a domain name, not an IP address.")
    try:
        ascii_name = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("The domain name could not be normalized as IDNA.") from exc
    labels = ascii_name.split(".")
    if len(labels) < 2 or any(not _DOMAIN_LABEL.fullmatch(label) for label in labels):
        raise ValueError("Enter a syntactically valid fully qualified domain name.")
    return ascii_name


def _request_json(
    session: Any,
    url: str,
    *,
    headers: dict[str, str],
    params: dict[str, str] | None,
    timeout: float,
    max_bytes: int,
) -> tuple[int, dict[str, Any] | None]:
    response = None
    try:
        response = session.get(
            url,
            params=params,
            headers=headers,
            timeout=(min(3.05, timeout), timeout),
            allow_redirects=False,
            stream=True,
        )
        status_code = int(response.status_code)
        if 300 <= status_code < 400:
            raise _LookupFailure("redirect_not_followed", "Provider requested a redirect; PhishLens did not follow it.")
        if status_code < 200 or status_code >= 300:
            if status_code == 404:
                raise _LookupFailure("not_found", "Provider returned not found.")
            if status_code == 429:
                raise _LookupFailure("rate_limited", "Provider rate limit was reached.")
            raise _LookupFailure("unavailable", f"Provider returned HTTP {status_code}.")
        headers_map = getattr(response, "headers", {}) or {}
        content_length = headers_map.get("Content-Length")
        if content_length and content_length.isdigit() and int(content_length) > max_bytes:
            raise _LookupFailure("response_too_large", "Provider response exceeded the configured size cap.")
        body = bytearray()
        for chunk in response.iter_content(chunk_size=16 * 1024):
            if not chunk:
                continue
            body.extend(chunk)
            if len(body) > max_bytes:
                raise _LookupFailure("response_too_large", "Provider response exceeded the configured size cap.")
        try:
            decoded = json.loads(body.decode("utf-8", errors="strict"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _LookupFailure("invalid_response", "Provider returned malformed JSON.") from exc
        return status_code, decoded if isinstance(decoded, dict) else None
    except _LookupFailure:
        raise
    except requests.Timeout as exc:
        raise _LookupFailure("timeout", "Provider request timed out.") from exc
    except requests.RequestException as exc:
        raise _LookupFailure("connection_error", "Provider could not be reached securely.") from exc
    finally:
        if response is not None:
            try:
                response.close()
            except Exception:
                pass


def _rdap_server(bootstrap: dict[str, Any], domain: str) -> str | None:
    tld = domain.rsplit(".", 1)[-1].casefold()
    for service in bootstrap.get("services", []):
        if not isinstance(service, list) or len(service) != 2:
            continue
        tlds, urls = service
        if not isinstance(tlds, list) or not isinstance(urls, list):
            continue
        if tld not in {str(value).casefold() for value in tlds}:
            continue
        for url in urls:
            try:
                parsed = urlsplit(str(url))
            except ValueError:
                continue
            if parsed.scheme == "https" and parsed.hostname and not parsed.username and not parsed.password:
                return str(url).rstrip("/")
    return None


def _rdap_fields(payload: dict[str, Any]) -> dict[str, Any]:
    registration = None
    expiration = None
    for event in payload.get("events", []) if isinstance(payload.get("events"), list) else []:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction", "")).casefold()
        value = str(event.get("eventDate", ""))[:80]
        if action in {"registration", "registered"}:
            registration = value
        elif action in {"expiration", "expiry"}:
            expiration = value
    registrar = None
    for entity in payload.get("entities", []) if isinstance(payload.get("entities"), list) else []:
        if not isinstance(entity, dict) or "registrar" not in entity.get("roles", []):
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
            for field in vcard[1]:
                if isinstance(field, list) and len(field) >= 4 and field[0] in {"fn", "org"}:
                    registrar = str(field[3])[:200]
                    break
        if registrar:
            break
    nameservers = []
    for nameserver in payload.get("nameservers", []) if isinstance(payload.get("nameservers"), list) else []:
        if isinstance(nameserver, dict) and nameserver.get("ldhName"):
            nameservers.append(str(nameserver["ldhName"]).rstrip(".").lower()[:253])
    result: dict[str, Any] = {
        "registration_date": registration,
        "expiration_date": expiration,
        "registrar": registrar,
        "nameservers": nameservers[:20],
        "rdap_status_codes": [str(value)[:100] for value in payload.get("status", [])[:20] if isinstance(value, str)]
        if isinstance(payload.get("status"), list) else [],
    }
    if registration:
        try:
            registered = datetime.fromisoformat(registration.replace("Z", "+00:00"))
            if registered.tzinfo is not None:
                result["domain_age_days_at_lookup"] = max(0, (datetime.now(timezone.utc) - registered.astimezone(timezone.utc)).days)
        except ValueError:
            pass
    return result


def _cached(domain: str) -> DomainIntelligenceResult | None:
    now = time.monotonic()
    with _CACHE_LOCK:
        entry = _CACHE.get(domain)
        if entry and entry[0] > now:
            return entry[1]
        _CACHE.pop(domain, None)
    return None


def _store_cache(domain: str, result: DomainIntelligenceResult) -> None:
    with _CACHE_LOCK:
        now = time.monotonic()
        for key, (expires, _) in list(_CACHE.items()):
            if expires <= now:
                _CACHE.pop(key, None)
        if len(_CACHE) >= _CACHE_LIMIT:
            oldest = min(_CACHE, key=lambda key: _CACHE[key][0])
            _CACHE.pop(oldest, None)
        _CACHE[domain] = (now + _CACHE_TTL_SECONDS, result)


def lookup_domain_intelligence(
    domain: str,
    *,
    consent_to_share: bool = False,
    session: Any = requests,
    timeout: float = 5,
) -> DomainIntelligenceResult:
    """Query IANA-bootstrap RDAP and Cloudflare DoH only after explicit consent.

    The RDAP registry selected from IANA's bootstrap file receives the queried
    domain. Cloudflare receives the domain for each enabled DNS record query.
    Submitted domains are never used to construct a target-webpage request.
    """
    normalized = _normalize_domain(domain)
    if consent_to_share is not True:
        return DomainIntelligenceResult(
            normalized, "consent_required", "not_requested", None, {},
            "cloudflare-dns.com (DNS over HTTPS)", {}, {record: "not_requested" for record in DNS_TYPES},
            errors=("Consent is required before any external provider request.",),
            sources=("Potential sources after consent: IANA RDAP bootstrap and the selected TLD RDAP registry; Cloudflare DNS over HTTPS.",),
        )
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= MAX_TIMEOUT_SECONDS:
        raise ValueError(f"timeout must be between 0.1 and {MAX_TIMEOUT_SECONDS} seconds.")
    cached = _cached(normalized)
    if cached:
        return cached

    errors: list[str] = []
    sources = ["IANA RDAP bootstrap: data.iana.org (TLD routing data only; domain name is not in the bootstrap URL)"]
    rdap_status = "unavailable"
    rdap_provider: str | None = None
    rdap_data: dict[str, Any] = {}
    try:
        _, bootstrap = _request_json(
            session, IANA_RDAP_BOOTSTRAP,
            headers={"Accept": "application/json"}, params=None, timeout=float(timeout), max_bytes=MAX_BOOTSTRAP_BYTES,
        )
        if not bootstrap:
            raise _LookupFailure("invalid_response", "IANA RDAP bootstrap response was not a JSON object.")
        server = _rdap_server(bootstrap, normalized)
        if not server:
            rdap_status = "unsupported_tld"
            errors.append("No HTTPS RDAP service was listed for this TLD in IANA bootstrap data.")
        else:
            rdap_provider = urlsplit(server).hostname
            sources.append(f"Authoritative RDAP registry: {rdap_provider}")
            try:
                status, payload = _request_json(
                    session,
                    f"{server}/domain/{quote(normalized, safe='.-')}",
                    headers={"Accept": "application/rdap+json, application/json"},
                    params=None, timeout=float(timeout), max_bytes=MAX_RDAP_BYTES,
                )
                if payload is None:
                    raise _LookupFailure("invalid_response", "RDAP response was not a JSON object.")
                rdap_status = "available"
                rdap_data = _rdap_fields(payload)
                rdap_data["http_status"] = status
            except _LookupFailure as exc:
                rdap_status = exc.status
                errors.append(f"RDAP {rdap_provider}: {str(exc)}")
    except _LookupFailure as exc:
        rdap_status = exc.status
        errors.append(f"IANA RDAP bootstrap: {str(exc)}")

    dns_records: dict[str, tuple[str, ...]] = {}
    dns_status: dict[str, str] = {}
    sources.append("DNS over HTTPS: Cloudflare 1.1.1.1 (cloudflare-dns.com)")
    for record_type in DNS_TYPES:
        try:
            _, payload = _request_json(
                session,
                CLOUDFLARE_DOH_ENDPOINT,
                headers={"Accept": "application/dns-json"},
                params={"name": normalized, "type": str(DNS_TYPE_CODES[record_type])},
                timeout=float(timeout), max_bytes=MAX_DNS_RESPONSE_BYTES,
            )
            if payload is None:
                raise _LookupFailure("invalid_response", "DNS response was not a JSON object.")
            resolver_status = payload.get("Status")
            if resolver_status != 0:
                dns_status[record_type] = "no_records" if resolver_status == 3 else "unavailable"
                dns_records[record_type] = ()
                if resolver_status != 3:
                    errors.append(f"DNS {record_type}: resolver status {resolver_status}.")
                continue
            answers = payload.get("Answer", [])
            if not isinstance(answers, list):
                raise _LookupFailure("invalid_response", "DNS response Answer field had an invalid type.")
            expected_code = DNS_TYPE_CODES[record_type]
            values = tuple(dict.fromkeys(
                str(answer.get("data", ""))[:MAX_RECORD_LENGTH]
                for answer in answers[:MAX_RECORDS_PER_TYPE]
                if isinstance(answer, dict) and answer.get("type") == expected_code and answer.get("data")
            ))
            dns_records[record_type] = values
            dns_status[record_type] = "available" if values else "no_records"
        except _LookupFailure as exc:
            dns_status[record_type] = exc.status
            dns_records[record_type] = ()
            errors.append(f"DNS {record_type}: {str(exc)}")
    if rdap_status == "available" or any(dns_status.get(kind) == "available" for kind in DNS_TYPES):
        status = "available" if rdap_status == "available" and all(dns_status.get(kind) in {"available", "no_records"} for kind in DNS_TYPES) else "partial"
    elif errors:
        status = "unavailable"
    else:
        status = "no_records"
    result = DomainIntelligenceResult(
        normalized, status, rdap_status, rdap_provider, rdap_data,
        "cloudflare-dns.com (DNS over HTTPS)", dns_records, dns_status, tuple(errors), tuple(sources),
    )
    if status == "available":
        _store_cache(normalized, result)
    return result
