"""Passive, explainable URL analysis.

This module parses URL text only. It does not resolve hosts, make HTTP requests,
visit links, or follow redirects.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass
from typing import Literal
from urllib.parse import unquote, urlsplit

import tldextract

Severity = Literal["info", "low", "medium", "high", "critical"]

# Disable tldextract's default online Public Suffix List refresh. Analysis must
# remain passive, even on the first run.
_EXTRACT_DOMAIN = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    # Reserved suffixes make synthetic offline test indicators parse like domains.
    extra_suffixes=("invalid", "test", "example"),
)

_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "buff.ly",
    "shorturl.at", "rebrand.ly", "cutt.ly", "tiny.cc", "lnkd.in",
}
_BRAND_BASES = (
    "amazon", "apple", "facebook", "google", "microsoft", "netflix",
    "paypal", "venmo", "whatsapp",
)
_SUSPICIOUS_TERMS = {
    "account": "Account-related wording can be used to imitate sign-in or account maintenance pages.",
    "auth": "Authentication wording can be used to make a link appear to be a sign-in destination.",
    "billing": "Billing wording can create pressure to review or update payment details.",
    "credential": "Credential-related wording may indicate a page intended to collect login data.",
    "invoice": "Invoice wording is commonly used in payment-themed lures.",
    "login": "Login wording is common in credential lures, though it also appears on legitimate sites.",
    "password": "Password-related wording may point to a credential reset or collection lure.",
    "secure": "Security wording can be used to make a destination appear trustworthy.",
    "signin": "Sign-in wording is common in credential lures, though it also appears on legitimate sites.",
    "verify": "Verification wording can be used to prompt users to disclose information.",
}
_ENCODED_CONTROL = re.compile(r"%(?:0[0-9a-f]|1[0-9a-f]|7f)", re.IGNORECASE)
_BAD_PERCENT = re.compile(r"%(?![0-9a-f]{2})", re.IGNORECASE)
_DOUBLE_ENCODING = re.compile(r"%25[0-9a-f]{2}", re.IGNORECASE)
_SPECIAL_CHARS = set("\\<>\"'{}|^")


@dataclass(frozen=True)
class Finding:
    """One evidence-backed observation from the analyzer."""

    title: str
    severity: Severity
    evidence: str
    explanation: str
    next_step: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class URLAnalysis:
    """Structured result from passive URL inspection."""

    submitted_url: str
    valid: bool
    scheme: str | None
    hostname: str | None
    subdomains: tuple[str, ...]
    registrable_domain: str | None
    domain_registration_status: str
    findings: tuple[Finding, ...]

    def to_dict(self) -> dict[str, object]:
        result = asdict(self)
        result["findings"] = [finding.to_dict() for finding in self.findings]
        return result


def _finding(
    title: str,
    severity: Severity,
    evidence: str,
    explanation: str,
    next_step: str,
) -> Finding:
    return Finding(title, severity, evidence, explanation, next_step)


def _edit_distance(left: str, right: str) -> int:
    """Return Levenshtein distance using O(min(len(left), len(right))) space."""
    if len(left) < len(right):
        left, right = right, left
    previous = list(range(len(right) + 1))
    for row, left_char in enumerate(left, start=1):
        current = [row]
        for column, right_char in enumerate(right, start=1):
            current.append(min(
                current[-1] + 1,
                previous[column] + 1,
                previous[column - 1] + (left_char != right_char),
            ))
        previous = current
    return previous[-1]


# Small explicit comparison table. Keep the submitted hostname intact for reporting.
_BRAND_LOOKALIKES = str.maketrans("013457аеросуіх", "oleastaepocyix")


def _brand_evidence(label: str) -> str | None:
    if label.startswith("xn--"):
        try:
            label = label.encode("ascii").decode("idna")
        except UnicodeError:
            return None
    if label in _BRAND_BASES:
        return None
    normalized = label.translate(_BRAND_LOOKALIKES)
    if normalized in _BRAND_BASES:
        changes = ", ".join(dict.fromkeys(f"{a} → {b}" for a, b in zip(label, normalized) if a != b))
        return f"{label} resembles {normalized} after substitutions ({changes})"
    for brand in _BRAND_BASES:
        if label.isascii() and _edit_distance(label, brand) == 1:
            return f"{label} differs from {brand} by one insertion, deletion, or substitution"
    return None


def _registrable_parts(hostname: str) -> tuple[str | None, tuple[str, ...]]:
    extracted = _EXTRACT_DOMAIN(hostname)
    if not extracted.domain or not extracted.suffix:
        return None, tuple()
    registrable = f"{extracted.domain}.{extracted.suffix}"
    subdomains = tuple(part for part in extracted.subdomain.split(".") if part)
    return registrable, subdomains


def analyze_url(url: str) -> URLAnalysis:
    """Inspect a URL string without contacting its host.

    Malformed values return ``valid=False`` with an explanatory finding rather
    than raising, so callers can safely display user input errors.
    """
    value = url.strip() if isinstance(url, str) else ""
    findings: list[Finding] = []

    def invalid(reason: str) -> URLAnalysis:
        findings.append(_finding(
            "URL syntax could not be validated", "info", reason,
            "The input could not be parsed as an absolute HTTP or HTTPS URL, so domain checks were skipped.",
            "Check that the copied indicator includes a valid http:// or https:// scheme and a hostname.",
        ))
        return URLAnalysis(value, False, None, None, (), None, "not_checked", tuple(findings))

    if not value:
        return invalid("The submitted value is empty.")
    if len(value) > 8192:
        return invalid(f"Input length is {len(value)} characters; maximum accepted length is 8192.")
    if any(ord(char) < 0x20 or ord(char) == 0x7f for char in value):
        return invalid("The input contains a raw control character.")

    try:
        parts = urlsplit(value)
        if parts.scheme.lower() not in {"http", "https"} or not parts.netloc or not parts.hostname:
            return invalid("An absolute HTTP or HTTPS URL with a hostname is required.")
        hostname = parts.hostname.rstrip(".")
        port = parts.port  # Access raises ValueError for malformed port syntax.
    except ValueError as exc:
        return invalid(f"URL parser rejected the authority or port: {exc}")

    scheme = parts.scheme.lower()
    lowered_host = hostname.lower()

    # Normalize internationalized hostnames for classification; no resolution occurs.
    try:
        ascii_host = lowered_host.encode("idna").decode("ascii")
    except UnicodeError:
        ascii_host = lowered_host
    try:
        ipaddress.ip_address(ascii_host)
        is_ip = True
    except ValueError:
        is_ip = False

    registrable_domain, subdomains = (None, ()) if is_ip else _registrable_parts(ascii_host)

    if "@" in parts.netloc:
        findings.append(_finding(
            "User-info marker in URL authority", "high", parts.netloc,
            "The @ symbol separates optional user information from the destination host. A URL such as trusted.example@attacker.invalid can visually foreground the trusted-looking text while the browser connects to the host after @.",
            "Confirm the actual hostname shown by the parser and inspect the link destination in a safe text view.",
        ))

    if is_ip:
        findings.append(_finding(
            "IP address used as destination", "medium", ascii_host,
            "The URL targets a literal IP address instead of a named domain. This can bypass familiar domain cues, though legitimate services also use IP URLs.",
            "Identify the service owner and compare the IP with independently trusted infrastructure records; do not visit it from the analyzer.",
        ))

    if ascii_host in _SHORTENERS or any(ascii_host.endswith("." + shortener) for shortener in _SHORTENERS):
        findings.append(_finding(
            "Known URL shortener", "medium", ascii_host,
            "Shortening services conceal the final destination until a redirect occurs. This is a context signal, not proof of maliciousness.",
            "Use an approved, isolated link-expansion workflow or obtain the destination from the message source without opening it.",
        ))

    if len(subdomains) > 4:
        findings.append(_finding(
            "Excessive subdomain depth", "low", ".".join(subdomains),
            f"The hostname has {len(subdomains)} subdomain labels before its registrable domain. Long chains can bury the real domain in displayed text.",
            "Read the hostname from right to left and verify which organization controls the registrable domain.",
        ))

    if len(value) > 2000:
        findings.append(_finding(
            "Unusually long URL", "low", f"{len(value)} characters",
            "Very long URLs can hide the meaningful destination or carry tracking and redirect parameters; long links can also be legitimate.",
            "Review the hostname, path, and parameters separately, and check whether the message context explains the length.",
        ))

    present_specials = sorted(set(value) & _SPECIAL_CHARS)
    if present_specials:
        findings.append(_finding(
            "Unusual special characters", "low", " ".join(present_specials),
            "Backslashes, quotes, braces, angle brackets, pipes, or carets can be used to confuse parsers, filters, or human readers. Some may also occur in encoded or malformed data.",
            "Compare the raw URL with its safely decoded representation and check for parser differences before classifying it.",
        ))

    percent_sequences = re.findall(r"%[0-9a-f]{2}", value, re.IGNORECASE)
    if _BAD_PERCENT.search(value) or _ENCODED_CONTROL.search(value) or _DOUBLE_ENCODING.search(value) or len(percent_sequences) >= 8:
        evidence = "percent-encoding pattern detected"
        if _BAD_PERCENT.search(value):
            evidence = "malformed percent escape"
        elif _ENCODED_CONTROL.search(value):
            evidence = "percent-encoded control character"
        elif _DOUBLE_ENCODING.search(value):
            evidence = "double-encoding pattern"
        else:
            evidence = f"{len(percent_sequences)} percent-encoded octets"
        findings.append(_finding(
            "Suspicious URL encoding", "medium", evidence,
            "Malformed, control-character, repeated, or nested encoding can obscure the actual path or parameter value and may be interpreted differently by security filters and browsers.",
            "Review each decoding layer as text only; do not send the decoded URL to a browser or command shell.",
        ))

    if any(ord(char) > 127 for char in hostname) or "xn--" in ascii_host:
        findings.append(_finding(
            "Internationalized or Punycode hostname", "low", hostname,
            "Unicode characters can resemble characters from another alphabet. Punycode (xn--) is the ASCII representation used for internationalized domain labels; either can be legitimate but deserves visual inspection.",
            "Compare the Unicode and ASCII forms and inspect for mixed scripts or lookalike characters.",
        ))

    if scheme == "http":
        findings.append(_finding(
            "Unencrypted HTTP scheme", "low", scheme,
            "HTTP does not protect the connection with TLS, so traffic can be observed or modified in transit. HTTP alone does not establish phishing intent.",
            "Treat the link as untrusted and verify the expected service through a known-good channel before entering information.",
        ))

    if port is not None and port not in {80, 443}:
        findings.append(_finding(
            "Non-standard destination port", "medium", str(port),
            "The URL specifies a port other than the conventional HTTP/HTTPS ports. This may expose a less familiar service or simply be part of a legitimate deployment.",
            "Confirm that the organization intentionally serves this application on that port using trusted documentation.",
        ))

    searchable = unquote(f"{parts.path}?{parts.query}").lower()
    matched_terms = sorted(term for term in _SUSPICIOUS_TERMS if re.search(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])", searchable))
    if matched_terms:
        findings.append(_finding(
            "Credential, verification, or payment wording", "low", ", ".join(matched_terms),
            "These path or parameter terms commonly appear in credential, account-verification, and payment lures. They also occur on legitimate login and billing pages.",
            "Check whether the message context and independently verified registrable domain match the claimed organization.",
        ))

    if registrable_domain:
        base_label = registrable_domain.split(".", 1)[0]
        evidence = _brand_evidence(base_label)
        if evidence:
            findings.append(_finding(
                "Possible brand typosquatting", "high", evidence,
                "A registrable-domain label closely resembles a commonly impersonated brand, a pattern used to make deceptive domains look familiar. Similarity alone does not prove ownership or intent.",
                "Verify the registrable domain through the brand's known official channel and review the message context; do not rely on page appearance.",
            ))

        elif base_label not in _BRAND_BASES:
            for label in subdomains:
                if label in _BRAND_BASES:
                    findings.append(_finding(
                        "Brand name in subdomain", "medium", f"{label} appears before {registrable_domain}",
                        "The brand appears in a subdomain controlled by the registrable domain. Legitimate partner portals can use this naming pattern.",
                        "Check whether the brand identifies this registrable domain as an authorized service.",
                    ))
                    break

    findings.append(_finding(
        "Domain registration age not checked", "info", "No registration lookup performed",
        "Domain age and registration data require a separate, reliable data source. This passive analyzer does not make external queries, and no result is not evidence that a domain is safe.",
        "If age is relevant, consult an approved RDAP or threat-intelligence source with explicit consent before sending the domain.",
    ))

    return URLAnalysis(
        submitted_url=value,
        valid=True,
        scheme=scheme,
        hostname=ascii_host,
        subdomains=subdomains,
        registrable_domain=registrable_domain,
        domain_registration_status="not_checked",
        findings=tuple(findings),
    )
