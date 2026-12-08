"""Static phishing-oriented email inspection.

The parser reads message bytes and HTML as data. It never opens links, submits
message content to a provider, executes attachments, or stores the raw body.
"""

from __future__ import annotations

import re
import ipaddress
from dataclasses import dataclass
from email import policy
from email.message import Message
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from typing import Literal

from bs4 import BeautifulSoup

from analyzers.ioc_extractor import IOCReport, extract_iocs
from analyzers.url_analyzer import Finding, URLAnalysis, analyze_url

MAX_EMAIL_BYTES = 2_000_000
MAX_BODY_CHARS = 1_000_000
Severity = Literal["info", "low", "medium", "high", "critical"]

_URL_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_EMAIL_PATTERN = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
_AUTH_PATTERN = re.compile(r"(?:^|[;\s])(?:smtp\.)?(spf|dkim|dmarc)\s*=\s*([a-z0-9_-]+)", re.IGNORECASE)
_URL_TEXT_PATTERN = re.compile(r"^(?:https?://)?(?:[a-z0-9-]+\.)+[a-z0-9-]{2,}(?::\d+)?(?:[/?#].*)?$", re.IGNORECASE)
_URL_TRAILING_PUNCTUATION = ".,;:!?)]}"
_COMMON_BRANDS = ("amazon", "apple", "facebook", "google", "microsoft", "netflix", "paypal", "venmo", "whatsapp")
_MAX_RECEIVED_HEADERS = 100
_MAX_RECEIVED_HEADER_CHARS = 4096
_RECEIVED_ROUTE_HOST = re.compile(
    r"(?i)\b(from|by)\s+(?:\[([0-9a-f:.]+)\]|([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?))"
)

_CONTENT_RULES: tuple[tuple[str, Severity, re.Pattern[str], str, str], ...] = (
    (
        "Urgent language", "low",
        re.compile(r"\b(?:urgent(?:ly)?|immediately|act now|within\s+\d+\s+(?:hours?|minutes?)|final notice|time[- ]sensitive)\b", re.I),
        "Urgency pressures recipients to act before checking the request or destination.",
        "Verify the request through a known-good channel and check whether the deadline is genuine.",
    ),
    (
        "Threatening or suspension language", "medium",
        re.compile(r"\b(?:account\s+(?:will be\s+)?(?:suspended|locked|disabled)|suspend(?:ed|ing)?\s+(?:your\s+)?account|legal action|access will be revoked|permanent(?:ly)?\s+deactivat\w*)\b", re.I),
        "Threats of account loss or legal consequences are used to make recipients comply quickly.",
        "Contact the organization using a phone number or website already known to be genuine.",
    ),
    (
        "Payment-themed wording", "low",
        re.compile(r"\b(?:payment (?:failed|declined|notification|received)|invoice attached|refund pending|unusual purchase|receipt for your|billing issue)\b", re.I),
        "Unexpected invoices, refunds, and failed-payment notices are common lures for credential theft or payment fraud.",
        "Check the transaction in the official account or payment portal without using the email link.",
    ),
    (
        "Password reset request wording", "low",
        re.compile(r"\b(?:password reset|reset your password|change your password|password recovery)\b", re.I),
        "Password-reset language may be used to direct a recipient to a fake login page.",
        "If no reset was requested, do not use the email link; review account activity through the official service.",
    ),
    (
        "Request for confidential information", "medium",
        re.compile(r"\b(?:send|reply with|provide|confirm|verify)\s+(?:your\s+)?(?:password|passcode|one[- ]time code|security code|bank details|social security number|recovery phrase)\b", re.I),
        "Requests to disclose passwords, authentication codes, financial details, or recovery phrases are high-risk social-engineering signals.",
        "Do not reply with secrets. Confirm the request with the purported organization through a trusted channel.",
    ),
)


@dataclass(frozen=True)
class ReceivedHop:
    """One bounded Received header parsed as untrusted routing metadata."""

    header_order: int
    received_at: str | None
    from_host: str | None
    by_host: str | None
    hostnames: tuple[str, ...]
    ip_addresses: tuple[str, ...]
    raw_header: str

    def to_dict(self) -> dict[str, object]:
        return {
            "header_order": self.header_order,
            "received_at": self.received_at,
            "from_host": self.from_host,
            "by_host": self.by_host,
            "hostnames": list(self.hostnames),
            "ip_addresses": list(self.ip_addresses),
            "raw_header": self.raw_header,
        }


@dataclass(frozen=True)
class EmailAnalysis:
    """Structured result. The original body is intentionally not included."""

    valid: bool
    subject: str | None
    from_address: str | None
    reply_to: tuple[str, ...]
    return_path: str | None
    recipients: tuple[str, ...]
    sender_domain: str | None
    date: str | None
    message_id: str | None
    received_header_count: int
    authentication_results_reported: dict[str, tuple[str, ...]]
    authentication_independent_verification: str
    extracted_urls: tuple[str, ...]
    url_analyses: tuple[URLAnalysis, ...]
    extracted_email_addresses: tuple[str, ...]
    findings: tuple[Finding, ...]
    extracted_iocs: IOCReport | None = None
    received_headers: tuple[ReceivedHop, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "valid": self.valid,
            "subject": self.subject,
            "from_address": self.from_address,
            "reply_to": list(self.reply_to),
            "return_path": self.return_path,
            "recipients": list(self.recipients),
            "sender_domain": self.sender_domain,
            "date": self.date,
            "message_id": self.message_id,
            "received_header_count": self.received_header_count,
            "received_headers": [item.to_dict() for item in self.received_headers],
            "authentication_results_reported": {
                key: list(values) for key, values in self.authentication_results_reported.items()
            },
            "authentication_independent_verification": self.authentication_independent_verification,
            "extracted_urls": list(self.extracted_urls),
            "url_analyses": [analysis.to_dict() for analysis in self.url_analyses],
            "extracted_email_addresses": list(self.extracted_email_addresses),
            "extracted_iocs": self.extracted_iocs.to_dict() if self.extracted_iocs else None,
            "findings": [finding.to_dict() for finding in self.findings],
        }


def _finding(title: str, severity: Severity, evidence: str, explanation: str, next_step: str) -> Finding:
    return Finding(title, severity, evidence, explanation, next_step)  # Shared finding format with URL analysis.


def _single_address(value: str | None) -> str | None:
    addresses = [address for _, address in getaddresses([value or ""]) if address]
    return addresses[0] if addresses else None


def _address_list(values: list[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(address for _, address in getaddresses(values) if address))


def _domain(address: str | None) -> str | None:
    if not address or "@" not in address:
        return None
    return address.rsplit("@", 1)[1].strip().strip("<>").lower().rstrip(".") or None


def _reported_authentication(message: Message) -> dict[str, tuple[str, ...]]:
    reported: dict[str, list[str]] = {"spf": [], "dkim": [], "dmarc": []}
    for header in message.get_all("Authentication-Results", []):
        for method, result in _AUTH_PATTERN.findall(str(header)):
            method = method.lower()
            result = result.lower()
            if result not in reported[method]:
                reported[method].append(result)
    return {method: tuple(results) for method, results in reported.items()}


def _parse_received_headers(message: Message) -> tuple[ReceivedHop, ...]:
    """Parse a capped set of Received lines without treating them as trusted."""
    raw_headers = message.get_all("Received", [])[:_MAX_RECEIVED_HEADERS]
    hops: list[ReceivedHop] = []
    for order, header in enumerate(raw_headers, start=1):
        raw = str(header)[:_MAX_RECEIVED_HEADER_CHARS]
        timestamp = None
        if ";" in raw:
            try:
                parsed = parsedate_to_datetime(raw.rsplit(";", 1)[-1].strip())
                if parsed.tzinfo is not None and parsed.utcoffset() is not None:
                    timestamp = parsed.isoformat()
            except (TypeError, ValueError, OverflowError):
                pass

        route_hosts: dict[str, str] = {}
        hostnames: list[str] = []
        for match in _RECEIVED_ROUTE_HOST.finditer(raw):
            field = match.group(1).casefold()
            host = (match.group(2) or match.group(3) or "").strip(".[]").lower()
            if not host:
                continue
            route_hosts.setdefault(field, host)
            try:
                ipaddress.ip_address(host)
            except ValueError:
                if "." in host and host not in hostnames:
                    hostnames.append(host)

        iocs = extract_iocs(raw)
        ip_addresses = tuple(dict.fromkeys(
            [item.value for item in iocs.ipv4_addresses]
            + [item.value for item in iocs.ipv6_addresses]
        ))
        hops.append(ReceivedHop(
            header_order=order,
            received_at=timestamp,
            from_host=route_hosts.get("from"),
            by_host=route_hosts.get("by"),
            hostnames=tuple(hostnames),
            ip_addresses=ip_addresses,
            raw_header=raw,
        ))
    return tuple(hops)


def _visible_destination(text: str) -> str | None:
    candidate = " ".join(text.split()).strip().strip("<>")
    if not candidate or not _URL_TEXT_PATTERN.fullmatch(candidate):
        return None
    return candidate if re.match(r"^https?://", candidate, re.I) else "https://" + candidate


def _body_parts(message: Message) -> tuple[str, str]:
    plain_parts: list[str] = []
    html_parts: list[str] = []
    if message.is_multipart():
        parts = message.walk()
    else:
        parts = (message,)

    for part in parts:
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        content_type = part.get_content_type().lower()
        if content_type not in {"text/plain", "text/html"}:
            continue
        try:
            payload = part.get_content()
        except (LookupError, UnicodeError, TypeError):
            raw_payload = part.get_payload(decode=True) or b""
            payload = raw_payload.decode("utf-8", errors="replace")
        if not isinstance(payload, str):
            continue
        if content_type == "text/html":
            html_parts.append(payload)
        else:
            plain_parts.append(payload)

    return "\n".join(plain_parts), "\n".join(html_parts)


def _strip_url_punctuation(url: str) -> str:
    return url.rstrip(_URL_TRAILING_PUNCTUATION)


def analyze_email(raw_email: str | bytes) -> EmailAnalysis:
    """Parse and inspect an RFC 5322 email string or byte sequence.

    Authentication outcomes are read only from the message's reported
    ``Authentication-Results`` headers. This function does not perform SPF,
    DKIM, or DMARC verification against DNS or cryptographic signatures.
    """
    raw_bytes = raw_email.encode("utf-8", errors="replace") if isinstance(raw_email, str) else raw_email
    findings: list[Finding] = []
    empty_auth = {"spf": tuple(), "dkim": tuple(), "dmarc": tuple()}

    if not isinstance(raw_bytes, bytes) or not raw_bytes:
        findings.append(_finding(
            "Email input is empty", "info", "No message content supplied",
            "There is no email data to parse.",
            "Provide a raw .eml message or pasted message headers and body.",
        ))
        return EmailAnalysis(False, None, None, (), None, (), None, None, None, 0, empty_auth,
                             "not independently verified", (), (), (), tuple(findings))

    if len(raw_bytes) > MAX_EMAIL_BYTES:
        findings.append(_finding(
            "Email exceeds analysis size limit", "info", f"{len(raw_bytes)} bytes; limit is {MAX_EMAIL_BYTES}",
            "The message was not parsed because the input exceeds the configured 2 MB safety limit.",
            "Analyze a bounded .eml copy or remove large unrelated content before analysis.",
        ))
        return EmailAnalysis(False, None, None, (), None, (), None, None, None, 0, empty_auth,
                             "not independently verified", (), (), (), tuple(findings))

    try:
        message = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    except (ValueError, TypeError, UnicodeError):
        findings.append(_finding(
            "Email could not be parsed", "info", "Malformed message structure",
            "The standard email parser could not interpret the supplied data.",
            "Check that the input is a raw .eml message or RFC-style headers followed by a blank line.",
        ))
        return EmailAnalysis(False, None, None, (), None, (), None, None, None, 0, empty_auth,
                             "not independently verified", (), (), (), tuple(findings))

    from_address = _single_address(str(message.get("From", "")))
    reply_to = _address_list([str(value) for value in message.get_all("Reply-To", [])])
    return_path = _single_address(str(message.get("Return-Path", "")))
    recipients = _address_list([str(value) for field in ("To", "Cc", "Bcc") for value in message.get_all(field, [])])
    sender_domain = _domain(from_address)
    reply_domains = {_domain(address) for address in reply_to} - {None}

    if not any(message.get_all(name) for name in ("From", "To", "Subject", "Date")):
        findings.append(_finding(
            "No recognizable email headers", "info", "From, To, Subject, and Date headers are absent",
            "The input may contain only message body text rather than raw email headers.",
            "For header checks, provide the full .eml source or paste the headers before the body.",
        ))

    if not from_address:
        findings.append(_finding(
            "Sender address unavailable", "info", "No parsable From address",
            "Without a parseable sender address, domain comparison is unavailable.",
            "Inspect the original raw From header and compare it with the claimed organization.",
        ))

    if sender_domain and reply_domains and any(domain != sender_domain for domain in reply_domains):
        findings.append(_finding(
            "Reply-To differs from sender domain", "medium",
            f"From domain: {sender_domain}; Reply-To domain(s): {', '.join(sorted(reply_domains))}",
            "A reply can be routed to a different domain than the visible sender. This can divert responses to an attacker-controlled mailbox, although mailing platforms may also use separate reply domains.",
            "Verify the reply destination with the purported sender using a contact method already known to be genuine.",
        ))

    return_domain = _domain(return_path)
    if sender_domain and return_domain and return_domain != sender_domain:
        findings.append(_finding(
            "Return-Path differs from sender domain", "low", f"From: {sender_domain}; Return-Path: {return_domain}",
            "The bounce address differs from the visible sender domain. Bulk email services often do this legitimately, so this is contextual evidence only.",
            "Check whether the sending service and domain are expected for this organization.",
        ))

    received_count = len(message.get_all("Received", []))
    if received_count:
        findings.append(_finding(
            "Received routing headers present", "info", f"{received_count} Received header(s)",
            "Received headers describe reported mail routing. Header lines can be forged before trusted mail infrastructure adds its own, so their presence does not prove a route is authentic.",
            "Identify the boundary-added headers from your trusted mail gateway and compare the chain with gateway logs.",
        ))

    authentication = _reported_authentication(message)
    auth_headers_present = bool(message.get_all("Authentication-Results", []))
    if not auth_headers_present:
        findings.append(_finding(
            "Authentication-Results header absent", "info", "No Authentication-Results header found",
            "The message provides no reported SPF, DKIM, or DMARC outcomes. Their absence here does not establish either pass or fail.",
            "Check the trusted receiving mail system's authentication logs; this analyzer does not independently verify these mechanisms.",
        ))
    else:
        for method, results in authentication.items():
            for result in results:
                if result in {"fail", "softfail", "permerror", "temperror"}:
                    severity: Severity = "high" if result in {"fail", "permerror"} else "medium"
                    findings.append(_finding(
                        f"Reported {method.upper()} result: {result}", severity, f"Authentication-Results reports {method}={result}",
                        f"A message header reports that {method.upper()} evaluation returned {result}. This value is reported metadata, not a result independently verified by PhishLens.",
                        "Validate the result in trusted receiving-gateway logs and review the sending domain's email authentication configuration.",
                    ))
                elif result in {"none", "neutral", "policy"}:
                    findings.append(_finding(
                        f"Reported {method.upper()} result: {result}", "low", f"Authentication-Results reports {method}={result}",
                        f"The header reports {method.upper()} as {result}, which provides limited or no positive authentication evidence. PhishLens does not independently validate the reported outcome.",
                        "Check trusted gateway logs and evaluate this alongside sender alignment and message context.",
                    ))
        if not any(authentication.values()):
            findings.append(_finding(
                "Authentication-Results contains no recognized outcomes", "info", "No SPF, DKIM, or DMARC result parsed",
                "An Authentication-Results header exists, but it did not contain a recognized result token for SPF, DKIM, or DMARC.",
                "Inspect the raw header and consult the trusted receiving mail system for authentication outcomes.",
            ))

    plain_body, html_body = _body_parts(message)
    if len(plain_body) + len(html_body) > MAX_BODY_CHARS:
        plain_body = plain_body[:MAX_BODY_CHARS]
        html_body = html_body[:max(0, MAX_BODY_CHARS - len(plain_body))]
        findings.append(_finding(
            "Email body truncated for analysis", "info", f"Body analysis limited to {MAX_BODY_CHARS} characters",
            "The body exceeded the analysis cap and was truncated in memory to bound processing. The original message is not modified.",
            "Review the omitted portion separately using an approved static-analysis workflow.",
        ))

    html_soup = BeautifulSoup(html_body, "html.parser") if html_body else BeautifulSoup("", "html.parser")
    html_visible_text = html_soup.get_text(" ", strip=True)
    searchable_body = f"{plain_body}\n{html_visible_text}"

    for title, severity, pattern, explanation, next_step in _CONTENT_RULES:
        match = pattern.search(searchable_body)
        if match:
            findings.append(_finding(title, severity, match.group(0), explanation, next_step))

    forms = html_soup.find_all("form")
    if forms:
        actions = [str(form.get("action", "(no action attribute)"))[:200] for form in forms[:5]]
        findings.append(_finding(
            "HTML form embedded in email", "high", "; ".join(actions),
            "An email contains an HTML form that could solicit data within the message or route responses to a remote endpoint. Some specialized internal messages may use forms legitimately.",
            "Do not submit the form. Review the raw markup and validate the action destination through trusted security tooling.",
        ))

    hidden_links = []
    for anchor in html_soup.find_all("a", href=True):
        style = str(anchor.get("style", "")).lower().replace(" ", "")
        if anchor.has_attr("hidden") or "display:none" in style or "visibility:hidden" in style or "opacity:0" in style or re.search(r"font-size:0(?:px|pt|em|rem)?(?:;|$)", style):
            hidden_links.append(str(anchor.get("href", ""))[:300])
    if hidden_links:
        findings.append(_finding(
            "Hidden hyperlink in HTML body", "medium", "; ".join(hidden_links[:5]),
            "One or more links are hidden by markup or inline CSS. Hidden destinations can be used to conceal behavior or manipulate rendering, though templates and tracking can also create hidden elements.",
            "Inspect the HTML source as text and compare it with the plain-text alternative; do not render it in an untrusted browser context.",
        ))

    link_records: list[tuple[str, str]] = []
    for anchor in html_soup.find_all("a", href=True):
        destination = str(anchor.get("href", "")).strip()
        if destination.lower().startswith(("http://", "https://")):
            link_records.append((anchor.get_text(" ", strip=True), destination))

    claimed_brands = [
        brand for brand in _COMMON_BRANDS
        if re.search(rf"(?<![a-z0-9]){re.escape(brand)}(?![a-z0-9])", str(message.get("Subject", "")), re.I)
    ]
    if claimed_brands:
        sender_matches_brand = any(brand in (sender_domain or "") for brand in claimed_brands)
        actual_urls = re.findall(_URL_PATTERN, plain_body) + [destination for _, destination in link_records]
        extracted_domains = [analyze_url(_strip_url_punctuation(url)).registrable_domain or "" for url in actual_urls]
        links_match_brand = any(brand in domain for brand in claimed_brands for domain in extracted_domains)
        if not sender_matches_brand and not links_match_brand:
            findings.append(_finding(
                "Possible brand impersonation", "medium",
                f"Subject names {', '.join(claimed_brands)}; sender domain is {sender_domain or 'unavailable'}",
                "A commonly impersonated brand is named in the subject, but the visible sender domain and actual hyperlink domains do not contain that brand name. Organizations may use third-party mailing platforms, so this is a lead for investigation rather than proof.",
                "Check the message against the brand's official communications and verify the sending service with a known-good contact or trusted mail-gateway logs.",
            ))

    url_candidates = list(_URL_PATTERN.findall(plain_body)) + list(_URL_PATTERN.findall(html_visible_text))
    url_candidates.extend(destination for _, destination in link_records)
    extracted_urls = tuple(dict.fromkeys(
        clean for candidate in url_candidates
        if (clean := _strip_url_punctuation(candidate))
    ))

    url_analyses = tuple(analyze_url(url) for url in extracted_urls)
    for visible_text, destination in link_records:
        displayed_url = _visible_destination(visible_text)
        if not displayed_url:
            continue
        displayed_analysis = analyze_url(displayed_url)
        destination_analysis = analyze_url(destination)
        displayed_domain = displayed_analysis.registrable_domain or displayed_analysis.hostname
        destination_domain = destination_analysis.registrable_domain or destination_analysis.hostname
        if displayed_domain and destination_domain and displayed_domain.lower() != destination_domain.lower():
            findings.append(_finding(
                "Displayed link destination does not match hyperlink", "high",
                f"Displayed: {visible_text[:200]}; actual href: {destination[:300]}",
                "The visible URL-like link text names a different registrable domain than the hyperlink target. This mismatch can make a deceptive destination appear trustworthy.",
                "Treat the actual href as the destination and verify it through a known-good channel; do not click the link.",
            ))

    extracted_emails = tuple(dict.fromkeys(_EMAIL_PATTERN.findall(searchable_body)))
    header_ioc_values = [
        str(value)
        for header_name in (
            "From", "Reply-To", "Return-Path", "To", "Cc", "Bcc", "Received",
            "Authentication-Results", "Message-ID", "Subject",
        )
        for value in message.get_all(header_name, [])
    ]
    ioc_source = "\n".join((searchable_body, html_body, *extracted_urls, *extracted_emails, *header_ioc_values))
    extracted_iocs = extract_iocs(ioc_source)
    return EmailAnalysis(
        valid=True,
        subject=str(message.get("Subject")) if message.get("Subject") is not None else None,
        from_address=from_address,
        reply_to=reply_to,
        return_path=return_path,
        recipients=recipients,
        sender_domain=sender_domain,
        date=str(message.get("Date")) if message.get("Date") is not None else None,
        message_id=str(message.get("Message-ID")) if message.get("Message-ID") is not None else None,
        received_header_count=received_count,
        authentication_results_reported=authentication,
        authentication_independent_verification="not independently verified",
        extracted_urls=extracted_urls,
        url_analyses=url_analyses,
        extracted_email_addresses=extracted_emails,
        findings=tuple(findings),
        extracted_iocs=extracted_iocs,
        received_headers=_parse_received_headers(message),
    )


def analyze_headers(raw_headers: str | bytes) -> EmailAnalysis:
    """Analyze pasted headers using the same parser; a blank body is assumed."""
    header_bytes = raw_headers.encode("utf-8", errors="replace") if isinstance(raw_headers, str) else raw_headers
    if b"\n\n" not in header_bytes and b"\r\n\r\n" not in header_bytes:
        header_bytes = header_bytes.rstrip(b"\r\n") + b"\r\n\r\n"
    return analyze_email(header_bytes)


def analyze_email_content(content: str) -> EmailAnalysis:
    """Analyze pasted body text or HTML without requiring header fields."""
    # Supply an explicit synthetic content header so body text containing a
    # colon (for example "URGENT: act now") cannot be parsed as email headers.
    content_type = "text/html" if re.search(r"<(?:html|body|a|form)\b", content, re.I) else "text/plain"
    message = (
        "MIME-Version: 1.0\r\n"
        f"Content-Type: {content_type}; charset=utf-8\r\n\r\n"
        + content
    )
    return analyze_email(message.encode("utf-8", errors="replace"))
