"""Passive inspection of saved HTML source; no browser or script execution."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from bs4 import BeautifulSoup, Tag

from analyzers.ioc_extractor import extract_iocs
from analyzers.url_analyzer import Finding, URLAnalysis, analyze_url

MAX_WEBPAGE_SOURCE_BYTES = 2 * 1024 * 1024
MAX_EXTRACTED_URLS = 200
_URL_RE = re.compile(r"(?i)https?://[^\s<>\"']{1,4096}")
_REFRESH_URL_RE = re.compile(r"(?i)(?:^|;)\s*url\s*=\s*['\"]?([^'\"]+)")
_SCRIPT_MARKERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("eval", re.compile(r"\beval\s*\(", re.I)),
    ("atob", re.compile(r"\batob\s*\(", re.I)),
    ("document.write", re.compile(r"\bdocument\s*\.\s*write\s*\(", re.I)),
    ("String.fromCharCode", re.compile(r"\bString\s*\.\s*fromCharCode\s*\(", re.I)),
    ("Function constructor", re.compile(r"\bnew\s+Function\s*\(", re.I)),
)
_TITLE_LURE_RE = re.compile(r"\b(?:account|billing|login|log\s*in|password|payment|secure|sign\s*in|update|verify)\b", re.I)
_BRANDS = ("amazon", "apple", "facebook", "google", "microsoft", "netflix", "paypal", "venmo", "whatsapp")
_URL_ATTRIBUTES = ("href", "src", "action", "formaction", "poster", "data")


@dataclass(frozen=True)
class WebpageAnalysis:
    """Structured HTML-source findings without retaining the original source."""

    valid: bool
    source_size_bytes: int | None
    page_url: str | None
    title: str | None
    extracted_urls: tuple[str, ...]
    extracted_domains: tuple[str, ...]
    url_analyses: tuple[URLAnalysis, ...]
    findings: tuple[Finding, ...]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "source_size_bytes": self.source_size_bytes,
            "page_url": self.page_url,
            "title": self.title,
            "extracted_urls": list(self.extracted_urls),
            "extracted_domains": list(self.extracted_domains),
            "url_analyses": [item.to_dict() for item in self.url_analyses],
            "findings": [item.to_dict() for item in self.findings],
            "limitations": list(self.limitations),
        }


def _finding(title: str, severity: str, evidence: str, explanation: str, next_step: str) -> Finding:
    return Finding(title, severity, evidence[:1000], explanation, next_step)


def _domain_key(value: str | None) -> str | None:
    if not value:
        return None
    analysis = analyze_url(value if value.startswith(("http://", "https://")) else f"https://{value}/")
    return analysis.registrable_domain or analysis.hostname


def _absolute_http_url(value: str, scheme: str | None = None) -> str | None:
    candidate = html.unescape(value).strip()
    if candidate.startswith("//") and scheme:
        candidate = f"{scheme}:{candidate}"
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return None
    if parsed.scheme.lower() in {"http", "https"} and parsed.netloc and parsed.hostname:
        return candidate[:8192]
    return None


def _tag_is_hidden(tag: Tag) -> bool:
    if tag.has_attr("hidden") or str(tag.get("aria-hidden", "")).casefold() == "true":
        return True
    style = re.sub(r"\s+", "", str(tag.get("style", ""))).casefold()
    zero_dimension = any(
        str(tag.get(dimension, "")).strip().casefold() in {"0", "0px", "0pt", "0em", "0rem"}
        for dimension in ("width", "height")
    )
    return zero_dimension or bool(
        "display:none" in style
        or "visibility:hidden" in style
        or "opacity:0" in style
        or re.search(r"(?:width|height):0(?:px|pt|em|rem)?(?:;|$)", style)
        or re.search(r"(?:left|top):-\d{3,}(?:px|em|rem)", style)
    )


def _host_and_registrable(url: str) -> tuple[str | None, str | None]:
    analysis = analyze_url(url)
    return analysis.hostname, analysis.registrable_domain or analysis.hostname


def _bounded_utf8_size(value: str, max_bytes: int) -> int | None:
    """Measure UTF-8 size in chunks, stopping once the configured cap is crossed."""
    if len(value) > max_bytes:
        return None
    total = 0
    for offset in range(0, len(value), 4096):
        total += len(value[offset:offset + 4096].encode("utf-8", errors="replace"))
        if total > max_bytes:
            return None
    return total


def analyze_webpage_source(
    source: str | bytes,
    *,
    page_url: str | None = None,
    max_bytes: int = MAX_WEBPAGE_SOURCE_BYTES,
) -> WebpageAnalysis:
    """Inspect HTML as bounded text without rendering or executing it.

    ``page_url`` is optional analyst-supplied context used only for comparing
    domains. It is parsed as text and is never opened or resolved.
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1 <= max_bytes <= MAX_WEBPAGE_SOURCE_BYTES:
        raise ValueError(f"max_bytes must be between 1 and {MAX_WEBPAGE_SOURCE_BYTES}.")
    findings: list[Finding] = []
    limitations: list[str] = [
        "Static source inspection only: PhishLens did not render the page, execute JavaScript, open URLs, or follow redirects.",
        "Findings are indicators for review. A benign page can contain similar patterns, and source inspection cannot establish live behavior.",
    ]
    if isinstance(source, bytes):
        source_size: int | None = len(source)
        if source_size > max_bytes:
            findings.append(_finding(
                "HTML source exceeds analysis size limit", "info", f"{source_size} bytes; configured limit is {max_bytes}",
                "The source was rejected before parsing to limit resource use.",
                "Use a bounded copy of the source and retain large related assets separately.",
            ))
            return WebpageAnalysis(False, source_size, page_url, None, (), (), (), tuple(findings), tuple(limitations))
        text = source.decode("utf-8-sig", errors="replace")
    elif isinstance(source, str):
        source_size = _bounded_utf8_size(source, max_bytes)
        if source_size is None:
            findings.append(_finding(
                "HTML source exceeds analysis size limit", "info", f"Source is larger than the configured {max_bytes}-byte limit",
                "The source was rejected before parsing to limit resource use.",
                "Use a bounded copy of the source and retain large related assets separately.",
            ))
            return WebpageAnalysis(False, None, page_url, None, (), (), (), tuple(findings), tuple(limitations))
        text = source
    else:
        raise TypeError("HTML source must be text or bytes.")

    if not text.strip():
        findings.append(_finding(
            "HTML source is empty", "info", "No source content supplied",
            "There is no saved webpage source to inspect.",
            "Provide a saved HTML file or paste source text obtained through an approved process.",
        ))
        return WebpageAnalysis(False, source_size, page_url, None, (), (), (), tuple(findings), tuple(limitations))
    supplied_page = None
    page_registrable = None
    page_scheme = None
    if page_url:
        page_analysis = analyze_url(page_url)
        if page_analysis.valid:
            supplied_page = page_url[:8192]
            page_registrable = page_analysis.registrable_domain or page_analysis.hostname
            page_scheme = page_analysis.scheme
        else:
            findings.append(_finding(
                "Supplied page URL could not be validated", "info", "The optional comparison URL is malformed or incomplete",
                "The URL is context for source analysis only. Since it did not parse, PhishLens could not compare destination domains against the page origin.",
                "If known, provide the original page URL as text. PhishLens will not open it.",
            ))

    soup = BeautifulSoup(text, "html.parser")
    title_tag = soup.find("title")
    title = title_tag.get_text(" ", strip=True)[:300] if title_tag else None
    forms = soup.find_all("form")
    password_inputs = soup.find_all("input", attrs={"type": re.compile(r"^password$", re.I)})
    credential_forms: list[Tag] = []
    for form in forms:
        controls = form.find_all(["input", "textarea", "button"])
        if any(
            str(control.get("type", "")).casefold() == "password"
            or re.search(r"(?:user|email|login|pass|credential)", str(control.get("name", "") or control.get("id", "")), re.I)
            for control in controls
        ):
            credential_forms.append(form)
    if password_inputs:
        evidence = f"{len(password_inputs)} password input(s)" + (f" in {len(credential_forms)} credential-like form(s)" if credential_forms else "")
        findings.append(_finding(
            "Password input in source", "high", evidence,
            "A password field can collect credentials when the page is submitted. Legitimate login pages also use password fields, so this is evidence of collection capability rather than proof of phishing.",
            "Do not submit credentials. Compare the supplied page domain with the claimed organization and inspect where the form sends data.",
        ))
    elif credential_forms:
        findings.append(_finding(
            "Credential-like form in source", "medium", f"{len(credential_forms)} form(s) contain user, email, login, or credential fields",
            "Form field names suggest an identity or sign-in workflow, but no password input was identified.",
            "Check the form destination and verify that the page belongs to the expected service.",
        ))

    urls: list[str] = []
    url_seen: set[str] = set()

    def add_url(value: str, scheme: str | None = page_scheme) -> None:
        candidate = _absolute_http_url(value, scheme)
        if not candidate:
            return
        key = candidate.casefold()
        if key not in url_seen and len(urls) < MAX_EXTRACTED_URLS:
            url_seen.add(key)
            urls.append(candidate)

    form_actions: list[tuple[Tag, str]] = []
    external_scripts: list[str] = []
    hidden_iframes: list[str] = []
    iframe_sources: list[str] = []
    hidden_links: list[str] = []
    external_resources: list[str] = []
    data_uris: list[str] = []
    script_text: list[str] = []
    executable_links: list[str] = []

    for tag in soup.find_all(True):
        for attribute in _URL_ATTRIBUTES:
            raw_value = tag.get(attribute)
            if not isinstance(raw_value, str) or not raw_value.strip():
                continue
            normalized = html.unescape(raw_value.strip())
            lowered = normalized.casefold()
            if lowered.startswith("data:"):
                data_uris.append(f"{tag.name}[{attribute}] {normalized[:160]}")
                continue
            if lowered.startswith(("javascript:", "vbscript:")):
                if attribute in {"href", "action", "formaction"}:
                    executable_links.append(f"{tag.name}[{attribute}] {normalized[:160]}")
                continue
            add_url(normalized)
            if tag.name == "form" and attribute == "action":
                form_actions.append((tag, normalized))
            if tag.name == "iframe" and attribute == "src":
                iframe_sources.append(normalized)
                if _tag_is_hidden(tag):
                    hidden_iframes.append(normalized)
            if tag.name == "a" and attribute == "href" and _tag_is_hidden(tag):
                hidden_links.append(normalized)
            if tag.name == "script" and attribute == "src":
                external_scripts.append(normalized)
            if tag.name not in {"a", "area", "form", "iframe", "script"} and attribute in {"src", "poster", "data"}:
                external_resources.append(normalized)

        if tag.name == "script" and tag.string:
            script_text.append(str(tag.string)[:250_000])

    for meta in soup.find_all("meta"):
        if str(meta.get("http-equiv", "")).strip().casefold() == "refresh":
            content = str(meta.get("content", ""))[:1000]
            match = _REFRESH_URL_RE.search(content)
            destination = match.group(1).strip() if match else content
            add_url(destination)
            findings.append(_finding(
                "Meta refresh redirect", "medium", destination or "Refresh directive without a clear URL",
                "A meta refresh can redirect a browser after page load and may obscure the final destination. It can also be used for ordinary navigation.",
                "Inspect the destination as text and compare it with the page's expected domain; do not open it from this analyzer.",
            ))

    if form_actions:
        cross_domain_actions: list[str] = []
        absolute_actions: list[str] = []
        for _, action in form_actions:
            normalized = _absolute_http_url(action, page_scheme)
            if not normalized:
                continue
            absolute_actions.append(normalized)
            if page_registrable:
                _, action_registrable = _host_and_registrable(normalized)
                if action_registrable and action_registrable.casefold() != page_registrable.casefold():
                    cross_domain_actions.append(normalized)
        if cross_domain_actions:
            findings.append(_finding(
                "Form submits to a different registrable domain", "high", "; ".join(cross_domain_actions[:5]),
                "The form's absolute destination is outside the registrable domain of the analyst-supplied page URL. Credential forms that send data across domains deserve close review, though third-party identity providers can be legitimate.",
                "Verify the destination against the service's documented authentication flow and trusted security telemetry; do not submit the form.",
            ))
        elif absolute_actions and not page_registrable:
            findings.append(_finding(
                "Form has an absolute submission destination", "medium", "; ".join(absolute_actions[:5]),
                "The form submits to a fully qualified URL, but no valid page-origin URL was supplied for comparison. The destination may be expected or may route data elsewhere.",
                "Compare this destination with the page's known origin and the organization's documented form workflow.",
            ))

    if hidden_iframes:
        findings.append(_finding(
            "Hidden iframe in source", "high", "; ".join(hidden_iframes[:5]),
            "An iframe is hidden through markup or inline styling. Hidden frames can load content out of view, though analytics and accessibility patterns can also use hidden elements.",
            "Review the iframe source and its purpose using static tools; do not load the referenced URL.",
        ))

    if page_registrable:
        cross_domain_iframes = [
            src for src in iframe_sources
            if (domain := _domain_key(src)) and domain.casefold() != page_registrable.casefold()
        ]
        if cross_domain_iframes:
            findings.append(_finding(
                "Iframe loads a different registrable domain", "medium", "; ".join(cross_domain_iframes[:5]),
                "The iframe's destination differs from the supplied page domain. Embedded third-party services are common, so verify whether the destination is expected.",
                "Confirm the embedded service with the site owner and inspect the URL using approved passive tooling.",
            ))
        cross_domain_scripts = [
            src for src in external_scripts
            if (domain := _domain_key(src)) and domain.casefold() != page_registrable.casefold()
        ]
        if cross_domain_scripts:
            findings.append(_finding(
                "External JavaScript reference", "medium", "; ".join(cross_domain_scripts[:5]),
                "The page references JavaScript hosted outside the supplied page's registrable domain. Third-party libraries and CDNs are common, but an unexpected remote script can change page behavior.",
                "Verify the script provider and expected integration without executing or fetching the script from this analyzer.",
            ))
        cross_domain_resources = [
            src for src in external_resources
            if (domain := _domain_key(src)) and domain.casefold() != page_registrable.casefold()
        ]
        if cross_domain_resources:
            findings.append(_finding(
                "External resource references", "low", "; ".join(cross_domain_resources[:8]),
                "The source references images, objects, or other resources hosted on a different registrable domain. This is common in modern websites and is contextual evidence only.",
                "Check whether each resource host is an expected provider or content-delivery service.",
            ))
    elif external_scripts:
        findings.append(_finding(
            "Remote JavaScript references present", "info", "; ".join(external_scripts[:5]),
            "The source references remote scripts, but no page-origin URL was supplied to determine whether those hosts are external to the page.",
            "If known, provide the original page URL as text so script-host relationships can be compared without visiting it.",
        ))
    if not page_registrable and iframe_sources:
        findings.append(_finding(
            "Remote iframe references present", "info", "; ".join(iframe_sources[:5]),
            "The source includes absolute iframe URLs, but no page origin was supplied to determine whether those hosts are external to the page.",
            "If known, provide the original page URL as text and verify whether the embedded destinations are expected.",
        ))
    if not page_registrable and external_resources:
        findings.append(_finding(
            "Resource URLs need origin comparison", "info", "; ".join(external_resources[:8]),
            "The source includes absolute resource URLs, but no page origin was supplied to classify them as same-domain or cross-domain.",
            "Provide the original page URL as text if available, then verify resource hosts without fetching them.",
        ))

    if hidden_links:
        findings.append(_finding(
            "Hidden hyperlink in source", "medium", "; ".join(hidden_links[:5]),
            "One or more hyperlinks are hidden by markup, ARIA state, or inline styles and may be missed by a casual visual review.",
            "Compare hidden destinations with visible text and intended page behavior; do not click them.",
        ))

    if executable_links:
        findings.append(_finding(
            "Executable link scheme in source", "high", "; ".join(executable_links[:5]),
            "A link or form action uses a script-capable scheme instead of an ordinary web URL. PhishLens records the source only and does not execute it.",
            "Treat the markup as untrusted and review the surrounding source in a static text tool.",
        ))

    if data_uris:
        severity = "high" if any(re.search(r"\bdata:text/html|\bdata:application/(?:xhtml\+xml|javascript)", row, re.I) for row in data_uris) else "low"
        findings.append(_finding(
            "Data URI embedded in source", severity, "; ".join(data_uris[:5]),
            "A data URI embeds content directly in markup. This may be a small image, but HTML or script-capable data can conceal active content if another system renders it.",
            "Identify the media type and purpose from the source text. Never open or render the URI during triage.",
        ))

    all_script_text = "\n".join(script_text)
    matched_script_markers = [name for name, pattern in _SCRIPT_MARKERS if pattern.search(all_script_text)]
    if matched_script_markers:
        findings.append(_finding(
            "Obfuscation-capable JavaScript markers", "medium", ", ".join(matched_script_markers),
            "The source contains JavaScript constructs often used to decode or dynamically create code. These constructs also have legitimate uses; their presence alone does not establish malicious behavior.",
            "Review the relevant script as text and determine whether the code handles credentials, redirects, or unexpected data transfer. Do not execute it.",
        ))

    if title and _TITLE_LURE_RE.search(title):
        findings.append(_finding(
            "Account or verification wording in page title", "low", title,
            "The title uses account, login, payment, security, or verification language often seen on credential pages. Legitimate account pages use the same terms.",
            "Compare the title and requested action with the page's supplied domain and the message context.",
        ))
    if title and page_registrable:
        claimed_brands = [brand for brand in _BRANDS if re.search(rf"(?<![a-z0-9]){brand}(?![a-z0-9])", title, re.I)]
        if claimed_brands and not any(brand in page_registrable.casefold() for brand in claimed_brands):
            findings.append(_finding(
                "Brand name in title differs from supplied page domain", "medium", f"Title names {', '.join(claimed_brands)}; supplied page domain is {page_registrable}",
                "A familiar brand appears in the page title while the supplied page domain does not contain that brand. Legitimate third-party pages can reference brands, so verify the context.",
                "Verify the domain with the brand's known official site and assess whether the page is an authorized partner or sign-in flow.",
            ))

    for match in _URL_RE.findall(text):
        add_url(match.rstrip(".,;:!?)]}"))
    ioc_report = extract_iocs(text)
    for item in ioc_report.urls:
        add_url(item.value)
    url_analyses = tuple(analyze_url(value) for value in urls)

    domains: list[str] = []
    domain_seen: set[str] = set()
    for value in ioc_report.domains:
        if value.value.casefold() not in domain_seen:
            domain_seen.add(value.value.casefold())
            domains.append(value.value)
    for analysis in url_analyses:
        domain = analysis.registrable_domain or analysis.hostname
        if domain and domain.casefold() not in domain_seen:
            domain_seen.add(domain.casefold())
            domains.append(domain)

    if len(urls) >= MAX_EXTRACTED_URLS:
        limitations.append(f"URL output was capped at {MAX_EXTRACTED_URLS} indicators.")
    return WebpageAnalysis(
        valid=True,
        source_size_bytes=source_size,
        page_url=supplied_page,
        title=title,
        extracted_urls=tuple(urls),
        extracted_domains=tuple(domains),
        url_analyses=url_analyses,
        findings=tuple(findings),
        limitations=tuple(limitations),
    )
