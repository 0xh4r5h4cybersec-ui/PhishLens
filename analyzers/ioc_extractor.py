"""Local IOC extraction from text and explicit file-byte inputs."""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import io
import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from utils.defang import defang_indicator, refang_indicator

MAX_INPUT_CHARS = 2_000_000
MAX_HASH_INPUT_BYTES = 25 * 1024 * 1024
_URL_RE = re.compile(r"(?i)\b(?:https?|hxxps?)://[^\s<>\"']+")
_EMAIL_RE = re.compile(r"(?i)(?<![a-z0-9.!#$%&'*+/=?^_`{|}~-])[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\.[a-z]{2,63}(?![a-z0-9-])")
_DOMAIN_LABEL = r"[a-z0-9\u0080-\uffff](?:[a-z0-9\u0080-\uffff-]{0,61}[a-z0-9\u0080-\uffff])?"
_DOMAIN_RE = re.compile(rf"(?i)(?<![a-z0-9_@.-])(?:{_DOMAIN_LABEL}\.)+(?:[a-z0-9\u0080-\uffff-]{{2,63}})(?![a-z0-9_-])")
_IPV4_CANDIDATE = re.compile(r"(?<![0-9.])(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}(?![0-9.])")
_IPV6_CANDIDATE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,}[0-9A-Fa-f:.]{0,39}(?![0-9A-Fa-f:])")
_HASH_RE = re.compile(r"(?i)(?<![a-f0-9])(?:[a-f0-9]{128}|[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})(?![a-f0-9])")
_URL_TRAILING = ".,;:!?)]}"
_SUSPICIOUS_LABELS = {"account", "auth", "billing", "confirm", "credential", "login", "password", "secure", "signin", "support", "update", "verify"}


@dataclass(frozen=True)
class Indicator:
    value: str
    defanged_value: str

    def to_dict(self) -> dict[str, str]:
        return {"value": self.value, "defanged_value": self.defanged_value}


@dataclass(frozen=True)
class FileHash:
    value: str
    algorithm: str
    defanged_value: str

    def to_dict(self) -> dict[str, str]:
        return {"value": self.value, "algorithm": self.algorithm, "defanged_value": self.defanged_value}


@dataclass(frozen=True)
class SuspiciousHostname:
    hostname: str
    defanged_hostname: str
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {"hostname": self.hostname, "defanged_hostname": self.defanged_hostname, "reasons": list(self.reasons)}


@dataclass(frozen=True)
class IOCReport:
    input_characters_analyzed: int
    input_truncated: bool
    urls: tuple[Indicator, ...]
    domains: tuple[Indicator, ...]
    ipv4_addresses: tuple[Indicator, ...]
    ipv6_addresses: tuple[Indicator, ...]
    email_addresses: tuple[Indicator, ...]
    file_hashes: tuple[FileHash, ...]
    suspicious_hostnames: tuple[SuspiciousHostname, ...]
    computed_file_hashes: tuple[FileHash, ...]
    limitations: tuple[str, ...]

    def to_dict(self, *, defang: bool = False) -> dict[str, object]:
        def indicator_dict(item: Indicator) -> dict[str, str]:
            return {"value": item.defanged_value if defang else item.value, "defanged_value": item.defanged_value}

        return {
            "input_characters_analyzed": self.input_characters_analyzed,
            "input_truncated": self.input_truncated,
            "urls": [indicator_dict(item) for item in self.urls],
            "domains": [indicator_dict(item) for item in self.domains],
            "ipv4_addresses": [indicator_dict(item) for item in self.ipv4_addresses],
            "ipv6_addresses": [indicator_dict(item) for item in self.ipv6_addresses],
            "email_addresses": [indicator_dict(item) for item in self.email_addresses],
            "file_hashes": [item.to_dict() for item in self.file_hashes],
            "suspicious_hostnames": [
                {"hostname": item.defanged_hostname if defang else item.hostname,
                 "defanged_hostname": item.defanged_hostname, "reasons": list(item.reasons)}
                for item in self.suspicious_hostnames
            ],
            "computed_file_hashes": [item.to_dict() for item in self.computed_file_hashes],
            "limitations": list(self.limitations),
        }

    def to_json(self, *, indent: int = 2, defang: bool = False) -> str:
        return json.dumps(self.to_dict(defang=defang), indent=indent, ensure_ascii=False)

    def to_csv(self, *, defang: bool = False) -> str:
        """Export rows as CSV; formula-like values are prefixed to prevent execution in spreadsheets."""
        output = io.StringIO(newline="")
        writer = csv.DictWriter(output, fieldnames=("type", "value", "defanged_value", "algorithm", "reasons"))
        writer.writeheader()

        def safe_cell(value: str) -> str:
            if value.startswith(("=", "+", "-", "@", "\t", "\r")):
                return "'" + value
            return value

        groups: tuple[tuple[str, tuple[Indicator, ...]], ...] = (
            ("url", self.urls), ("domain", self.domains), ("ipv4", self.ipv4_addresses),
            ("ipv6", self.ipv6_addresses), ("email", self.email_addresses),
        )
        for group, indicators in groups:
            for item in indicators:
                value = item.defanged_value if defang else item.value
                writer.writerow({"type": group, "value": safe_cell(value), "defanged_value": safe_cell(item.defanged_value), "algorithm": "", "reasons": ""})
        for item in self.file_hashes:
            writer.writerow({"type": "file_hash", "value": safe_cell(item.value), "defanged_value": safe_cell(item.defanged_value), "algorithm": safe_cell(item.algorithm), "reasons": ""})
        for item in self.computed_file_hashes:
            writer.writerow({"type": "computed_file_hash", "value": safe_cell(item.value), "defanged_value": safe_cell(item.defanged_value), "algorithm": safe_cell(item.algorithm), "reasons": ""})
        for item in self.suspicious_hostnames:
            writer.writerow({"type": "suspicious_hostname", "value": safe_cell(item.hostname), "defanged_value": safe_cell(item.defanged_hostname), "algorithm": "", "reasons": safe_cell("; ".join(item.reasons))})
        return output.getvalue()


def _indicator(value: str, kind: str) -> Indicator:
    return Indicator(value, defang_indicator(value, kind))


def _trim_url(value: str) -> str:
    return value.rstrip(_URL_TRAILING)


def _iter_html_text(text: str) -> tuple[str, list[str]]:
    if not re.search(r"<(?:html|body|a|area|iframe|form)\b", text, re.I):
        return text, []
    soup = BeautifulSoup(text, "html.parser")
    hrefs = [str(tag.get(attribute, "")) for tag in soup.find_all(["a", "area", "iframe", "form"]) for attribute in ("href", "src", "action") if tag.get(attribute)]
    return soup.get_text(" ", strip=True), hrefs


def _validate_domain(domain: str) -> str | None:
    candidate = domain.rstrip(".").lower()
    if len(candidate) > 253 or ".." in candidate:
        return None
    labels = candidate.split(".")
    if len(labels) < 2 or any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") for label in labels):
        return None
    try:
        candidate.encode("idna")
    except UnicodeError:
        return None
    return candidate


def _suspicion_reasons(hostname: str) -> tuple[str, ...]:
    labels = hostname.lower().split(".")
    reasons: list[str] = []
    if any(label.startswith("xn--") for label in labels):
        reasons.append("Punycode label may represent a visually confusable internationalized hostname.")
    if len(labels) >= 7:
        reasons.append(f"Hostname has {len(labels)} labels, which may bury the registrable domain in displayed text.")
    matched = sorted(set(labels[:-1]) & _SUSPICIOUS_LABELS)
    if matched:
        reasons.append(f"Hostname contains contextual lure wording: {', '.join(matched)}.")
    for label in labels[:-1]:
        digits = sum(char.isdigit() for char in label)
        if len(label) >= 6 and digits >= 4 and digits / len(label) >= 0.5:
            reasons.append(f"Hostname label {label!r} is unusually number-heavy.")
            break
    return tuple(reasons)


def _normalized_unique(values: list[str]) -> tuple[str, ...]:
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        key = value.lower()
        if key not in seen:
            seen.add(key)
            result.append(value)
    return tuple(result)


def extract_iocs(
    text: str | bytes,
    *,
    file_bytes: bytes | None = None,
) -> IOCReport:
    """Extract URL, domain, IP, email, and file-hash indicators locally.

    ``file_bytes`` is hashed as binary data and is never decoded or stored.
    Defanged indicators are refanged only in local memory for recognition; no
    network operation is performed.
    """
    if isinstance(text, bytes):
        raw_text = text.decode("utf-8", errors="replace")
    elif isinstance(text, str):
        raw_text = text
    else:
        raw_text = ""
    truncated = len(raw_text) > MAX_INPUT_CHARS
    analyzed = raw_text[:MAX_INPUT_CHARS]
    normalized = refang_indicator(analyzed)
    visible_text, html_urls = _iter_html_text(normalized)
    text_for_extract = f"{normalized}\n{visible_text}"

    raw_urls = list(_URL_RE.findall(text_for_extract)) + html_urls
    urls = _normalized_unique([_trim_url(refang_indicator(item)) for item in raw_urls if _trim_url(item)])
    domains: list[str] = []
    ips4: list[str] = []
    ips6: list[str] = []
    emails = _normalized_unique(_EMAIL_RE.findall(text_for_extract))

    for match in _IPV4_CANDIDATE.findall(text_for_extract):
        try:
            ips4.append(str(ipaddress.IPv4Address(match)))
        except ipaddress.AddressValueError:
            continue
    for match in _IPV6_CANDIDATE.findall(text_for_extract):
        candidate = match.rstrip(".,;!?)]}")
        try:
            address = ipaddress.IPv6Address(candidate)
            ips6.append(address.compressed)
        except ipaddress.AddressValueError:
            continue

    # Extract hostnames from URLs without resolving or contacting them.
    for url in urls:
        try:
            host = urlsplit(url).hostname
        except ValueError:
            host = None
        if not host:
            continue
        try:
            ipaddress.ip_address(host)
        except ValueError:
            validated = _validate_domain(host)
            if validated:
                domains.append(validated)

    # Bare domains and email domains are separate useful pivot indicators.
    for candidate in _DOMAIN_RE.findall(text_for_extract):
        validated = _validate_domain(candidate)
        if validated:
            try:
                ipaddress.ip_address(validated)
            except ValueError:
                domains.append(validated)
    for address in emails:
        validated = _validate_domain(address.rsplit("@", 1)[-1])
        if validated:
            domains.append(validated)
    domains_unique = _normalized_unique(domains)

    hash_matches = _normalized_unique(_HASH_RE.findall(text_for_extract))
    file_hashes: list[FileHash] = []
    for value in hash_matches:
        algorithm = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}[len(value)]
        file_hashes.append(FileHash(value.lower(), algorithm, value.lower()))

    suspicious_hostnames: list[SuspiciousHostname] = []
    for hostname in domains_unique:
        reasons = _suspicion_reasons(hostname)
        if reasons:
            suspicious_hostnames.append(SuspiciousHostname(hostname, defang_indicator(hostname, "domain"), reasons))

    computed_file_hashes: list[FileHash] = []
    limitations: list[str] = []
    if file_bytes is not None:
        if not isinstance(file_bytes, bytes):
            limitations.append("Binary hashing skipped: file_bytes must be a bytes value.")
        elif len(file_bytes) > MAX_HASH_INPUT_BYTES:
            limitations.append(f"Binary hashing skipped: input exceeds {MAX_HASH_INPUT_BYTES} bytes.")
        else:
            for algorithm, digest in (
                ("MD5", hashlib.md5(file_bytes, usedforsecurity=False).hexdigest()),
                ("SHA-1", hashlib.sha1(file_bytes, usedforsecurity=False).hexdigest()),
                ("SHA-256", hashlib.sha256(file_bytes).hexdigest()),
            ):
                computed_file_hashes.append(FileHash(digest, algorithm, digest))
    if truncated:
        limitations.append(f"Text input was truncated to the first {MAX_INPUT_CHARS} characters.")
    if not raw_text:
        limitations.append("No text was supplied; only optional file-byte hashes could be computed.")
    limitations.append("Indicator extraction is pattern-based and passive; it does not validate ownership, reputation, liveness, or maliciousness.")

    return IOCReport(
        input_characters_analyzed=len(analyzed),
        input_truncated=truncated,
        urls=tuple(_indicator(value, "url") for value in urls),
        domains=tuple(_indicator(value, "domain") for value in domains_unique),
        ipv4_addresses=tuple(_indicator(value, "ipv4") for value in _normalized_unique(ips4)),
        ipv6_addresses=tuple(_indicator(value, "ipv6") for value in _normalized_unique(ips6)),
        email_addresses=tuple(_indicator(value, "email") for value in emails),
        file_hashes=tuple(file_hashes),
        suspicious_hostnames=tuple(suspicious_hostnames),
        computed_file_hashes=tuple(computed_file_hashes),
        limitations=tuple(limitations),
    )
