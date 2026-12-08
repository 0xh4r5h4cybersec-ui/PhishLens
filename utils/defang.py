"""Safe display and conservative refanging helpers for indicators."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit


def _defang_hostname(hostname: str) -> str:
    return hostname.replace(".", "[.]")


def defang_indicator(value: str, indicator_type: str | None = None) -> str:
    """Return a safely displayable IOC without changing its stored value."""
    if not value:
        return value
    kind = (indicator_type or "").lower()

    if kind == "email" or (not kind and "@" in value and "://" not in value):
        if "@" in value:
            local, domain = value.rsplit("@", 1)
            return f"{local}[@]{_defang_hostname(domain)}"
    if kind in {"ipv4", "ipv6"}:
        return value.replace(".", "[.]").replace(":", "[:]")
    if kind == "domain" or (not kind and "." in value and "://" not in value):
        return _defang_hostname(value)

    try:
        parts = urlsplit(value)
        if parts.scheme.lower() in {"http", "https"} and parts.hostname:
            host = parts.hostname
            try:
                address = ipaddress.ip_address(host)
                safe_host = address.exploded.replace(".", "[.]").replace(":", "[:]")
                if address.version == 6:
                    safe_host = f"[{safe_host}]"
            except ValueError:
                safe_host = _defang_hostname(host)
            if parts.port is not None:
                safe_host += f"[:]{parts.port}"
            safe_netloc = safe_host
            if parts.username:
                safe_netloc = f"{parts.username}[@]{safe_netloc}"
            scheme = "hxxps" if parts.scheme.lower() == "https" else "hxxp"
            return urlunsplit((scheme, safe_netloc, parts.path, parts.query, parts.fragment))
    except ValueError:
        pass
    return value


def refang_indicator(value: str) -> str:
    """Conservatively restore common sharing defangs for local parsing only."""
    restored = re.sub(r"(?i)hxxps(?=://)", "https", value)
    restored = re.sub(r"(?i)hxxp(?=://)", "http", restored)
    restored = re.sub(r"\[\.\]|\(\.\)|\{\.\}", ".", restored)
    restored = re.sub(r"\[:\]|\(:\)|\{:\}", ":", restored)
    restored = re.sub(r"\[@\]|\(@\)|\{@\}", "@", restored)
    return restored
