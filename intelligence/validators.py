"""Validation for indicators sent to fixed threat-intelligence endpoints."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit


def validate_url_indicator(value: str) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 8192:
        return "URL must be a non-empty string no longer than 8192 characters."
    if value != value.strip() or any(ord(char) < 32 or ord(char) == 127 for char in value):
        return "URL contains leading/trailing whitespace or control characters."
    try:
        parts = urlsplit(value)
        if parts.scheme.lower() not in {"http", "https"} or not parts.netloc or not parts.hostname:
            return "Only absolute HTTP or HTTPS URLs with a hostname can be queried."
        _ = parts.port
    except ValueError:
        return "URL authority or port is malformed."
    hostname = parts.hostname
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        try:
            ascii_host = hostname.encode("idna").decode("ascii")
        except UnicodeError:
            return "URL hostname is malformed."
        if len(ascii_host) > 253 or "." not in ascii_host or any(
            not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label, re.I)
            for label in ascii_host.rstrip(".").split(".")
        ):
            return "URL hostname is malformed."
    return None


def validate_file_hash(value: str) -> str | None:
    if not isinstance(value, str) or not re.fullmatch(r"(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})", value):
        return "File hash must be a 32-character MD5, 40-character SHA-1, or 64-character SHA-256 hex string."
    return None


def validate_urlhaus_url(value: str) -> str | None:
    error = validate_url_indicator(value)
    if error:
        return error
    parts = urlsplit(value)
    host = parts.hostname or ""
    try:
        address = ipaddress.ip_address(host)
        if not address.is_global:
            return "URLhaus lookups are limited to globally scoped IPs or domain hostnames."
    except ValueError:
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return "URL hostname is malformed."
        if len(ascii_host) > 253 or "." not in ascii_host or any(
            not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label, re.I)
            for label in ascii_host.rstrip(".").split(".")
        ):
            return "URL hostname is malformed."
    return None
