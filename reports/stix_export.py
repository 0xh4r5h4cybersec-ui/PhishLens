"""Create privacy-conscious STIX 2.1 bundles from extracted IOC data.

The export records when PhishLens extracted indicators from analyst-supplied
material. It does not claim that an indicator was observed on the Internet or
that the indicator is malicious.
"""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit, urlunsplit
from typing import Any

import stix2
from stix2 import (
    Bundle,
    DomainName,
    EmailAddress,
    File,
    Identity,
    Indicator,
    IPv4Address,
    IPv6Address,
    ObservedData,
    Relationship,
    TLP_AMBER,
    TLP_GREEN,
    TLP_RED,
    TLP_WHITE,
    URL,
)

STIX_VERSION = "2.1"
STIX_SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
MAX_INDICATORS = 5_000
MAX_INDICATOR_LENGTH = 8_192

# STIX 2.1 calls the predefined public-sharing marking TLP:WHITE. The
# equivalent FIRST TLP 2.0 display label is TLP:CLEAR.
_TLP_MARKINGS = {
    "TLP:CLEAR": TLP_WHITE,
    "TLP:GREEN": TLP_GREEN,
    "TLP:AMBER": TLP_AMBER,
    "TLP:RED": TLP_RED,
}

_HASH_ALGORITHMS: dict[str, tuple[str, int]] = {
    "MD5": ("MD5", 32),
    "SHA1": ("SHA-1", 40),
    "SHA-1": ("SHA-1", 40),
    "SHA256": ("SHA-256", 64),
    "SHA-256": ("SHA-256", 64),
    "SHA512": ("SHA-512", 128),
    "SHA-512": ("SHA-512", 128),
}
_EMAIL_ADDRESS_RE = re.compile(r"[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+")
_HEX_RE = re.compile(r"[0-9a-f]+", re.IGNORECASE)


@dataclass(frozen=True)
class _IOC:
    stix_type: str
    value: str
    pattern: str
    sco_properties: dict[str, Any]


def _plain_ioc_mapping(iocs: Any) -> Mapping[str, Any]:
    if isinstance(iocs, Mapping):
        return iocs
    if hasattr(iocs, "to_dict"):
        try:
            converted = iocs.to_dict(defang=False)
        except TypeError:
            converted = iocs.to_dict()
        if isinstance(converted, Mapping):
            return converted
    raise ValueError("IOC data must be an IOC report or mapping.")


def _item_value(item: Any, key: str = "value") -> Any:
    if isinstance(item, Mapping):
        return item.get(key)
    return getattr(item, key, None)


def _pattern_string(value: str) -> str:
    """Escape a value as a STIX Pattern string constant."""
    if any(ord(char) < 0x20 for char in value):
        raise ValueError("IOC values containing control characters cannot be exported to STIX.")
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _normalized_timestamp(value: datetime | str | None) -> str:
    if value is None:
        stamp = datetime.now(timezone.utc)
    elif isinstance(value, datetime):
        stamp = value
    elif isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            stamp = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValueError("Observation time must be an ISO-8601 timestamp with a timezone.") from exc
    else:
        raise ValueError("Observation time must be a datetime or ISO-8601 string.")

    if stamp.tzinfo is None or stamp.utcoffset() is None:
        raise ValueError("Observation time must include a timezone.")
    return stamp.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _bounded_value(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("Each exported IOC must have a text value.")
    normalized = value.strip()
    if not normalized:
        raise ValueError("Empty IOC values cannot be exported to STIX.")
    if len(normalized) > MAX_INDICATOR_LENGTH:
        raise ValueError(f"IOC value exceeds the {MAX_INDICATOR_LENGTH}-character STIX export limit.")
    if any(ord(char) < 0x20 for char in normalized):
        raise ValueError("IOC values containing control characters cannot be exported to STIX.")
    return normalized


def _domain_value(value: Any) -> str:
    domain = _bounded_value(value).rstrip(".").lower()
    if len(domain) > 253 or "." not in domain:
        raise ValueError("A STIX domain-name IOC must be a valid fully qualified hostname.")
    try:
        ascii_domain = domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("The domain IOC is not a valid internationalized hostname.") from exc
    labels = ascii_domain.split(".")
    if any(
        not label
        or len(label) > 63
        or label.startswith("-")
        or label.endswith("-")
        or not re.fullmatch(r"[a-z0-9-]+", label)
        for label in labels
    ):
        raise ValueError("The domain IOC is not a valid fully qualified hostname.")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError("IP addresses must be exported as IPv4 or IPv6 indicators, not domain names.")
    return domain


def _url_value(value: Any) -> str:
    url = _bounded_value(value)
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("The URL IOC is malformed and cannot be exported to STIX.") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc or not hostname:
        raise ValueError("STIX URL indicators must be absolute HTTP or HTTPS URLs.")
    try:
        host_ip = ipaddress.ip_address(hostname)
    except ValueError:
        host = hostname.rstrip(".").encode("idna").decode("ascii").lower()
        labels = host.split(".")
        if any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not re.fullmatch(r"[a-z0-9-]+", label)
            for label in labels
        ):
            raise ValueError("The URL IOC contains an invalid hostname.")
    else:
        host = f"[{host_ip.compressed}]" if host_ip.version == 6 else host_ip.compressed

    # Preserve encoded user-info if present, but normalize the host and encode
    # non-ASCII path/query data so the resulting URL conforms to URI syntax.
    userinfo = parsed.netloc.rsplit("@", 1)[0] + "@" if "@" in parsed.netloc else ""
    netloc = f"{userinfo}{host}" + (f":{port}" if port is not None else "")
    path = re.sub(r"%(?![0-9a-fA-F]{2})", "%25", parsed.path)
    query = re.sub(r"%(?![0-9a-fA-F]{2})", "%25", parsed.query)
    fragment = re.sub(r"%(?![0-9a-fA-F]{2})", "%25", parsed.fragment)
    uri = urlunsplit((parsed.scheme.lower(), netloc, path, query, fragment))
    return quote(uri, safe=":/?#[]@!$&'()*+,;=%-._~")


def _hash_data(value: Any, algorithm: Any) -> tuple[str, str]:
    digest = _bounded_value(value).lower()
    if not isinstance(algorithm, str):
        raise ValueError("File hash indicators must specify a supported hash algorithm.")
    canonical, expected_length = _HASH_ALGORITHMS.get(algorithm.strip().upper(), ("", 0))
    if not canonical or len(digest) != expected_length or not _HEX_RE.fullmatch(digest):
        raise ValueError("File hash indicators must be valid MD5, SHA-1, SHA-256, or SHA-512 digests.")
    return canonical, digest


def _collect_iocs(iocs: Any) -> list[_IOC]:
    report = _plain_ioc_mapping(iocs)
    records: list[_IOC] = []
    seen: set[tuple[str, str]] = set()

    def add(stix_type: str, value: Any, property_name: str = "value") -> None:
        normalized = _bounded_value(value)
        key = (stix_type, normalized.casefold() if stix_type in {"domain-name", "email-addr"} else normalized)
        if key in seen:
            return
        seen.add(key)
        pattern = f"[{stix_type}:{property_name} = {_pattern_string(normalized)}]"
        records.append(_IOC(stix_type, normalized, pattern, {"value": normalized}))

    def add_hash(item: Any) -> None:
        value = _item_value(item)
        algorithm = _item_value(item, "algorithm")
        canonical, digest = _hash_data(value, algorithm)
        key = ("file", f"{canonical}:{digest}")
        if key in seen:
            return
        seen.add(key)
        path_key = canonical if canonical == "MD5" else _pattern_string(canonical)
        pattern = f"[file:hashes.{path_key} = {_pattern_string(digest)}]"
        hashes = {canonical: digest}
        records.append(_IOC("file", digest, pattern, {"hashes": hashes}))

    simple_groups = (
        ("urls", "url"),
        ("domains", "domain-name"),
        ("ipv4_addresses", "ipv4-addr"),
        ("ipv6_addresses", "ipv6-addr"),
        ("email_addresses", "email-addr"),
    )
    for group, stix_type in simple_groups:
        values = report.get(group, ())
        if not isinstance(values, Sequence) or isinstance(values, (str, bytes)):
            raise ValueError(f"IOC group {group!r} must be a list of indicators.")
        for item in values:
            raw_value = _item_value(item)
            if stix_type == "url":
                normalized = _url_value(raw_value)
            elif stix_type == "domain-name":
                normalized = _domain_value(raw_value)
            elif stix_type in {"ipv4-addr", "ipv6-addr"}:
                try:
                    parsed_ip = ipaddress.ip_address(_bounded_value(raw_value))
                except ValueError as exc:
                    raise ValueError(f"IOC in {group!r} is not a valid IP address.") from exc
                if stix_type == "ipv4-addr" and parsed_ip.version != 4:
                    raise ValueError("An IPv4 IOC group contains a non-IPv4 value.")
                if stix_type == "ipv6-addr" and parsed_ip.version != 6:
                    raise ValueError("An IPv6 IOC group contains a non-IPv6 value.")
                normalized = parsed_ip.compressed
            else:
                normalized = _bounded_value(raw_value)
                if not _EMAIL_ADDRESS_RE.fullmatch(normalized):
                    raise ValueError("An email-address IOC is malformed and cannot be exported to STIX.")
            add(stix_type, normalized)

    # Suspicious hostname candidates are domain observables too. They are
    # included once, without carrying heuristic reasons into the indicator.
    hostnames = report.get("suspicious_hostnames", ())
    if not isinstance(hostnames, Sequence) or isinstance(hostnames, (str, bytes)):
        raise ValueError("IOC group 'suspicious_hostnames' must be a list of indicators.")
    for item in hostnames:
        hostname = _item_value(item, "hostname")
        if hostname:
            add("domain-name", _domain_value(hostname))

    for group in ("file_hashes", "computed_file_hashes"):
        values = report.get(group, ())
        if not isinstance(values, Sequence) or isinstance(values, (str, bytes)):
            raise ValueError(f"IOC group {group!r} must be a list of indicators.")
        for item in values:
            add_hash(item)

    if not records:
        raise ValueError("No exportable IOC indicators were found.")
    if len(records) > MAX_INDICATORS:
        raise ValueError(f"STIX export is limited to {MAX_INDICATORS} unique indicators per bundle.")
    return records


def _sco_id(stix_type: str, contributing_properties: Mapping[str, Any]) -> str:
    canonical = json.dumps(contributing_properties, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"{stix_type}--{uuid.uuid5(STIX_SCO_NAMESPACE, canonical)}"


def _safe_case_id(case_id: str | None) -> str | None:
    if not isinstance(case_id, str):
        return None
    value = case_id.strip()
    if value and len(value) <= 64 and re.fullmatch(r"[A-Za-z0-9._-]+", value):
        return value
    return None


def case_iocs_for_stix(case_report: Mapping[str, Any]) -> dict[str, list[dict[str, str]]]:
    """Convert retained case indicators to the supported IOC report shape.

    Case recording time is not assumed to be the time an indicator was first
    observed. Callers should therefore omit ``observed_at`` for this data.
    """
    groups: dict[str, list[dict[str, str]]] = {
        "urls": [], "domains": [], "ipv4_addresses": [], "ipv6_addresses": [],
        "email_addresses": [], "file_hashes": [],
    }
    group_by_type = {
        "url": "urls", "domain": "domains", "sender_domain": "domains",
        "ipv4": "ipv4_addresses", "ipv6": "ipv6_addresses", "email": "email_addresses",
    }
    hash_algorithms = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512"}
    extracted = case_report.get("extracted_iocs", {})
    indicators = extracted.get("case_indicators", ()) if isinstance(extracted, Mapping) else ()
    if not isinstance(indicators, Sequence) or isinstance(indicators, (str, bytes)):
        raise ValueError("Case indicators must be a list of IOC records.")
    for item in indicators:
        if not isinstance(item, Mapping):
            raise ValueError("Each case indicator must be an IOC record.")
        kind = item.get("type")
        value = item.get("value")
        if kind in group_by_type:
            groups[group_by_type[kind]].append({"value": value})
        elif kind in hash_algorithms:
            groups["file_hashes"].append({"value": value, "algorithm": hash_algorithms[kind]})
        else:
            raise ValueError("The case contains an IOC type that STIX export does not support.")
    return groups


def build_stix_bundle(
    iocs: Any,
    *,
    case_id: str | None = None,
    observed_at: datetime | str | None = None,
    created_at: datetime | str | None = None,
    confidence: int | None = None,
    tlp: str = "TLP:AMBER",
) -> dict[str, Any]:
    """Build a STIX 2.1 bundle for extracted indicators.

    ``observed_at`` is the local analysis time when PhishLens extracted the
    values from submitted material. It is not a first-seen time for the
    Internet indicator. ``confidence`` is optional analyst confidence in the
    extracted data's correctness, never the risk score or a maliciousness
    verdict.
    """
    if confidence is not None and (isinstance(confidence, bool) or not isinstance(confidence, int) or not 0 <= confidence <= 100):
        raise ValueError("STIX confidence must be an integer from 0 to 100 or left unspecified.")
    if not isinstance(tlp, str) or tlp.strip().upper() not in _TLP_MARKINGS:
        raise ValueError("TLP must be one of TLP:CLEAR, TLP:GREEN, TLP:AMBER, or TLP:RED.")

    records = _collect_iocs(iocs)
    created_timestamp = _normalized_timestamp(created_at)
    observed_timestamp = _normalized_timestamp(observed_at) if observed_at is not None else None
    selected_tlp = tlp.strip().upper()
    marking = _TLP_MARKINGS[selected_tlp]
    marking_id = str(marking.id)
    case = _safe_case_id(case_id)
    identity = Identity(
        id=f"identity--{uuid.uuid4()}",
        created=created_timestamp,
        modified=created_timestamp,
        name="PhishLens",
        identity_class="organization",
        description=(
            "Local defensive phishing analysis workbench; IOCs represent "
            "extracted evidence, not confirmed malicious indicators."
        ),
    )
    source_id = identity.id
    marking_refs = [marking_id]
    sco_classes = {
        "url": URL,
        "domain-name": DomainName,
        "ipv4-addr": IPv4Address,
        "ipv6-addr": IPv6Address,
        "email-addr": EmailAddress,
        "file": File,
    }

    sco_objects: list[Any] = []
    indicator_specs: list[tuple[_IOC, str]] = []
    for record in records:
        sco_identifier = _sco_id(record.stix_type, record.sco_properties)
        try:
            sco = sco_classes[record.stix_type](
                id=sco_identifier,
                object_marking_refs=marking_refs,
                **record.sco_properties,
            )
        except Exception as exc:
            raise ValueError("An IOC could not be represented as a valid STIX observable.") from exc
        sco_objects.append(sco)
        indicator_specs.append((record, sco_identifier))

    objects: list[Any] = [identity, marking, *sco_objects]
    observed_data_id: str | None = None
    if observed_timestamp is not None:
        observed_data = ObservedData(
            id=f"observed-data--{uuid.uuid4()}",
            created_by_ref=source_id,
            created=created_timestamp,
            modified=created_timestamp,
            first_observed=observed_timestamp,
            last_observed=observed_timestamp,
            number_observed=1,
            object_refs=[identifier for _, identifier in indicator_specs],
            object_marking_refs=marking_refs,
            confidence=confidence,
        )
        observed_data_id = observed_data.id
        objects.append(observed_data)

    for record, _ in indicator_specs:
        indicator_id = f"indicator--{uuid.uuid4()}"
        description = (
            "Extracted from analyst-provided material by PhishLens. This is an IOC candidate; "
            "extraction does not establish maliciousness or current liveness."
        )
        if case:
            description += f" Source case: {case}."
        indicator = Indicator(
            id=indicator_id,
            created_by_ref=source_id,
            created=created_timestamp,
            modified=created_timestamp,
            name=f"PhishLens extracted {record.stix_type} indicator",
            description=description,
            pattern=record.pattern,
            pattern_type="stix",
            pattern_version=STIX_VERSION,
            valid_from=created_timestamp,
            labels=["phishlens-extracted"],
            object_marking_refs=marking_refs,
            confidence=confidence,
        )
        objects.append(indicator)
        if observed_data_id is not None:
            objects.append(Relationship(
                id=f"relationship--{uuid.uuid4()}",
                created_by_ref=source_id,
                created=created_timestamp,
                modified=created_timestamp,
                relationship_type="based-on",
                source_ref=indicator.id,
                target_ref=observed_data_id,
                object_marking_refs=marking_refs,
            ))

    bundle = Bundle(id=f"bundle--{uuid.uuid4()}", objects=objects)
    try:
        validated = stix2.parse(bundle.serialize(), allow_custom=False, version=STIX_VERSION)
    except Exception as exc:
        raise ValueError("The STIX library rejected the generated bundle during validation.") from exc
    return json.loads(validated.serialize())


def generate_stix_json(
    iocs: Any,
    *,
    case_id: str | None = None,
    observed_at: datetime | str | None = None,
    created_at: datetime | str | None = None,
    confidence: int | None = None,
    tlp: str = "TLP:AMBER",
) -> str:
    """Build a STIX bundle and serialize it as readable JSON."""
    return json.dumps(
        build_stix_bundle(
            iocs,
            case_id=case_id,
            observed_at=observed_at,
            created_at=created_at,
            confidence=confidence,
            tlp=tlp,
        ),
        ensure_ascii=False,
        indent=2,
    )
