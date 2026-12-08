"""Resource-bounded child-process parser for static PDF and OOXML metadata.

This module is invoked by ``document_analyzer`` with document bytes on stdin.
It never writes the input, follows URLs, executes document content, or extracts
archive members to the filesystem. Output is bounded JSON on stdout.
"""

from __future__ import annotations

import io
import itertools
import json
import os
import re
import struct
import sys
import zipfile
from pathlib import PurePath, PureWindowsPath
from typing import Any

MAX_INPUT_BYTES = 25 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 2_000
MAX_DECLARED_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_MEMBER_BYTES = 2 * 1024 * 1024
MAX_XML_BYTES = 1 * 1024 * 1024
MAX_TOTAL_XML_BYTES = 8 * 1024 * 1024
MAX_RELATIONSHIP_FILES = 100
MAX_EXTERNAL_TARGETS = 50
MAX_DOCUMENT_URLS = 50
MAX_METADATA_VALUE = 500
URL_BYTES_RE = re.compile(rb"(?i)https?://[^\s<>\[\]{}\"'\\]{1,2048}")
PDF_MARKERS = {
    "JavaScript": rb"/(?:JavaScript|JS)\b",
    "OpenAction": rb"/OpenAction\b",
    "AdditionalActions": rb"/AA\b",
    "LaunchAction": rb"/Launch\b",
    "EmbeddedFile": rb"/EmbeddedFiles?\b",
    "SubmitForm": rb"/SubmitForm\b",
    "ImportData": rb"/ImportData\b",
    "URIAnnotation": rb"/URI\b",
}
CORE_FIELDS = {
    "title", "subject", "creator", "description", "keywords", "lastModifiedBy",
    "revision", "created", "modified",
}


def _sandbox_limits() -> None:
    """Apply best-effort POSIX CPU, memory, and file-size limits."""
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (4, 4))
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    except (ImportError, OSError, ValueError):
        pass


def _text(value: Any) -> str:
    try:
        return str(value).replace("\x00", "")[:MAX_METADATA_VALUE]
    except Exception:
        return ""


def _unique(values: list[str], cap: int) -> list[str]:
    output: list[str] = []
    seen: set[str] = set()
    for item in values:
        value = item.strip()[:2048]
        if value and value.casefold() not in seen:
            seen.add(value.casefold())
            output.append(value)
            if len(output) >= cap:
                break
    return output


def _pdf_report(data: bytes) -> dict[str, Any]:
    report: dict[str, Any] = {
        "format": "pdf", "metadata": {}, "signals": {}, "urls": [],
        "page_count": None, "annotations_examined": 0, "encrypted": False,
        "parse_issues": [],
    }
    report["signals"] = {name: len(re.findall(pattern, data, re.I)) for name, pattern in PDF_MARKERS.items()}
    raw_urls = []
    for match in URL_BYTES_RE.finditer(data):
        raw_urls.append(match.group(0).decode("ascii", errors="replace").rstrip(".,;:!?)]}"))
        if len(raw_urls) >= MAX_DOCUMENT_URLS:
            break
    report["urls"] = _unique(raw_urls, MAX_DOCUMENT_URLS)
    try:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(data), strict=False)
        report["encrypted"] = bool(reader.is_encrypted)
        if reader.is_encrypted:
            report["parse_issues"].append("Encrypted PDF: metadata and page inspection may be incomplete; no password was requested or tried.")
        try:
            metadata = reader.metadata
            if metadata:
                for key in ("/Title", "/Subject", "/Author", "/Creator", "/Producer", "/CreationDate", "/ModDate", "/Keywords"):
                    value = metadata.get(key)
                    if value is not None and _text(value):
                        report["metadata"][key.lstrip("/").casefold()] = _text(value)
        except Exception as exc:
            report["parse_issues"].append(f"PDF metadata could not be read ({type(exc).__name__}).")

        try:
            pages = reader.pages
            page_count = len(pages)
            report["page_count"] = page_count
            urls = list(report["urls"])
            annotation_count = 0
            for page_index in range(min(page_count, 500)):
                try:
                    annotations = pages[page_index].get("/Annots", [])
                    for reference in itertools.islice(annotations, 200):
                        if annotation_count >= 2_000:
                            break
                        annotation_count += 1
                        annotation = reference.get_object() if hasattr(reference, "get_object") else reference
                        action = annotation.get("/A") if hasattr(annotation, "get") else None
                        action = action.get_object() if hasattr(action, "get_object") else action
                        if hasattr(action, "get"):
                            uri = action.get("/URI")
                            if uri:
                                urls.append(_text(uri))
                except Exception as exc:
                    report["parse_issues"].append(f"Page {page_index + 1} annotations were incomplete ({type(exc).__name__}).")
                    break
                if annotation_count >= 2_000:
                    break
            report["annotations_examined"] = annotation_count
            report["urls"] = _unique(urls, MAX_DOCUMENT_URLS)
            if page_count > 500:
                report["parse_issues"].append("Page annotation inspection was capped at 500 pages.")
        except Exception as exc:
            report["parse_issues"].append(f"PDF page tree could not be fully inspected ({type(exc).__name__}).")
    except ImportError:
        report["parse_issues"].append("The pypdf parser is unavailable; only bounded raw-byte indicators were checked.")
    except Exception as exc:
        report["parse_issues"].append(f"PDF parsing was incomplete ({type(exc).__name__}).")
    return report


def _safe_zip(data: bytes) -> zipfile.ZipFile:
    eocd = data.rfind(b"PK\x05\x06", max(0, len(data) - 65_557))
    if eocd < 0 or eocd + 22 > len(data):
        raise ValueError("ZIP central-directory end record is missing or truncated.")
    try:
        _, _, _, _, entries, central_size, central_offset, comment_size = struct.unpack_from("<4s4H2LH", data, eocd)
    except struct.error as exc:
        raise ValueError("ZIP end record is malformed.") from exc
    if eocd + 22 + comment_size != len(data):
        raise ValueError("ZIP comment length is inconsistent.")
    if entries == 0xFFFF or entries > MAX_ARCHIVE_ENTRIES:
        raise ValueError(f"ZIP entry count exceeds the {MAX_ARCHIVE_ENTRIES}-entry inspection limit.")
    if central_offset + central_size > eocd:
        raise ValueError("ZIP central-directory bounds are invalid.")
    archive = zipfile.ZipFile(io.BytesIO(data))
    if len(archive.infolist()) != entries:
        archive.close()
        raise ValueError("ZIP entry count did not match its directory metadata.")
    return archive


def _safe_member(archive: zipfile.ZipFile, name: str, max_bytes: int = MAX_XML_BYTES) -> bytes:
    info = archive.getinfo(name)
    if info.file_size > max_bytes:
        raise ValueError(f"ZIP member {name} exceeds the {max_bytes}-byte member limit.")
    content = bytearray()
    with archive.open(info, "r") as member:
        while len(content) <= max_bytes:
            block = member.read(min(64 * 1024, max_bytes + 1 - len(content)))
            if not block:
                break
            content.extend(block)
    if len(content) > max_bytes:
        raise ValueError(f"ZIP member {name} expanded beyond its inspection limit.")
    if len(content) != info.file_size:
        raise ValueError(f"ZIP member {name} length did not match its directory metadata.")
    return bytes(content)


def _xml_root(raw: bytes) -> Any:
    from defusedxml import ElementTree
    return ElementTree.fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)


def _ooxml_report(data: bytes, extension: str) -> dict[str, Any]:
    report: dict[str, Any] = {
        "format": "ooxml", "metadata": {}, "macro_enabled_extension": extension in {".docm", ".xlsm", ".pptm"},
        "vba_project_present": False, "external_relationships": [], "embedded_object_names": [],
        "relationship_count": 0, "parse_issues": [], "urls": [],
    }
    archive: zipfile.ZipFile | None = None
    try:
        archive = _safe_zip(data)
        infos = archive.infolist()
        if len(infos) > MAX_ARCHIVE_ENTRIES:
            raise ValueError("Archive entry count exceeds inspection limit.")
        declared_total = 0
        for info in infos:
            name = info.filename.replace("\\", "/")
            path = PurePath(name)
            win_path = PureWindowsPath(info.filename)
            if path.is_absolute() or win_path.is_absolute() or ".." in path.parts or ".." in win_path.parts:
                raise ValueError("Archive metadata contains an absolute or traversal-style member path.")
            declared_total += info.file_size
            if info.file_size > MAX_MEMBER_BYTES:
                raise ValueError("Archive contains a member above the 2 MiB member limit.")
            if info.compress_size == 0 and info.file_size > 0:
                raise ValueError("Archive contains a nonempty member with zero compressed size.")
            if info.compress_size and info.file_size / info.compress_size > 1_000:
                raise ValueError("Archive member declared compression ratio exceeds 1000:1.")
        if declared_total > MAX_DECLARED_UNCOMPRESSED_BYTES:
            raise ValueError("Archive declared uncompressed total exceeds 100 MiB.")

        names = [info.filename.replace("\\", "/") for info in infos]
        lowered = {name.casefold() for name in names}
        if "[content_types].xml" not in lowered:
            raise ValueError("OOXML content type manifest is missing.")
        if extension.startswith(".doc") and "word/document.xml" not in lowered:
            raise ValueError("Word document part is missing from this OOXML package.")
        if extension.startswith(".xls") and "xl/workbook.xml" not in lowered:
            raise ValueError("Excel workbook part is missing from this OOXML package.")
        if extension.startswith(".ppt") and "ppt/presentation.xml" not in lowered:
            raise ValueError("PowerPoint presentation part is missing from this OOXML package.")

        report["vba_project_present"] = any(name.casefold().endswith("/vbaproject.bin") for name in names)
        embedded = [name for name in names if "/embeddings/" in name.casefold() or "oleobject" in name.casefold()]
        report["embedded_object_names"] = embedded[:100]

        xml_names: list[str] = []
        core_name = next((name for name in names if name.casefold() == "docprops/core.xml"), None)
        if core_name:
            xml_names.append(core_name)
        relationship_names = [name for name in names if name.casefold().endswith(".rels")]
        if len(relationship_names) > MAX_RELATIONSHIP_FILES:
            report["parse_issues"].append(f"Relationship file count exceeds the {MAX_RELATIONSHIP_FILES}-file inspection limit.")
            relationship_names = relationship_names[:MAX_RELATIONSHIP_FILES]
        xml_names.extend(relationship_names)
        total_xml_bytes = 0
        external_targets: list[str] = []
        for member_name in xml_names:
            info = archive.getinfo(member_name)
            if info.file_size > MAX_XML_BYTES:
                report["parse_issues"].append("An XML member exceeds the 1 MiB parser limit.")
                continue
            total_xml_bytes += info.file_size
            if total_xml_bytes > MAX_TOTAL_XML_BYTES:
                report["parse_issues"].append("Aggregate XML parsing exceeded the 8 MiB inspection limit.")
                break
            try:
                root = _xml_root(_safe_member(archive, member_name, MAX_XML_BYTES))
                if core_name and member_name == core_name:
                    for element in root.iter():
                        local_name = element.tag.rsplit("}", 1)[-1]
                        if local_name in CORE_FIELDS and element.text:
                            report["metadata"][local_name] = _text(element.text)
                if member_name.casefold().endswith(".rels"):
                    for element in root.iter():
                        attrs = {key.rsplit("}", 1)[-1]: value for key, value in element.attrib.items()}
                        if attrs.get("TargetMode", "").casefold() == "external":
                            target = attrs.get("Target", "")[:2048]
                            if target and len(external_targets) < MAX_EXTERNAL_TARGETS:
                                external_targets.append(target)
                                report["relationship_count"] += 1
            except Exception as exc:
                report["parse_issues"].append(f"An XML member could not be parsed safely ({type(exc).__name__}).")
        report["external_relationships"] = _unique(external_targets, MAX_EXTERNAL_TARGETS)
        urls = [target for target in external_targets if target.casefold().startswith(("http://", "https://"))]
        report["urls"] = _unique(urls, MAX_DOCUMENT_URLS)
    except (OSError, ValueError, zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError) as exc:
        report["parse_issues"].append(f"OOXML package inspection was incomplete ({type(exc).__name__}).")
    finally:
        if archive is not None:
            archive.close()
    return report


def main() -> int:
    _sandbox_limits()
    data = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        result: dict[str, Any] = {"format": "unknown", "parse_issues": ["Input exceeds the parser size limit."]}
    elif data.startswith(b"%PDF-"):
        result = _pdf_report(data)
    else:
        extension = os.environ.get("PHISHLENS_DOCUMENT_EXTENSION", "").casefold()
        result = _ooxml_report(data, extension)
    encoded = json.dumps(result, ensure_ascii=True, separators=(",", ":"))
    if len(encoded) > 100_000:
        encoded = json.dumps({"format": result.get("format", "unknown"), "parse_issues": ["Parser output exceeded the response size cap."]})
    sys.stdout.write(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
