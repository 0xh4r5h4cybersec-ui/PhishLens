"""Bounded static analysis for suspicious email attachments.

The analyzer inspects bytes in memory. It never executes a file, launches a
viewer, or extracts an archive. ZIP-family inspection reads central-directory
metadata only and enforces member-count and declared-size limits.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import shutil
import struct
import subprocess
import zipfile
from dataclasses import dataclass
from pathlib import PurePath, PureWindowsPath
from typing import Literal

import magic

from analyzers.url_analyzer import Finding

MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 2_000
MAX_ARCHIVE_DECLARED_BYTES = 250 * 1024 * 1024
MAX_METADATA_RATIO = 1_000
Severity = Literal["info", "low", "medium", "high", "critical"]

SUPPORTED_EXTENSIONS = {
    ".pdf", ".docx", ".docm", ".doc", ".xlsx", ".xlsm", ".xls", ".pptx", ".pptm",
    ".zip", ".exe", ".dll", ".txt", ".html", ".htm", ".js",
}
_EXTENSION_KIND = {
    ".pdf": "PDF document",
    ".docx": "Microsoft Word OOXML document",
    ".docm": "Microsoft Word OOXML document",
    ".doc": "Microsoft Word legacy document",
    ".xlsx": "Microsoft Excel OOXML workbook",
    ".xlsm": "Microsoft Excel OOXML workbook",
    ".xls": "Microsoft Excel legacy workbook",
    ".pptx": "Microsoft PowerPoint OOXML presentation",
    ".pptm": "Microsoft PowerPoint OOXML presentation",
    ".zip": "ZIP archive",
    ".exe": "Windows PE executable",
    ".dll": "Windows PE dynamic library",
    ".txt": "Plain text",
    ".html": "HTML document",
    ".htm": "HTML document",
    ".js": "JavaScript source",
}
_RISKY_EXTENSIONS = {".exe", ".dll", ".js", ".html", ".htm", ".doc", ".xls", ".docm", ".xlsm", ".pptm"}


@dataclass(frozen=True)
class ScanResult:
    """Optional local scanner status, kept separate from heuristic findings."""

    status: str
    source: str
    matches: tuple[str, ...] = ()
    detail: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {"status": self.status, "source": self.source, "matches": list(self.matches), "detail": self.detail}


@dataclass(frozen=True)
class AttachmentAnalysis:
    """A safe-to-serialize report; it contains no attachment bytes."""

    valid: bool
    original_filename: str
    basename: str
    extension: str
    size_bytes: int
    mime_type: str
    detected_type: str
    hashes: dict[str, str]
    metadata: dict[str, object]
    yara_scan: ScanResult
    clamav_scan: ScanResult
    findings: tuple[Finding, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "valid": self.valid,
            "original_filename": self.original_filename,
            "basename": self.basename,
            "extension": self.extension,
            "size_bytes": self.size_bytes,
            "mime_type": self.mime_type,
            "detected_type": self.detected_type,
            "hashes": dict(self.hashes),
            "metadata": dict(self.metadata),
            "yara_scan": self.yara_scan.to_dict(),
            "clamav_scan": self.clamav_scan.to_dict(),
            "findings": [
                {"title": item.title, "severity": item.severity, "evidence": item.evidence,
                 "explanation": item.explanation, "next_step": item.next_step}
                for item in self.findings
            ],
        }


def _finding(title: str, severity: Severity, evidence: str, explanation: str, next_step: str) -> Finding:
    return Finding(title, severity, evidence, explanation, next_step)


def _hashes(data: bytes) -> dict[str, str]:
    return {
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
        "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _safe_basename(filename: str) -> tuple[str, bool]:
    normalized = filename.replace("\\", "/")
    basename = PurePath(normalized).name
    had_path = basename != normalized or "/" in normalized
    if not basename:
        basename = "unnamed"
    return basename, had_path


def _is_mostly_text(data: bytes) -> bool:
    if not data:
        return False
    sample = data[:8192]
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError:
        return False
    printable = sum(byte in (9, 10, 13) or 32 <= byte <= 126 or byte >= 128 for byte in sample)
    return printable / max(1, len(sample)) > 0.90


def _pe_type(data: bytes) -> str | None:
    if not data.startswith(b"MZ") or len(data) < 64:
        return None
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset > len(data) - 24 or data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        return "DOS executable or incomplete PE file"
    characteristics = struct.unpack_from("<H", data, pe_offset + 22)[0]
    return "Windows PE dynamic library" if characteristics & 0x2000 else "Windows PE executable"


def _archive_metadata(data: bytes) -> tuple[str, dict[str, object], str | None]:
    metadata: dict[str, object] = {}
    # Validate the end-of-central-directory record and its advertised entry
    # count before asking zipfile to materialize member metadata in memory.
    eocd_offset = data.rfind(b"PK\x05\x06", max(0, len(data) - 65_557))
    if eocd_offset < 0 or eocd_offset + 22 > len(data):
        return "Malformed or unrecognized ZIP archive", metadata, "ZIP end-of-directory metadata is missing or truncated. No member was extracted."
    try:
        _, _, _, _, entry_count, central_size, central_offset, comment_size = struct.unpack_from("<4s4H2LH", data, eocd_offset)
    except struct.error:
        return "Malformed or unrecognized ZIP archive", metadata, "ZIP end-of-directory metadata is malformed. No member was extracted."
    if eocd_offset + 22 + comment_size != len(data):
        return "Malformed or unrecognized ZIP archive", metadata, "ZIP comment length does not match the end-of-directory record. No member was extracted."
    if entry_count == 0xFFFF:
        return "ZIP64 archive", metadata, "ZIP64 or excessive-entry metadata is not inspected in this phase. No member was extracted."
    if entry_count > MAX_ARCHIVE_ENTRIES:
        return "ZIP archive", {"archive_entry_count": entry_count}, f"Archive lists {entry_count} entries; metadata limit is {MAX_ARCHIVE_ENTRIES}."
    if central_size > len(data) or central_offset + central_size > eocd_offset:
        return "Malformed or unrecognized ZIP archive", metadata, "ZIP central-directory offsets exceed the input bounds. No member was extracted."

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            metadata["archive_entry_count"] = len(entries)
            metadata["archive_declared_uncompressed_bytes"] = sum(item.file_size for item in entries)
            unsafe_names = [item.filename for item in entries if _unsafe_archive_member(item.filename)]
            metadata["unsafe_archive_member_count"] = len(unsafe_names)
            names = {item.filename.lower() for item in entries}
            if "word/document.xml" in names and "[content_types].xml" in names:
                kind = "Microsoft Word OOXML document"
            elif "xl/workbook.xml" in names and "[content_types].xml" in names:
                kind = "Microsoft Excel OOXML workbook"
            elif "ppt/presentation.xml" in names and "[content_types].xml" in names:
                kind = "Microsoft PowerPoint OOXML presentation"
            else:
                kind = "ZIP archive"
            if len(entries) > MAX_ARCHIVE_ENTRIES:
                return kind, metadata, f"Archive lists {len(entries)} entries; metadata limit is {MAX_ARCHIVE_ENTRIES}."
            declared_size = int(metadata["archive_declared_uncompressed_bytes"])
            if declared_size > MAX_ARCHIVE_DECLARED_BYTES:
                return kind, metadata, f"Archive declares {declared_size} uncompressed bytes; limit is {MAX_ARCHIVE_DECLARED_BYTES}."
            if any(item.compress_size == 0 and item.file_size > 0 for item in entries):
                return kind, metadata, "Archive contains a member with zero compressed size and nonzero declared size."
            if any(item.compress_size and item.file_size / item.compress_size > MAX_METADATA_RATIO for item in entries):
                return kind, metadata, f"Archive contains a declared compression ratio above {MAX_METADATA_RATIO}:1."
            if unsafe_names:
                return kind, metadata, "Archive metadata contains an absolute or traversal-style member path. No member was extracted."
            return kind, metadata, None
    except (OSError, ValueError, zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError):
        return "Malformed or unrecognized ZIP archive", metadata, "Archive metadata could not be read safely. No member was extracted."


def _unsafe_archive_member(name: str) -> bool:
    windows_path = PureWindowsPath(name)
    posix_path = PurePath(name.replace("\\", "/"))
    return windows_path.is_absolute() or posix_path.is_absolute() or ".." in posix_path.parts or ".." in windows_path.parts


def _identify_type(data: bytes, extension: str) -> tuple[str, str, dict[str, object], str | None]:
    try:
        mime_type = magic.from_buffer(data[:8192], mime=True) or "application/octet-stream"
    except (magic.MagicException, OSError, TypeError):
        mime_type = "application/octet-stream"

    metadata: dict[str, object] = {}
    if data.startswith(b"%PDF-"):
        version = re.match(rb"%PDF-(\d\.\d)", data[:16])
        metadata["pdf_version"] = version.group(1).decode("ascii") if version else "unknown"
        metadata["pdf_eof_marker_present"] = b"%%EOF" in data[-2048:]
        metadata["pdf_page_marker_count"] = len(re.findall(rb"/Type\s*/Page\b", data[: min(len(data), 2_000_000)]))
        return "PDF document", mime_type, metadata, None

    pe_kind = _pe_type(data)
    if pe_kind:
        return pe_kind, mime_type, metadata, None

    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06") or data.startswith(b"PK\x07\x08"):
        kind, metadata, archive_issue = _archive_metadata(data)
        return kind, mime_type, metadata, archive_issue

    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        metadata["container_format"] = "OLE Compound File"
        metadata["legacy_office_type_note"] = "The signature identifies an OLE container but cannot distinguish DOC from XLS by itself."
        return "OLE Compound File (legacy Office or other OLE data)", mime_type, metadata, None

    if re.search(rb"<!doctype\s+html\b|<html\b|<head\b|<body\b", data[:8192], re.I):
        return "HTML document", mime_type, metadata, None

    if _is_mostly_text(data):
        if extension in {".html", ".htm"}:
            return "Text data (HTML extension; markup not confirmed)", "text/plain", metadata, None
        if extension == ".js":
            return "Text data (JavaScript extension; source not validated)", "text/plain", metadata, None
        return "Plain text", "text/plain", metadata, None

    return "Unrecognized binary data", mime_type, metadata, None


def _scan_yara(data: bytes, rules_path: str | None) -> ScanResult:
    if not rules_path:
        return ScanResult("not_requested", "YARA")
    if not os.path.isfile(rules_path):
        return ScanResult("unavailable", "YARA", detail="Configured rule file is missing.")
    try:
        import yara  # Optional dependency; import only when scanning is requested.
    except ImportError:
        return ScanResult("unavailable", "YARA", detail="Install yara-python in the project environment to enable this scan.")
    try:
        rules = yara.compile(filepath=rules_path)
        matches = rules.match(data=data, timeout=5)
    except Exception as exc:  # YARA raises its own exception types across versions.
        return ScanResult("error", "YARA", detail=f"YARA scan could not complete ({type(exc).__name__}).")
    names = tuple(sorted({str(match.rule) for match in matches}))
    return ScanResult("match" if names else "clean", "YARA", names)


def _scan_clamav(data: bytes, enabled: bool) -> ScanResult:
    if not enabled:
        return ScanResult("not_requested", "ClamAV")
    executable = shutil.which("clamscan")
    if not executable:
        return ScanResult("unavailable", "ClamAV", detail="clamscan is not installed or not on PATH.")
    try:
        result = subprocess.run(
            [executable, "--no-summary", "--stdout", "-"],
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=15,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return ScanResult("error", "ClamAV", detail="ClamAV scan exceeded the 15 second timeout.")
    except OSError:
        return ScanResult("unavailable", "ClamAV", detail="clamscan could not be started.")

    output = (result.stdout + result.stderr).decode("utf-8", errors="replace")[:4000]
    if result.returncode == 0:
        return ScanResult("clean", "ClamAV", detail="ClamAV reported no detection. This is not proof that the file is safe.")
    if result.returncode == 1:
        matches = tuple(
            line.split(":", 1)[1].split(" FOUND", 1)[0].strip()
            for line in output.splitlines()
            if " FOUND" in line and ":" in line
        )
        return ScanResult("match", "ClamAV", matches, "ClamAV reported a detection; validate the signature and definitions.")
    return ScanResult("error", "ClamAV", detail="ClamAV could not complete the scan; verify the local engine and signature database.")


def analyze_attachment(
    filename: str,
    data: bytes,
    *,
    yara_rules_path: str | None = None,
    run_clamav: bool = False,
) -> AttachmentAnalysis:
    """Analyze attachment bytes without writing, opening, or executing them."""
    original_filename = filename if isinstance(filename, str) else ""
    basename, had_path = _safe_basename(original_filename)
    extension = PurePath(basename).suffix.lower()
    size = len(data) if isinstance(data, bytes) else 0
    empty_scan_yara = ScanResult("not_requested", "YARA")
    empty_scan_clam = ScanResult("not_requested", "ClamAV")
    findings: list[Finding] = []

    def invalid(message: str) -> AttachmentAnalysis:
        findings.append(_finding(
            message, "info", f"filename={basename!r}; size={size} bytes",
            "The input did not meet the attachment analyzer's basic validation requirements, so file inspection was skipped.",
            "Provide non-empty bytes within the 25 MB limit and a filename string.",
        ))
        return AttachmentAnalysis(False, original_filename, basename, extension, size,
                                  "application/octet-stream", "Not analyzed", {}, {}, empty_scan_yara,
                                  empty_scan_clam, tuple(findings))

    if not isinstance(data, bytes):
        return invalid("Invalid attachment data")
    if not data:
        return invalid("Empty attachment")
    if size > MAX_ATTACHMENT_BYTES:
        return invalid("Attachment exceeds size limit")

    if had_path:
        findings.append(_finding(
            "Path components in supplied filename", "medium", original_filename[:300],
            "The upload name contains directory components. PhishLens uses only its basename and never uses the submitted name as a filesystem path.",
            "Treat the provided name as untrusted metadata and preserve it only as a quoted display value.",
        ))
    if any(ord(char) < 32 or ord(char) == 127 for char in basename):
        findings.append(_finding(
            "Control character in filename", "medium", repr(basename),
            "Control characters can make a filename appear differently in logs or analyst interfaces.",
            "Inspect a safely escaped filename representation and compare it with the original message attachment name.",
        ))

    mime_type = "application/octet-stream"
    detected_type = "Unrecognized binary data"
    metadata: dict[str, object] = {}
    archive_issue = None
    try:
        detected_type, mime_type, metadata, archive_issue = _identify_type(data, extension)
    except Exception as exc:  # Defensive boundary for malformed parser inputs.
        metadata = {"identification_error": type(exc).__name__}
        findings.append(_finding(
            "File identification encountered malformed data", "info", type(exc).__name__,
            "A local signature or metadata parser could not interpret this input. No content was executed or extracted.",
            "Use a separate isolated static-analysis tool to validate the file format.",
        ))

    hashes = _hashes(data)
    if extension not in SUPPORTED_EXTENSIONS:
        findings.append(_finding(
            "Unsupported filename extension", "low", extension or "(no extension)",
            "This analyzer is intended for PDF, Office, ZIP, PE, text, HTML, and JavaScript attachments. It still computed hashes and a best-effort signature type without opening the content.",
            "Treat the file as untrusted and use a format-specific static analyzer if its type is needed.",
        ))

    if extension in _RISKY_EXTENSIONS:
        findings.append(_finding(
            "Executable or active-content extension", "medium", extension,
            "Executable, script, HTML, and legacy Office attachments can contain or launch active content. This extension alone does not prove the file is malicious.",
            "Do not launch or render the attachment; verify whether this content type was expected from the sender.",
        ))

    pieces = [piece.lower() for piece in basename.split(".") if piece]
    if len(pieces) >= 3 and any(f".{piece}" in _EXTENSION_KIND for piece in pieces[:-1]):
        findings.append(_finding(
            "Multiple filename extensions", "medium", basename,
            "A name such as report.pdf.exe can make a final executable extension less visible when file extensions are hidden.",
            "Inspect the final extension in a file manager configured to show extensions and compare it with the sender's description.",
        ))

    if extension in _EXTENSION_KIND:
        expected = _EXTENSION_KIND[extension]
        compatible = (
            (extension in {".exe", ".dll"} and detected_type in {"Windows PE executable", "Windows PE dynamic library", "DOS executable or incomplete PE file"})
            or (extension in {".doc", ".xls"} and detected_type.startswith("OLE Compound File"))
            or detected_type == expected
            or (extension == ".zip" and detected_type == "ZIP archive")
        )
        if not compatible:
            findings.append(_finding(
                "Filename extension and detected type mismatch", "high", f"extension={extension or '(none)'}; detected={detected_type}; MIME={mime_type}",
                "The file's signature-derived type differs from the type suggested by its filename. Renaming a file can conceal executable or active content behind a familiar extension.",
                "Do not open the file. Compare the detected type with the original sender context and validate the file with a trusted source.",
            ))

    if archive_issue:
        findings.append(_finding(
            "Archive metadata safety concern", "high", archive_issue,
            "The archive metadata indicates an unsafe path or unusually large expansion profile. No files were extracted.",
            "Do not extract the archive. If inspection is necessary, use an isolated environment with strict resource limits.",
        ))

    yara_scan = _scan_yara(data, yara_rules_path)
    clamav_scan = _scan_clamav(data, run_clamav)
    for scan in (yara_scan, clamav_scan):
        if scan.status == "match":
            findings.append(_finding(
                f"{scan.source} signature match", "high", ", ".join(scan.matches) or "scanner reported a match",
                f"The optional local {scan.source} scanner reported a matching signature. A match requires analyst validation; signatures can produce false positives.",
                "Review the rule or detection name and validate it with current local definitions before escalating.",
            ))
        elif scan.status == "error":
            findings.append(_finding(
                f"{scan.source} scan incomplete", "info", scan.detail or "No scan result",
                "An incomplete scan is not a clean result and does not establish that the file is safe.",
                "Resolve the local scanner issue or consult another approved static-analysis source.",
            ))

    return AttachmentAnalysis(
        valid=True,
        original_filename=original_filename,
        basename=basename,
        extension=extension,
        size_bytes=size,
        mime_type=mime_type,
        detected_type=detected_type,
        hashes=hashes,
        metadata=metadata,
        yara_scan=yara_scan,
        clamav_scan=clamav_scan,
        findings=tuple(findings),
    )
