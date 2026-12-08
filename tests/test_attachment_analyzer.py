"""Offline synthetic tests for in-memory attachment inspection."""

import hashlib
import io
import subprocess
import sys
from types import ModuleType, SimpleNamespace
import zipfile

import analyzers.attachment_analyzer as attachment_analyzer
from analyzers.attachment_analyzer import analyze_attachment


def finding_titles(result) -> set[str]:
    return {finding.title for finding in result.findings}


def make_zip(entries: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return output.getvalue()


def make_pe(*, is_dll: bool = False) -> bytes:
    data = bytearray(256)
    data[:2] = b"MZ"
    data[0x3C:0x40] = (128).to_bytes(4, "little")
    data[128:132] = b"PE\x00\x00"
    characteristics = 0x2000 if is_dll else 0x0002
    data[150:152] = characteristics.to_bytes(2, "little")
    return bytes(data)


def test_plain_text_reports_type_and_compatibility_hashes() -> None:
    data = b"Synthetic benign text attachment.\n"
    result = analyze_attachment("notes.txt", data)

    assert result.valid
    assert result.detected_type == "Plain text"
    assert result.mime_type == "text/plain"
    assert result.hashes["md5"] == hashlib.md5(data, usedforsecurity=False).hexdigest()
    assert result.hashes["sha1"] == hashlib.sha1(data, usedforsecurity=False).hexdigest()
    assert result.hashes["sha256"] == hashlib.sha256(data).hexdigest()
    assert result.yara_scan.status == "not_requested"
    assert result.clamav_scan.status == "not_requested"


def test_pdf_signature_and_basic_metadata_are_read() -> None:
    result = analyze_attachment("brief.pdf", b"%PDF-1.7\n/Type /Page\n%%EOF\n")

    assert result.detected_type == "PDF document"
    assert result.metadata["pdf_version"] == "1.7"
    assert result.metadata["pdf_eof_marker_present"] is True
    assert result.metadata["pdf_page_marker_count"] == 1


def test_docx_and_xlsx_are_identified_from_archive_directory_metadata() -> None:
    docx = make_zip({"[Content_Types].xml": b"", "word/document.xml": b"synthetic"})
    xlsx = make_zip({"[Content_Types].xml": b"", "xl/workbook.xml": b"synthetic"})

    word_result = analyze_attachment("memo.docx", docx)
    sheet_result = analyze_attachment("totals.xlsx", xlsx)

    assert word_result.detected_type == "Microsoft Word OOXML document"
    assert sheet_result.detected_type == "Microsoft Excel OOXML workbook"
    assert word_result.metadata["archive_entry_count"] == 2
    assert "archive_entry_names" not in word_result.metadata


def test_zip_is_metadata_only_and_traversal_member_is_flagged_without_extraction() -> None:
    safe_zip = analyze_attachment("files.zip", make_zip({"folder/note.txt": b"sample"}))
    traversal = analyze_attachment("unsafe.zip", make_zip({"../../outside.txt": b"sample"}))

    assert safe_zip.detected_type == "ZIP archive"
    assert safe_zip.metadata["unsafe_archive_member_count"] == 0
    assert "Archive metadata safety concern" in finding_titles(traversal)
    assert traversal.metadata["unsafe_archive_member_count"] == 1
    malformed = analyze_attachment("broken.zip", b"PK\x03\x04truncated")
    assert "Archive metadata safety concern" in finding_titles(malformed)


def test_archive_entry_count_limit_is_checked_before_member_parsing() -> None:
    content = make_zip({f"f{index}.txt": b"x" for index in range(2_001)})
    result = analyze_attachment("many.zip", content)

    assert "Archive metadata safety concern" in finding_titles(result)
    assert "metadata limit" in next(f.evidence for f in result.findings if f.title == "Archive metadata safety concern")


def test_pe_executable_and_dll_signatures_are_identified() -> None:
    exe = analyze_attachment("program.exe", make_pe())
    dll = analyze_attachment("library.dll", make_pe(is_dll=True))

    assert exe.detected_type == "Windows PE executable"
    assert dll.detected_type == "Windows PE dynamic library"
    assert "Executable or active-content extension" in finding_titles(exe)
    assert "Executable or active-content extension" in finding_titles(dll)


def test_html_and_javascript_are_text_inspected_without_rendering() -> None:
    html = analyze_attachment("page.html", b"<!-- synthetic --><html><body>sample</body></html>")
    js = analyze_attachment("script.js", b"const message = 'synthetic';\n")

    assert html.detected_type == "HTML document"
    assert js.detected_type.startswith("Text data (JavaScript extension")
    assert "Executable or active-content extension" in finding_titles(html)
    assert "Executable or active-content extension" in finding_titles(js)
    legacy_doc = analyze_attachment("legacy.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1synthetic")
    assert "Executable or active-content extension" in finding_titles(legacy_doc)


def test_extension_mismatch_and_double_extension_are_explained() -> None:
    result = analyze_attachment("quarterly.pdf.exe", b"%PDF-1.4\n%%EOF")
    titles = finding_titles(result)

    assert "Filename extension and detected type mismatch" in titles
    assert "Multiple filename extensions" in titles


def test_unrecognized_extension_still_gets_hashes_and_signature_check() -> None:
    result = analyze_attachment("data.bin", b"ordinary synthetic text")

    assert result.valid
    assert result.hashes["sha256"]
    assert "Unsupported filename extension" in finding_titles(result)


def test_upload_validation_and_filename_path_handling() -> None:
    assert not analyze_attachment("empty.txt", b"").valid
    assert not analyze_attachment("large.txt", b"x" * (25 * 1024 * 1024 + 1)).valid
    assert not analyze_attachment("wrong-type.txt", "not bytes").valid

    path_name = analyze_attachment("../../invoice.txt", b"synthetic")
    assert path_name.basename == "invoice.txt"
    assert "Path components in supplied filename" in finding_titles(path_name)


def test_optional_scanner_unavailability_is_not_a_clean_result(tmp_path, monkeypatch) -> None:
    missing_rules = tmp_path / "missing.yar"
    monkeypatch.setattr(attachment_analyzer.shutil, "which", lambda _: None)
    result = analyze_attachment(
        "notes.txt", b"synthetic", yara_rules_path=str(missing_rules), run_clamav=True
    )

    assert result.yara_scan.status == "unavailable"
    assert result.clamav_scan.status == "unavailable"
    assert result.yara_scan.status != "clean"
    assert result.clamav_scan.status != "clean"


def test_yara_match_is_reported_from_mocked_local_scanner(tmp_path, monkeypatch) -> None:
    rules_path = tmp_path / "synthetic.yar"
    rules_path.write_text("rule SyntheticRule { condition: true }", encoding="utf-8")

    class FakeRules:
        def match(self, *, data: bytes, timeout: int):
            assert data == b"synthetic"
            assert timeout == 5
            return [SimpleNamespace(rule="SyntheticRule")]

    fake_yara = ModuleType("yara")
    fake_yara.compile = lambda *, filepath: FakeRules()
    monkeypatch.setitem(sys.modules, "yara", fake_yara)

    result = analyze_attachment("notes.txt", b"synthetic", yara_rules_path=str(rules_path))

    assert result.yara_scan.status == "match"
    assert result.yara_scan.matches == ("SyntheticRule",)
    assert "YARA signature match" in finding_titles(result)


def test_clamav_match_uses_stdin_and_strips_found_marker(monkeypatch) -> None:
    sample = b"synthetic attachment bytes"

    def fake_run(command, **kwargs):
        assert command == ["/usr/bin/clamscan", "--no-summary", "--stdout", "-"]
        assert kwargs["input"] == sample
        assert kwargs["timeout"] == 15
        return subprocess.CompletedProcess(
            command, 1, stdout=b"stdin: SyntheticThreat FOUND\n", stderr=b""
        )

    monkeypatch.setattr(attachment_analyzer.shutil, "which", lambda _: "/usr/bin/clamscan")
    monkeypatch.setattr(attachment_analyzer.subprocess, "run", fake_run)

    result = analyze_attachment("notes.txt", sample, run_clamav=True)

    assert result.clamav_scan.status == "match"
    assert result.clamav_scan.matches == ("SyntheticThreat",)
    assert "ClamAV signature match" in finding_titles(result)


def test_clamav_timeout_is_an_incomplete_scan(monkeypatch) -> None:
    def fake_run(command, **kwargs):
        raise subprocess.TimeoutExpired(command, timeout=15)

    monkeypatch.setattr(attachment_analyzer.shutil, "which", lambda _: "/usr/bin/clamscan")
    monkeypatch.setattr(attachment_analyzer.subprocess, "run", fake_run)

    result = analyze_attachment("notes.txt", b"synthetic", run_clamav=True)

    assert result.clamav_scan.status == "error"
    assert "ClamAV scan incomplete" in finding_titles(result)


def test_result_serializes_metadata_only_and_does_not_include_bytes() -> None:
    result = analyze_attachment("readme.txt", b"hello").to_dict()

    assert result["valid"]
    assert result["hashes"]["sha256"] == hashlib.sha256(b"hello").hexdigest()
    assert "data" not in result
    assert "raw_bytes" not in result
