"""Synthetic in-memory PDF/OOXML tests; content is never opened or executed."""

import io
import zipfile

from analyzers.attachment_analyzer import analyze_attachment
from analyzers.document_analyzer import analyze_document


def make_ooxml(*, rels=None, core=None, macro=False, embedded=False, extra=None):
    members = {
        "[Content_Types].xml": b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
        "word/document.xml": b'<document xmlns="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>',
    }
    if rels is not None:
        members["word/_rels/document.xml.rels"] = rels
    if core is not None:
        members["docProps/core.xml"] = core
    if macro:
        members["word/vbaProject.bin"] = b"synthetic non-executable VBA fixture bytes"
    if embedded:
        members["word/embeddings/oleObject1.bin"] = b"synthetic embedded object bytes"
    if extra:
        members.update(extra)
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return output.getvalue()


def find_titles(result):
    return {finding.title for finding in result.findings}


def test_docm_reports_macro_external_relationship_embedded_object_and_metadata_dates():
    data = make_ooxml(
        rels=(
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
            b'Target="https://example.invalid/resource" TargetMode="External"/></Relationships>'
        ),
        core=(
            b'<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            b'xmlns:dcterms="http://purl.org/dc/terms/">'
            b'<dcterms:created>2030-01-01T00:00:00Z</dcterms:created>'
            b'<dcterms:modified>2029-01-01T00:00:00Z</dcterms:modified>'
            b'<dc:title xmlns:dc="http://purl.org/dc/elements/1.1/">Synthetic report</dc:title>'
            b'</cp:coreProperties>'
        ),
        macro=True,
        embedded=True,
    )
    result = analyze_document("synthetic.docm", data)
    details = result.metadata["document_analysis"]

    assert result.valid
    assert result.hashes == analyze_attachment("synthetic.docm", data).hashes
    assert details["status"] == "parsed"
    assert details["metadata"]["title"] == "Synthetic report"
    assert details["vba_project_present"] is True
    assert details["urls"] == ["https://example.invalid/resource"]
    assert find_titles(result) >= {
        "Office VBA project present",
        "Office external relationships",
        "Office embedded-object indicators",
        "External URL references in document",
        "Document metadata dates are inconsistent",
    }
    assert b"synthetic non-executable VBA fixture bytes" not in str(result.to_dict()).encode()


def test_macro_enabled_extension_without_vba_is_not_claimed_to_contain_macros():
    result = analyze_document("synthetic.docm", make_ooxml())
    details = result.metadata["document_analysis"]

    assert result.valid
    assert details["macro_enabled_extension"] is True
    assert details["vba_project_present"] is False
    assert "Macro-enabled Office format" in find_titles(result)
    assert "Office VBA project present" not in find_titles(result)


def test_defusedxml_rejects_entity_markup_without_expansion():
    xml = (
        b'<!DOCTYPE x [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        b'<Relationship Id="r1" Target="&xxe;" TargetMode="External"/></Relationships>'
    )
    result = analyze_document("synthetic.docx", make_ooxml(rels=xml))
    details = result.metadata["document_analysis"]

    assert details["status"] == "partial"
    assert any("could not be parsed safely" in issue for issue in details["parse_issues"])
    assert "root:" not in str(result.to_dict())


def test_oversized_archive_member_is_reported_incomplete_without_extraction():
    data = make_ooxml(extra={"word/embeddings/oversized.bin": b"A" * (2 * 1024 * 1024 + 1)})
    result = analyze_document("synthetic.docx", data)
    details = result.metadata["document_analysis"]

    assert result.valid
    assert details["status"] == "partial"
    assert any("inspection was incomplete" in issue for issue in details["parse_issues"])
    assert "Document inspection incomplete" in find_titles(result)


def test_mismatched_office_container_and_legacy_doc_are_reported_honestly():
    mismatch = analyze_document("synthetic.pptx", make_ooxml())
    legacy = analyze_document("legacy.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1synthetic")

    assert "Office package structure not validated" in find_titles(mismatch)
    assert legacy.metadata["document_analysis"]["status"] == "unsupported_legacy_format"
    assert "Legacy OLE DOC/XLS content parsing is not implemented." in legacy.metadata["document_analysis"]["limitations"][0]


def test_pdf_static_parser_reports_javascript_and_metadata_without_viewing_file():
    from pypdf import PdfWriter

    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.add_metadata({
        "/Title": "Synthetic static PDF",
        "/Author": "Analyst",
        "/CreationDate": "D:20300101000000Z",
        "/ModDate": "D:20290101000000Z",
        "/Subject": "Reference https://example.invalid/report",
    })
    writer.add_annotation(0, {
        "/Type": "/Annot", "/Subtype": "/Link", "/Rect": [0, 0, 20, 20],
        "/A": {"/S": "/URI", "/URI": "https://example.invalid/report"},
    })
    writer.add_annotation(0, {
        "/Type": "/Annot", "/Subtype": "/Link", "/Rect": [20, 20, 40, 40],
        "/A": {"/S": "/JavaScript", "/JS": "console.log('synthetic fixture')"},
    })
    output = io.BytesIO()
    writer.write(output)
    data = output.getvalue()

    result = analyze_document("synthetic.pdf", data)
    details = result.metadata["document_analysis"]

    assert details["status"] == "parsed"
    assert details["page_count"] == 1
    assert details["metadata"]["title"] == "Synthetic static PDF"
    assert "PDF JavaScript indicators" in find_titles(result)
    assert "Document metadata dates are inconsistent" in find_titles(result)
    assert "External URL references in document" in find_titles(result)
