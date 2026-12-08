"""Synthetic, offline tests for static webpage-source analysis."""

import socket

import pytest

from analyzers.webpage_analyzer import MAX_WEBPAGE_SOURCE_BYTES, analyze_webpage_source


SUSPICIOUS_SOURCE = """<!doctype html>
<html><head>
  <title>PayPal secure account login</title>
  <meta http-equiv="refresh" content="0;url=https://redirect.example.invalid/continue">
  <script src="https://cdn.example.invalid/auth.js"></script>
  <script>eval(atob('synthetic')); document.write('x');</script>
</head><body>
  <form action="https://collect.example.invalid/submit" method="post">
    <input name="email"><input type="password" name="password">
  </form>
  <iframe src="https://frame.example.invalid/pixel" width="0" height="0"></iframe>
  <a href="https://hidden.example.invalid/offer" hidden>visible label</a>
  <img src="data:text/html;base64,PHNjcmlwdD5ub3QtZXhlY3V0ZWQ8L3NjcmlwdD4=" alt="synthetic">
  <img src="https://assets.example.invalid/logo.png" alt="synthetic">
  <p>Contact https://help.example.invalid/contact</p>
</body></html>"""


def titles(result):
    return {finding.title for finding in result.findings}


def test_static_source_detects_credentials_external_destinations_and_active_markers():
    result = analyze_webpage_source(SUSPICIOUS_SOURCE, page_url="https://brand.example.com/login")

    assert result.valid
    assert result.title == "PayPal secure account login"
    assert "Password input in source" in titles(result)
    assert "Form submits to a different registrable domain" in titles(result)
    assert "Hidden iframe in source" in titles(result)
    assert "External JavaScript reference" in titles(result)
    assert "Meta refresh redirect" in titles(result)
    assert "Hidden hyperlink in source" in titles(result)
    assert "Data URI embedded in source" in titles(result)
    assert "Obfuscation-capable JavaScript markers" in titles(result)
    assert "Brand name in title differs from supplied page domain" in titles(result)
    assert "https://redirect.example.invalid/continue" in result.extracted_urls
    assert "https://collect.example.invalid/submit" in result.extracted_urls
    assert "example.invalid" in result.extracted_domains
    assert result.url_analyses
    assert all(finding.explanation and finding.next_step for finding in result.findings)
    assert SUSPICIOUS_SOURCE not in str(result.to_dict())


def test_without_page_origin_reports_comparison_limits_and_absolute_form_action():
    result = analyze_webpage_source(
        '<form action="https://submit.example.invalid/collect"><input type="password"></form>'
        '<script src="https://cdn.example.invalid/lib.js"></script>'
    )

    assert "Form has an absolute submission destination" in titles(result)
    assert "Remote JavaScript references present" in titles(result)
    assert "different registrable domain" not in " ".join(titles(result))


def test_empty_oversized_and_non_text_sources_fail_safely():
    empty = analyze_webpage_source("")
    oversized = analyze_webpage_source(b"x" * (MAX_WEBPAGE_SOURCE_BYTES + 1))

    assert not empty.valid
    assert "HTML source is empty" in titles(empty)
    assert not oversized.valid
    assert "HTML source exceeds analysis size limit" in titles(oversized)
    with pytest.raises(TypeError, match="text or bytes"):
        analyze_webpage_source(None)  # type: ignore[arg-type]


def test_configured_source_limits_and_optional_page_url_validation():
    oversized = analyze_webpage_source("abcdef", max_bytes=4)
    invalid_page = analyze_webpage_source("<title>Example</title>", page_url="javascript:alert(1)")

    assert not oversized.valid
    assert "Supplied page URL could not be validated" in titles(invalid_page)
    with pytest.raises(ValueError, match="max_bytes"):
        analyze_webpage_source("<p>x</p>", max_bytes=MAX_WEBPAGE_SOURCE_BYTES + 1)


def test_unicode_source_and_protocol_relative_links_are_parsed_without_fetching():
    result = analyze_webpage_source(
        '<title>résumé</title><a href="//cdn.example.invalid/file">item</a>',
        page_url="https://www.example.invalid/",
    )

    assert result.title == "résumé"
    assert "https://cdn.example.invalid/file" in result.extracted_urls
    assert result.source_size_bytes > len("résumé")


def test_static_analysis_does_not_resolve_or_connect_to_extracted_hosts(monkeypatch):
    def no_network(*args, **kwargs):
        pytest.fail("static HTML analysis attempted network access")

    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    result = analyze_webpage_source(
        '<script>window.syntheticSideEffect = true;</script>'
        '<a href="https://example.invalid/login">login</a>'
    )

    assert result.valid
    assert "https://example.invalid/login" in result.extracted_urls
    assert "window.syntheticSideEffect" not in str(result.to_dict())
