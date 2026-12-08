"""Synthetic offline tests for email parsing and phishing indicators."""

from analyzers.email_analyzer import analyze_email, analyze_email_content, analyze_headers


def finding_titles(result) -> set[str]:
    return {finding.title for finding in result.findings}


def test_legitimate_synthetic_email_parses_headers_and_authentication() -> None:
    raw = b"""From: Analyst <analyst@example.com>
To: User <user@example.com>
Subject: Weekly update
Date: Tue, 08 Dec 2026 10:00:00 +0000
Message-ID: <weekly-1@example.com>
Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com
Content-Type: text/plain; charset=utf-8

The weekly report is available at https://www.example.com/report.
"""
    result = analyze_email(raw)

    assert result.valid
    assert result.subject == "Weekly update"
    assert result.from_address == "analyst@example.com"
    assert result.recipients == ("user@example.com",)
    assert result.message_id == "<weekly-1@example.com>"
    assert result.authentication_results_reported == {
        "spf": ("pass",), "dkim": ("pass",), "dmarc": ("pass",)
    }
    assert result.authentication_independent_verification == "not independently verified"
    assert result.extracted_urls == ("https://www.example.com/report",)
    assert "Authentication-Results header absent" not in finding_titles(result)


def test_authentication_failures_are_explicitly_reported_not_verified() -> None:
    result = analyze_headers(
        "From: Notice <notice@example.invalid>\n"
        "Authentication-Results: mx.example.invalid; spf=fail; dkim=fail; dmarc=fail\n"
    )

    titles = finding_titles(result)
    assert "Reported SPF result: fail" in titles
    assert "Reported DKIM result: fail" in titles
    assert "Reported DMARC result: fail" in titles
    assert result.authentication_independent_verification == "not independently verified"


def test_reply_to_and_return_path_domain_mismatches_are_reported() -> None:
    result = analyze_headers(
        "From: Support <support@example.invalid>\n"
        "Reply-To: collect@other.invalid\n"
        "Return-Path: <bounce@other.invalid>\n"
    )

    titles = finding_titles(result)
    assert "Reply-To differs from sender domain" in titles
    assert "Return-Path differs from sender domain" in titles


def test_missing_authentication_results_are_unknown_not_a_failure() -> None:
    result = analyze_headers("From: User <user@example.com>\nSubject: Hello\n")

    assert "Authentication-Results header absent" in finding_titles(result)
    assert not any(title.startswith("Reported SPF result: fail") for title in finding_titles(result))
    assert result.authentication_results_reported == {"spf": (), "dkim": (), "dmarc": ()}


def test_suspicious_content_keywords_are_explained() -> None:
    result = analyze_email_content(
        "URGENT: Your account will be suspended. Reset your password immediately. "
        "Reply with your one-time code to avoid a payment failed notice."
    )

    titles = finding_titles(result)
    assert "Urgent language" in titles
    assert "Threatening or suspension language" in titles
    assert "Password reset request wording" in titles
    assert "Request for confidential information" in titles
    assert "Payment-themed wording" in titles
    assert all(finding.explanation and finding.next_step for finding in result.findings)


def test_possible_brand_impersonation_is_contextual() -> None:
    result = analyze_email(
        "From: Security <notice@paypa1.invalid>\n"
        "Subject: PayPal account notice\n\n"
        "Please verify your account at https://paypa1.invalid/verify"
    )

    finding = next(item for item in result.findings if item.title == "Possible brand impersonation")
    assert finding.severity == "medium"
    assert "paypal" in finding.evidence.lower()


def test_html_form_hidden_link_and_mismatched_displayed_url_are_reported() -> None:
    raw = """From: Updates <updates@example.invalid>
Content-Type: text/html; charset=utf-8

<html><body>
  <a href="https://paypa1.invalid/login">https://www.paypal.com/login</a>
  <a href="https://hidden.invalid/" style="display:none">hidden</a>
  <form action="https://collect.invalid/submit"><input name="password"></form>
</body></html>
"""
    result = analyze_email(raw)
    titles = finding_titles(result)

    assert "Displayed link destination does not match hyperlink" in titles
    assert "Hidden hyperlink in HTML body" in titles
    assert "HTML form embedded in email" in titles
    assert "https://paypa1.invalid/login" in result.extracted_urls
    assert "https://hidden.invalid/" in result.extracted_urls
    extracted_values = {item["value"] for item in result.to_dict()["extracted_iocs"]["urls"]}
    assert "https://collect.invalid/submit" in extracted_values


def test_plain_and_html_urls_are_deduplicated_and_analyzed_passively() -> None:
    result = analyze_email(
        "From: Person <person@example.com>\n"
        "Content-Type: text/html; charset=utf-8\n\n"
        "<p>See https://example.com/info</p><a href='https://example.com/info'>example</a>"
    )

    assert result.extracted_urls == ("https://example.com/info",)
    assert len(result.url_analyses) == 1
    assert result.url_analyses[0].valid


def test_received_headers_are_counted_and_described_as_unverified() -> None:
    result = analyze_headers(
        "From: Sender <sender@example.invalid>\n"
        "Received: from host1.example.invalid (host1.example.invalid [192.0.2.10]) by mx.example.invalid; Tue, 08 Dec 2026 10:00:00 +0000\n"
        "Received: from host2.example.invalid ([2001:db8::1]) by host1.example.invalid; Tue, 08 Dec 2026 09:59:00 +0000\n"
    )

    assert result.received_header_count == 2
    assert "Received routing headers present" in finding_titles(result)
    assert result.received_headers[0].from_host == "host1.example.invalid"
    assert result.received_headers[0].by_host == "mx.example.invalid"
    assert result.received_headers[0].received_at == "2026-12-08T10:00:00+00:00"
    assert "192.0.2.10" in result.received_headers[0].ip_addresses
    assert "2001:db8::1" in result.received_headers[1].ip_addresses
    assert result.to_dict()["received_headers"][0]["header_order"] == 1


def test_empty_and_over_limit_inputs_fail_without_exposing_body() -> None:
    assert not analyze_email(b"").valid
    large = analyze_email(b"A" * (2_000_001))
    assert not large.valid
    assert "Email exceeds analysis size limit" in finding_titles(large)
    assert not hasattr(large, "raw_body")


def test_bad_content_only_input_and_serialization_are_safe() -> None:
    private_body = (
        "Contact analyst@example.invalid or visit https://example.invalid/help "
        "from 192.0.2.33; reference " + ("c" * 64)
    )
    result = analyze_email_content(private_body)
    converted = result.to_dict()

    assert converted["valid"]
    assert converted["extracted_email_addresses"] == ["analyst@example.invalid"]
    assert converted["extracted_urls"] == ["https://example.invalid/help"]
    assert converted["extracted_iocs"]["ipv4_addresses"][0]["value"] == "192.0.2.33"
    assert converted["extracted_iocs"]["file_hashes"][0]["value"] == "c" * 64
    assert private_body not in str(converted)
    assert "raw_body" not in converted
