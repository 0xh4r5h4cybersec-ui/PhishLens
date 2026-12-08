"""Offline tests for passive URL analysis using reserved example domains."""

from analyzers.url_analyzer import analyze_url


def titles(url: str) -> set[str]:
    return {finding.title for finding in analyze_url(url).findings}


def test_normal_https_url_parses_without_suspicious_flags() -> None:
    result = analyze_url("https://www.example.com/docs/start")

    assert result.valid is True
    assert result.hostname == "www.example.com"
    assert result.registrable_domain == "example.com"
    assert "Unencrypted HTTP scheme" not in titles(result.submitted_url)
    assert "Domain registration age not checked" in titles(result.submitted_url)


def test_http_scheme_is_only_a_low_severity_transport_finding() -> None:
    result = analyze_url("http://example.com/")
    finding = next(item for item in result.findings if item.title == "Unencrypted HTTP scheme")

    assert finding.severity == "low"
    assert result.valid


def test_ip_address_shortener_and_nonstandard_port_are_reported() -> None:
    result = analyze_url("http://192.0.2.10:8080/account")
    found = {item.title for item in result.findings}

    assert "IP address used as destination" in found
    assert "Non-standard destination port" in found
    assert "Credential, verification, or payment wording" in found

    shortener_result = analyze_url("https://bit.ly/example")
    assert "Known URL shortener" in {item.title for item in shortener_result.findings}


def test_at_sign_and_typo_like_brand_domain_are_reported() -> None:
    result = analyze_url("https://paypal.example@paypa1.invalid/verify")
    found = {item.title for item in result.findings}

    assert "User-info marker in URL authority" in found
    assert "Possible brand typosquatting" in found


def test_digit_homoglyph_brand_domain_is_reported() -> None:
    result = analyze_url("http://p4ypa1.invalid/login/verify")

    finding = next(item for item in result.findings if item.title == "Possible brand typosquatting")
    assert "paypal" in finding.evidence


def test_subdomain_depth_and_long_url_are_reported() -> None:
    url = "https://a.b.c.d.e.example.com/" + ("x" * 2050)
    found = titles(url)

    assert "Excessive subdomain depth" in found
    assert "Unusually long URL" in found


def test_unicode_and_punycode_hostnames_are_reported() -> None:
    unicode_result = analyze_url("https://bücher.invalid/")
    punycode_result = analyze_url("https://xn--bcher-kva.invalid/")

    assert "Internationalized or Punycode hostname" in {f.title for f in unicode_result.findings}
    assert "Internationalized or Punycode hostname" in {f.title for f in punycode_result.findings}


def test_encoding_and_unusual_characters_are_reported() -> None:
    result = analyze_url("https://example.com/a%252fpath?x=%0a&v=<test>")
    found = {item.title for item in result.findings}

    assert "Suspicious URL encoding" in found
    assert "Unusual special characters" in found


def test_malformed_empty_and_oversized_inputs_fail_safely() -> None:
    for value in ("", "example.com", "https:///missing-host", "https://example.com:bad/", "x" * 8193):
        result = analyze_url(value)
        assert not result.valid
        assert result.hostname is None
        assert result.findings[0].title == "URL syntax could not be validated"


def test_result_is_json_friendly() -> None:
    result = analyze_url("https://example.com/").to_dict()

    assert result["valid"] is True
    assert isinstance(result["findings"], list)
    assert result["findings"][0]["next_step"]
