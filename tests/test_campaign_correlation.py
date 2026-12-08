from intelligence.campaign_correlation import correlate_cases


def test_correlates_exact_recorded_indicator_with_per_case_provenance():
    results = correlate_cases((
        {"case_id": "CS-AAAAAAAAAAAA", "indicators": [{
            "indicator_type": "domain", "indicator_value": "login.example.invalid",
            "evidence": "URL host in synthetic email", "source_analysis_id": "PL-AAAAAAAAAAAA",
        }]},
        {"case_id": "CS-BBBBBBBBBBBB", "indicators": [{
            "indicator_type": "domain", "indicator_value": "LOGIN.EXAMPLE.INVALID.",
            "evidence": "Static HTML form destination", "source_analysis_id": None,
        }]},
    ))

    assert len(results) == 1
    assert results[0]["label"] == "Potentially related cases"
    assert results[0]["confidence"] == "low"
    shared = results[0]["shared_indicators"][0]
    assert shared["indicator_display"] == "login[.]example[.]invalid"
    assert shared["case_a_source_analysis_id"] == "PL-AAAAAAAAAAAA"
    assert "does not establish" in results[0]["explanation"]


def test_does_not_correlate_different_indicator_types_or_unrelated_values():
    results = correlate_cases((
        {"case_id": "CS-AAAAAAAAAAAA", "indicators": [{"indicator_type": "domain", "indicator_value": "example.invalid", "evidence": "source"}]},
        {"case_id": "CS-BBBBBBBBBBBB", "indicators": [{"indicator_type": "url", "indicator_value": "https://example.invalid/", "evidence": "other"}]},
        {"case_id": "CS-CCCCCCCCCCCC", "indicators": [{"indicator_type": "domain", "indicator_value": "unrelated.invalid", "evidence": "other"}]},
    ))
    assert results == ()


def test_same_case_never_self_correlates_and_unrecorded_overlap_is_ignored():
    assert correlate_cases((
        {"case_id": "CS-AAAAAAAAAAAA", "indicators": [{"indicator_type": "ipv4", "indicator_value": "203.0.113.8", "evidence": "test"}]},
    )) == ()
    assert correlate_cases((
        {"case_id": "CS-AAAAAAAAAAAA", "indicators": []},
        {"case_id": "CS-BBBBBBBBBBBB", "indicators": []},
    )) == ()
