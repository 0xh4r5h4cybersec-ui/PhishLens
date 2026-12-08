from analyzers.url_analyzer import Finding
from intelligence.mitre_attack import map_attack_techniques


def test_suspicious_email_link_mapping_requires_matching_evidence():
    findings = [Finding("Displayed link destination does not match hyperlink", "high", "Displayed example.com; href example.invalid", "Mismatch", "Inspect")]
    mapped = map_attack_techniques(({
        "analysis_type": "email", "analysis_id": "mail-1", "findings": findings,
    },))
    assert [item.technique_id for item in mapped] == ["T1566.002"]
    result = mapped[0].to_dict()
    assert result["dataset_version"] == "20.1"
    assert result["confirmed_adversary_activity"] is False
    assert result["supporting_findings"][0]["title"] == findings[0].title


def test_web_portal_capture_requires_password_field_and_external_form():
    password = Finding("Password input in source", "high", "1 password input", "Collection capability", "Inspect")
    external = Finding("Form submits to a different registrable domain", "high", "https://collector.invalid", "Cross-domain form", "Do not submit")
    mapped = map_attack_techniques(({"analysis_type": "webpage", "findings": [password, external]},))
    assert [item.technique_id for item in mapped] == ["T1056.003"]
    assert len(mapped[0].supporting_findings) == 2
    assert not map_attack_techniques(({"analysis_type": "webpage", "findings": [password]},))


def test_attachment_delivery_mapping_requires_linked_email_context():
    email = Finding("Urgent language", "medium", "account action needed", "Urgency", "Verify")
    macro = Finding("Office VBA project present", "high", "vbaProject.bin", "Macro", "Inspect statically")
    attachment_record = {"analysis_type": "attachment", "analysis_id": "att-1", "findings": [macro]}
    email_record = {"analysis_type": "email", "analysis_id": "mail-1", "findings": [email]}
    assert not map_attack_techniques((attachment_record,))
    mapped = map_attack_techniques((email_record, attachment_record))
    assert [item.technique_id for item in mapped] == ["T1566.001"]
    assert mapped[0].confidence == "low"
    assert "analyst" in mapped[0].relationship_note


def test_safe_email_or_generic_attachment_does_not_map():
    clean = Finding("Authentication-Results header absent", "info", "none", "Not proof", "Check gateway")
    assert not map_attack_techniques(({"analysis_type": "email", "findings": [clean]},))
    assert not map_attack_techniques(({"analysis_type": "attachment", "findings": []},))
