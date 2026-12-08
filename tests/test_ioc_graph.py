"""Synthetic tests for evidence-backed IOC graph construction."""

from analyzers.attachment_analyzer import analyze_attachment
from analyzers.email_analyzer import analyze_email
from analyzers.url_analyzer import analyze_url
from detection.risk_scoring import score_findings
from intelligence.domain_intelligence import DomainIntelligenceResult
from visualization.ioc_graph import (
    build_ioc_graph,
    build_plotly_figure,
    filter_ioc_graph,
    graph_node_detail,
)


def test_email_graph_links_only_parsed_sender_and_extracted_url_evidence():
    result = analyze_email(
        "From: Analyst <analyst@example.invalid>\n"
        "Reply-To: replies@reply.example.invalid\n"
        "Subject: Synthetic note\n\n"
        "Review https://paypa1.invalid/login"
    )
    model = build_ioc_graph([{
        "analysis_type": "email",
        "case_id": "PL-AAAAAAAAAAAA",
        "result": result,
        "risk": score_findings(result.findings),
    }])
    relationships = {edge["relationship"] for edge in model.edge_rows()}
    node_types = {data["node_type"] for _, data in model.graph.nodes(data=True)}

    assert {"sender of", "domain from address", "reply destination", "contains URL", "URL hostname"} <= relationships
    assert {"case", "email_message", "email_address", "url", "domain"} <= node_types
    assert "DNS A answer" not in relationships
    assert not any(data["node_type"] in {"ipv4", "ipv6"} for _, data in model.graph.nodes(data=True))
    assert all(edge["evidence source"] for edge in model.edge_rows())
    assert all(edge["relationship status"] == "observed" for edge in model.edge_rows())
    assert "https://paypa1.invalid" not in str(model.edge_rows())


def test_attachment_to_sha256_edge_uses_hash_calculated_from_bytes():
    attachment = analyze_attachment("synthetic.txt", b"Synthetic attachment content")
    model = build_ioc_graph([{
        "analysis_type": "attachment",
        "case_id": "PL-BBBBBBBBBBBB",
        "result": attachment,
        "risk": score_findings(attachment.findings),
    }])

    sha256 = attachment.hashes["sha256"]
    matching = [
        (source, target, data)
        for source, target, data in model.graph.edges(data=True)
        if data["relationship"] == "identified by SHA-256"
    ]
    assert len(matching) == 1
    assert model.graph.nodes[matching[0][1]]["value"] == sha256
    assert matching[0][2]["evidence_source"] == "Local hashlib SHA-256"


def test_dns_to_ip_edge_requires_explicit_provider_result():
    result = DomainIntelligenceResult(
        domain="example.invalid",
        status="partial",
        rdap_status="not_found",
        rdap_provider="rdap.example.invalid",
        rdap_data={},
        dns_provider="Cloudflare DNS-over-HTTPS",
        dns_records={"A": ("192.0.2.44",), "AAAA": (), "MX": (), "NS": (), "TXT": ()},
        dns_status={"A": "available"},
        sources=("Cloudflare DNS-over-HTTPS",),
    )
    model = build_ioc_graph([{
        "analysis_type": "domain_intelligence",
        "case_id": "PL-CCCCCCCCCCCC",
        "result": result,
    }])
    edges = model.edge_rows()

    assert any(edge["relationship"] == "DNS A answer" and edge["target"] == "192[.]0[.]2[.]44" for edge in edges)
    assert all(edge["evidence source"] for edge in edges)


def test_case_filtering_and_type_filtering_keep_only_selected_evidence():
    benign = analyze_url("https://example.invalid/login")
    suspicious = analyze_url("http://192.0.2.9:8080/verify")
    records = [
        {"analysis_type": "url", "case_id": "PL-DDDDDDDDDDDD", "result": benign, "risk": score_findings(benign.findings)},
        {"analysis_type": "url", "case_id": "PL-EEEEEEEEEEEE", "result": suspicious, "risk": score_findings(suspicious.findings)},
    ]
    model = build_ioc_graph(records, selected_case_ids=["PL-DDDDDDDDDDDD"])
    filtered = filter_ioc_graph(model, {"url"})

    assert {data["node_type"] for _, data in filtered.nodes(data=True)} <= {"case", "url"}
    assert {data["display"] for _, data in filtered.nodes(data=True) if data["node_type"] == "url"} == {"hxxps://example[.]invalid/login"}
    detail = graph_node_detail(model, next(node for node, data in model.graph.nodes(data=True) if data["node_type"] == "url"))
    assert detail is not None and detail["relationships"]


def test_graph_is_bounded_and_plotly_output_uses_interactive_type_traces():
    url = analyze_url("https://example.invalid/path")
    record = {"analysis_type": "url", "case_id": "PL-FFFFFFFFFFFF", "result": url}
    model = build_ioc_graph((record for _ in range(105)), max_analyses=10)
    figure = build_plotly_figure(model.graph)

    assert model.truncated
    assert model.node_count <= 4
    assert len(figure.data) >= 2
    assert any(trace.hovertemplate for trace in figure.data)


def test_local_case_graph_uses_recorded_indicator_evidence_and_selected_cases():
    records = [
        {
            "analysis_type": "case", "case_id": "CS-AAAAAAAAAAAA", "title": "First synthetic case",
            "analyses": [{"case_id": "PL-AAAAAAAAAAAA", "analysis_type": "email", "risk_score": 50}],
            "indicators": [{"indicator_type": "domain", "indicator_value": "example.invalid",
                            "evidence": "Observed as sender domain", "source_analysis_id": "PL-AAAAAAAAAAAA"}],
        },
        {
            "analysis_type": "case", "case_id": "CS-BBBBBBBBBBBB", "title": "Second synthetic case",
            "analyses": [],
            "indicators": [{"indicator_type": "domain", "indicator_value": "example.invalid",
                            "evidence": "Observed as a static form destination", "source_analysis_id": None}],
        },
    ]
    combined = build_ioc_graph(records)
    shared_domain = next(node for node, data in combined.graph.nodes(data=True)
                         if data["node_type"] == "domain" and data["value"] == "example.invalid")
    assert combined.graph.nodes[shared_domain]["case_ids"] == {"CS-AAAAAAAAAAAA", "CS-BBBBBBBBBBBB"}
    assert any(edge["relationship"] == "recorded indicator" and "sender domain" in edge["evidence"]
               for edge in combined.edge_rows())
    assert any(edge["relationship"] == "contains analysis" and "analyst linked" in edge["evidence"].casefold()
               for edge in combined.edge_rows())

    selected = build_ioc_graph(records, selected_case_ids=["CS-BBBBBBBBBBBB"])
    assert {data["value"] for _, data in selected.graph.nodes(data=True) if data["node_type"] == "case"} == {"CS-BBBBBBBBBBBB"}
    assert all(edge["relationship status"] == "observed" for edge in selected.edge_rows())
