"""Evidence-backed IOC relationship graph construction and Plotly rendering."""

from __future__ import annotations

import hashlib
import html
import ipaddress
import itertools
import math
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import networkx as nx
import plotly.graph_objects as go

from analyzers.ioc_extractor import extract_iocs
from analyzers.url_analyzer import analyze_url
from detection.risk_scoring import score_findings
from utils.defang import defang_indicator

MAX_GRAPH_ANALYSES = 100
MAX_GRAPH_NODES = 400
MAX_GRAPH_EDGES = 800

NODE_STYLES: dict[str, tuple[str, str]] = {
    "case": ("#78869b", "square"),
    "analysis_record": ("#94a3b8", "square-open"),
    "email_message": ("#a78bfa", "circle"),
    "email_address": ("#f4c95d", "diamond"),
    "url": ("#f87171", "hexagon"),
    "domain": ("#fb923c", "circle"),
    "ipv4": ("#60a5fa", "square"),
    "ipv6": ("#22d3ee", "square-open"),
    "file_hash": ("#4ade80", "hexagon"),
    "attachment": ("#34d399", "diamond"),
    "unknown": ("#cbd5e1", "circle-open"),
}
EDGE_COLORS = {
    "contains analysis": "#64748b",
    "recorded indicator": "#38bdf8",
    "sender of": "#eab308",
    "reply destination": "#f97316",
    "return path": "#fb7185",
    "contains URL": "#ef4444",
    "URL hostname": "#f59e0b",
    "identified by SHA-256": "#22c55e",
    "extracted indicator": "#38bdf8",
    "DNS A answer": "#60a5fa",
    "DNS AAAA answer": "#22d3ee",
    "DNS mail exchange": "#c084fc",
    "DNS nameserver": "#a78bfa",
}


@dataclass(frozen=True)
class IOCGraphModel:
    """A bounded directed multigraph plus display-safe node and edge records."""

    graph: nx.MultiDiGraph
    truncated: bool = False
    limitations: tuple[str, ...] = (
        "Edges are included only when an analyzer field or consented enrichment explicitly supports the relationship.",
        "Shared infrastructure is an observed overlap only; it does not prove common ownership, attacker identity, or campaign attribution.",
        "No DNS relationship is inferred from a URL hostname. DNS edges require a recorded domain-enrichment result.",
    )

    @property
    def node_count(self) -> int:
        return self.graph.number_of_nodes()

    @property
    def edge_count(self) -> int:
        return self.graph.number_of_edges()

    @property
    def node_types(self) -> tuple[str, ...]:
        return tuple(sorted({str(data.get("node_type", "unknown")) for _, data in self.graph.nodes(data=True)}))

    def node_rows(self) -> list[dict[str, Any]]:
        return [
            {
                "id": node_id,
                "type": data.get("node_type", "unknown"),
                "indicator": data.get("display", ""),
                "suspicious": bool(data.get("suspicious", False)),
                "evidence": data.get("evidence", ""),
                "case_ids": ", ".join(sorted(data.get("case_ids", set()))),
            }
            for node_id, data in self.graph.nodes(data=True)
        ]

    def edge_rows(self) -> list[dict[str, Any]]:
        return [
            {
                "source": self.graph.nodes[source].get("display", source),
                "relationship": data.get("relationship", "related"),
                "target": self.graph.nodes[target].get("display", target),
                "evidence source": data.get("evidence_source", "unspecified"),
                "evidence": _defang_text(str(data.get("evidence", ""))),
                "relationship status": data.get("relationship_status", "observed"),
            }
            for source, target, _, data in self.graph.edges(keys=True, data=True)
        ]


def _get(value: Any, name: str, default: Any = None) -> Any:
    return value.get(name, default) if isinstance(value, Mapping) else getattr(value, name, default)


def _items(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


def _stable_id(node_type: str, value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:20]
    return f"{node_type}:{digest}"


def _node_label(node_type: str, value: str) -> str:
    if node_type == "url":
        return defang_indicator(value, "url")
    if node_type in {"domain", "ipv4", "ipv6"}:
        return defang_indicator(value, "domain" if node_type == "domain" else node_type)
    if node_type == "email_address":
        return defang_indicator(value, "email")
    if node_type == "file_hash":
        return value[:16] + "…" + value[-8:] if len(value) > 32 else value
    return value


def _risk_score(record: Any) -> int:
    risk = _get(record, "risk")
    score = _get(risk, "score", 0)
    return score if isinstance(score, int) and not isinstance(score, bool) else 0


def _host_type(host: str) -> str:
    try:
        return "ipv4" if ipaddress.ip_address(host).version == 4 else "ipv6"
    except ValueError:
        return "domain"


def _defang_text(value: str) -> str:
    report = extract_iocs(value)
    replacements = [
        (item.value, item.defanged_value)
        for group in (report.urls, report.domains, report.ipv4_addresses, report.ipv6_addresses, report.email_addresses)
        for item in group
    ]
    for raw, safe in sorted(replacements, key=lambda pair: len(pair[0]), reverse=True):
        value = value.replace(raw, safe)
    return value


def _url_risk(analyses: Any, url: str) -> bool:
    for analysis in _items(analyses):
        if str(_get(analysis, "submitted_url", "")).casefold() == url.casefold():
            return score_findings(_items(_get(analysis, "findings", ()))).score >= 50
    return False


def build_ioc_graph(
    analyses: Iterable[Mapping[str, Any]],
    *,
    selected_case_ids: Sequence[str] | None = None,
    max_analyses: int = MAX_GRAPH_ANALYSES,
) -> IOCGraphModel:
    """Build only evidence-supported relationships from current analysis records.

    Expected records are dashboard session records with ``analysis_type``,
    ``case_id``, ``result``, and optionally ``risk``. Result values may be
    analyzer dataclasses or their mapping serialization. Raw submitted bodies
    are never read; only explicit extracted fields are used.
    """
    if isinstance(max_analyses, bool) or not isinstance(max_analyses, int) or not 1 <= max_analyses <= MAX_GRAPH_ANALYSES:
        raise ValueError(f"max_analyses must be between 1 and {MAX_GRAPH_ANALYSES}.")
    selected = set(selected_case_ids) if selected_case_ids is not None else None
    graph = nx.MultiDiGraph()
    truncated = False

    def add_node(
        node_type: str,
        value: str,
        *,
        case_id: str,
        evidence: str,
        suspicious: bool = False,
        details: Mapping[str, Any] | None = None,
        node_id: str | None = None,
    ) -> str | None:
        nonlocal truncated
        if not value:
            return None
        identifier = node_id or _stable_id(node_type, value)
        if identifier not in graph and graph.number_of_nodes() >= MAX_GRAPH_NODES:
            truncated = True
            return None
        if identifier not in graph:
            display = _node_label(node_type, value)
            # Graph labels and tooltips are HTML-backed Plotly content.
            graph.add_node(
                identifier,
                node_type=node_type,
                value=value[:2048],
                display=display[:512],
                escaped_display=html.escape(display[:512]),
                suspicious=bool(suspicious),
                evidence=str(evidence)[:500],
                details={str(k)[:80]: str(v)[:500] for k, v in (details or {}).items()},
                case_ids=set(),
            )
        graph.nodes[identifier]["case_ids"].add(case_id)
        graph.nodes[identifier]["suspicious"] = graph.nodes[identifier]["suspicious"] or bool(suspicious)
        return identifier

    def add_edge(
        source: str | None,
        target: str | None,
        relationship: str,
        evidence_source: str,
        evidence: str,
        *,
        relationship_status: str = "observed",
    ) -> None:
        nonlocal truncated
        if not source or not target:
            return
        if graph.number_of_edges() >= MAX_GRAPH_EDGES:
            truncated = True
            return
        if graph.has_edge(source, target):
            existing = graph.get_edge_data(source, target, default={}).values()
            if any(
                row.get("relationship") == relationship
                and row.get("evidence_source") == evidence_source
                and row.get("evidence") == evidence
                for row in existing
            ):
                return
        graph.add_edge(
            source,
            target,
            relationship=relationship[:100],
            evidence_source=evidence_source[:160],
            evidence=evidence[:1000],
            relationship_status=relationship_status,
        )

    record_list = list(itertools.islice(analyses, max_analyses + 1))
    if len(record_list) > max_analyses:
        record_list = record_list[:max_analyses]
        truncated = True

    for index, record in enumerate(record_list, start=1):
        case_id = str(_get(record, "case_id", "") or f"session-{index}")[:100]
        if selected is not None and case_id not in selected:
            continue
        analysis_type = str(_get(record, "analysis_type", "unknown")).casefold()
        result = _get(record, "result")
        score = _risk_score(record)
        case_node = add_node("case", case_id, case_id=case_id, evidence="Generated analysis case identifier",
                             details={"analysis_type": analysis_type, "risk_score": score,
                                      "title": str(_get(record, "title", ""))[:120]}, node_id=f"case:{case_id}")

        def add_url(
            url: str,
            source_node: str | None,
            source_label: str,
            evidence_source: str,
            *,
            suspicious: bool = False,
        ) -> None:
            url_id = add_node("url", url, case_id=case_id, evidence=evidence_source,
                              suspicious=suspicious, details={"analysis": source_label})
            add_edge(source_node or case_node, url_id, "contains URL", evidence_source, f"{source_label}: {url[:300]}")
            parsed = analyze_url(url)
            host = parsed.hostname if parsed.valid else None
            if host:
                host_type = _host_type(host)
                host_id = add_node(host_type, host, case_id=case_id,
                                   evidence="Hostname parsed from the submitted URL", suspicious=suspicious)
                add_edge(url_id, host_id, "URL hostname", "Passive URL parser", f"Hostname parsed from {url[:300]}")

        if analysis_type == "case":
            analyses = _items(_get(record, "analyses", ()))
            analysis_nodes: dict[str, str] = {}
            for linked in analyses:
                analysis_id = str(_get(linked, "case_id", "") or "")
                if not analysis_id:
                    continue
                linked_type = str(_get(linked, "analysis_type", "analysis"))
                linked_node = add_node(
                    "analysis_record", f"{linked_type.title()} analysis · {analysis_id}",
                    case_id=case_id, evidence="Redacted history record linked by an analyst",
                    details={"analysis_id": analysis_id, "risk_score": _get(linked, "risk_score", "Unknown"),
                             "classification": _get(linked, "classification", "Unknown")},
                    node_id=f"analysis:{analysis_id}",
                )
                analysis_nodes[analysis_id] = linked_node or ""
                add_edge(case_node, linked_node, "contains analysis", "Local case association",
                         f"Analyst linked redacted {linked_type} record {analysis_id} to case {case_id}.")
            indicator_nodes = {
                "url": "url", "domain": "domain", "sender_domain": "domain",
                "ipv4": "ipv4", "ipv6": "ipv6", "email": "email_address",
                "md5": "file_hash", "sha1": "file_hash", "sha256": "file_hash", "sha512": "file_hash",
            }
            for item in _items(_get(record, "indicators", ())):
                kind = str(_get(item, "indicator_type", "unknown")).casefold()
                value = str(_get(item, "indicator_value", "") or "")
                node_type = indicator_nodes.get(kind, "unknown")
                source_analysis = str(_get(item, "source_analysis_id", "") or "")
                source_node = analysis_nodes.get(source_analysis) or case_node
                evidence = str(_get(item, "evidence", "Indicator recorded in local case"))[:800]
                node = add_node(node_type, value, case_id=case_id,
                                evidence=f"Explicit case indicator ({kind})",
                                details={"indicator_type": kind, "source_analysis_id": source_analysis or "Manual case entry"})
                add_edge(source_node, node, "recorded indicator", "Local case IOC record",
                         f"{evidence} · recorded type: {kind}; source analysis: {source_analysis or 'manual case entry'}.")
                if node_type == "url":
                    parsed = analyze_url(value)
                    if parsed.valid and parsed.hostname:
                        host_type = _host_type(parsed.hostname)
                        host = add_node(host_type, parsed.hostname, case_id=case_id, evidence="Hostname parsed from case-recorded URL")
                        add_edge(node, host, "URL hostname", "Passive URL parser", "Hostname parsed from the exact URL recorded in this case.")

        elif analysis_type == "email":
            message_value = str(_get(result, "message_id", None) or case_id)
            message_node = add_node("email_message", f"Email message · {message_value[:80]}", case_id=case_id,
                                    evidence="Parsed email analysis result", suspicious=score >= 50,
                                    details={"message_id": str(_get(result, "message_id", "") or "Not supplied")})
            add_edge(case_node, message_node, "contains analysis", "Email analyzer", f"Case {case_id} contains parsed email-header analysis.")
            from_address = str(_get(result, "from_address", "") or "")
            if from_address:
                sender_node = add_node("email_address", from_address, case_id=case_id, evidence="From header")
                add_edge(sender_node, message_node, "sender of", "Email From header", "Address was parsed from the supplied From field.")
                sender_domain = str(_get(result, "sender_domain", "") or from_address.rsplit("@", 1)[-1])
                if sender_domain:
                    domain_node = add_node("domain", sender_domain, case_id=case_id, evidence="Domain portion of parsed From address")
                    add_edge(sender_node, domain_node, "domain from address", "Email From header", "Domain is the parsed address suffix after @.")
            for address in _items(_get(result, "reply_to", ())):
                address_node = add_node("email_address", str(address), case_id=case_id, evidence="Reply-To header")
                add_edge(message_node, address_node, "reply destination", "Email Reply-To header", "Reply-To address was parsed from the supplied header.")
            return_path = str(_get(result, "return_path", "") or "")
            if return_path:
                address_node = add_node("email_address", return_path, case_id=case_id, evidence="Return-Path header")
                add_edge(message_node, address_node, "return path", "Email Return-Path header", "Return-Path address was parsed from the supplied header.")
            nested_analyses = _get(result, "url_analyses", ())
            for url in _items(_get(result, "extracted_urls", ())):
                value = str(url)
                add_url(value, message_node, "Email URL extraction", "Email body/header URL extraction",
                        suspicious=_url_risk(nested_analyses, value))

        elif analysis_type in {"url", "webpage"}:
            url = str(_get(result, "submitted_url", "") or "")
            url_node: str | None = None
            if url:
                url_node = add_node("url", url, case_id=case_id, evidence="Submitted URL", suspicious=score >= 50)
                add_edge(case_node, url_node, "extracted indicator" if analysis_type == "webpage" else "contains analysis",
                         "Webpage source analyzer" if analysis_type == "webpage" else "URL analyzer",
                         f"{analysis_type.title()} analysis explicitly included this URL.")
                parsed = analyze_url(url)
                if parsed.valid and parsed.hostname:
                    host_type = _host_type(parsed.hostname)
                    host_node = add_node(host_type, parsed.hostname, case_id=case_id, evidence="Hostname parsed from the submitted URL", suspicious=score >= 50)
                    add_edge(url_node, host_node, "URL hostname", "Passive URL parser", "Parsed host from submitted URL.")
            if analysis_type == "webpage":
                nested_analyses = _get(result, "url_analyses", ())
                for page_url in _items(_get(result, "extracted_urls", ())):
                    value = str(page_url)
                    add_url(value, case_node, "Saved HTML source", "HTML URL attribute or source-text extraction",
                            suspicious=_url_risk(nested_analyses, value))

        elif analysis_type == "attachment":
            filename = str(_get(result, "basename", "attachment"))
            attachment_value = f"{case_id}:{filename}"
            attachment_node = add_node("attachment", "Attachment", case_id=case_id,
                                       evidence="Attachment analyzer processed this uploaded file",
                                       details={"filename": "[attachment filename withheld]", "size_bytes": _get(result, "size_bytes", "Unknown")},
                                       node_id=_stable_id("attachment", attachment_value))
            add_edge(case_node, attachment_node, "contains analysis", "Attachment analyzer", "Uploaded bytes were analyzed in memory.")
            hashes = _get(result, "hashes", {}) or {}
            sha256 = str(_get(hashes, "sha256", "") or "")
            if sha256:
                hash_node = add_node("file_hash", sha256, case_id=case_id, evidence="SHA-256 computed from attachment bytes",
                                     details={"algorithm": "SHA-256"})
                add_edge(attachment_node, hash_node, "identified by SHA-256", "Local hashlib SHA-256", "Digest was calculated from the uploaded bytes.")

        elif analysis_type == "ioc":
            report = _get(result, "extracted_iocs") or result
            suspicious_hosts = {
                str(_get(item, "hostname", "")).casefold()
                for item in _items(_get(report, "suspicious_hostnames", ()))
            }
            group_map = {
                "urls": "url", "domains": "domain", "ipv4_addresses": "ipv4",
                "ipv6_addresses": "ipv6", "email_addresses": "email_address", "file_hashes": "file_hash",
            }
            for group, node_type in group_map.items():
                for indicator in _items(_get(report, group, ())):
                    value = str(_get(indicator, "value", "") or "")
                    if not value:
                        continue
                    node = add_node(
                        node_type, value, case_id=case_id, evidence=f"IOC extractor field: {group}",
                        suspicious=node_type == "domain" and value.casefold() in suspicious_hosts,
                    )
                    add_edge(case_node, node, "extracted indicator", "IOC extractor", f"Indicator was present in extracted {group} results.")
                    if node_type == "url":
                        parsed = analyze_url(value)
                        if parsed.valid and parsed.hostname:
                            host_type = _host_type(parsed.hostname)
                            host = add_node(host_type, parsed.hostname, case_id=case_id, evidence="Hostname parsed from extracted URL")
                            add_edge(node, host, "URL hostname", "Passive URL parser", "Hostname parsed from extracted URL text.")

        elif analysis_type == "batch":
            for item in _items(_get(result, "results", ())):
                value = str(_get(item, "indicator", "") or "")
                kind = str(_get(item, "indicator_type", "unknown"))
                node_type = {
                    "url": "url", "domain": "domain", "ipv4": "ipv4", "ipv6": "ipv6",
                    "email": "email_address", "md5": "file_hash", "sha1": "file_hash", "sha256": "file_hash", "sha512": "file_hash",
                }.get(kind, "unknown")
                node = add_node(node_type, value, case_id=case_id, evidence="Submitted batch indicator",
                                suspicious=_get(_get(item, "risk"), "score", 0) >= 50,
                                details={"indicator_type": kind})
                add_edge(case_node, node, "extracted indicator", "Batch analyst input", "Indicator was explicitly submitted in this batch.")
                if node_type == "url":
                    parsed = analyze_url(value)
                    if parsed.valid and parsed.hostname:
                        host_type = _host_type(parsed.hostname)
                        host = add_node(host_type, parsed.hostname, case_id=case_id, evidence="Hostname parsed from submitted URL")
                        add_edge(node, host, "URL hostname", "Passive URL parser", "Hostname parsed from submitted URL text.")

        elif analysis_type == "domain_intelligence":
            domain = str(_get(result, "domain", "") or "")
            domain_node = add_node("domain", domain, case_id=case_id, evidence="Domain queried after analyst consent")
            add_edge(case_node, domain_node, "extracted indicator", "Consent-gated domain lookup", "Domain was explicitly supplied for registration/DNS context lookup.")
            records = _get(result, "dns_records", {}) or {}
            provider = str(_get(result, "dns_provider", "DNS provider") or "DNS provider")
            for record_type, relation, node_type in (
                ("A", "DNS A answer", "ipv4"), ("AAAA", "DNS AAAA answer", "ipv6"),
                ("MX", "DNS mail exchange", "domain"), ("NS", "DNS nameserver", "domain"),
            ):
                for answer in _items(_get(records, record_type, ())):
                    target_value = str(_get(answer, "value", answer) or "")
                    if record_type in {"A", "AAAA"}:
                        try:
                            address = ipaddress.ip_address(target_value)
                        except ValueError:
                            continue
                        if address.version != (4 if record_type == "A" else 6):
                            continue
                    elif record_type == "MX":
                        target_value = target_value.split()[-1].rstrip(".") if target_value.split() else ""
                    else:
                        target_value = target_value.rstrip(".")
                    if node_type == "domain" and not analyze_url(f"https://{target_value}/").valid:
                        continue
                    target = add_node(node_type, target_value, case_id=case_id,
                                      evidence=f"{provider} returned {record_type} answer")
                    add_edge(domain_node, target, relation, provider,
                             f"Provider response recorded {record_type} answer: {str(answer)[:300]}")

    return IOCGraphModel(graph, truncated=truncated)


def filter_ioc_graph(model: IOCGraphModel, node_types: Iterable[str]) -> nx.MultiDiGraph:
    """Return a display subgraph, always retaining case context nodes."""
    allowed = set(node_types)
    retained = {
        node_id for node_id, data in model.graph.nodes(data=True)
        if data.get("node_type") == "case" or data.get("node_type") in allowed
    }
    return model.graph.subgraph(retained).copy()


def graph_node_detail(model: IOCGraphModel, node_id: str) -> dict[str, Any] | None:
    """Return one display-safe node and its explicitly supported relationships."""
    if node_id not in model.graph:
        return None
    data = model.graph.nodes[node_id]
    related = []
    for source, target, edge_data in model.graph.in_edges(node_id, data=True):
        related.append({
            "direction": "incoming", "indicator": model.graph.nodes[source].get("display"),
            **{**edge_data, "evidence": _defang_text(str(edge_data.get("evidence", "")))},
        })
    for source, target, edge_data in model.graph.out_edges(node_id, data=True):
        related.append({
            "direction": "outgoing", "indicator": model.graph.nodes[target].get("display"),
            **{**edge_data, "evidence": _defang_text(str(edge_data.get("evidence", "")))},
        })
    return {
        "type": data.get("node_type"),
        "indicator": data.get("display"),
        "suspicious": bool(data.get("suspicious")),
        "evidence": _defang_text(str(data.get("evidence", ""))),
        "details": dict(data.get("details", {})),
        "case_ids": sorted(data.get("case_ids", set())),
        "relationships": related,
    }


def build_plotly_figure(graph: nx.MultiDiGraph) -> go.Figure:
    """Create an interactive graph with type- and relationship-specific styling."""
    figure = go.Figure()
    if graph.number_of_nodes() == 0:
        figure.update_layout(title="No indicators available", template="plotly_dark", height=450)
        return figure

    layout_graph = nx.Graph()
    layout_graph.add_nodes_from(graph.nodes())
    layout_graph.add_edges_from((source, target) for source, target in graph.edges())
    positions = nx.spring_layout(layout_graph, seed=29, iterations=60,
                                 k=1.2 / math.sqrt(max(1, graph.number_of_nodes())))

    relationships = sorted({data.get("relationship", "related") for _, _, data in graph.edges(data=True)})
    for relationship in relationships:
        color = EDGE_COLORS.get(relationship, "#64748b")
        xs: list[float | None] = []
        ys: list[float | None] = []
        for source, target, data in graph.edges(data=True):
            if data.get("relationship") != relationship:
                continue
            xs.extend((float(positions[source][0]), float(positions[target][0]), None))
            ys.extend((float(positions[source][1]), float(positions[target][1]), None))
        figure.add_trace(go.Scatter(
            x=xs, y=ys, mode="lines", name=relationship,
            line={"color": color, "width": 1.4}, hoverinfo="skip",
            legendgroup=f"edge:{relationship}",
        ))

    node_types = sorted({str(data.get("node_type", "unknown")) for _, data in graph.nodes(data=True)})
    for node_type in node_types:
        nodes = [(node_id, data) for node_id, data in graph.nodes(data=True) if data.get("node_type") == node_type]
        color, symbol = NODE_STYLES.get(node_type, NODE_STYLES["unknown"])
        figure.add_trace(go.Scatter(
            x=[float(positions[node_id][0]) for node_id, _ in nodes],
            y=[float(positions[node_id][1]) for node_id, _ in nodes],
            mode="markers+text", name=node_type.replace("_", " ").title(),
            text=[data.get("escaped_display", data.get("display", ""))[:80] for _, data in nodes],
            textposition="top center", textfont={"size": 10},
            customdata=[[
                node_id,
                html.escape(str(data.get("node_type", "unknown"))),
                html.escape(str(data.get("display", ""))),
                html.escape(str(data.get("evidence", ""))),
                html.escape(", ".join(sorted(data.get("case_ids", set())))),
                "Yes" if data.get("suspicious") else "No",
            ] for node_id, data in nodes],
            marker={
                "color": color,
                "symbol": symbol,
                "size": [22 if data.get("suspicious") else 16 for _, data in nodes],
                "line": {"color": ["#ff334f" if data.get("suspicious") else "#0b1220" for _, data in nodes], "width": 2},
            },
            hovertemplate=(
                "<b>%{customdata[2]}</b><br>Type: %{customdata[1]}<br>"
                "Suspicious finding present: %{customdata[5]}<br>"
                "Evidence: %{customdata[3]}<br>Case IDs: %{customdata[4]}<extra></extra>"
            ),
            legendgroup=f"node:{node_type}",
        ))

    figure.update_layout(
        template="plotly_dark",
        height=min(850, max(500, 260 + graph.number_of_nodes() * 4)),
        title="Observed IOC relationships",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin={"l": 10, "r": 10, "t": 55, "b": 15},
        hovermode="closest",
        legend={"orientation": "h", "yanchor": "bottom", "y": 1.02, "xanchor": "left", "x": 0},
        xaxis={"visible": False},
        yaxis={"visible": False},
    )
    return figure
