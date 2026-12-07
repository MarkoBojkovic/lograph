from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path

from lograph.config import RuntimeConfig
from lograph.evidence import EvidenceRuleSet
from lograph.graph import ProvenanceGraph, build_provenance_graph
from lograph.graph_risk import GraphRiskConfig, GraphRiskDetector
from lograph.parsers import ParseResult, parse_grouped_json
from lograph.storage.postgres import PostgresStateRepository


@dataclass(frozen=True, slots=True)
class EventRiskRecord:
    event_index: int
    source_type: str
    event_type: str
    subject_id: str
    object_id: str
    malicious: bool
    risk_score: float
    evidence_count: int
    alert_count: int


@dataclass(frozen=True, slots=True)
class LocalPipelineResult:
    input_path: str
    parsed_events: int
    parse_issues: int
    graph_nodes: int
    graph_edges: int
    graph_interactions: int
    malicious: bool
    max_risk_score: float
    alert_count: int
    evidence_count: int
    events_by_source: dict[str, int]
    top_event_types: dict[str, int]
    graph_node_types: dict[str, int]
    graph_edge_sources: dict[str, int]
    state_backend: str


@dataclass(slots=True)
class PipelineArtifacts:
    result: LocalPipelineResult
    parse_result: ParseResult
    aggregate_graph: ProvenanceGraph
    event_records: list[EventRiskRecord]
    alerts: list[dict]
    evidence: list[dict]
    risk_states: dict[str, dict]


def run_local_pipeline(path: Path, config: RuntimeConfig, state_backend: str = "memory") -> PipelineArtifacts:
    parse_result = parse_grouped_json(path)
    events = sorted(parse_result.events, key=lambda event: (event.timestamp_ns, event.source_type, event.event_type))
    aggregate_graph = build_provenance_graph(events)
    aggregate_summary = aggregate_graph.summary()

    repository = PostgresStateRepository(config.database) if state_backend == "postgres" else None
    graph = ProvenanceGraph()
    evidence_rules = _evidence_rules_from_config(config)
    detector = GraphRiskDetector(GraphRiskConfig(**asdict(config.graph_risk)), evidence_rules=evidence_rules)
    event_records: list[EventRiskRecord] = []
    alerts_by_node: dict[str, dict] = {}
    evidence: list[dict] = []
    direct_findings_by_node: dict[str, list[dict]] = defaultdict(list)
    prior_finding_counts: dict[str, int] = {}

    for index, event in enumerate(events, start=1):
        event_graph = build_provenance_graph((event,))
        if repository is not None:
            repository.persist_graph(event_graph)
            current_graph = repository.load_neighborhood_graph({event.subject.node_id, event.object.node_id})
            states, parents = repository.load_risk_states(set(current_graph.nodes))
            detector.import_states(states, parents)
        else:
            graph.add_event(event)
            current_graph = graph
        risk_result = detector.process_events((event,), current_graph)
        if repository is not None:
            repository.persist_risk_states(
                detector.export_states(risk_result.updated_node_ids),
                detector.export_parents(risk_result.updated_node_ids),
            )
        for alert in risk_result.alerts:
            alert_data = alert.to_dict()
            node_key = str(alert.node_id or f"event:{index}")
            previous = alerts_by_node.get(node_key)
            if previous is None or float(alert_data["score"]) > float(previous["score"]):
                alerts_by_node[node_key] = alert_data
                # Freeze the history at this alert, before appending this step's findings.
                prior_finding_counts[node_key] = len(direct_findings_by_node[node_key])
        for finding in risk_result.evidence:
            item = finding.to_dict()
            evidence.append(item)
            if finding.source_record_ids:
                direct_findings_by_node[finding.node_id].append(item)
        event_records.append(
            EventRiskRecord(
                event_index=index,
                source_type=event.source_type,
                event_type=event.event_type,
                subject_id=event.subject.node_id,
                object_id=event.object.node_id,
                malicious=risk_result.malicious,
                risk_score=risk_result.max_score,
                evidence_count=risk_result.evidence_count,
                alert_count=len(risk_result.alerts),
            )
        )

    for node_key, alert in alerts_by_node.items():
        alert["prior_direct_evidence"] = direct_findings_by_node[node_key][:prior_finding_counts[node_key]]

    result = LocalPipelineResult(
        input_path=str(path),
        parsed_events=parse_result.parsed_count,
        parse_issues=parse_result.issue_count,
        graph_nodes=aggregate_summary.node_count,
        graph_edges=aggregate_summary.edge_count,
        graph_interactions=aggregate_summary.interaction_count,
        malicious=any(record.malicious for record in event_records),
        max_risk_score=max((record.risk_score for record in event_records), default=0.0),
        alert_count=len(alerts_by_node),
        evidence_count=len(evidence),
        events_by_source=parse_result.counts_by_source(),
        top_event_types=_top_counts(parse_result.counts_by_event_type()),
        graph_node_types=aggregate_summary.node_types,
        graph_edge_sources=aggregate_summary.edge_sources,
        state_backend=state_backend,
    )
    return PipelineArtifacts(
        result=result,
        parse_result=parse_result,
        aggregate_graph=aggregate_graph,
        event_records=event_records,
        alerts=sorted(alerts_by_node.values(), key=lambda alert: float(alert["score"]), reverse=True),
        evidence=evidence,
        risk_states=detector.export_states(),
    )


def export_artifacts(artifacts: PipelineArtifacts, export_dir: Path) -> None:
    export_dir.mkdir(parents=True, exist_ok=True)
    _write_json(export_dir / "summary.json", result_to_dict(artifacts.result))
    _write_json(export_dir / "source_records.json", artifacts.parse_result.source_records)
    _write_json(export_dir / "events.json", [asdict(record) for record in artifacts.event_records])
    _write_json(export_dir / "alerts.json", artifacts.alerts)
    _write_json(export_dir / "evidence.json", artifacts.evidence)
    _write_json(export_dir / "risk_states.json", artifacts.risk_states)


def result_to_dict(result: LocalPipelineResult) -> dict:
    return asdict(result)


def _top_counts(counts: dict[str, int], limit: int = 10) -> dict[str, int]:
    return dict(sorted(counts.items(), key=lambda item: item[1], reverse=True)[:limit])


def _write_json(path: Path, data) -> None:
    with path.open("w", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2, sort_keys=True)
        stream.write("\n")


def _evidence_rules_from_config(config: RuntimeConfig) -> EvidenceRuleSet | None:
    if config.evidence_rules_path is None:
        return None
    return EvidenceRuleSet.from_path(Path(config.evidence_rules_path))
