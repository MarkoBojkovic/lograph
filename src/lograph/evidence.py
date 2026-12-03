from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
import tomllib
from typing import Any, Iterable, Mapping

from lograph.events import EntityRef, NodeType, ProvenanceEvent
from lograph.graph import ProvenanceGraph
from lograph.graph_risk_types import AptStage, EvidenceFinding


@dataclass(frozen=True, slots=True)
class EvidenceRuleSet:
    event_rules: tuple[dict[str, Any], ...]
    graph_profile_rules: tuple[dict[str, Any], ...]
    edge_weight_rules: tuple[dict[str, Any], ...]

    @classmethod
    def default(cls) -> "EvidenceRuleSet":
        return cls.from_path(default_rules_path())

    @classmethod
    def from_path(cls, path: Path) -> "EvidenceRuleSet":
        with path.open("rb") as stream:
            raw = tomllib.load(stream)
        return cls(
            event_rules=tuple(dict(rule) for rule in raw.get("event_rules", ())),
            graph_profile_rules=tuple(dict(rule) for rule in raw.get("graph_profile_rules", ())),
            edge_weight_rules=tuple(dict(rule) for rule in raw.get("edge_weight_rules", ())),
        )

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> "EvidenceRuleSet":
        return cls(
            event_rules=tuple(dict(rule) for rule in raw.get("event_rules", ())),
            graph_profile_rules=tuple(dict(rule) for rule in raw.get("graph_profile_rules", ())),
            edge_weight_rules=tuple(dict(rule) for rule in raw.get("edge_weight_rules", ())),
        )


def default_rules_path() -> Path:
    return Path(__file__).resolve().parents[2] / "config" / "evidence_rules.toml"


class EvidenceEngine:
    def __init__(self, rules: EvidenceRuleSet | None = None) -> None:
        self.rules = rules or EvidenceRuleSet.default()

    def extract_event_evidence(self, event: ProvenanceEvent) -> list[EvidenceFinding]:
        text = _event_text(event)
        findings: list[EvidenceFinding] = []
        for rule in self.rules.event_rules:
            if not _event_rule_matches(rule, event, text):
                continue
            reason = str(rule.get("reason") or rule.get("name") or "evidence rule matched")
            _add_rule_finding(findings, rule, "subject", event.subject, event, reason)
            _add_rule_finding(findings, rule, "object", event.object, event, reason)
        return findings

    def extract_graph_evidence(self, events: Iterable[ProvenanceEvent], graph: ProvenanceGraph) -> list[EvidenceFinding]:
        event_list = list(events)
        if not event_list:
            return []
        source_types = {event.source_type for event in event_list}
        metrics = _graph_metrics(event_list, graph)
        target = _highest_degree_node(graph, NodeType.PROCESS) or _highest_degree_node(graph, NodeType.UNKNOWN)
        if target is None:
            return []

        findings: list[EvidenceFinding] = []
        for rule in self.rules.graph_profile_rules:
            source_type = rule.get("source_type")
            if source_type is not None and str(source_type) not in source_types:
                continue
            if not _graph_rule_matches(rule, metrics):
                continue
            stage = _stage(str(rule["stage"]))
            score = float(rule["score"])
            reason = _graph_reason(rule, metrics)
            findings.append(
                EvidenceFinding(
                    node_id=target.node_id,
                    node_type=target.node_type.value,
                    stage=stage,
                    score=score,
                    reason=reason,
                    event_type=f"{source_type or 'graph'}.graph_profile",
                    source_type=str(source_type or next(iter(source_types))),
                )
            )
        return findings

    def edge_weight(
        self,
        source_type: NodeType,
        target_type: NodeType,
        event_types: Iterable[str],
    ) -> float:
        normalized_events = {event_type.lower() for event_type in event_types}
        for rule in self.rules.edge_weight_rules:
            if not _node_type_rule_matches(rule.get("source_node_types"), source_type):
                continue
            if not _node_type_rule_matches(rule.get("target_node_types"), target_type):
                continue
            if not _any_event_type_matches(rule.get("event_types_any"), normalized_events):
                continue
            return float(rule["weight"])
        return 1.0


def _add_rule_finding(
    findings: list[EvidenceFinding],
    rule: Mapping[str, Any],
    target_name: str,
    entity: EntityRef,
    event: ProvenanceEvent,
    reason: str,
) -> None:
    stage_key = f"{target_name}_stage"
    score_key = f"{target_name}_score"
    if stage_key not in rule or score_key not in rule:
        return
    findings.append(
        EvidenceFinding(
            node_id=entity.node_id,
            node_type=entity.node_type.value,
            stage=_stage(str(rule[stage_key])),
            score=float(rule[score_key]),
            reason=reason,
            event_type=event.event_type,
            source_type=event.source_type,
            source_record_ids=(event.source_record_id,) if event.source_record_id else (),
        )
    )


def _event_rule_matches(rule: Mapping[str, Any], event: ProvenanceEvent, text: str) -> bool:
    if not _contains_if_configured(rule.get("source_types"), event.source_type):
        return False
    if not _contains_if_configured(rule.get("subject_node_types"), event.subject.node_type.value):
        return False
    if not _contains_if_configured(rule.get("object_node_types"), event.object.node_type.value):
        return False
    if not _any_token_matches(rule.get("event_type_contains_any"), event.event_type.lower()):
        return False
    if not _any_token_matches(rule.get("text_contains_any"), text):
        return False
    if rule.get("object_socket_scope") == "external" and not _is_external_socket(event.object):
        return False
    if rule.get("subject_socket_scope") == "external" and not _is_external_socket(event.subject):
        return False
    return True


def _graph_rule_matches(rule: Mapping[str, Any], metrics: Mapping[str, float]) -> bool:
    conditions = rule.get("all")
    if isinstance(conditions, list):
        return all(_condition_matches(condition, metrics) for condition in conditions if isinstance(condition, Mapping))
    return _condition_matches(rule, metrics)


def _condition_matches(condition: Mapping[str, Any], metrics: Mapping[str, float]) -> bool:
    metric = str(condition.get("metric"))
    op = str(condition.get("operator") or ">=")
    threshold = float(condition.get("threshold"))
    value = metrics.get(metric)
    if value is None:
        return False
    if op == ">=":
        return value >= threshold
    if op == ">":
        return value > threshold
    if op == "<=":
        return value <= threshold
    if op == "<":
        return value < threshold
    if op == "==":
        return value == threshold
    raise ValueError(f"unsupported graph-profile operator: {op}")


def _graph_metrics(events: list[ProvenanceEvent], graph: ProvenanceGraph) -> dict[str, float]:
    operations = Counter(str(event.attributes.get("operation") or event.event_type.rsplit(".", 1)[-1]) for event in events)
    node_types = Counter(node.entity.node_type for node in graph.nodes.values())
    total_events = max(1, len(events))
    total_nodes = max(1, len(graph.nodes))
    process_nodes = [node.entity.node_id for node in graph.nodes.values() if node.entity.node_type == NodeType.PROCESS]
    file_nodes = [node.entity.node_id for node in graph.nodes.values() if node.entity.node_type == NodeType.FILE]
    socket_nodes = [node.entity.node_id for node in graph.nodes.values() if node.entity.node_type == NodeType.SOCKET]
    max_degree = max((graph.degree(node_id) for node_id in graph.nodes), default=0)
    process_max_degree = max((graph.degree(node_id) for node_id in process_nodes), default=0)
    timestamps = [event.timestamp_ns for event in events if event.timestamp_ns > 0]
    span_ns = max(timestamps) - min(timestamps) if len(timestamps) >= 2 else 0
    file_process_edges = sum(
        1
        for edge in graph.edges.values()
        if _edge_has_types(graph, edge.key.left_id, edge.key.right_id, {NodeType.FILE}, {NodeType.PROCESS})
    )
    socket_process_edges = sum(
        1
        for edge in graph.edges.values()
        if _edge_has_types(graph, edge.key.left_id, edge.key.right_id, {NodeType.SOCKET}, {NodeType.PROCESS})
    )
    return {
        "unknown_ratio": node_types[NodeType.UNKNOWN] / total_nodes,
        "process_ratio": node_types[NodeType.PROCESS] / total_nodes,
        "file_ratio": node_types[NodeType.FILE] / total_nodes,
        "socket_ratio": node_types[NodeType.SOCKET] / total_nodes,
        "open_ratio": operations["open"] / total_events,
        "recv_ratio": operations["recv"] / total_events,
        "read_write_ratio": (operations["read"] + operations["write"]) / total_events,
        "recvmsg_ratio": operations["recvmsg"] / total_events,
        "unlink_ratio": operations["unlink"] / total_events,
        "execve_ratio": operations["execve"] / total_events,
        "send_ratio": (operations["send"] + operations["sendmsg"] + operations["sendto"]) / total_events,
        "max_degree": float(max_degree),
        "process_max_degree": float(process_max_degree),
        "mean_degree": (2 * len(graph.edges)) / total_nodes,
        "density": (2 * len(graph.edges)) / max(1, total_nodes * (total_nodes - 1)),
        "file_per_process": len(file_nodes) / max(1, len(process_nodes)),
        "socket_per_process": len(socket_nodes) / max(1, len(process_nodes)),
        "file_process_edge_ratio": file_process_edges / max(1, len(graph.edges)),
        "socket_process_edge_ratio": socket_process_edges / max(1, len(graph.edges)),
        "temporal_span_seconds": span_ns / 1_000_000_000,
        "event_rate_per_second": len(events) / max(1.0, span_ns / 1_000_000_000),
        "event_count": float(len(events)),
        "node_count": float(len(graph.nodes)),
        "edge_count": float(len(graph.edges)),
    }


def _edge_has_types(graph: ProvenanceGraph, left_id: str, right_id: str, left_types: set[NodeType], right_types: set[NodeType]) -> bool:
    left = graph.nodes.get(left_id)
    right = graph.nodes.get(right_id)
    if left is None or right is None:
        return False
    left_type = left.entity.node_type
    right_type = right.entity.node_type
    return (left_type in left_types and right_type in right_types) or (left_type in right_types and right_type in left_types)


def _graph_reason(rule: Mapping[str, Any], metrics: Mapping[str, float]) -> str:
    reason = str(rule.get("reason") or rule.get("name") or "graph profile evidence")
    metric = rule.get("metric")
    if metric is not None and str(metric) in metrics:
        return f"{reason} ({metrics[str(metric)]:.3f})"
    conditions = rule.get("all")
    if isinstance(conditions, list):
        parts = [f"{condition.get('metric')}={metrics[str(condition.get('metric'))]:.3f}" for condition in conditions if isinstance(condition, Mapping) and str(condition.get("metric")) in metrics]
        if parts:
            return f"{reason} ({', '.join(parts)})"
    return reason


def _event_text(event: ProvenanceEvent) -> str:
    return " ".join(
        str(value).lower()
        for value in (
            event.event_type,
            event.raw_message,
            event.subject.name,
            event.object.name,
            *event.attributes.values(),
        )
    )


def _contains_if_configured(values: Any, actual: str) -> bool:
    if values is None:
        return True
    return actual in {str(value) for value in values}


def _node_type_rule_matches(values: Any, actual: NodeType) -> bool:
    if values is None:
        return True
    return actual.value in {str(value) for value in values}


def _any_event_type_matches(tokens: Any, event_types: set[str]) -> bool:
    if tokens is None:
        return True
    return any(str(token).lower() in event_types for token in tokens)


def _any_token_matches(tokens: Any, text: str) -> bool:
    if tokens is None:
        return True
    return any(str(token).lower() in text for token in tokens)


def _stage(value: str) -> AptStage:
    try:
        return AptStage(value)
    except ValueError as exc:
        raise ValueError(f"unknown APT stage in evidence rule: {value}") from exc


def _is_external_socket(entity: EntityRef) -> bool:
    if entity.node_type != NodeType.SOCKET:
        return False
    host = entity.name.split(":", 1)[0]
    return not (
        host.startswith("10.")
        or host.startswith("192.168.")
        or host.startswith("127.")
        or any(host.startswith(f"172.{second}.") for second in range(16, 32))
        or host in {"localhost", "::1"}
    )


def _highest_degree_node(graph: ProvenanceGraph, node_type: NodeType) -> EntityRef | None:
    candidates = (node.entity for node in graph.nodes.values() if node.entity.node_type == node_type)
    return max(candidates, key=lambda entity: graph.degree(entity.node_id), default=None)
