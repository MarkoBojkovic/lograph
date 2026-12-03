from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from math import prod
from typing import Any, Iterable, Mapping

from lograph.events import NodeType, ProvenanceEvent
from lograph.evidence import EvidenceEngine, EvidenceRuleSet
from lograph.graph import EdgeKey, ProvenanceGraph
from lograph.graph_risk_types import AptStage, EvidenceFinding


@dataclass(frozen=True, slots=True)
class GraphRiskConfig:
    decay: float = 0.92
    evidence_weight: float = 1.0
    propagation_weight: float = 0.22
    stage_transition_weight: float = 0.35
    propagation_steps: int = 2
    alert_threshold: float = 0.72
    min_reported_risk: float = 0.15
    min_observed_stages: int = 2
    max_explanation_depth: int = 6


@dataclass(slots=True)
class RiskNodeState:
    node_id: str
    risk: float = 0.0
    stage_scores: dict[AptStage, float] = field(default_factory=dict)
    observed_stages: set[AptStage] = field(default_factory=set)
    explanations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "risk": self.risk,
            "stage_scores": {stage.value: score for stage, score in self.stage_scores.items()},
            "observed_stages": sorted(stage.value for stage in self.observed_stages),
            "explanations": list(self.explanations),
        }


@dataclass(frozen=True, slots=True)
class RiskAlert:
    malicious: bool
    score: float
    node_id: str | None
    node_type: str | None
    stages: tuple[str, ...]
    evidence: tuple[dict[str, Any], ...]
    explanation_path: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class GraphRiskResult:
    malicious: bool
    max_score: float
    updated_nodes: int
    updated_node_ids: tuple[str, ...]
    evidence_count: int
    alerts: tuple[RiskAlert, ...]
    evidence: tuple[EvidenceFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "malicious": self.malicious,
            "max_score": self.max_score,
            "updated_nodes": self.updated_nodes,
            "updated_node_ids": list(self.updated_node_ids),
            "evidence_count": self.evidence_count,
            "alerts": [alert.to_dict() for alert in self.alerts],
            "evidence": [finding.to_dict() for finding in self.evidence],
        }


class GraphRiskDetector:
    def __init__(
        self,
        config: GraphRiskConfig | None = None,
        states: Mapping[str, RiskNodeState] | None = None,
        parents: Mapping[str, str] | None = None,
        evidence_rules: EvidenceRuleSet | None = None,
    ) -> None:
        self.config = config or GraphRiskConfig()
        self.evidence_engine = EvidenceEngine(evidence_rules)
        self.states: dict[str, RiskNodeState] = dict(states or {})
        self.parents: dict[str, str] = dict(parents or {})

    def process_events(self, events: Iterable[ProvenanceEvent], graph: ProvenanceGraph) -> GraphRiskResult:
        event_list = list(events)
        if not event_list:
            return GraphRiskResult(False, 0.0, 0, (), 0, (), ())

        evidence = tuple(finding for event in event_list for finding in self.evidence_engine.extract_event_evidence(event)) + tuple(
            self.evidence_engine.extract_graph_evidence(event_list, graph)
        )
        affected = _event_node_ids(event_list) | {finding.node_id for finding in evidence}
        affected = _expand_neighborhood(graph, affected, self.config.propagation_steps)

        self._decay(affected)
        self._inject_evidence(evidence)
        self._propagate(graph, affected)
        self._advance_stage_chains(affected)

        alerts = tuple(self._build_alerts(graph, affected, evidence))
        max_score = max((alert.score for alert in alerts), default=0.0)
        return GraphRiskResult(
            malicious=any(alert.malicious for alert in alerts),
            max_score=max_score,
            updated_nodes=len(affected),
            updated_node_ids=tuple(sorted(affected)),
            evidence_count=len(evidence),
            alerts=alerts,
            evidence=evidence,
        )

    def import_states(self, states: Mapping[str, RiskNodeState], parents: Mapping[str, str] | None = None) -> None:
        self.states.update(states)
        if parents:
            self.parents.update(parents)

    def export_states(self, node_ids: Iterable[str] | None = None) -> dict[str, dict[str, Any]]:
        selected = self.states.keys() if node_ids is None else node_ids
        return {node_id: self.states[node_id].to_dict() for node_id in selected if node_id in self.states}

    def export_parents(self, node_ids: Iterable[str] | None = None) -> dict[str, str]:
        selected = self.parents.keys() if node_ids is None else node_ids
        return {node_id: self.parents[node_id] for node_id in selected if node_id in self.parents}

    def _state(self, node_id: str) -> RiskNodeState:
        state = self.states.get(node_id)
        if state is None:
            state = RiskNodeState(node_id=node_id)
            self.states[node_id] = state
        return state

    def _decay(self, node_ids: Iterable[str]) -> None:
        for node_id in node_ids:
            state = self._state(node_id)
            state.risk *= self.config.decay
            for stage in tuple(state.stage_scores):
                state.stage_scores[stage] *= self.config.decay

    def _inject_evidence(self, evidence: Iterable[EvidenceFinding]) -> None:
        for finding in evidence:
            state = self._state(finding.node_id)
            contribution = self.config.evidence_weight * finding.score
            state.risk = _clip01(_combine_scores(state.risk, contribution))
            state.stage_scores[finding.stage] = _clip01(_combine_scores(state.stage_scores.get(finding.stage, 0.0), contribution))
            state.observed_stages.add(finding.stage)
            state.explanations.append(finding.reason)
            state.explanations = state.explanations[-8:]

    def _propagate(self, graph: ProvenanceGraph, affected: set[str]) -> None:
        for _ in range(self.config.propagation_steps):
            previous = {node_id: self._state(node_id).risk for node_id in affected}
            additions: dict[str, float] = defaultdict(float)
            for edge in _iter_incident_edges(graph, affected):
                left = edge.key.left_id
                right = edge.key.right_id
                left_weight = self._edge_weight(graph, edge.key, left, right)
                right_weight = self._edge_weight(graph, edge.key, right, left)
                if left in previous:
                    additions[right] += self.config.propagation_weight * left_weight * previous[left] / max(1, graph.degree(left))
                    if previous[left] > previous.get(right, 0.0):
                        self.parents[right] = left
                if right in previous:
                    additions[left] += self.config.propagation_weight * right_weight * previous[right] / max(1, graph.degree(right))
                    if previous[right] > previous.get(left, 0.0):
                        self.parents[left] = right
            for node_id, addition in additions.items():
                if node_id in affected:
                    state = self._state(node_id)
                    state.risk = _clip01(_combine_scores(state.risk, addition))

    def _advance_stage_chains(self, affected: Iterable[str]) -> None:
        for node_id in affected:
            state = self._state(node_id)
            previous = dict(state.stage_scores)
            for source, targets in _STAGE_TRANSITIONS.items():
                source_score = previous.get(source, 0.0)
                if source_score <= 0.0:
                    continue
                for target in targets:
                    contribution = source_score * self.config.stage_transition_weight
                    state.stage_scores[target] = _clip01(_combine_scores(state.stage_scores.get(target, 0.0), contribution))

    def _build_alerts(
        self,
        graph: ProvenanceGraph,
        affected: Iterable[str],
        evidence: tuple[EvidenceFinding, ...],
    ) -> list[RiskAlert]:
        evidence_by_node: dict[str, list[EvidenceFinding]] = defaultdict(list)
        for finding in evidence:
            evidence_by_node[finding.node_id].append(finding)

        alerts: list[RiskAlert] = []
        for node_id in affected:
            state = self.states.get(node_id)
            if state is None or state.risk < self.config.min_reported_risk:
                continue
            stages = tuple(stage.value for stage, score in sorted(state.stage_scores.items(), key=lambda item: item[0].value) if score >= self.config.min_reported_risk)
            observed_stage_count = len(state.observed_stages)
            if observed_stage_count < self.config.min_observed_stages:
                continue
            stage_bonus = min(0.25, 0.06 * max(0, len(stages) - 1))
            score = _clip01(_combine_scores(state.risk, stage_bonus))
            if score < self.config.alert_threshold:
                continue
            node = graph.nodes.get(node_id)
            alerts.append(
                RiskAlert(
                    malicious=score >= self.config.alert_threshold,
                    score=score,
                    node_id=node_id,
                    node_type=node.entity.node_type.value if node else None,
                    stages=stages,
                    evidence=tuple(finding.to_dict() for finding in evidence_by_node.get(node_id, ())),
                    explanation_path=self._explanation_path(node_id),
                )
            )
        return sorted(alerts, key=lambda alert: alert.score, reverse=True)

    def _explanation_path(self, node_id: str) -> tuple[str, ...]:
        path = [node_id]
        seen = {node_id}
        current = node_id
        for _ in range(self.config.max_explanation_depth - 1):
            parent = self.parents.get(current)
            if parent is None or parent in seen:
                break
            path.append(parent)
            seen.add(parent)
            current = parent
        return tuple(path)

    def _edge_weight(self, graph: ProvenanceGraph, edge_key: EdgeKey, source_id: str, target_id: str) -> float:
        source = graph.nodes.get(source_id)
        target = graph.nodes.get(target_id)
        source_type = source.entity.node_type if source else NodeType.UNKNOWN
        target_type = target.entity.node_type if target else NodeType.UNKNOWN
        edge = graph.edges.get(edge_key)
        event_types = set(edge.event_types) if edge else set()
        return self.evidence_engine.edge_weight(source_type, target_type, event_types)


def extract_evidence(event: ProvenanceEvent, rules: EvidenceRuleSet | None = None) -> list[EvidenceFinding]:
    return EvidenceEngine(rules).extract_event_evidence(event)


def extract_graph_evidence(
    events: Iterable[ProvenanceEvent],
    graph: ProvenanceGraph,
    rules: EvidenceRuleSet | None = None,
) -> list[EvidenceFinding]:
    return EvidenceEngine(rules).extract_graph_evidence(events, graph)


def _event_node_ids(events: Iterable[ProvenanceEvent]) -> set[str]:
    node_ids: set[str] = set()
    for event in events:
        node_ids.add(event.subject.node_id)
        node_ids.add(event.object.node_id)
    return node_ids


def _expand_neighborhood(graph: ProvenanceGraph, seeds: set[str], depth: int) -> set[str]:
    selected = set(seeds)
    queue = deque((node_id, 0) for node_id in seeds)
    while queue:
        node_id, distance = queue.popleft()
        if distance >= depth:
            continue
        for neighbor in graph.neighbors(node_id):
            if neighbor not in selected:
                selected.add(neighbor)
                queue.append((neighbor, distance + 1))
    return selected


def _iter_incident_edges(graph: ProvenanceGraph, node_ids: set[str]) -> Iterable:
    seen: set[EdgeKey] = set()
    for node_id in node_ids:
        for neighbor_id in graph.neighbors(node_id):
            key = EdgeKey.from_nodes(node_id, neighbor_id)
            if key in seen:
                continue
            seen.add(key)
            edge = graph.edges.get(key)
            if edge is not None:
                yield edge


def _combine_scores(*scores: float) -> float:
    bounded = [_clip01(score) for score in scores if score > 0.0]
    if not bounded:
        return 0.0
    return 1.0 - prod(1.0 - score for score in bounded)


def _clip01(value: float) -> float:
    return max(0.0, min(1.0, value))


_STAGE_TRANSITIONS: dict[AptStage, tuple[AptStage, ...]] = {
    AptStage.RECONNAISSANCE: (AptStage.INITIAL_ACCESS,),
    AptStage.INITIAL_ACCESS: (AptStage.EXECUTION,),
    AptStage.EXECUTION: (
        AptStage.PERSISTENCE,
        AptStage.CREDENTIAL_OR_PRIVILEGE_ACCESS,
        AptStage.COMMAND_AND_CONTROL,
    ),
    AptStage.PERSISTENCE: (AptStage.COMMAND_AND_CONTROL,),
    AptStage.CREDENTIAL_OR_PRIVILEGE_ACCESS: (AptStage.COMMAND_AND_CONTROL, AptStage.EXFILTRATION),
    AptStage.COMMAND_AND_CONTROL: (AptStage.EXFILTRATION,),
}
