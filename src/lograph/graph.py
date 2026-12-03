from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable

from lograph.events import EntityRef, NodeType, ProvenanceEvent


@dataclass(frozen=True, slots=True)
class EdgeKey:
    left_id: str
    right_id: str

    @classmethod
    def from_nodes(cls, first_id: str, second_id: str) -> "EdgeKey":
        left, right = sorted((first_id, second_id))
        return cls(left, right)


@dataclass(slots=True)
class GraphNode:
    entity: EntityRef
    first_seen_ns: int
    last_seen_ns: int
    event_count: int = 0

    def observe(self, timestamp_ns: int) -> None:
        if self.first_seen_ns == 0 or (timestamp_ns and timestamp_ns < self.first_seen_ns):
            self.first_seen_ns = timestamp_ns
        if timestamp_ns > self.last_seen_ns:
            self.last_seen_ns = timestamp_ns
        self.event_count += 1


@dataclass(slots=True)
class GraphEdge:
    key: EdgeKey
    first_seen_ns: int
    last_seen_ns: int
    event_count: int = 0
    event_types: Counter[str] = field(default_factory=Counter)
    source_types: Counter[str] = field(default_factory=Counter)
    event_source_counts: Counter[tuple[str, str]] = field(default_factory=Counter)

    def observe(self, event: ProvenanceEvent) -> None:
        if self.first_seen_ns == 0 or (event.timestamp_ns and event.timestamp_ns < self.first_seen_ns):
            self.first_seen_ns = event.timestamp_ns
        if event.timestamp_ns > self.last_seen_ns:
            self.last_seen_ns = event.timestamp_ns
        self.event_count += 1
        self.event_types[event.event_type] += 1
        self.source_types[event.source_type] += 1
        self.event_source_counts[(event.event_type, event.source_type)] += 1


@dataclass(frozen=True, slots=True)
class GraphSummary:
    node_count: int
    edge_count: int
    interaction_count: int
    node_types: dict[str, int]
    edge_sources: dict[str, int]
    top_edge_event_types: dict[str, int]


class ProvenanceGraph:
    def __init__(self) -> None:
        self.nodes: dict[str, GraphNode] = {}
        self.edges: dict[EdgeKey, GraphEdge] = {}
        self.adjacency: dict[str, set[str]] = {}
        self.interaction_count = 0

    def add_event(self, event: ProvenanceEvent) -> None:
        self._add_entity(event.subject, event.timestamp_ns)
        self._add_entity(event.object, event.timestamp_ns)

        key = EdgeKey.from_nodes(event.subject.node_id, event.object.node_id)
        edge = self.edges.get(key)
        if edge is None:
            edge = GraphEdge(key=key, first_seen_ns=event.timestamp_ns, last_seen_ns=event.timestamp_ns)
            self.edges[key] = edge
            self.adjacency[event.subject.node_id].add(event.object.node_id)
            self.adjacency[event.object.node_id].add(event.subject.node_id)
        edge.observe(event)
        self.interaction_count += 1

    def ingest(self, events: Iterable[ProvenanceEvent]) -> None:
        for event in events:
            self.add_event(event)

    def neighbors(self, node_id: str) -> set[str]:
        return set(self.adjacency.get(node_id, set()))

    def degree(self, node_id: str) -> int:
        return len(self.adjacency.get(node_id, set()))

    def summary(self, top_limit: int = 10) -> GraphSummary:
        node_types = Counter(node.entity.node_type.value for node in self.nodes.values())
        edge_sources: Counter[str] = Counter()
        edge_event_types: Counter[str] = Counter()
        for edge in self.edges.values():
            edge_sources.update(edge.source_types)
            edge_event_types.update(edge.event_types)
        return GraphSummary(
            node_count=len(self.nodes),
            edge_count=len(self.edges),
            interaction_count=self.interaction_count,
            node_types=dict(node_types),
            edge_sources=dict(edge_sources),
            top_edge_event_types=dict(edge_event_types.most_common(top_limit)),
        )

    def _add_entity(self, entity: EntityRef, timestamp_ns: int) -> None:
        existing = self.nodes.get(entity.node_id)
        if existing is None:
            self.nodes[entity.node_id] = GraphNode(
                entity=entity,
                first_seen_ns=timestamp_ns,
                last_seen_ns=timestamp_ns,
                event_count=1,
            )
            self.adjacency[entity.node_id] = set()
        else:
            existing.observe(timestamp_ns)


def build_provenance_graph(events: Iterable[ProvenanceEvent]) -> ProvenanceGraph:
    graph = ProvenanceGraph()
    graph.ingest(events)
    return graph


def infer_node_type(name: str) -> NodeType:
    if name.startswith("/") or "/" in name:
        return NodeType.FILE
    if ":" in name or _looks_like_ip(name):
        return NodeType.SOCKET
    return NodeType.UNKNOWN


def _looks_like_ip(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False
