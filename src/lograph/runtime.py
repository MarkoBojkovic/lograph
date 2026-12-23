from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any, Iterable, Mapping

from lograph.config import RuntimeConfig
from lograph.events import NodeType
from lograph.evidence import EvidenceEngine, EvidenceRuleSet
from lograph.graph import ProvenanceGraph, build_provenance_graph
from lograph.graph_risk import GraphRiskConfig, GraphRiskDetector
from lograph.parsers.core import parse_raw_event, raw_event_from_mapping
from lograph.storage.postgres import PostgresStateRepository


@dataclass(frozen=True, slots=True)
class RuntimeInputMessage:
    source_type: str
    payload: Mapping[str, Any]
    key: str | None = None

    @classmethod
    def from_json_bytes(cls, data: bytes) -> "RuntimeInputMessage":
        decoded = json.loads(data.decode("utf-8"))
        if not isinstance(decoded, Mapping):
            raise ValueError("runtime input message must be a JSON object")
        return cls.from_mapping(decoded)

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> "RuntimeInputMessage":
        payload = data.get("payload")
        if isinstance(payload, Mapping):
            source_type = str(data.get("source_type") or data.get("log_type") or payload.get("log_type") or payload.get("source_type") or "unknown")
            key = data.get("key")
            return cls(source_type=source_type, payload=payload, key=str(key) if key is not None else None)
        source_type = str(data.get("source_type") or data.get("log_type") or "unknown")
        key = data.get("key")
        return cls(source_type=source_type, payload=data, key=str(key) if key is not None else None)


@dataclass(frozen=True, slots=True)
class RuntimeOutputMessage:
    status: str
    key: str | None
    parsed: bool
    event_type: str | None = None
    parse_issue: str | None = None
    malicious: bool = False
    risk_score: float = 0.0
    evidence_count: int = 0
    updated_nodes: int = 0
    alerts: tuple[dict[str, Any], ...] = ()
    evidence: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json_bytes(self) -> bytes:
        return (json.dumps(self.to_dict(), sort_keys=True) + "\n").encode("utf-8")


@dataclass(frozen=True, slots=True)
class RuntimeProcessorOptions:
    state_backend: str = "memory"
    reuse_stream_connection: bool = False


class _EventEvidenceEngine(EvidenceEngine):
    """Memoize identical rule lookups only within this delivery attempt."""

    def __init__(self, rules: EvidenceRuleSet):
        super().__init__(rules)
        self._weights: dict[tuple[NodeType, NodeType, frozenset[str]], float] = {}

    def edge_weight(self, source_type: NodeType, target_type: NodeType, event_types: Iterable[str]) -> float:
        key = (source_type, target_type, frozenset(event_types))
        weight = self._weights.get(key)
        if weight is None:
            weight = super().edge_weight(*key)
            if len(self._weights) < 512:
                self._weights[key] = weight
        return weight


@dataclass(slots=True)
class GraphRiskRuntimeProcessor:
    config: RuntimeConfig
    options: RuntimeProcessorOptions = field(default_factory=RuntimeProcessorOptions)
    repository: PostgresStateRepository | None = field(init=False, default=None)
    graph: ProvenanceGraph = field(init=False, default_factory=ProvenanceGraph)
    detector: GraphRiskDetector = field(init=False)

    def __post_init__(self) -> None:
        if self.options.state_backend not in {"memory", "postgres"}:
            raise ValueError("state_backend must be memory or postgres")
        risk_config = GraphRiskConfig(**asdict(self.config.graph_risk))
        rules = EvidenceRuleSet.from_path(Path(self.config.evidence_rules_path)) if self.config.evidence_rules_path else None
        self.detector = GraphRiskDetector(risk_config, evidence_rules=rules)
        if self.options.state_backend == "postgres":
            self.repository = PostgresStateRepository(
                self.config.database, reuse_stream_connection=self.options.reuse_stream_connection,
            )

    def process_json_bytes(self, data: bytes) -> list[RuntimeOutputMessage]:
        return [self.process_message(RuntimeInputMessage.from_json_bytes(data))]

    def process_mapping(self, data: Mapping[str, Any]) -> list[RuntimeOutputMessage]:
        return [self.process_message(RuntimeInputMessage.from_mapping(data))]

    def process_message(
        self, message: RuntimeInputMessage, *, source_record_id: str | None = None,
        transaction_repository: PostgresStateRepository | None = None,
    ) -> RuntimeOutputMessage:
        timing = transaction_repository.timing if transaction_repository is not None else None
        raw = raw_event_from_mapping(message.source_type, message.payload)
        try:
            event = parse_raw_event(raw)
        except (ValueError, OverflowError) as exc:
            # Record the failure without exposing input text or masking storage errors.
            return RuntimeOutputMessage(
                status="parse_error",
                key=message.key,
                parsed=False,
                parse_issue=f"parser rejected input ({type(exc).__name__})",
            )
        if event is None:
            return RuntimeOutputMessage(
                status="parse_error",
                key=message.key,
                parsed=False,
                parse_issue="unrecognized log format",
            )

        if timing:
            timing.mark("parse")
        if source_record_id is not None:
            event = replace(event, source_record_id=source_record_id)
        repository = transaction_repository or self.repository
        detector = self.detector
        if repository is None:
            self.graph.add_event(event)
            graph = self.graph
        else:
            repository.persist_graph(build_provenance_graph((event,)))
            if timing:
                timing.mark("graph_write")
            graph = repository.load_neighborhood_graph({event.subject.node_id, event.object.node_id})
            if timing:
                timing.mark("graph_read")
            states, parents = repository.load_risk_states(set(graph.nodes))
            if transaction_repository is not None:
                # A failed transaction must leave no cached state for the next delivery.
                rules = detector.evidence_engine.rules
                detector = GraphRiskDetector(detector.config, evidence_rules=rules)
                detector.evidence_engine = _EventEvidenceEngine(rules)
            detector.import_states(states, parents)
            if timing:
                timing.mark("risk_read")
        result = detector.process_events((event,), graph)
        if timing:
            timing.mark("detect")
        if repository is not None:
            repository.persist_risk_states(
                detector.export_states(result.updated_node_ids),
                detector.export_parents(result.updated_node_ids),
            )
            if timing:
                timing.mark("risk_write")
        return RuntimeOutputMessage(
            status="processed",
            key=message.key,
            parsed=True,
            event_type=event.event_type,
            malicious=result.malicious,
            risk_score=result.max_score,
            evidence_count=result.evidence_count,
            updated_nodes=result.updated_nodes,
            alerts=tuple(alert.to_dict() for alert in result.alerts),
            evidence=tuple(finding.to_dict() for finding in result.evidence),
        )


# Backward-compatible name for the Numaflow adapter and older tests.
LographRuntimeProcessor = GraphRiskRuntimeProcessor


def runtime_input_schema() -> dict[str, Any]:
    return {
        "key": "string|null; should usually be host_id for partitioned state",
        "source_type": "audit|apache_access|apache_error|auth|system|...",
        "payload": "object|null; if omitted, the whole message is treated as the log payload",
    }


def runtime_output_schema() -> dict[str, Any]:
    return {
        "status": "processed|parse_error",
        "key": "string|null",
        "parsed": "bool",
        "event_type": "string|null",
        "parse_issue": "string|null",
        "malicious": "bool",
        "risk_score": "float in [0,1]",
        "evidence_count": "int",
        "updated_nodes": "int",
        "alerts": "array[object]",
        "evidence": "array[object]",
    }


def iter_jsonl_runtime_outputs(
    lines: Iterable[str],
    processor: GraphRiskRuntimeProcessor,
    flush_final: bool = True,
) -> Iterable[RuntimeOutputMessage]:
    del flush_final
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        for output in processor.process_json_bytes(stripped.encode("utf-8")):
            yield output
