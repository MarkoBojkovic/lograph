from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Mapping


class NodeType(StrEnum):
    PROCESS = "process"
    FILE = "file"
    SOCKET = "socket"
    USER = "user"
    SERVICE = "service"
    HTTP_RESOURCE = "http_resource"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class EntityRef:
    node_id: str
    node_type: NodeType
    name: str


@dataclass(frozen=True, slots=True)
class RawLogEvent:
    source_type: str
    message: str
    timestamp: str | None = None
    host: str | None = None
    original: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ProvenanceEvent:
    source_type: str
    event_type: str
    subject: EntityRef
    object: EntityRef
    timestamp_ns: int
    host: str | None = None
    raw_message: str = ""
    attributes: Mapping[str, Any] = field(default_factory=dict)
    source_record_id: str | None = None


@dataclass(frozen=True, slots=True)
class ParseIssue:
    source_type: str
    message: str
    reason: str
