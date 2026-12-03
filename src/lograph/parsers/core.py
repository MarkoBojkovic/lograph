from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterable, Mapping

from lograph.events import ParseIssue, ProvenanceEvent, RawLogEvent
from lograph.parsers.sources import (
    parse_apache_access,
    parse_apache_error,
    parse_apt_history,
    parse_audit,
    parse_dpkg,
    parse_kernel,
    parse_mail,
    parse_syslog_auth,
    parse_syslog_system,
)


_PARSERS = {
    "audit": parse_audit,
    "apache_access": parse_apache_access,
    "apache_error": parse_apache_error,
    "apt_history": parse_apt_history,
    "auth": parse_syslog_auth,
    "dpkg": parse_dpkg,
    "kernel": parse_kernel,
    "mail": parse_mail,
    "system": parse_syslog_system,
}


@dataclass(slots=True)
class ParseResult:
    events: list[ProvenanceEvent] = field(default_factory=list)
    issues: list[ParseIssue] = field(default_factory=list)

    source_records: dict[str, Mapping[str, Any]] = field(default_factory=dict)

    @property
    def parsed_count(self) -> int:
        return len(self.events)

    @property
    def issue_count(self) -> int:
        return len(self.issues)

    def counts_by_source(self) -> dict[str, int]:
        return dict(Counter(event.source_type for event in self.events))

    def counts_by_event_type(self) -> dict[str, int]:
        return dict(Counter(event.event_type for event in self.events))


def parse_grouped_json(path: Path) -> ParseResult:
    contents = path.read_bytes()
    digest = hashlib.sha256(contents).hexdigest()
    data = json.loads(contents.decode("utf-8"))

    result = ParseResult()
    for pointer, raw in _located_records(data):
        record_id = f"sha256:{digest}#{pointer}"
        result.source_records[record_id] = raw.original
        parsed = parse_raw_event(raw)
        if parsed is None:
            result.issues.append(ParseIssue(raw.source_type, raw.message, "unrecognized log format"))
        else:
            result.events.append(replace(parsed, source_record_id=record_id))
    return result


def iter_grouped_json_events(data: Any) -> Iterable[RawLogEvent]:
    for _, raw in _located_records(data):
        yield raw


def _located_records(data: Any) -> Iterable[tuple[str, RawLogEvent]]:
    """Yield a JSON Pointer into the input alongside each original record."""
    if isinstance(data, Mapping):
        for source_type, rows in data.items():
            group = source_type.replace("~", "~0").replace("/", "~1")
            if isinstance(rows, list):
                for index, row in enumerate(rows):
                    yield f"/{group}/{index}", raw_event_from_mapping(source_type, row)
            elif isinstance(rows, Mapping):
                yield f"/{group}", raw_event_from_mapping(source_type, rows)
    elif isinstance(data, list):
        for index, row in enumerate(data):
            if isinstance(row, Mapping):
                source_type = str(row.get("log_type") or row.get("source_type") or "unknown")
                yield f"/{index}", raw_event_from_mapping(source_type, row)


def raw_event_from_mapping(source_type: str, row: Mapping[str, Any]) -> RawLogEvent:
    event = row.get("event")
    event_original = event.get("original") if isinstance(event, Mapping) else None
    message = str(row.get("message") or event_original or "")
    host = row.get("host")
    host_name = host.get("name") if isinstance(host, Mapping) else None
    timestamp = row.get("@timestamp")
    return RawLogEvent(
        source_type=str(row.get("log_type") or source_type),
        message=message,
        timestamp=str(timestamp) if timestamp is not None else None,
        host=str(host_name) if host_name is not None else None,
        original=row,
    )


def parse_raw_event(raw: RawLogEvent) -> ProvenanceEvent | None:
    parser = _PARSERS.get(raw.source_type)
    if parser is None:
        return None
    return parser(raw)
