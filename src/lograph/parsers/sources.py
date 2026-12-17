from __future__ import annotations

import calendar
import re
import shlex
from datetime import datetime, timezone
from typing import Any

from lograph.events import EntityRef, NodeType, ProvenanceEvent, RawLogEvent

_AUDIT_TS_RE = re.compile(r"msg=audit\((?P<seconds>\d+(?:\.\d+)?):(?P<serial>\d+)\)")
_APACHE_ACCESS_RE = re.compile(
    r'^(?P<remote>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<target>\S+) (?P<protocol>[^"]+)" '
    r"(?P<status>\d{3}) (?P<size>\S+) "
    r'"(?P<referer>[^"]*)" "(?P<agent>[^"]*)"'
)
_APACHE_ERROR_RE = re.compile(
    r"^\[(?P<time>[^\]]+)\] \[(?P<level>[^\]]+)\] "
    r"\[pid (?P<pid>\d+)\](?: \[client (?P<client>[^\]]+)\])? (?P<detail>.*)$"
)
_SYSLOG_RE = re.compile(
    r"^(?P<time>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\S+) "
    r"(?P<host>\S+) (?P<program>[\w./@-]+)(?:\[(?P<pid>\d+)\])?: (?P<body>.*)$"
)
_DPKG_RE = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}) "
    r"(?P<action>\S+) (?P<package>\S+)(?: (?P<detail>.*))?$"
)


def parse_audit(raw: RawLogEvent) -> ProvenanceEvent | None:
    fields = _parse_key_values(raw.message)
    event_type = fields.get("type")
    if event_type is None:
        return None

    pid = fields.get("pid") or "unknown"
    comm = fields.get("comm") or _basename(fields.get("exe")) or f"pid:{pid}"
    subject = EntityRef(f"{_host_prefix(raw)}proc:{pid}", NodeType.PROCESS, comm)

    operation = fields.get("op") or fields.get("SYSCALL") or event_type
    object_ref = _audit_object(raw, fields, operation)
    return ProvenanceEvent(
        source_type=raw.source_type,
        event_type=f"audit.{event_type}",
        subject=subject,
        object=object_ref,
        timestamp_ns=_audit_timestamp_ns(raw),
        host=raw.host,
        raw_message=raw.message,
        attributes=fields,
    )


def parse_apache_access(raw: RawLogEvent) -> ProvenanceEvent | None:
    match = _APACHE_ACCESS_RE.match(raw.message)
    if match is None:
        return None
    parts = match.groupdict()
    remote = parts["remote"]
    target = parts["target"]
    method = parts["method"]

    subject = EntityRef(f"{_host_prefix(raw)}socket:{remote}", NodeType.SOCKET, remote)
    obj_type = NodeType.HTTP_RESOURCE if target.startswith(("/", "*", "http://", "https://")) else NodeType.UNKNOWN
    obj = EntityRef(f"{_host_prefix(raw)}http:{target}", obj_type, target)
    return ProvenanceEvent(
        source_type=raw.source_type,
        event_type=f"http.{method}",
        subject=subject,
        object=obj,
        timestamp_ns=_apache_access_timestamp_ns(parts["time"], raw),
        host=raw.host,
        raw_message=raw.message,
        attributes={
            "method": method,
            "target": target,
            "protocol": parts["protocol"],
            "status": int(parts["status"]),
            "size": None if parts["size"] == "-" else int(parts["size"]),
            "referer": parts["referer"],
            "user_agent": parts["agent"],
        },
    )


def parse_apache_error(raw: RawLogEvent) -> ProvenanceEvent | None:
    match = _APACHE_ERROR_RE.match(raw.message)
    if match is None:
        return None
    parts = match.groupdict()
    pid = parts["pid"]
    client = (parts.get("client") or "unknown").rsplit(":", 1)[0]
    script = _extract_script_path(parts["detail"])

    subject = EntityRef(f"{_host_prefix(raw)}socket:{client}", NodeType.SOCKET, client)
    obj_name = script or f"apache-pid:{pid}"
    obj_type = NodeType.FILE if script else NodeType.PROCESS
    obj_id_prefix = "file" if script else "proc"
    obj = EntityRef(f"{_host_prefix(raw)}{obj_id_prefix}:{obj_name}", obj_type, obj_name)
    return ProvenanceEvent(
        source_type=raw.source_type,
        event_type=f"apache_error.{parts['level']}",
        subject=subject,
        object=obj,
        timestamp_ns=_apache_error_timestamp_ns(parts["time"], raw),
        host=raw.host,
        raw_message=raw.message,
        attributes={"pid": int(pid), "client": parts.get("client"), "detail": parts["detail"]},
    )


def parse_syslog_auth(raw: RawLogEvent) -> ProvenanceEvent | None:
    parsed = _parse_syslog(raw)
    if parsed is None:
        return None
    program, pid, body = parsed
    user_match = re.search(r"user (?P<user>[\w.@-]+)", body)
    user = user_match.group("user") if user_match else "unknown"
    action = "session_open" if "session opened" in body else "session_close" if "session closed" in body else "auth_event"
    return _syslog_event(raw, program, pid, action, EntityRef(f"{_host_prefix(raw)}user:{user}", NodeType.USER, user), {"body": body})


def parse_syslog_system(raw: RawLogEvent) -> ProvenanceEvent | None:
    parsed = _parse_syslog(raw)
    if parsed is None:
        return None
    program, pid, body = parsed

    cron = re.match(r"\((?P<user>[^)]+)\) CMD \((?P<command>.*)\)$", body)
    if cron:
        command = cron.group("command")
        exe = command.split()[0] if command.split() else command
        obj = EntityRef(f"{_host_prefix(raw)}file:{exe}", NodeType.FILE, exe)
        return _syslog_event(raw, program, pid, "cron.cmd", obj, {"user": cron.group("user"), "command": command})

    systemd = re.match(r"(?P<action>Starting|Started|Finished|Stopping|Stopped) (?P<service>[\w@.-]+)", body)
    if systemd:
        service = systemd.group("service")
        obj = EntityRef(f"{_host_prefix(raw)}service:{service}", NodeType.SERVICE, service)
        return _syslog_event(raw, program, pid, f"systemd.{systemd.group('action').lower()}", obj, {"body": body})

    obj = EntityRef(f"{_host_prefix(raw)}service:{program}", NodeType.SERVICE, program)
    return _syslog_event(raw, program, pid, "system.event", obj, {"body": body})


def parse_kernel(raw: RawLogEvent) -> ProvenanceEvent | None:
    parsed = _parse_syslog(raw)
    if parsed is None:
        return None
    program, pid, body = parsed
    action = _kernel_action(body)
    obj = _kernel_object(raw, body, action)
    return _syslog_event(raw, program, pid, f"kernel.{action}", obj, {"body": body})


def parse_dpkg(raw: RawLogEvent) -> ProvenanceEvent | None:
    match = _DPKG_RE.match(raw.message)
    if match is None:
        return None
    parts = match.groupdict()
    package = _normalize_package_name(parts["package"])
    subject = EntityRef(f"{_host_prefix(raw)}proc:dpkg", NodeType.PROCESS, "dpkg")
    obj = EntityRef(f"{_host_prefix(raw)}package:{package}", NodeType.SERVICE, package)
    return ProvenanceEvent(
        source_type=raw.source_type,
        event_type=f"dpkg.{parts['action']}",
        subject=subject,
        object=obj,
        timestamp_ns=_datetime_timestamp_ns(parts["time"], "%Y-%m-%d %H:%M:%S", raw),
        host=raw.host,
        raw_message=raw.message,
        attributes={"action": parts["action"], "package": package, "detail": parts.get("detail") or ""},
    )


def parse_apt_history(raw: RawLogEvent) -> ProvenanceEvent | None:
    fields = _parse_apt_history_fields(raw.message)
    if not fields:
        return None
    command = fields.get("Commandline") or "apt"
    action, packages = _apt_history_action_and_packages(fields, command)
    requested_by = fields.get("Requested-By")
    user = _apt_requested_user(requested_by)
    if user:
        subject = EntityRef(f"{_host_prefix(raw)}user:{user}", NodeType.USER, user)
    else:
        subject = EntityRef(f"{_host_prefix(raw)}proc:apt", NodeType.PROCESS, "apt")
    package = packages[0] if packages else command
    obj_type = NodeType.SERVICE if packages else NodeType.PROCESS
    obj_prefix = "package" if packages else "command"
    obj = EntityRef(f"{_host_prefix(raw)}{obj_prefix}:{package}", obj_type, package)
    return ProvenanceEvent(
        source_type=raw.source_type,
        event_type=f"apt.{action}",
        subject=subject,
        object=obj,
        timestamp_ns=_datetime_timestamp_ns(fields.get("Start-Date"), "%Y-%m-%d %H:%M:%S", raw),
        host=raw.host,
        raw_message=raw.message,
        attributes={
            "commandline": command,
            "requested_by": requested_by,
            "packages": packages,
            "start_date": fields.get("Start-Date"),
            "end_date": fields.get("End-Date"),
        },
    )


def parse_mail(raw: RawLogEvent) -> ProvenanceEvent | None:
    parsed = _parse_syslog(raw)
    if parsed is None:
        return None
    program, pid, body = parsed
    action = _mail_action(program, body)
    obj = _mail_object(raw, body, action)
    return _syslog_event(raw, program, pid, f"mail.{action}", obj, {"program": program, "body": body})


def _parse_key_values(message: str) -> dict[str, str]:
    normalized = message.replace("\x1d", " ")
    try:
        tokens = shlex.split(normalized)
    except ValueError:
        tokens = normalized.split()
    fields: dict[str, str] = {}
    for token in tokens:
        if "=" not in token:
            continue
        key, value = token.split("=", 1)
        fields[key] = value
    nested = fields.get("msg")
    if nested:
        for token in nested.split():
            if "=" not in token:
                continue
            key, value = token.split("=", 1)
            fields.setdefault(key, value.strip('"'))
    return fields


def _audit_object(raw: RawLogEvent, fields: dict[str, str], operation: str) -> EntityRef:
    if fields.get("acct"):
        user = fields["acct"]
        return EntityRef(f"{_host_prefix(raw)}user:{user}", NodeType.USER, user)
    if fields.get("exe"):
        exe = fields["exe"]
        return EntityRef(f"{_host_prefix(raw)}file:{exe}", NodeType.FILE, exe)
    if fields.get("addr") and fields["addr"] not in ("?", "(none)"):
        addr = fields["addr"]
        return EntityRef(f"{_host_prefix(raw)}socket:{addr}", NodeType.SOCKET, addr)
    return EntityRef(f"{_host_prefix(raw)}event:{operation}", NodeType.UNKNOWN, operation)


def _syslog_event(
    raw: RawLogEvent,
    program: str,
    pid: str | None,
    event_type: str,
    obj: EntityRef,
    attributes: dict[str, Any],
) -> ProvenanceEvent:
    host = raw.host or _syslog_host(raw)
    namespaced_raw = raw if host == raw.host else RawLogEvent(raw.source_type, raw.message, raw.timestamp, host, raw.original)
    process_id = pid or program
    subject = EntityRef(f"{_host_prefix(namespaced_raw)}proc:{process_id}", NodeType.PROCESS, program)
    namespaced_obj = _namespace_entity(obj, namespaced_raw)
    return ProvenanceEvent(
        source_type=raw.source_type,
        event_type=event_type,
        subject=subject,
        object=namespaced_obj,
        timestamp_ns=_iso_timestamp_ns(raw.timestamp),
        host=host,
        raw_message=raw.message,
        attributes=attributes,
    )


def _parse_syslog(raw: RawLogEvent) -> tuple[str, str | None, str] | None:
    match = _SYSLOG_RE.match(raw.message)
    if match is None:
        return None
    return match.group("program"), match.group("pid"), match.group("body")


def _kernel_action(body: str) -> str:
    lowered = body.lower()
    if "audit:" in lowered:
        return "audit"
    if "apparmor=" in lowered:
        return "apparmor"
    if "segfault" in lowered:
        return "segfault"
    if "blocked" in lowered or "denied" in lowered or "drop" in lowered:
        return "blocked"
    if "usb " in lowered:
        return "usb"
    if "link is up" in lowered or "link is down" in lowered:
        return "network"
    if "mounted" in lowered or "filesystem" in lowered:
        return "filesystem"
    return "event"


def _kernel_object(raw: RawLogEvent, body: str, action: str) -> EntityRef:
    device = re.search(r"\b(dev|device|name)=(?P<value>[\w./:-]+)", body)
    if device:
        value = device.group("value")
        return EntityRef(f"{_host_prefix(raw)}file:{value}", NodeType.FILE, value)
    interface = re.search(r"\b(?P<iface>e(?:n|th)\w+|wlan\d+|lo):", body)
    if interface:
        value = interface.group("iface")
        return EntityRef(f"{_host_prefix(raw)}socket:{value}", NodeType.SOCKET, value)
    process = re.search(r"\b(?:comm|process)=\"?(?P<process>[\w./-]+)\"?", body)
    if process:
        value = process.group("process")
        return EntityRef(f"{_host_prefix(raw)}proc:{value}", NodeType.PROCESS, value)
    return EntityRef(f"{_host_prefix(raw)}event:kernel.{action}", NodeType.UNKNOWN, action)


def _parse_apt_history_fields(message: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in message.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        if key:
            fields[key] = value.strip()
    return fields


def _apt_history_action_and_packages(fields: dict[str, str], command: str) -> tuple[str, list[str]]:
    for field_name, action in (
        ("Install", "install"),
        ("Upgrade", "upgrade"),
        ("Remove", "remove"),
        ("Purge", "purge"),
        ("Downgrade", "downgrade"),
    ):
        if fields.get(field_name):
            return action, _parse_apt_package_list(fields[field_name])
    lowered = command.lower()
    for action in ("install", "upgrade", "remove", "purge", "autoremove"):
        if re.search(rf"\b{action}\b", lowered):
            return action, []
    return "history", []


def _parse_apt_package_list(value: str) -> list[str]:
    packages: list[str] = []
    for item in value.split(","):
        token = item.strip().split(" ", 1)[0]
        if token:
            packages.append(_normalize_package_name(token))
    return packages


def _apt_requested_user(value: str | None) -> str | None:
    if not value:
        return None
    return value.split("(", 1)[0].strip() or None


def _mail_action(program: str, body: str) -> str:
    lowered = body.lower()
    if "sasl_method=" in lowered or "authentication failure" in lowered:
        return "auth"
    if "connect from" in lowered:
        return "connect"
    if "disconnect from" in lowered:
        return "disconnect"
    if "from=<" in lowered:
        return "from"
    if "to=<" in lowered:
        return "to"
    if "status=sent" in lowered:
        return "sent"
    if "status=bounced" in lowered or "reject:" in lowered:
        return "rejected"
    return _basename(program) or "event"


def _mail_object(raw: RawLogEvent, body: str, action: str) -> EntityRef:
    address = re.search(r"\b(?:from|to)=<(?P<address>[^>]+)>", body)
    if address:
        value = address.group("address") or "empty-address"
        return EntityRef(f"{_host_prefix(raw)}user:{value}", NodeType.USER, value)
    relay = re.search(r"\b(?:connect from|disconnect from|relay=)(?P<relay>[^\s,\[]+)", body)
    if relay:
        value = relay.group("relay")
        return EntityRef(f"{_host_prefix(raw)}socket:{value}", NodeType.SOCKET, value)
    return EntityRef(f"{_host_prefix(raw)}event:mail.{action}", NodeType.UNKNOWN, action)


def _audit_timestamp_ns(raw: RawLogEvent) -> int:
    match = _AUDIT_TS_RE.search(raw.message)
    if match is not None:
        return int(float(match.group("seconds")) * 1_000_000_000)
    return _iso_timestamp_ns(raw.timestamp)


def _apache_access_timestamp_ns(value: str, raw: RawLogEvent) -> int:
    try:
        dt = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return _iso_timestamp_ns(raw.timestamp)
    return int(dt.timestamp() * 1_000_000_000)


def _apache_error_timestamp_ns(value: str, raw: RawLogEvent) -> int:
    try:
        no_microseconds = value.split(".")[0]
        dt = datetime.strptime(no_microseconds, "%a %b %d %H:%M:%S %Y")
        seconds = calendar.timegm(dt.timetuple())
        if "." in value:
            fraction = value.split(".", 1)[1].split()[0]
            return seconds * 1_000_000_000 + int(fraction.ljust(9, "0")[:9])
        return seconds * 1_000_000_000
    except ValueError:
        return _iso_timestamp_ns(raw.timestamp)


def _datetime_timestamp_ns(value: str | None, fmt: str, raw: RawLogEvent) -> int:
    if not value:
        return _iso_timestamp_ns(raw.timestamp)
    normalized = re.sub(r"\s+", " ", value.strip())
    try:
        dt = datetime.strptime(normalized, fmt)
    except ValueError:
        return _iso_timestamp_ns(raw.timestamp)
    dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1_000_000_000)


def _iso_timestamp_ns(value: str | None) -> int:
    if not value:
        return 0
    normalized = value.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return 0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1_000_000_000)


def _host_prefix(raw: RawLogEvent) -> str:
    return f"host:{raw.host}:" if raw.host else "host:unknown:"


def _syslog_host(raw: RawLogEvent) -> str | None:
    match = _SYSLOG_RE.match(raw.message)
    if match is None:
        return None
    return match.group("host")


def _namespace_entity(entity: EntityRef, raw: RawLogEvent) -> EntityRef:
    prefix = _host_prefix(raw)
    if entity.node_id.startswith(prefix):
        return entity
    if entity.node_id.startswith("host:") and not entity.node_id.startswith("host:unknown:"):
        return entity
    if entity.node_id.startswith("host:unknown:"):
        return EntityRef(prefix + entity.node_id.removeprefix("host:unknown:"), entity.node_type, entity.name)
    return EntityRef(prefix + entity.node_id, entity.node_type, entity.name)


def _basename(path: str | None) -> str | None:
    if not path:
        return None
    return path.rstrip("/").rsplit("/", 1)[-1] or path


def _normalize_package_name(value: str) -> str:
    return value.split(":", 1)[0].strip() or value


def _extract_script_path(detail: str) -> str | None:
    match = re.search(r"script '([^']+)'", detail)
    return match.group(1) if match else None
