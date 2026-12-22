"""One LoGraph installation per database. Only aggregate measurements leave the collector."""
import argparse
import json
import logging
import re
import signal
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

import psycopg
from confluent_kafka import ConsumerGroupTopicPartitions, TopicCollection, TopicPartition
from confluent_kafka.admin import AdminClient, OffsetSpec

NS = "numaflow-dev"
PIPE = "lograph-trace"
GROUP = "lograph-trace-v1"
TOPIC = "ml-input-logs"
SA = Path("/var/run/secrets/kubernetes.io/serviceaccount")
CORE = "/api/v1/namespaces/" + NS + "/pods"
METRICS = "/apis/metrics.k8s.io/v1beta1/namespaces/" + NS + "/pods/"
SELECTOR = "numaflow.numaproj.io/pipeline-name=" + PIPE
STOP = threading.Event()
FIELDS = ("kafka_members", "kafka_assigned", "kafka_partitions", "committed", "log_end",
          "kafka_lag", "pending", "pending_at", "cpu_m", "memory_bytes", "metrics_at",
          "ready_pods", "pods", "restarts", "input_ready", "mapper_ready", "mapper_pod",
          "input_pod", "mapper_restarts", "input_restarts", "nodes", "edges", "risk_states",
          "schema_bytes", "issues")


def read_api(path, **params):
    # Re-read projected tokens after rotation. Never print responses or tokens on failure.
    token = (SA / "token").read_text().strip()
    req = Request("https://kubernetes.default.svc" + path + "?" + urlencode(params),
                  headers={"Authorization": "Bearer " + token})
    ctx = ssl.create_default_context(cafile=str(SA / "ca.crt"))
    with urlopen(req, timeout=5, context=ctx) as res:
        body = res.read(2_000_001)
        if len(body) > 2_000_000:
            raise ValueError("Response too large")
        return body.decode()


def kafka_sample(client):
    deadline = time.monotonic() + 20

    def fetch(future):
        return future.result(timeout=max(0.1, deadline - time.monotonic()))

    desc = client.describe_consumer_groups([GROUP], request_timeout=8)[GROUP]
    topic = fetch(client.describe_topics(TopicCollection([TOPIC]), request_timeout=8)[TOPIC])
    parts = {p.id for p in topic.partitions}
    if not parts:
        raise ValueError("No partitions")
    req = ConsumerGroupTopicPartitions(GROUP, [TopicPartition(TOPIC, p) for p in parts])
    offsets = client.list_consumer_group_offsets([req], request_timeout=8)[GROUP]
    group = fetch(desc)
    assigned = {tp.partition for m in group.members for tp in m.assignment.topic_partitions
                if tp.topic == TOPIC}
    data = dict(kafka_members=len(group.members), kafka_assigned=len(parts & assigned),
                kafka_partitions=len(parts))
    commits = {tp.partition: tp.offset for tp in fetch(offsets).topic_partitions
               if tp.topic == TOPIC and tp.error is None and tp.offset >= 0}
    futures = client.list_offsets({TopicPartition(TOPIC, p): OffsetSpec.latest()
                                   for p in parts}, request_timeout=8)
    ends = {tp.partition: fetch(fut).offset for tp, fut in futures.items()}
    if set(ends) == parts and min(ends.values()) >= 0:
        data["log_end"] = sum(ends.values())
        if set(commits) == parts and all(commits[p] <= ends[p] for p in parts):
            data.update(committed=sum(commits.values()),
                        kafka_lag=sum(ends[p] - commits[p] for p in parts))
    return data


def timestamp(text):
    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("No timezone")
    return dt


def check_age(dt, now, max_seconds):
    if not -15 <= (now - dt).total_seconds() <= max_seconds:
        raise ValueError("Old sample")


def pending_sample(lines, now):
    # One mapper partition in this installation. Only use fresh, timestamped observations.
    pattern = re.compile(r'Pending messages Some\((\d+)\), partition: '
                         + re.escape(NS + "-" + PIPE + "-lograph-0") + r'(?![\w-])')
    for line in reversed(lines.splitlines()):
        match = pattern.search(line)
        if match:
            dt = timestamp(line.split()[0])
            check_age(dt, now, 150)
            return dict(pending=int(match.group(1)), pending_at=dt)
    raise ValueError("No fresh pending measurement")


def quantity(text):
    m = re.fullmatch(r'([0-9]+(?:\.[0-9]+)?)([numkKMGTEP]i?|)', text)
    if not m:
        raise ValueError("Unknown resource quantity")
    suffix = m[2]
    if suffix in ("n", "u", "m", ""):
        return Decimal(m[1]) * Decimal({"n":"1e-9","u":"1e-6","m":"1e-3","":"1"}[suffix])
    power = "KMGTPE".index(suffix[0].upper()) + 1
    return Decimal(m[1]) * (1024 if suffix.endswith("i") else 1000)**power


def resources(obj, now):
    dt = timestamp(obj["timestamp"])
    check_age(dt, now, 150)
    usage = next(c["usage"] for c in obj["containers"] if c["name"] == "udf")
    return dict(cpu_m=float(quantity(usage["cpu"]) * 1000),
                memory_bytes=int(quantity(usage["memory"])), metrics_at=dt)


def pod_status(items):
    active = [p for p in items if not p["metadata"].get("deletionTimestamp")
              and p["status"].get("phase") not in ("Succeeded", "Failed")]

    def ready(p):
        return any(c["type"] == "Ready" and c["status"] == "True"
                   for c in p["status"].get("conditions", []))

    def restarts(p):
        return sum(c["restartCount"] for c in p["status"].get("containerStatuses", []))

    data = dict(pods=len(active), ready_pods=sum(map(ready, active)),
                restarts=sum(map(restarts, active)))
    for label, key in [("lograph", "mapper"), ("in", "input")]:
        pods = [p for p in active if p["metadata"]["labels"].get(
            "numaflow.numaproj.io/vertex-name") == label]
        data[key + "_ready"] = len(pods) == 1 and ready(pods[0])
        if len(pods) == 1:
            data[key + "_pod"] = pods[0]["metadata"]["name"]
            data[key + "_restarts"] = restarts(pods[0])
    return data


def utcnow():
    return datetime.now(timezone.utc)


def collect(client, api=read_api):
    data, issues = {}, []

    def measure(label, call):
        try:
            data.update(call())
        except Exception as exc:
            # Don't leak log payloads, environment values or connection strings.
            issues.append(label)
            logging.warning("%s unavailable (%s)", label, type(exc).__name__)

    with ThreadPoolExecutor(max_workers=1) as executor:
        k = executor.submit(kafka_sample, client)
        measure("pods", lambda: pod_status(json.loads(api(CORE, labelSelector=SELECTOR))["items"]))
        pod = data.get("mapper_pod")
        if pod:
            measure("pending", lambda: pending_sample(
                api(CORE + "/" + pod + "/log", container="numa", sinceSeconds=160,
                    tailLines=2500, timestamps="true", limitBytes=500000), utcnow()))
            measure("resources", lambda: resources(json.loads(api(METRICS + pod)), utcnow()))
        elif "pods" not in issues:
            issues.append("mapper_count")
        measure("kafka", k.result)
    if "kafka" not in issues and "kafka_lag" not in data:
        issues.append("offsets")
    if data.get("input_pod") is None and "pods" not in issues:
        issues.append("input_count")
    data["issues"] = issues
    return data


def save(data):
    with psycopg.connect(connect_timeout=6, application_name="lograph-monitor",
                         options="-c statement_timeout=8000 -c lock_timeout=2000",
                         autocommit=True) as conn:
        try:
            row = conn.execute("SELECT nodes,edges,risk_states,schema_bytes "
                               "FROM lograph_monitor.graph_snapshot").fetchone()
            # The view returns no row between scheduled graph snapshots.
            if row is not None:
                data.update(zip(("nodes", "edges", "risk_states", "schema_bytes"), row))
        except psycopg.Error:
            data["issues"].append("graph")
        try:
            # The view exposes only samples older than 30 days.
            conn.execute("DELETE FROM lograph_monitor.expired_samples")
        except psycopg.Error:
            data["issues"].append("retention")
        insert = ("INSERT INTO lograph_monitor.samples (" + ", ".join(FIELDS) + ") VALUES ("
                  + ", ".join(["%s"] * len(FIELDS)) + ") ON CONFLICT DO NOTHING")
        return conn.execute(insert, [data.get(key) for key in FIELDS]).rowcount


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true", help="Collect and store one sample")
    parser.add_argument("--dry-run", action="store_true", help="One infrastructure sample, no database access")
    args = parser.parse_args()
    logging.basicConfig(format="%(asctime)s %(levelname)s %(message)s", level=logging.INFO)
    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    signal.signal(signal.SIGINT, lambda *_: STOP.set())
    client = AdminClient({"bootstrap.servers": "sentai-kafka-kafka-bootstrap.strimzi:9092",
                          "client.id": "lograph-monitor", "allow.auto.create.topics": False,
                          "socket.timeout.ms": 7000})
    while not STOP.is_set():
        rc = 0
        try:
            data = collect(client)
            if args.dry_run:
                print(json.dumps(data, default=str))
            else:
                rows = save(data)
                logging.info("rows=%s lag=%s pending=%s issues=%s", rows, data.get("kafka_lag"),
                             data.get("pending"), ",".join(data["issues"]) or "none")
            if data["issues"]:
                rc = 2
        except Exception as exc:
            logging.error("Sample failed (%s, SQLSTATE=%s)", type(exc).__name__,
                          getattr(exc, "sqlstate", None))
            rc = 1
        if args.once or args.dry_run:
            return rc
        # Aim at the same second each minute so jitter does not skip a bucket.
        # The database enforces one sample per minute, including after restarts.
        STOP.wait(60 - ((time.time() - 5) % 60))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
