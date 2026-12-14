"""Opt-in, short capture from an existing topic. Never create a topic or produce events."""
import copy
import json
import time

TOPIC = "ml-input-logs"
MODE = "lograph-test-mode"
SUMMARY = """
SELECT count(*) AS records,
       count(*) FILTER (WHERE response->>'status' = 'processed') AS parsed,
       count(*) FILTER (WHERE response->>'status' = 'parse_error') AS parse_errors,
       (SELECT count(*) FROM lograph_stream_findings) AS findings,
       (SELECT count(*) FROM lograph_numaflow_alerts WHERE trigger_seq IS NOT NULL) AS alerts
FROM lograph_stream_records
"""


def configure(obj, brokers, uid):
    """Remove all demo Kafka endpoints, writers and anonymous access from a live run."""
    kind = obj["kind"]
    spec = obj.get("spec", {})
    if kind == "Service":
        spec["ports"] = [p for p in spec["ports"] if p["name"] == "postgres"]
    elif kind == "NetworkPolicy":
        spec["ingress"] = [r for r in spec["ingress"] if r["ports"][0]["port"] == 5432]
    elif kind == "Pod":
        spec["volumes"] = [v for v in spec["volumes"] if v["name"] != "messages"]
        spec["containers"] = [c for c in spec["containers"] if c["name"] != "kafka"]
        grafana = next(c for c in spec["containers"] if c["name"] == "grafana")
        grafana["env"] = [v for v in grafana["env"] if v["name"] not in {
            "GF_AUTH_ANONYMOUS_ORG_ROLE", "GF_AUTH_DISABLE_LOGIN_FORM",
            "GF_AUTH_ANONYMOUS_ENABLED", "GF_SECURITY_DISABLE_INITIAL_ADMIN_CREATION",
        }]
        grafana["env"].extend([
            {"name": "GF_AUTH_ANONYMOUS_ENABLED", "value": "false"},
            {"name": "GF_SECURITY_ADMIN_PASSWORD", "valueFrom": {
                "secretKeyRef": {"name": obj["metadata"]["name"], "key": "grafana"}}},
        ])
    elif kind == "Pipeline":
        vertices = {v["name"]: v for v in spec["vertices"]}
        vertices["in"]["source"] = {"kafka": {
            "brokers": brokers,
            "topic": TOPIC,
            "consumerGroup": "lograph-trace-test-" + uid,
            "config": "auto.offset.reset: latest\nallow.auto.create.topics: false\n",
        }}
        vertices["out"]["sink"] = {"blackhole": {}}


def dashboard(doc):
    """Show capture counts before asking an analyst to select an actual alert."""
    doc["title"] = "LoGraph · Kafka sample"
    doc["description"] = "Counts cover the entire sample. Choose an alert below to inspect its original logs."
    doc["templating"]["list"] = [{
        "type": "textbox", "name": "alert", "label": "Alert ID",
        "current": {"text": "", "value": ""}, "query": "", "options": [],
    }]
    summary = copy.deepcopy(next(p for p in doc["panels"] if p["id"] == 5))
    summary.update(id=10, title="Kafka sample · totals for the whole capture",
                   description="Zero alerts can be a valid result. The time filter applies only to the alerts list.",
                   fieldConfig={"defaults": {}, "overrides": []})
    summary["targets"][0]["rawSql"] = "SELECT * FROM lograph_capture_summary"
    listing = next(p for p in doc["panels"] if p["id"] == 1)
    doc["panels"].remove(listing)
    listing["title"] = "Captured alerts · select an ID to see the trace"
    listing["gridPos"]["y"] = summary["gridPos"]["h"]
    offset = listing["gridPos"]["y"] + listing["gridPos"]["h"]
    for panel in doc["panels"]:
        for item in [panel, *panel.get("panels", [])]:
            item["gridPos"]["y"] += offset
    doc["panels"][:0] = [summary, listing]
    return json.loads(json.dumps(doc).replace("&var-ip=${ip:percentencode}", ""))


def capture(run):
    """Stop consuming before opening Grafana. The row target is a polling threshold."""
    print(f"Reading new {TOPIC} events with group lograph-trace-test-{run.uid}", flush=True)
    try:
        run.start_mapper()
        run.sql("CREATE VIEW lograph_capture_summary AS " + SUMMARY +
                "; GRANT SELECT ON lograph_capture_summary TO demo_reader")
        run.wait_healthy()
        deadline = time.monotonic() + run.args.seconds
        print("Collecting new messages. Keep this terminal connected until the source stops.", flush=True)
        while time.monotonic() < deadline:
            if int(run.sql("SELECT count(*) FROM lograph_stream_records")) >= run.args.target:
                break
            time.sleep(2)
    finally:
        print("Removing the test pipeline to stop consumption...", flush=True)
        try:
            run.stop_pipeline()
        except Exception:
            print("Could not verify shutdown. Run down immediately and check the test pipeline.", flush=True)
            raise
    print("Capture stopped. Use down after reviewing the temporary data.", flush=True)


def report(run):
    stats = json.loads(run.sql("SELECT row_to_json(s) FROM lograph_capture_summary s"))
    print("Kafka sample · " + " · ".join(f"{k}={v}" for k, v in stats.items()))
    if not stats["records"]:
        raise SystemExit("No new records reached PostgreSQL. Check topic activity, Kafka access and mapper health.")
    if not stats["parsed"]:
        raise SystemExit("No stored messages were parsed successfully. Check the incoming event format.")
    if stats["parse_errors"]:
        print("Some stored messages could not be parsed. Inspect the input format before expanding the test.")
