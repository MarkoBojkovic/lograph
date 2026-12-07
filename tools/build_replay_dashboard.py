"""Build an importable Grafana snapshot of a local Lograph replay.

The dashboard embeds the referenced input logs. Use synthetic fixtures or logs
approved for sharing with the dashboard's readers.
"""
import argparse
import hashlib
import json
from pathlib import Path


def literal(value):
    if isinstance(value, (int, float)):
        return str(value)
    return "'" + value.replace("'", "''") + "'"


def values_table(name, fields, rows):
    if not rows:
        # Preserve the shape of an empty scenario.
        expr = "SELECT " + ", ".join("NULL" for _ in fields) + " WHERE FALSE"
    else:
        expr = "VALUES\n" + ",\n".join(
            "(" + ", ".join(literal(value) for value in row) + ")" for row in rows
        )
    return f"{name}({', '.join(fields)}) AS ({expr})"


def build(exports, template, datasource):
    alerts = json.loads((exports / "alerts.json").read_text())
    records = json.loads((exports / "source_records.json").read_text())
    overview, indicators, refs = [], [], []
    used_records = {}
    for alert in alerts:
        node = alert["node_id"]
        key = hashlib.sha256(node.encode()).hexdigest()
        indicators_by_record = {}
        index = 0
        for timing, findings in (("Earlier", alert.get("prior_direct_evidence", [])),
                                 ("At alert", alert["evidence"])):
            for item in findings:
                index += 1
                ids = item.get("source_record_ids", [])
                indicators.append((key, index, timing, item["source_type"], item["stage"], item["reason"], len(ids)))
                for record_id in ids:
                    indicators_by_record.setdefault(record_id, []).append(str(index))
                    row = records[record_id]
                    used_records[record_id] = (record_id, row.get("@timestamp", ""), item["source_type"],
                                              json.dumps(row, ensure_ascii=False, sort_keys=True))
        for record_id, indexes in indicators_by_record.items():
            refs.append((key, record_id, ", ".join(indexes)))
        overview.append((key, node, alert["node_type"], alert["score"], ", ".join(alert["stages"]), len(indicators_by_record)))

    tables = [
        values_table("alerts", ["alert_key","node_id","node_type","score","stages","distinct_logs"], overview),
        values_table("findings", ["alert_key","indicator","timing","log_source","stage","reason","linked_logs"], indicators),
        values_table("refs", ["alert_key","source_record_id","indicators"], refs),
        values_table("records", ["source_record_id","event_time","log_source","original_record"], used_records.values()),
    ]
    selected = "${alert:sqlstring}"
    queries = [
        f"WITH {tables[0]} SELECT * FROM alerts ORDER BY score DESC, node_id",
        f"WITH {tables[1]} SELECT indicator, timing, log_source, stage, reason, linked_logs FROM findings WHERE alert_key = {selected} ORDER BY indicator",
        f"WITH {tables[2]}, {tables[3]} SELECT indicators, event_time, log_source, original_record, source_record_id FROM refs JOIN records USING (source_record_id) WHERE alert_key = {selected} ORDER BY event_time, source_record_id",
    ]
    d = json.loads(template.read_text())
    d.update(uid="elfak-lograph-replay-v1", title="Lograph · local detector replay")
    d["templating"]["list"] = [v for v in d["templating"]["list"] if v["name"] == "alert"]
    titles = ["Detector alerts · select a node", "Findings for the selected alert", "Original records linked by direct findings"]
    descriptions = ["Highest-scoring alert per node in the synthetic replay. Distinct logs counts linked original records.",
                    "Earlier findings matched records for this node before the selected alert. At alert shows findings from the step that produced it. Graph profile findings can have zero linked logs.",
                    "Each original record appears once even when several findings refer to it."]
    for p, query, title, description in zip(d["panels"], queries, titles, descriptions, strict=True):
        p.update(title=title, description=description, datasource=datasource)
        p["targets"][0].update(rawSql=query, datasource=datasource)
    overrides = d["panels"][0]["fieldConfig"]["overrides"]
    overrides[0]["matcher"]["options"] = "node_id"
    overrides[0]["properties"][0]["value"] = [dict(title="Show evidence and original logs",
        url='/d/elfak-lograph-replay-v1/lograph-local-detector-replay?var-alert=${__data.fields["alert_key"]}')]
    overrides.append({"matcher":{"id":"byName","options":"alert_key"},
                      "properties":[{"id":"custom.hidden","value":True}]})
    return d


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exports", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    template = Path(__file__).resolve().parents[1] / "grafana" / "alert-investigation.grafana.json"
    datasource = json.loads(template.read_text())["panels"][0]["datasource"]
    args.output.write_text(json.dumps(build(args.exports, template, datasource), indent=2) + "\n")
