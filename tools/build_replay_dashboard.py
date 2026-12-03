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
        overview.append((key, node, alert["node_type"], alert["score"], ", ".join(alert["stages"])))
        for index, item in enumerate(alert["evidence"], 1):
            ids = item.get("source_record_ids", [])
            indicators.append((key, index, item["source_type"], item["stage"], item["reason"], len(ids)))
            for record_id in ids:
                row = records[record_id]
                refs.append((key, record_id))
                used_records[record_id] = (record_id, row.get("@timestamp", ""), item["source_type"],
                                          json.dumps(row, ensure_ascii=False, sort_keys=True))

    tables = [
        values_table("alerts", ["alert_key","node_id","node_type","score","stages"], overview),
        values_table("findings", ["alert_key","indicator","log_source","stage","reason","linked_logs"], indicators),
        values_table("refs", ["alert_key","source_record_id"], refs),
        values_table("records", ["source_record_id","event_time","log_source","original_record"], used_records.values()),
    ]
    selected = "${alert:sqlstring}"
    queries = [
        f"WITH {tables[0]} SELECT * FROM alerts ORDER BY score DESC, node_id",
        f"WITH {tables[1]} SELECT indicator, log_source, stage, reason, linked_logs FROM findings WHERE alert_key = {selected} ORDER BY indicator",
        f"WITH {tables[2]}, {tables[3]} SELECT * FROM records WHERE source_record_id IN (SELECT source_record_id FROM refs WHERE alert_key = {selected}) ORDER BY event_time, source_record_id",
    ]
    d = json.loads(template.read_text())
    d.update(uid="elfak-lograph-replay-v1", title="Lograph · local detector replay")
    d["templating"]["list"] = [v for v in d["templating"]["list"] if v["name"] == "alert"]
    titles = ["Detector alerts · select a node", "Direct findings for selected alert", "Original records linked by direct findings"]
    descriptions = ["Fixed local replay on synthetic inputs. All exported alerts are shown regardless of the time picker.",
                    "Linked logs counts the original records referenced by each finding.",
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
