"""Replay only the bundled synthetic Filebeat messages in the disposable demo DB."""
import json
from pathlib import Path

from lograph.numaflow import build_processor_from_env, process_value


def main() -> None:
    worker = build_processor_from_env()
    records = json.loads(Path(__file__).with_name("events.json").read_text(encoding="utf-8"))
    for record in records:
        process_value(worker, json.dumps(record).encode())

    with worker.repository.connect() as db:
        db.execute("GRANT SELECT ON lograph_numaflow_alerts, lograph_alert_log_trace TO demo_reader")
        result = db.execute("""
            SELECT round(a.score::numeric, 3) AS score, count(t.finding) AS findings,
                   count(DISTINCT t.record_seq) AS records
            FROM lograph_numaflow_alerts a JOIN lograph_alert_log_trace t ON a.id = t.alert_id
            WHERE a.id = 3 AND a.node_id = 'host:demo-web:proc:10000'
            GROUP BY a.score
        """).fetchone()
        if not result or result["records"] != len(records) or result["findings"] != 5:
            raise RuntimeError(f"Unexpected trace for the example process: {result}")
        print(f"Alert 3: score {result['score']}, {result['findings']} findings, {result['records']} records")


if __name__ == "__main__":
    main()
