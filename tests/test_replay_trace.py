import json
import tempfile
import unittest
from pathlib import Path

from lograph.config import RuntimeConfig
from lograph.pipeline import run_local_pipeline
from lograph.synthetic import write_synthetic_scenarios


class ReplayTraceTest(unittest.TestCase):
    def test_process_alert_links_earlier_and_current_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write_synthetic_scenarios(directory)
            path = directory / "malicious_persistence.json"
            replay = run_local_pipeline(path, RuntimeConfig())
            node = "host:demo-web:proc:10000"
            alert = next(item for item in replay.alerts if item["node_id"] == node)
            inputs = json.loads(path.read_text())

            for field, expected in (
                ("prior_direct_evidence", {"/audit/5", "/audit/6"}),
                ("evidence", {"/system/10"}),
            ):
                pointers = set()
                for finding in alert[field]:
                    self.assertEqual(finding["node_id"], node)
                    for record_id in finding["source_record_ids"]:
                        pointer = record_id.split("#")[1]
                        _, source, index = pointer.split("/")
                        self.assertEqual(replay.parse_result.source_records[record_id], inputs[source][int(index)])
                        pointers.add(pointer)
                self.assertEqual(pointers, expected)

            for source, index in (("audit", 5), ("audit", 6), ("system", 10)):
                with self.subTest(omitted=(source, index)):
                    reduced = json.loads(path.read_text())
                    del reduced[source][index]
                    variant = directory / "variant.json"
                    variant.write_text(json.dumps(reduced))
                    other = run_local_pipeline(variant, RuntimeConfig())
                    scores = [item["score"] for item in other.alerts if item["node_id"] == node]
                    if source == "system":
                        self.assertEqual(scores, [])
                    else:
                        self.assertEqual(len(scores), 1)
                        self.assertLess(scores[0], alert["score"])
