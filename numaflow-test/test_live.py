"""Offline regression tests for the existing-topic path."""
import json
import unittest
from unittest.mock import Mock

import live
import run


class ExistingTopicTest(unittest.TestCase):
    def test_pipeline_reads_new_messages_only(self):
        obj = {"kind": "Pipeline", "spec": {"vertices": [
            {"name": "in", "source": {"kafka": {"consumerGroup": "old"}}},
            {"name": "lograph"}, {"name": "out", "sink": {"log": {}}},
        ]}}
        live.configure(obj, ["broker:9092"], "unique-run")
        source, _, sink = obj["spec"]["vertices"]
        kafka = source["source"]["kafka"]
        self.assertEqual(kafka["topic"], "ml-input-logs")
        self.assertEqual(kafka["consumerGroup"], "lograph-trace-test-unique-run")
        self.assertIn("auto.offset.reset: latest", kafka["config"])
        self.assertIn("allow.auto.create.topics: false", kafka["config"])
        self.assertEqual(sink["sink"], {"blackhole": {}})

    def test_live_bundle_has_no_synthetic_selection(self):
        doc = json.loads(run.bundle(True)["data"]["alerts.json"])
        self.assertEqual(doc["templating"]["list"][0]["current"]["value"], "")
        self.assertIn("lograph_capture_summary", doc["panels"][0]["targets"][0]["rawSql"])
        demo = json.loads(run.bundle()["data"]["alerts.json"])
        self.assertEqual(demo["templating"]["list"][0]["current"]["value"], "3")

    def test_no_broker_or_anonymous_login(self):
        grafana = {"name": "grafana", "env": [{"name": "GF_AUTH_ANONYMOUS_ENABLED", "value": "true"}]}
        pod = {"kind": "Pod", "metadata": {"name": run.NAME}, "spec": {
            "volumes": [{"name": "messages"}], "containers": [{"name": "kafka"}, grafana],
        }}
        live.configure(pod, [], "unique-run")
        self.assertEqual(pod["spec"]["containers"], [grafana])
        env = {item["name"]: item for item in grafana["env"]}
        self.assertEqual(env["GF_AUTH_ANONYMOUS_ENABLED"]["value"], "false")
        self.assertIn("secretKeyRef", env["GF_SECURITY_ADMIN_PASSWORD"]["valueFrom"])

    def test_interrupt_requests_pipeline_cleanup(self):
        runner = Mock()
        runner.start_mapper.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            live.capture(runner)
        runner.stop_pipeline.assert_called_once()

    def test_zero_alerts_is_valid_but_empty_sample_is_not(self):
        runner = Mock()
        runner.sql.return_value = '{"records":10,"parsed":10,"parse_errors":0,"alerts":0}'
        live.report(runner)
        runner.sql.return_value = '{"records":0,"parsed":0,"parse_errors":0,"alerts":0}'
        with self.assertRaises(SystemExit):
            live.report(runner)


if __name__ == "__main__":
    unittest.main()
