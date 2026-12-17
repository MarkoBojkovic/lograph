import unittest
from unittest.mock import patch

from lograph.config import RuntimeConfig
from lograph.runtime import GraphRiskRuntimeProcessor


class AptFallbackTests(unittest.TestCase):
    def setUp(self):
        self.processor = GraphRiskRuntimeProcessor(RuntimeConfig())

    def process(self, text):
        return self.processor.process_mapping({"log_type": "apt_history", "message": text})[0]

    def test_history_without_action(self):
        for text in ("End-Date: 2026-12-16  06:37:48", "Commandline: apt update"):
            with self.subTest(text=text):
                self.assertEqual(self.process(text).event_type, "apt.history")

    def test_parser_failure_and_next_record(self):
        with patch("lograph.runtime.parse_raw_event", side_effect=ValueError("private data")):
            result = self.process("Commandline: apt update")
        self.assertEqual(result.status, "parse_error")
        self.assertFalse(result.parsed)
        self.assertNotIn("private data", result.parse_issue)
        self.assertFalse(self.processor.graph.nodes)
        self.assertEqual(self.process("Upgrade: example:amd64 (2)").event_type, "apt.upgrade")

    def test_detector_error_is_not_a_parse_error(self):
        with patch("lograph.runtime.GraphRiskDetector.process_events", side_effect=ValueError("detector")):
            with self.assertRaisesRegex(ValueError, "detector"):
                self.process("Install: example:amd64 (1)")
