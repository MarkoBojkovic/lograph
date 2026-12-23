from unittest import TestCase
from unittest.mock import Mock, call, patch

import psycopg
from psycopg import errors

from lograph.config import DatabaseConfig
from lograph.storage.postgres import PostgresStateRepository, RecordConflict


class RecoveryPolicyTest(TestCase):
    def setUp(self):
        self.repo = PostgresStateRepository(DatabaseConfig(), reuse_stream_connection=True)
        self.addCleanup(self.repo.close)
        self.sleep = self.enterContext(patch("lograph.storage.postgres.sleep"))

    def test_restart_backoff_caps_and_resets_without_sensitive_logs(self):
        errors_in_order = [
            errors.AdminShutdown(), errors.CannotConnectNow(), errors.TooManyConnections(),
            psycopg.OperationalError("SSL connection closed private data"),
            errors.SerializationFailure(), errors.DeadlockDetected(), errors.ConnectionFailure(),
        ]
        with patch.object(self.repo, "_process_once", side_effect=[
            *errors_in_order, {"ok": 1}, errors.ConnectionFailure(), {"ok": 2},
        ]), self.assertLogs("lograph.storage.postgres", "INFO") as logs:
            for i in [1, 2]:
                result = self.repo.process_stream_record("private id", {}, Mock(), persist_alerts=True)
                self.assertEqual(result, {"ok": i})
        self.assertEqual(self.sleep.call_args_list, [call(s) for s in (5, 10, 30, 30, 30, 30, 30, 5)])
        self.assertIn("postgres_recovered operation=record retries=7", " ".join(logs.output))
        self.assertNotIn("private", " ".join(logs.output))

    def test_non_transient_errors_escape_immediately(self):
        for exc in (
            errors.InvalidPassword(), errors.InsufficientPrivilege(), errors.UndefinedTable(),
            errors.UniqueViolation(), errors.QueryCanceled(), errors.ProtocolViolation(),
            psycopg.OperationalError("FATAL: no pg_hba.conf entry for host"),
            psycopg.OperationalError("FATAL: password authentication failed"),
            RecordConflict(), ValueError(), RuntimeError(),
        ):
            with self.subTest(exc=exc), patch.object(self.repo, "_process_once", side_effect=[exc]), \
                    self.assertRaises(type(exc)):
                self.repo.process_stream_record("test", {}, Mock(), persist_alerts=True)
        self.sleep.assert_not_called()

    def test_initialization_waits_for_database(self):
        with patch("lograph.storage.postgres.ensure_graph_schema",
                   side_effect=[errors.CannotConnectNow(), None]) as init, \
                self.assertLogs("lograph.storage.postgres", "INFO"):
            self.repo.ensure_schema()
        self.assertEqual(init.call_count, 2)
        self.sleep.assert_called_once_with(5)
