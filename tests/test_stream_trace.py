import json
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from psycopg import OperationalError, errors, sql
from psycopg.pq import TransactionStatus

from lograph.config import DatabaseConfig, RuntimeConfig
from lograph.numaflow import build_mapper_handler, build_processor_from_env, process_value
from lograph.runtime import GraphRiskRuntimeProcessor, RuntimeProcessorOptions
from lograph.storage.postgres import PostgresStateRepository
from synthetic import write_synthetic_scenarios


@unittest.skipUnless(os.getenv("LOGRAPH_TEST_PGHOST"), "set LOGRAPH_TEST_PGHOST for the Postgres integration test")
class StreamTraceTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ))
        os.environ.pop("LOGRAPH_SCHEMA", None)
        self.database = DatabaseConfig(
            host=os.environ["LOGRAPH_TEST_PGHOST"],
            port=int(os.getenv("PGPORT", "5432")),
            user=os.getenv("PGUSER", "postgres"),
            database=os.getenv("PGDATABASE", "postgres"),
        )
        self.repo = PostgresStateRepository(self.database)
        schema = sql.Identifier("trace_test_" + uuid4().hex)
        with self.repo.connect() as conn:
            conn.execute(sql.SQL("CREATE SCHEMA {}").format(schema))
        self.addCleanup(self.drop_schema, self.repo, schema)
        self.enterContext(patch.dict(os.environ, {
            "PGOPTIONS": "-c search_path=" + schema.as_string(),
            "LOGRAPH_TRACE_RECORDS": "true",
            "LOGRAPH_PERSIST_ALERTS": "true",
        }))
        self.repo.ensure_schema()
        with TemporaryDirectory() as tmp:
            write_synthetic_scenarios(Path(tmp))
            self.fixture = json.loads((Path(tmp) / "malicious_persistence.json").read_text())

    def send(self, source, index, record_id=None):
        envelope = {
            "source_type": source,
            "source_record_id": record_id or f"{source}/{index}",
            "payload": self.fixture[source][index],
        }
        return self.deliver(envelope)

    def deliver(self, record):
        # Construct a fresh worker to exercise recovery from database state on every delivery.
        worker = GraphRiskRuntimeProcessor(RuntimeConfig(database=self.database), RuntimeProcessorOptions("postgres"))
        return process_value(worker, json.dumps(record).encode())

    @unittest.skipUnless(find_spec("pynumaflow"), "requires the numaflow extra")
    def test_mapper_counts_rejections_and_continues(self):
        worker = GraphRiskRuntimeProcessor(RuntimeConfig(database=self.database), RuntimeProcessorOptions("postgres"))
        handler = build_mapper_handler(worker)

        def send(value):
            handler([], SimpleNamespace(value=value))

        record = {"source_record_id": "first", "source_type": "audit", "payload": self.fixture["audit"][5]}
        send(json.dumps(record).encode())
        send(json.dumps(record).encode())
        with self.assertLogs("lograph.numaflow", level="WARNING"):
            send(b"bad JSON")
            send(b"{}")
            send(json.dumps({**record, "payload": self.fixture["audit"][6]}).encode())
        send(json.dumps({**record, "source_record_id": "next"}).encode())
        with self.repo.connect() as conn:
            counts = conn.execute("SELECT outcome, sum(total) AS n FROM lograph_activity GROUP BY outcome")
            self.assertEqual({row["outcome"]: row["n"] for row in counts},
                             {"processed": 2, "invalid_input": 2, "id_conflict": 1})
        with patch.object(PostgresStateRepository, "count_rejection", side_effect=RuntimeError("DB failure")):
            with self.assertRaisesRegex(RuntimeError, "DB failure"):
                send(b"{}")

    def test_flat_filebeat_record_reaches_alert_trace(self):
        self.send("audit", 5)
        self.send("audit", 6)
        log = {"file": {"fingerprint": "file-one"}, "offset": 0}
        record = {**self.fixture["system"][10], "agent": {"id": "test-agent"}, "log": log}
        first = self.deliver(record)
        self.assertEqual(first, self.deliver(record))
        node = "host:demo-web:proc:10000"
        with self.repo.connect() as conn:
            triggers = conn.execute(
                """SELECT DISTINCT t.alert_id, t.source_record_id, t.original_record
                   FROM lograph_alert_log_trace t JOIN lograph_numaflow_alerts a ON a.id = t.alert_id
                   WHERE a.node_id = %s AND t.timing = 'Evaluation trigger'""", (node,),
            ).fetchall()
        self.assertEqual(len(triggers), 1)
        self.assertEqual(triggers[0]["original_record"], record)
        self.assertTrue(triggers[0]["source_record_id"].startswith("filebeat:"))

        # Same text at a new offset, in a new file, or from another agent is a distinct occurrence.
        self.deliver({**record, "log": {**log, "offset": 256}})
        self.deliver({**record, "log": {**log, "file": {"fingerprint": "file-two"}}})
        self.deliver({**record, "agent": {"id": "second-agent"}})
        with self.repo.connect() as conn:
            count = conn.execute(
                "SELECT count(*) AS n FROM lograph_stream_records WHERE source_record_id LIKE 'filebeat:%'"
            ).fetchone()["n"]
        self.assertEqual(count, 4)

    def test_flat_filebeat_identity_validation(self):
        record = {**self.fixture["system"][10], "agent": {"id": "test-agent"},
                  "log": {"file": {"fingerprint": "file-one"}, "offset": 0}}
        for change, field in [
            ({"agent": {}}, "agent.id"),
            ({"log": {"offset": 0}}, "log.file.fingerprint"),
            ({"log": {**record["log"], "offset": False}}, "log.offset"),
            ({"log": {**record["log"], "offset": -1}}, "log.offset"),
        ]:
            with self.subTest(field=field, change=change), self.assertRaises(ValueError) as error:
                self.deliver({**record, **change})
            self.assertIn(field, str(error.exception))

        self.deliver({**self.fixture["system"][10], "source_record_id": "producer-id"})
        with self.repo.connect() as conn:
            ids = conn.execute("SELECT source_record_id FROM lograph_stream_records").fetchall()
        self.assertEqual(ids, [{"source_record_id": "producer-id"}])

    def test_trace_survives_restart_and_retry(self):
        self.send("audit", 5)
        self.send("audit", 6)
        with patch.object(PostgresStateRepository, "persist_numaflow_alerts", side_effect=RuntimeError("injected")):
            with self.assertRaisesRegex(RuntimeError, "injected"):
                self.send("system", 10)
        with self.repo.connect() as conn:
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM lograph_stream_records").fetchone()["n"], 2)

        with ThreadPoolExecutor(max_workers=2) as pool:
            first, retry = pool.map(lambda _: self.send("system", 10), range(2))
        self.assertEqual(first, retry)
        with self.assertRaisesRegex(ValueError, "different input"):
            self.send("audit", 5, "system/10")

        node = "host:demo-web:proc:10000"
        with self.repo.connect() as conn:
            alerts = conn.execute("SELECT id FROM lograph_numaflow_alerts WHERE node_id = %s", (node,)).fetchall()
        self.assertEqual(len(alerts), 1)
        # A later occurrence with identical contents has its own ID and must not leak into this alert.
        self.send("system", 10, "system/10-again")
        with self.repo.connect() as conn:
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM lograph_stream_records").fetchone()["n"], 4)
            rows = conn.execute("SELECT * FROM lograph_alert_log_trace WHERE alert_id = %s "
                                "ORDER BY record_seq, ordinal", (alerts[0]["id"],)).fetchall()
        self.assertEqual(
            [(row["source_record_id"], row["timing"]) for row in rows],
            [
                ("audit/5", "Earlier same-node match"),
                ("audit/5", "Earlier same-node match"),
                ("audit/6", "Earlier same-node match"),
                ("system/10", "Evaluation trigger"),
                ("system/10", "Evaluation trigger"),
            ],
        )
        for row in rows:
            source, index = row["source_record_id"].split("/")
            self.assertEqual(row["original_record"], self.fixture[source][int(index)])
            self.assertEqual(row["finding"]["source_record_ids"], [row["source_record_id"]])

    def test_evaluation_trigger_without_a_direct_finding(self):
        self.send("audit", 5)
        self.send("audit", 6)
        with self.repo.connect() as conn:
            rows = conn.execute(
                """
                SELECT t.* FROM lograph_alert_log_trace t
                JOIN lograph_numaflow_alerts a ON a.id = t.alert_id
                JOIN lograph_stream_records trigger_record ON trigger_record.seq = a.trigger_seq
                WHERE a.node_id = %s AND trigger_record.source_record_id = %s
                ORDER BY t.record_seq, t.ordinal
                """,
                ("host:demo-web:file:/bin/bash", "audit/6"),
            ).fetchall()
        triggers = [row for row in rows if row["timing"] == "Evaluation trigger"]
        self.assertEqual(len(triggers), 1)
        self.assertEqual(triggers[0]["source_record_id"], "audit/6")
        self.assertEqual(triggers[0]["original_record"], self.fixture["audit"][6])
        self.assertIsNone(triggers[0]["finding"])
        history = [row for row in rows if row["timing"] == "Earlier same-node match"]
        self.assertEqual({row["source_record_id"] for row in history}, {"audit/5"})

    def test_risk_state_batches_are_atomic_and_update_all_fields(self):
        states = {
            f"node:{i}": {
                "risk": i / 1000,
                "stage_scores": {"execution": i / 2000},
                "observed_stages": ["execution"],
                "explanations": [f"event '{i}'"],
            }
            for i in range(501)
        }
        parents = {"node:500": "node:0"}
        with self.repo.connect() as conn:
            conn.execute("""
                INSERT INTO graph_nodes (node_id, node_type, name)
                SELECT 'node:' || i, 'user', 'name' FROM generate_series(0, 499) i
            """)
        # A bad reference in the last batch must roll back the first batch too.
        with self.assertRaises(errors.ForeignKeyViolation):
            self.repo.persist_risk_states(states, parents)
        with self.repo.connect() as conn:
            self.assertEqual(conn.execute("SELECT count(*) AS n FROM graph_risk_states").fetchone()["n"], 0)
            conn.execute("INSERT INTO graph_nodes (node_id, node_type, name) VALUES ('node:500', 'user', 'name')")
        self.repo.persist_risk_states(states, parents)
        loaded, links = self.repo.load_risk_states(set(states))
        self.assertEqual(links, parents)
        self.assertEqual(len(loaded), len(states))
        for key, expected in states.items():
            self.assertEqual(loaded[key].to_dict(), {"node_id": key, **expected})
        states["node:500"] = {}
        self.repo.persist_risk_states(states)
        loaded, links = self.repo.load_risk_states({"node:500"})
        self.assertEqual(links, {})
        self.assertEqual(loaded["node:500"].to_dict(), {
            "node_id": "node:500", "risk": 0.0, "stage_scores": {},
            "observed_stages": [], "explanations": [],
        })

    def test_reuse_serializes_retries_and_recovers_after_rollback(self):
        with patch.dict(os.environ, {
            "POSTGRES_HOST": self.database.host, "POSTGRES_PORT": str(self.database.port),
            "POSTGRES_USER": self.database.user, "POSTGRES_DB": self.database.database,
            "LOGRAPH_STATE_BACKEND": "postgres", "LOGRAPH_INIT_DB": "false",
        }):
            worker = build_processor_from_env()
        repo = worker.repository
        self.addCleanup(repo.close)

        def send(i):
            return process_value(worker, json.dumps({
                "source_record_id": f"private-{i}", "source_type": "audit",
                "payload": self.fixture["audit"][i],
            }).encode())

        with self.assertLogs("lograph.storage.postgres", "INFO") as logs:
            with ThreadPoolExecutor(max_workers=2) as pool:
                first, retry = pool.map(send, [5, 5])
        self.assertEqual(first, retry)
        self.assertEqual(len(logs.output), 1)
        for phase in ("parse", "graph_read", "graph_write", "detect", "risk_read", "risk_write", "trace_commit"):
            self.assertIn(phase + "_ms=", logs.output[0])
        self.assertNotIn("private-", logs.output[0])
        self.assertNotIn("demo-web", logs.output[0])
        conn = repo._stream_conn
        self.assertEqual(conn.info.transaction_status, TransactionStatus.IDLE)
        send(6)
        self.assertIs(repo._stream_conn, conn)
        with patch.object(PostgresStateRepository, "persist_risk_states", side_effect=RuntimeError("injected")):
            with self.assertRaisesRegex(RuntimeError, "injected"):
                send(0)
        self.assertTrue(conn.closed)
        with repo.connect() as check:
            self.assertEqual(check.execute("SELECT count(*) AS n FROM lograph_stream_records").fetchone()["n"], 2)
        send(0)
        repo._stream_conn.close()
        self.assertEqual(first, send(5))
        self.assertEqual(repo._stream_conn.info.transaction_status, TransactionStatus.IDLE)

    def traced_worker(self):
        worker = GraphRiskRuntimeProcessor(RuntimeConfig(database=self.database),
                                           RuntimeProcessorOptions("postgres", True))
        self.addCleanup(worker.repository.close)
        return worker

    def test_disconnect_during_risk_write_replays_whole_transaction(self):
        worker = self.traced_worker()
        self.send("audit", 5)
        self.send("audit", 6)
        msg = json.dumps({"source_type": "system", "source_record_id": "private-id",
                          "payload": self.fixture["system"][10]}).encode()
        persist = PostgresStateRepository.persist_risk_states
        sessions = []

        def interrupt(repo, states, parents):
            sessions.append(repo.transaction.info.backend_pid)
            if len(sessions) == 1:
                # The record and graph were already written in the open transaction.
                with self.repo.connect() as other:
                    self.assertTrue(other.execute("SELECT pg_terminate_backend(%s) AS ok",
                                                  (sessions[0],)).fetchone()["ok"])
            persist(repo, states, parents)

        with patch.object(PostgresStateRepository, "persist_risk_states", interrupt), \
                patch("lograph.storage.postgres.sleep") as sleep, \
                self.assertLogs("lograph.storage.postgres", "INFO") as logs:
            first = process_value(worker, msg)
        sleep.assert_called_once_with(5)
        self.assertEqual(len(set(sessions)), 2)
        self.assertIn("postgres_recovered", " ".join(logs.output))
        self.assertNotIn("private-id", " ".join(logs.output))
        self.assertEqual(first, process_value(worker, msg))
        output = json.loads(first[0])
        self.assertTrue(output["alerts"])
        with self.repo.connect() as db:
            self.assertEqual(db.execute("SELECT sum(event_count) AS n FROM graph_edges").fetchone()["n"], 3)
            self.assertEqual(db.execute("SELECT sum(total) AS n FROM lograph_activity").fetchone()["n"], 3)
            row = db.execute("""
                SELECT r.response, (SELECT count(*) FROM lograph_numaflow_alerts WHERE trigger_seq=r.seq) AS alerts,
                       (SELECT count(*) FROM lograph_stream_findings WHERE record_seq=r.seq) AS findings
                FROM lograph_stream_records r WHERE r.source_record_id='private-id'
            """).fetchone()
            self.assertEqual(row["response"], output)
            self.assertEqual(row["alerts"], len(output["alerts"]))
            self.assertEqual(row["findings"], len(output["evidence"]))

    def test_lost_commit_reply_returns_saved_response(self):
        worker = self.traced_worker()
        repo = worker.repository
        transaction = repo._stream_transaction
        connections = []

        @contextmanager
        def lose_first_reply():
            with transaction() as conn:
                connections.append(conn)
                yield conn
            if len(connections) == 1:
                conn.close()
                raise OperationalError("lost COMMIT response")

        msg = json.dumps({"source_record_id": "once", "source_type": "audit",
                          "payload": self.fixture["audit"][5]}).encode()
        with patch.object(repo, "_stream_transaction", lose_first_reply), \
                patch("lograph.storage.postgres.sleep") as sleep, \
                patch.object(GraphRiskRuntimeProcessor, "process_message", wraps=worker.process_message) as evaluate, \
                self.assertLogs("lograph.storage.postgres", "INFO"):
            result = process_value(worker, msg)
        self.assertEqual(len(set(connections)), 2)
        evaluate.assert_called_once()
        sleep.assert_called_once_with(5)
        self.assertEqual(process_value(worker, msg), result)
        with self.repo.connect() as db:
            self.assertEqual(db.execute("SELECT sum(total) AS n FROM lograph_activity").fetchone()["n"], 1)
            self.assertEqual(db.execute("SELECT sum(event_count) AS n FROM graph_edges").fetchone()["n"], 1)

    def test_rejection_retries_disconnect_but_never_replays_uncertain_commit(self):
        repo = self.traced_worker().repository
        transaction = repo._stream_transaction
        attempts = []

        @contextmanager
        def disconnect():
            attempts.append(1)
            if len(attempts) == 1:
                raise OperationalError("connection refused")
            with transaction() as conn:
                yield conn
            conn.close()
            raise OperationalError("lost COMMIT reply")

        with patch.object(repo, "_stream_transaction", disconnect), \
                patch("lograph.storage.postgres.sleep", side_effect=[None]), \
                self.assertLogs("lograph.storage.postgres", "WARNING") as logs:
            repo.count_rejection("invalid_input")
        self.assertEqual(len(attempts), 2)
        self.assertIn("postgres_rejection_commit_unknown", " ".join(logs.output))
        with self.repo.connect() as db:
            self.assertEqual(db.execute("SELECT sum(total) AS n FROM lograph_activity").fetchone()["n"], 1)

    def test_traced_cache_matches_uncached_detector(self):
        from lograph.evidence import EvidenceEngine

        def replay():
            worker = self.traced_worker()
            results = []
            for source, index in [("audit", 5), ("audit", 6), ("system", 10), ("audit", 7)]:
                msg = json.dumps({"source_record_id": f"{source}/{index}", "source_type": source,
                                  "payload": self.fixture[source][index]}).encode()
                results.extend(process_value(worker, msg))
            with self.repo.connect() as db:
                states = db.execute("""
                    SELECT node_id, risk, stage_scores, observed_stages, explanations, parent_node_id
                    FROM graph_risk_states ORDER BY node_id
                """).fetchall()
            return results, states

        with patch("lograph.runtime._EventEvidenceEngine", EvidenceEngine):
            expected = replay()
        self.repo.reset_dev()
        self.assertEqual(replay(), expected)

    def test_neighborhood_includes_cross_links_but_not_second_hop(self):
        with self.repo.connect() as conn:
            conn.execute("""
                INSERT INTO graph_nodes(node_id, node_type, name)
                SELECT k, 'user', k FROM unnest(ARRAY['a','b','c','d']) AS k
            """)
            conn.execute("""
                INSERT INTO graph_edges(left_id, right_id, event_count)
                VALUES ('a','b',1), ('a','c',2), ('b','c',7), ('c','d',3)
            """)
            conn.execute("""
                INSERT INTO graph_edge_event_counts VALUES
                ('b','c','open','auth',2), ('b','c','close','auth',5)
            """)
        graph = self.repo.load_neighborhood_graph({"a"})
        self.assertEqual(set(graph.nodes), {"a", "b", "c"})
        self.assertEqual(graph.neighbors("b"), {"a", "c"})
        self.assertEqual(graph.interaction_count, 10)
        edge = next(e for k, e in graph.edges.items() if k.left_id == "b")
        self.assertEqual(edge.event_types, {"open": 2, "close": 5})
        self.assertEqual(edge.source_types, {"auth": 7})
        self.assertEqual(edge.event_source_counts, {("open", "auth"): 2, ("close", "auth"): 5})

    @staticmethod
    def drop_schema(repo, schema):
        with repo.connect() as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(schema))
