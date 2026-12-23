from __future__ import annotations

import json
import logging
import os
import subprocess
from collections.abc import Callable
from contextlib import contextmanager, nullcontext
from itertools import batched
from pathlib import Path
from threading import Lock
from time import perf_counter, sleep

import psycopg
from psycopg.rows import dict_row, tuple_row
from psycopg.types.json import Jsonb

from lograph.config import DatabaseConfig
from lograph.events import EntityRef, NodeType
from lograph.graph import EdgeKey, GraphEdge, GraphNode, ProvenanceGraph
from lograph.graph_risk import RiskNodeState
from lograph.graph_risk_types import AptStage


LOGGER = logging.getLogger(__name__)


class _StreamTiming:
    """Measure one traced delivery without logging identifiers or input."""

    def __init__(self) -> None:
        self.start = self.last = perf_counter()
        self.phases: dict[str, float] = {}

    def mark(self, phase: str) -> None:
        now = perf_counter()
        self.phases[phase] = (now - self.last) * 1000
        self.last = now


def graph_schema_path() -> Path:
    configured = os.environ.get("LOGRAPH_SCHEMA_PATH")
    candidates = []
    if configured:
        candidates.append(Path(configured))
    candidates.extend(
        (
            Path("/app/sql/001_init_graph.sql"),
            Path(__file__).resolve().parents[3] / "sql" / "001_init_graph.sql",
        )
    )
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


def apply_graph_schema(database: DatabaseConfig) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    password_args: list[str] = []
    if database.password:
        env["PGPASSWORD"] = database.password
    else:
        password_args = ["--no-password"]
    return subprocess.run(
        [
            "psql",
            *password_args,
            "--host",
            database.host,
            "--port",
            str(database.port),
            "--username",
            database.user,
            "--dbname",
            database.database,
            "--file",
            str(graph_schema_path()),
        ],
        check=False,
        capture_output=True,
        env=env,
        text=True,
    )


class RecordConflict(ValueError):
    """A stable producer ID was reused for different contents."""


def _schema_options() -> dict[str, str]:
    schema = os.environ.get("LOGRAPH_SCHEMA")
    if schema is None:
        return {}  # CLI and tests can still supply their own PGOPTIONS.
    if schema != "lograph_trace":
        raise ValueError("LOGRAPH_SCHEMA must be lograph_trace")
    return {"options": "-csearch_path=lograph_trace"}


def _connect(database: DatabaseConfig, *, row_factory=tuple_row) -> psycopg.Connection:
    return psycopg.connect(
        host=database.host,
        port=database.port,
        dbname=database.database,
        user=database.user,
        password=database.password or None,
        row_factory=row_factory,
        application_name="lograph",
        connect_timeout=5,
        keepalives=1,
        keepalives_idle=30,
        keepalives_interval=10,
        keepalives_count=3,
        tcp_user_timeout=60000,
        **_schema_options(),
    )


def _transient(exc: psycopg.Error) -> bool:
    if exc.sqlstate:
        return exc.sqlstate in {
            "08000", "08001", "08003", "08006", "08007",  # connection / unknown commit
            "40001", "40P01", "53300",  # serialization, deadlock, connection slots
            "57P01", "57P02", "57P03", "57P05",  # server restart or idle disconnect
        }
    # libpq reports broken sockets and connection setup failures without SQLSTATE.
    # Fail fast on configuration errors even when the server omitted the code.
    if not isinstance(exc, psycopg.OperationalError):
        return False
    message = str(exc).lower()
    return not any(part in message for part in (
        "authentication failed", "no password supplied", "pg_hba.conf", "does not exist",
        "certificate verify failed", "server does not support ssl", "invalid connection option",
    ))


def _retry_postgres[T](operation: str, run: Callable[[], T]) -> T:
    """Only for operations safe to replay from the beginning on a new session."""
    failures = 0
    delays = (5, 10, 30)
    while True:
        try:
            result = run()
        except psycopg.Error as exc:
            if not _transient(exc):
                raise
            delay = delays[min(failures, len(delays) - 1)]
            failures += 1
            LOGGER.warning("postgres_retry operation=%s attempt=%d delay_s=%d error=%s sqlstate=%s",
                           operation, failures, delay, type(exc).__name__, exc.sqlstate or "unknown")
        else:
            if failures:
                LOGGER.info("postgres_recovered operation=%s retries=%d", operation, failures)
            return result
        sleep(delay)


def ensure_graph_schema(database: DatabaseConfig) -> None:
    sql = graph_schema_path().read_text(encoding="utf-8")
    with _connect(database) as conn, conn.cursor() as cur:
        if _schema_options():
            cur.execute("SELECT pg_get_userbyid(nspowner) = current_user "
                        "FROM pg_namespace WHERE nspname = 'lograph_trace'")
            owner = cur.fetchone()
            if owner is None:
                cur.execute("CREATE SCHEMA lograph_trace")
            elif not owner[0]:
                raise RuntimeError("The database writer must own schema lograph_trace")
            cur.execute("SELECT current_schema()")
            if cur.fetchone()[0] != "lograph_trace":
                raise RuntimeError("Refusing to initialize outside lograph_trace")
        cur.execute(sql)
        conn.commit()


def _pipeline(conn: psycopg.Connection):
    return conn.pipeline() if psycopg.Pipeline.is_supported() else nullcontext()


class PostgresStateRepository:
    def __init__(
        self, database: DatabaseConfig, transaction: psycopg.Connection | None = None,
        *, reuse_stream_connection: bool = False,
    ) -> None:
        self.database = database
        self.transaction = transaction
        self.timing: _StreamTiming | None = None
        self._reuse = reuse_stream_connection
        self._stream_conn: psycopg.Connection | None = None
        self._stream_lock = Lock()
        self._last_sample = 0.0

    def close(self) -> None:
        with self._stream_lock:
            if self._stream_conn is not None:
                self._stream_conn.close()
                self._stream_conn = None

    @contextmanager
    def _stream_transaction(self):
        if not self._reuse:
            with self.connect() as conn:
                yield conn
            return

        # The caller holds _stream_lock across attempts, including backoff.
        if self._stream_conn is None or self._stream_conn.closed:
            self._stream_conn = self.connect()
        conn = self._stream_conn
        try:
            with conn.transaction():
                yield conn
        except BaseException:
            conn.close()
            self._stream_conn = None
            raise

    def _session(self):
        # The outer worker transaction owns commit/rollback when supplied.
        return nullcontext(self.transaction) if self.transaction is not None else self.connect()

    def connect(self) -> psycopg.Connection:
        return _connect(self.database, row_factory=dict_row)

    def ping(self) -> bool:
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT 1 AS ok")
            row = cur.fetchone()
            return bool(row and row["ok"] == 1)

    def reset_dev(self) -> None:
        with self._session() as conn, conn.cursor() as cur:
            cur.execute("SELECT to_regclass('lograph_stream_records') AS records")
            if cur.fetchone()["records"] is not None:
                cur.execute("TRUNCATE lograph_stream_records, lograph_activity RESTART IDENTITY CASCADE")
            cur.execute(
                """
                TRUNCATE TABLE
                    lograph_numaflow_alerts,
                    graph_risk_states,
                    graph_edge_event_counts,
                    graph_edges,
                    graph_nodes
                RESTART IDENTITY CASCADE
                """
            )

    def ensure_schema(self) -> None:
        if self._reuse:
            _retry_postgres("init", lambda: ensure_graph_schema(self.database))
        else:
            ensure_graph_schema(self.database)

    def load_risk_states(self, node_ids: set[str]) -> tuple[dict[str, RiskNodeState], dict[str, str]]:
        
        if not node_ids:
            return {}, {}

        states: dict[str, RiskNodeState] = {}
        parents: dict[str, str] = {}
        with self._session() as conn, conn.cursor(row_factory=tuple_row, binary=True) as cur:
            # Most propagated nodes have no direct findings. Avoid decoding
            # three empty JSON documents for every such row.
            cur.execute(
                """
                SELECT node_id, risk, NULLIF(stage_scores, '{}'::jsonb),
                       NULLIF(observed_stages, '[]'::jsonb), NULLIF(explanations, '[]'::jsonb),
                       parent_node_id
                FROM graph_risk_states
                WHERE node_id = ANY(%b::text[])
                """,
                (list(node_ids),),
                prepare=False,
            )
            for node_id, risk, scores, stages, explanations, parent in cur:
                states[node_id] = RiskNodeState(
                    node_id=node_id, risk=risk,
                    stage_scores=_stage_scores_from_db(scores),
                    observed_stages=_observed_stages_from_db(stages),
                    explanations=[str(value) for value in explanations] if explanations else [],
                )
                if parent is not None:
                    parents[node_id] = parent
        return states, parents

    def persist_risk_states(
        self,
        states: dict[str, dict],
        parents: dict[str, str] | None = None,
    ) -> None:
        if not states:
            return

        parents = parents or {}
        with self._session() as conn, conn.cursor() as cur, _pipeline(conn):
            # Six arrays keep the SQL and parameter count fixed even for a
            # partial batch. All batches still belong to one event transaction.
            for ids in batched(states, 500):
                rows = [states[node_id] for node_id in ids]
                cur.execute(
                    """
                    INSERT INTO graph_risk_states (
                        node_id, risk, stage_scores, observed_stages, explanations, parent_node_id, updated_at
                    )
                    SELECT id, score, stages::jsonb, observed::jsonb, reasons::jsonb, parent, now()
                    FROM unnest(%b::text[], %b::float8[], %b::text[], %b::text[], %b::text[], %s::text[])
                        AS batch(id, score, stages, observed, reasons, parent)
                    ON CONFLICT (node_id) DO UPDATE SET
                        risk = EXCLUDED.risk,
                        stage_scores = EXCLUDED.stage_scores,
                        observed_stages = EXCLUDED.observed_stages,
                        explanations = EXCLUDED.explanations,
                        parent_node_id = EXCLUDED.parent_node_id,
                        updated_at = now()
                    """,
                    (
                        list(ids),
                        [float(row.get("risk", 0.0)) for row in rows],
                        [json.dumps(dict(row["stage_scores"])) if row.get("stage_scores") else "{}"
                         for row in rows],
                        [json.dumps(list(row["observed_stages"])) if row.get("observed_stages") else "[]"
                         for row in rows],
                        [json.dumps(list(row["explanations"])) if row.get("explanations") else "[]"
                         for row in rows],
                        [parents.get(node_id) for node_id in ids],
                    ),
                )

    @staticmethod
    def _count_delivery(cur, outcome: str) -> None:
        cur.execute("""
            INSERT INTO lograph_activity (minute, outcome, total)
            VALUES (date_trunc('minute', now()), %s, 1)
            ON CONFLICT (minute, outcome) DO UPDATE SET total = lograph_activity.total + 1
        """, (outcome,))

    def count_rejection(self, reason: str) -> None:
        def count_once():
            # Rejected inputs have no stable ID. A lost COMMIT reply makes the
            # counter uncertain. Surface it without replaying the increment.
            committing = False
            try:
                with self._stream_transaction() as conn, conn.cursor() as cur:
                    self._count_delivery(cur, reason)
                    committing = True
            except psycopg.Error as exc:
                if not committing or exc.sqlstate in {"40001", "40P01"} or not _transient(exc):
                    raise
                LOGGER.warning("postgres_rejection_commit_unknown outcome=%s", reason)

        with self._stream_lock:
            _retry_postgres("rejection", count_once)

    def process_stream_record(
        self,
        record_id: str,
        envelope: dict,
        evaluate: Callable[[PostgresStateRepository], dict],
        *,
        persist_alerts: bool,
    ) -> dict:
        """Evaluate one delivery atomically, or return its previously committed response."""
        # Keep the next delivery behind this one during reconnect. The database
        # lock and ID check below also cover a lost COMMIT reply and pod rollouts.
        with self._stream_lock:
            return _retry_postgres("record", lambda: self._process_once(
                record_id, envelope, evaluate, persist_alerts,
            ))

    def _process_once(
        self, record_id: str, envelope: dict, evaluate: Callable[[PostgresStateRepository], dict],
        persist_alerts: bool,
    ) -> dict:
        timing = _StreamTiming()
        with self._stream_transaction() as conn, conn.cursor() as cur:
            # Allocate sequence numbers in processing order even across concurrent deliveries.
            cur.execute("LOCK TABLE lograph_stream_records IN SHARE ROW EXCLUSIVE MODE")
            cur.execute(
                "SELECT response, input_message = %s AS same_input FROM lograph_stream_records "
                "WHERE source_record_id = %s",
                (Jsonb(envelope), record_id),
            )
            existing = cur.fetchone()
            if existing is not None:
                if not existing["same_input"]:
                    raise RecordConflict("source_record_id already belongs to a different input")
                return existing["response"]

            cur.execute(
                "INSERT INTO lograph_stream_records (source_record_id, input_message) VALUES (%s, %s) RETURNING seq",
                (record_id, Jsonb(envelope)),
            )
            seq = cur.fetchone()["seq"]
            transaction = PostgresStateRepository(self.database, transaction=conn)
            transaction.timing = timing
            timing.mark("acquire_trace")
            output = evaluate(transaction)
            for ordinal, finding in enumerate(output["evidence"], 1):
                if record_id in finding.get("source_record_ids", ()):
                    cur.execute(
                        "INSERT INTO lograph_stream_findings (record_seq, ordinal, node_id, finding) "
                        "VALUES (%s, %s, %s, %s)",
                        (seq, ordinal, finding["node_id"], Jsonb(finding)),
                    )
            if persist_alerts:
                transaction.persist_numaflow_alerts(output, trigger_seq=seq)
            cur.execute("UPDATE lograph_stream_records SET response = %s WHERE seq = %s", (Jsonb(output), seq))
            self._count_delivery(cur, output["status"])
        timing.mark("trace_commit")
        # Sample one committed event per minute at INFO, all events at DEBUG.
        level = logging.DEBUG
        if not self._last_sample or timing.last - self._last_sample >= 60:
            self._last_sample = timing.last
            level = logging.INFO
        if LOGGER.isEnabledFor(level):
            LOGGER.log(level, "stream_timing total_ms=%.2f updated_nodes=%d %s",
                       (timing.last - timing.start) * 1000, output.get("updated_nodes", 0),
                       " ".join(f"{k}_ms={v:.2f}" for k, v in timing.phases.items()))
        return output

    def persist_numaflow_alerts(self, output: dict, trigger_seq: int | None = None) -> int:
        
        alerts = output.get("alerts")
        if not isinstance(alerts, list | tuple) or not alerts:
            return 0

        # Older untraced deployments can still write using their original schema.
        trace_column = ", trigger_seq" if trigger_seq is not None else ""
        trace_value = ", %s" if trigger_seq is not None else ""
        inserted = 0
        with self._session() as conn, conn.cursor() as cur:
            for alert in alerts:
                if not isinstance(alert, dict):
                    continue
                cur.execute(
                    f"""
                    INSERT INTO lograph_numaflow_alerts (
                        message_key,
                        event_type,
                        node_id,
                        node_type,
                        score,
                        stages,
                        evidence,
                        explanation_path,
                        runtime_output{trace_column}
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s{trace_value})
                    """,
                    (
                        output.get("key"),
                        output.get("event_type"),
                        alert.get("node_id"),
                        alert.get("node_type"),
                        float(alert.get("score", 0.0)),
                        Jsonb(list(alert.get("stages") or [])),
                        Jsonb(list(alert.get("evidence") or [])),
                        Jsonb(list(alert.get("explanation_path") or [])),
                        Jsonb(output),
                    ) + ((trigger_seq,) if trigger_seq is not None else ()),
                )
                inserted += 1
        return inserted

    def persist_graph(self, graph: ProvenanceGraph) -> None:
        with self._session() as conn, conn.cursor() as cur, _pipeline(conn):
            self._upsert_nodes(cur, graph)
            self._upsert_edges(cur, graph)

    def load_neighborhood_graph(self, seed_node_ids: set[str]) -> ProvenanceGraph:
        if not seed_node_ids:
            return ProvenanceGraph()

        selected = set(seed_node_ids)
        with self._session() as conn, conn.cursor(row_factory=tuple_row, binary=True) as cur:
            cur.execute(
                """
                SELECT left_id, right_id FROM graph_edges
                WHERE left_id = ANY(%(seeds)b::text[]) OR right_id = ANY(%(seeds)b::text[])
                """,
                {"seeds": list(selected)},
            )
            for left, right in cur:
                selected.update((left, right))

            # Preserve the whole induced subgraph, including links between
            # neighbors. Send the ID array once per query, with one network sync.
            ids = {"ids": list(selected)}
            with (conn.cursor(row_factory=tuple_row, binary=True) as edges,
                  conn.cursor(row_factory=tuple_row, binary=True) as counts):
                with _pipeline(conn):
                    cur.execute("""
                        SELECT node_id, node_type, name, first_seen_ns, last_seen_ns, event_count
                        FROM graph_nodes WHERE node_id = ANY(%(ids)b::text[])
                    """, ids, prepare=False)
                    edges.execute("""
                        SELECT left_id, right_id, first_seen_ns, last_seen_ns, event_count
                        FROM graph_edges
                        WHERE left_id = ANY(%(ids)b::text[]) AND right_id = ANY(%(ids)b::text[])
                    """, ids, prepare=False)
                    counts.execute("""
                        SELECT left_id, right_id, event_type, source_type, event_count
                        FROM graph_edge_event_counts
                        WHERE left_id = ANY(%(ids)b::text[]) AND right_id = ANY(%(ids)b::text[])
                    """, ids, prepare=False)

                graph = ProvenanceGraph()
                for node_id, kind, name, first, last, count in cur:
                    graph.nodes[node_id] = GraphNode(
                        entity=EntityRef(node_id=node_id, node_type=_node_type_from_db(kind), name=name),
                        first_seen_ns=first, last_seen_ns=last, event_count=count,
                    )
                    graph.adjacency[node_id] = set()
                for left, right, first, last, count in edges:
                    key = EdgeKey(left, right)
                    graph.edges[key] = GraphEdge(
                        key=key, first_seen_ns=first, last_seen_ns=last, event_count=count,
                    )
                    graph.adjacency[left].add(right)
                    graph.adjacency[right].add(left)
                    graph.interaction_count += count
                for left, right, event_type, source_type, count in counts:
                    edge = graph.edges.get(EdgeKey(left, right))
                    if edge is not None:
                        edge.event_types[event_type] += count
                        edge.source_types[source_type] += count
                        edge.event_source_counts[(event_type, source_type)] += count
                return graph

    def _upsert_nodes(self, cur, graph: ProvenanceGraph) -> None:
        for node_id, node in graph.nodes.items():
            cur.execute(
                """
                INSERT INTO graph_nodes (
                    node_id, node_type, name, first_seen_ns, last_seen_ns, event_count
                )
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (node_id) DO UPDATE SET
                    node_type = EXCLUDED.node_type,
                    name = EXCLUDED.name,
                    first_seen_ns = LEAST(graph_nodes.first_seen_ns, EXCLUDED.first_seen_ns),
                    last_seen_ns = GREATEST(graph_nodes.last_seen_ns, EXCLUDED.last_seen_ns),
                    event_count = graph_nodes.event_count + EXCLUDED.event_count
                """,
                (
                    node_id,
                    node.entity.node_type.value,
                    node.entity.name,
                    node.first_seen_ns,
                    node.last_seen_ns,
                    node.event_count,
                ),
            )

    def _upsert_edges(self, cur, graph: ProvenanceGraph) -> None:
        for edge in graph.edges.values():
            cur.execute(
                """
                INSERT INTO graph_edges (left_id, right_id, first_seen_ns, last_seen_ns, event_count)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (left_id, right_id) DO UPDATE SET
                    first_seen_ns = LEAST(graph_edges.first_seen_ns, EXCLUDED.first_seen_ns),
                    last_seen_ns = GREATEST(graph_edges.last_seen_ns, EXCLUDED.last_seen_ns),
                    event_count = graph_edges.event_count + EXCLUDED.event_count
                """,
                (edge.key.left_id, edge.key.right_id, edge.first_seen_ns, edge.last_seen_ns, edge.event_count),
            )
            for (event_type, source_type), event_count in edge.event_source_counts.items():
                cur.execute(
                    """
                    INSERT INTO graph_edge_event_counts (
                        left_id, right_id, event_type, source_type, event_count
                    )
                    VALUES (%s, %s, %s, %s, %s)
                    ON CONFLICT (left_id, right_id, event_type, source_type) DO UPDATE SET
                        event_count = graph_edge_event_counts.event_count + EXCLUDED.event_count
                    """,
                    (edge.key.left_id, edge.key.right_id, event_type, source_type, event_count),
                )


def _node_type_from_db(value: str) -> NodeType:
    try:
        return NodeType(value)
    except ValueError:
        return NodeType.UNKNOWN


def _stage_scores_from_db(value) -> dict[AptStage, float]:
    if not isinstance(value, dict):
        return {}
    scores: dict[AptStage, float] = {}
    for stage_name, score in value.items():
        try:
            scores[AptStage(str(stage_name))] = float(score)
        except (TypeError, ValueError):
            continue
    return scores


def _observed_stages_from_db(value) -> set[AptStage]:
    if not isinstance(value, list):
        return set()
    stages: set[AptStage] = set()
    for stage_name in value:
        try:
            stages.add(AptStage(str(stage_name)))
        except ValueError:
            continue
    return stages
