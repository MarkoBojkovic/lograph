-- Run once in pgAdmin, in postgres, as an administrator with access to lograph_trace.
-- If a role or schema already exists the transaction stops without reusing it.
BEGIN;
DO $$
BEGIN
 IF current_database() <> 'postgres' THEN RAISE EXCEPTION 'Select the postgres database'; END IF;
END $$;
CREATE ROLE lograph_metrics_writer LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
 NOREPLICATION NOINHERIT NOBYPASSRLS PASSWORD NULL;
CREATE SCHEMA lograph_monitor;
REVOKE ALL ON SCHEMA lograph_monitor FROM PUBLIC;
CREATE TABLE lograph_monitor.samples (
  bucket timestamptz PRIMARY KEY DEFAULT date_trunc('minute',now()),
  sampled_at timestamptz NOT NULL DEFAULT now(),
  kafka_members integer,
  kafka_assigned integer,
  kafka_partitions integer,
  committed bigint,
  log_end bigint,
  kafka_lag bigint CHECK (kafka_lag >= 0),
  pending bigint CHECK (pending >= 0),
  pending_at timestamptz,
  cpu_m double precision,
  memory_bytes bigint,
  metrics_at timestamptz,
  ready_pods integer, pods integer, restarts integer,
  input_ready boolean, mapper_ready boolean,
  input_pod text, mapper_pod text,
  input_restarts integer, mapper_restarts integer,
  nodes bigint, edges bigint, risk_states bigint, schema_bytes bigint,
  issues text[] NOT NULL
);
CREATE INDEX samples_by_time ON lograph_monitor.samples(sampled_at DESC);
-- Sparse graph observations share the minute row. An unsuccessful attempt also
-- starts the cooldown so a slow database is not probed again every minute.
CREATE INDEX samples_graph_time ON lograph_monitor.samples(sampled_at DESC)
 WHERE nodes IS NOT NULL;
CREATE INDEX samples_graph_attempt ON lograph_monitor.samples(bucket DESC)
 WHERE nodes IS NOT NULL OR 'graph'=ANY(issues);
-- The collector can delete only expired measurements, even if it is restarted.
CREATE VIEW lograph_monitor.expired_samples AS
 SELECT bucket FROM lograph_monitor.samples
 WHERE sampled_at < now() - interval '720 hours';
-- PostgreSQL checks the recent-attempt index before running any graph queries.
CREATE VIEW lograph_monitor.graph_snapshot AS
 SELECT (SELECT count(*) FROM lograph_trace.graph_nodes) AS nodes,
        (SELECT count(*) FROM lograph_trace.graph_edges) AS edges,
        (SELECT count(*) FROM lograph_trace.graph_risk_states) AS risk_states,
        (SELECT sum(pg_total_relation_size(c.oid))::bigint FROM pg_catalog.pg_class c
         JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
         WHERE n.nspname='lograph_trace' AND c.relkind='r') AS schema_bytes
 WHERE NOT EXISTS (
   SELECT 1 FROM lograph_monitor.samples
   WHERE bucket > date_trunc('minute', now()) - interval '15 minutes'
     AND (nodes IS NOT NULL OR 'graph'=ANY(issues))
 );
REVOKE ALL ON lograph_monitor.expired_samples FROM PUBLIC;
GRANT DELETE ON lograph_monitor.expired_samples TO lograph_metrics_writer;
REVOKE ALL ON lograph_monitor.samples, lograph_monitor.graph_snapshot FROM PUBLIC;
GRANT CONNECT ON DATABASE postgres TO lograph_metrics_writer;
GRANT USAGE ON SCHEMA lograph_monitor TO lograph_metrics_writer, "admin";
GRANT SELECT ON lograph_monitor.graph_snapshot TO lograph_metrics_writer;
GRANT INSERT(kafka_members,kafka_assigned,kafka_partitions,committed,log_end,kafka_lag,
 pending,pending_at,cpu_m,memory_bytes,metrics_at,ready_pods,pods,restarts,input_ready,
 mapper_ready,input_pod,mapper_pod,input_restarts,mapper_restarts,nodes,edges,risk_states,
 schema_bytes,issues) ON lograph_monitor.samples TO lograph_metrics_writer;
GRANT SELECT ON lograph_monitor.samples TO "admin";
COMMIT;
-- Assign the new login a unique password in pgAdmin before running install.sh.
