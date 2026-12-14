CREATE TABLE IF NOT EXISTS graph_nodes (
    node_id TEXT PRIMARY KEY,
    node_type TEXT NOT NULL,
    name TEXT NOT NULL,
    first_seen_ns BIGINT NOT NULL DEFAULT 0,
    last_seen_ns BIGINT NOT NULL DEFAULT 0,
    event_count BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS graph_edges (
    left_id TEXT NOT NULL REFERENCES graph_nodes(node_id) ON DELETE CASCADE,
    right_id TEXT NOT NULL REFERENCES graph_nodes(node_id) ON DELETE CASCADE,
    first_seen_ns BIGINT NOT NULL DEFAULT 0,
    last_seen_ns BIGINT NOT NULL DEFAULT 0,
    event_count BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (left_id, right_id),
    CHECK (left_id <= right_id)
);

CREATE TABLE IF NOT EXISTS graph_edge_event_counts (
    left_id TEXT NOT NULL,
    right_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source_type TEXT NOT NULL,
    event_count BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (left_id, right_id, event_type, source_type),
    FOREIGN KEY (left_id, right_id) REFERENCES graph_edges(left_id, right_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS graph_risk_states (
    node_id TEXT PRIMARY KEY REFERENCES graph_nodes(node_id) ON DELETE CASCADE,
    risk DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    stage_scores JSONB NOT NULL DEFAULT '{}'::jsonb,
    observed_stages JSONB NOT NULL DEFAULT '[]'::jsonb,
    explanations JSONB NOT NULL DEFAULT '[]'::jsonb,
    parent_node_id TEXT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS lograph_numaflow_alerts (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    message_key TEXT NULL,
    event_type TEXT NULL,
    node_id TEXT NULL,
    node_type TEXT NULL,
    score DOUBLE PRECISION NOT NULL,
    stages JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    explanation_path JSONB NOT NULL DEFAULT '[]'::jsonb,
    runtime_output JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_graph_nodes_type ON graph_nodes(node_type);
CREATE INDEX IF NOT EXISTS idx_graph_edges_right_id ON graph_edges(right_id);
CREATE INDEX IF NOT EXISTS idx_graph_risk_states_parent ON graph_risk_states(parent_node_id);
CREATE INDEX IF NOT EXISTS idx_lograph_numaflow_alerts_created_at ON lograph_numaflow_alerts(created_at);
CREATE INDEX IF NOT EXISTS idx_lograph_numaflow_alerts_node_id ON lograph_numaflow_alerts(node_id);

-- Arrival order within this traced stream. One producer ID identifies one occurrence.
CREATE TABLE IF NOT EXISTS lograph_stream_records (
    seq BIGSERIAL PRIMARY KEY,
    source_record_id TEXT NOT NULL UNIQUE,
    input_message JSONB NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    response JSONB
);

CREATE TABLE IF NOT EXISTS lograph_stream_findings (
    record_seq BIGINT NOT NULL REFERENCES lograph_stream_records(seq),
    ordinal INTEGER NOT NULL,
    node_id TEXT NOT NULL,
    finding JSONB NOT NULL,
    PRIMARY KEY (record_seq, ordinal)
);
CREATE INDEX IF NOT EXISTS idx_lograph_stream_findings_node_seq
    ON lograph_stream_findings(node_id, record_seq);

ALTER TABLE lograph_numaflow_alerts ADD COLUMN IF NOT EXISTS
    trigger_seq BIGINT REFERENCES lograph_stream_records(seq);

-- One trigger record per traced alert, repeated only when it has multiple
-- direct findings on the selected node. Graph propagation can yield none.
CREATE OR REPLACE VIEW lograph_alert_log_trace AS
SELECT a.id AS alert_id, r.seq AS record_seq, f.ordinal, r.source_record_id,
       'Evaluation trigger'::text AS timing, f.finding,
       r.input_message->'payload' AS original_record
FROM lograph_numaflow_alerts a
JOIN lograph_stream_records r ON r.seq = a.trigger_seq
LEFT JOIN lograph_stream_findings f ON f.record_seq = r.seq AND f.node_id = a.node_id
UNION ALL
-- Context for this node up to the alert. These matches may span multiple incidents.
SELECT a.id, r.seq, f.ordinal, r.source_record_id, 'Earlier same-node match',
       f.finding, r.input_message->'payload'
FROM lograph_numaflow_alerts a
JOIN lograph_stream_findings f ON f.node_id = a.node_id AND f.record_seq < a.trigger_seq
JOIN lograph_stream_records r ON r.seq = f.record_seq;

-- Existing rows have no known ingestion time. Only new records get a timestamp.
ALTER TABLE lograph_stream_records ADD COLUMN IF NOT EXISTS received_at TIMESTAMPTZ;
ALTER TABLE lograph_stream_records ALTER COLUMN received_at SET DEFAULT now();
CREATE INDEX IF NOT EXISTS lograph_stream_received ON lograph_stream_records(received_at);

-- Dashboards scan small per-minute counters instead of every input JSON document.
CREATE TABLE IF NOT EXISTS lograph_activity (
    minute TIMESTAMPTZ NOT NULL,
    outcome TEXT NOT NULL,
    total BIGINT NOT NULL,
    PRIMARY KEY (minute, outcome)
);
CREATE OR REPLACE VIEW lograph_alert_list AS
SELECT id, created_at, node_id, node_type, event_type, score, explanation_path, trigger_seq
FROM lograph_numaflow_alerts WHERE trigger_seq IS NOT NULL;
