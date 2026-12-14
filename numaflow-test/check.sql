SET ROLE demo_reader;
WITH chosen AS (
  SELECT id, score FROM lograph_numaflow_alerts
  WHERE node_id = 'host:demo-web:proc:10000' AND event_type = 'cron.cmd'
), trace AS (
  SELECT * FROM lograph_alert_log_trace WHERE alert_id = (SELECT id FROM chosen)
), originals AS (
  SELECT DISTINCT ON (record_seq) record_seq, original_record, timing, source_record_id
  FROM trace ORDER BY record_seq, ordinal
)
SELECT json_build_object(
  'id', (SELECT id FROM chosen),
  'score', (SELECT round(score::numeric, 3) FROM chosen),
  'records', (SELECT json_agg(original_record ORDER BY record_seq) FROM originals),
  'trigger', (SELECT original_record FROM originals WHERE timing = 'Evaluation trigger'),
  'findings', (SELECT count(finding) FROM trace),
  'ids', (SELECT json_agg(source_record_id ORDER BY record_seq) FROM originals),
  'trigger_alerts', (SELECT count(*) FROM lograph_numaflow_alerts WHERE trigger_seq = (SELECT record_seq FROM originals WHERE timing = 'Evaluation trigger'))
);
