-- pgAdmin or Grafana Explore, database postgres. Read only.
SELECT sampled_at, now()-sampled_at AS age, kafka_members, kafka_assigned, kafka_partitions,
       committed, log_end, kafka_lag, pending, pending_at, round(cpu_m::numeric,1) AS cpu_m,
       round(memory_bytes/1048576.0,1) AS memory_mib, ready_pods, pods, restarts,
       coalesce(nullif(array_to_string(issues,', '),''),'OK') AS collection
FROM lograph_monitor.samples
ORDER BY sampled_at DESC LIMIT 5;

-- Last graph sample is normally up to 15 minutes old.
SELECT sampled_at, now()-sampled_at AS age, nodes, edges, risk_states,
       pg_size_pretty(schema_bytes) AS graph_size
FROM lograph_monitor.samples WHERE nodes IS NOT NULL
ORDER BY sampled_at DESC LIMIT 1;
