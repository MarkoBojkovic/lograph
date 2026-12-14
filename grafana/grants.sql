-- Run once as the schema owner after the first deployment.
-- Replace grafana_reader with the existing restricted Grafana datasource role.
GRANT USAGE ON SCHEMA lograph_trace TO grafana_reader;
GRANT SELECT ON lograph_trace.lograph_alert_list,
                lograph_trace.lograph_alert_log_trace,
                lograph_trace.lograph_activity TO grafana_reader;
