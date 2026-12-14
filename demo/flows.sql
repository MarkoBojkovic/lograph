-- A repeatable, synthetic sixteen-minute traffic sample. Counts belong to aliases.
CREATE VIEW demo_flows AS
WITH traffic AS (
    SELECT minute, n, 1 + (n * 7 + minute) % 14 AS source,
           15 + (n * 3 + minute * 2) % 10 AS destination
    FROM generate_series(0, 15) AS minute
    CROSS JOIN LATERAL generate_series(1, 12 + (minute * 13) % 25) AS n
)
SELECT timestamptz '2026-08-03 15:20:00Z' + make_interval(mins => minute, secs => n) AS ts,
       'IP-' || lpad(source::text, 2, '0') AS src,
       'IP-' || destination AS dst,
       CASE source WHEN 1 THEN 12 WHEN 4 THEN 3 WHEN 9 THEN 1 ELSE 0 END AS sc,
       CASE destination WHEN 15 THEN 24 WHEN 17 THEN 8 WHEN 21 THEN 4 ELSE 0 END AS dc,
       (ARRAY['HTTPS','DNS','SSH','SMTP'])[1 + (minute+n) % 4] AS app,
       128 + (n * 8321 + minute * 547) % 65000 AS bytes
FROM traffic;

CREATE ROLE demo_reader LOGIN PASSWORD 'demo_reader';
GRANT SELECT ON demo_flows TO demo_reader;
