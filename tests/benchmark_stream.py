"""Opt-in trace benchmark. Run with the same environment as test_stream_trace."""
import json
import os
import sys
from statistics import median
from time import perf_counter
from unittest.mock import patch

from lograph.numaflow import process_value
from lograph.storage.postgres import _StreamTiming
from test_stream_trace import StreamTraceTest


def measure(size, repeats):
    fixture = StreamTraceTest()
    try:
        fixture.setUp()
        with fixture.repo.connect() as conn:
            conn.execute("""
                INSERT INTO graph_nodes(node_id,node_type,name)
                SELECT 'host:demo-web:socket:peer-' || i, 'socket', 'peer-' || i
                FROM generate_series(1, %s) i
            """, (size,))
            conn.execute("INSERT INTO graph_nodes(node_id,node_type,name) VALUES "
                         "('host:demo-web:proc:10000','process','bash')")
            conn.execute("""
                INSERT INTO graph_edges(left_id,right_id,event_count)
                SELECT 'host:demo-web:proc:10000',node_id,1 FROM graph_nodes WHERE node_type='socket'
            """)
            conn.execute("""
                INSERT INTO graph_edge_event_counts
                SELECT left_id,right_id,'audit.LOGIN','audit',1 FROM graph_edges
            """)
            conn.execute("""
                INSERT INTO graph_risk_states(node_id,risk)
                SELECT node_id,0.01 FROM graph_nodes
            """)
            for table in ('graph_nodes', 'graph_edges', 'graph_edge_event_counts', 'graph_risk_states'):
                conn.execute('ANALYZE ' + table)
        worker = fixture.traced_worker()
        timings = []
        for i in range(repeats + 1):
            msg = json.dumps(dict(source_record_id=str(i), source_type='audit',
                                  payload=fixture.fixture['audit'][5])).encode()
            sample = _StreamTiming()
            with patch('lograph.storage.postgres._StreamTiming', return_value=sample):
                start = perf_counter()
                output = process_value(worker, msg)
                elapsed = (perf_counter() - start) * 1000
            assert json.loads(output[0])['updated_nodes'] == size + 2
            if i:
                timings.append(dict(total=elapsed, **sample.phases))
        print(f"{size + 2} nodes, median ms over {repeats} events", {key: round(median(t[key] for t in timings), 2) for key in timings[0]})
    finally:
        fixture.doCleanups()


if __name__ == '__main__':
    if not os.environ.get('LOGRAPH_TEST_PGHOST'):
        sys.exit('Set LOGRAPH_TEST_PGHOST to a disposable PostgreSQL instance')
    measure(10, 35)
    measure(15000, 7)
