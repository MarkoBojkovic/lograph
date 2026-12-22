"""Offline unit tests. No cluster or database credentials used."""
import json
import unittest
from concurrent.futures import Future
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace as Obj
from unittest.mock import Mock, MagicMock, patch

from confluent_kafka import TopicPartition
import collector as c


def future(value):
    x = Future()
    x.set_result(value)
    return x


def kafka(commits=(100,200), ends=(120,250), active=True):
    k = Mock()
    parts = [TopicPartition(c.TOPIC,i,offset) for i,offset in enumerate(commits)]
    members = [Obj(assignment=Obj(topic_partitions=parts))] if active else []
    k.describe_consumer_groups.return_value = {c.GROUP:future(Obj(members=members))}
    k.describe_topics.return_value = {c.TOPIC:future(Obj(partitions=[Obj(id=t.partition) for t in parts]))}
    k.list_consumer_group_offsets.return_value = {c.GROUP:future(Obj(topic_partitions=parts))}
    k.list_offsets.return_value = {tp:future(Obj(offset=end)) for tp,end in zip(parts,ends)}
    return k


def pod(label):
    return dict(metadata=dict(name='lograph-trace-'+label+'-0-test',
                labels={'numaflow.numaproj.io/vertex-name':label}),
                status=dict(phase='Running',conditions=[dict(type='Ready',status='True')],
                containerStatuses=[dict(restartCount=1),dict(restartCount=0)]))


def log(stamp):
    return (stamp.isoformat()+' INFO numaflow_core::metrics: Pending messages Some(0), '
            'partition: numaflow-dev-lograph-trace-lograph-0')


def api(path, **params):
    if path==c.CORE:
        return json.dumps(dict(items=[pod('in'),pod('lograph')]))
    if path.endswith('/log'):
        return log(c.utcnow())
    return json.dumps(dict(timestamp=c.utcnow().isoformat(), containers=[
        dict(name='udf',usage={'cpu':'936000000n','memory':'110592Ki'})]))


class Tests(unittest.TestCase):
    def test_offsets_and_ready(self):
        d=c.collect(kafka(),api)
        self.assertEqual(d['issues'],[])
        self.assertEqual([d[k] for k in ('committed','log_end','kafka_lag','kafka_members',
          'kafka_assigned','cpu_m','memory_bytes','pending','ready_pods','restarts')],
          [300,370,70,1,2,936,108*1024**2,0,2,2])

    def test_no_active_member(self):
        d=c.kafka_sample(kafka(active=False))
        self.assertEqual((d['kafka_members'],d['kafka_assigned'],d['kafka_lag']),(0,0,70))

    def test_missing_commits_never_zero(self):
        for bad in (-1001,300):
            self.assertNotIn('kafka_lag',c.kafka_sample(kafka(commits=(bad,200))))

    def test_no_kafka(self):
        k=kafka()
        k.describe_consumer_groups.side_effect=TimeoutError()
        d=c.collect(k,api)
        self.assertNotIn('kafka_members',d)
        self.assertEqual(d['issues'],['kafka'])
        self.assertEqual(d['pending'],0)

    def test_stale_and_wrong_stream(self):
        now=c.utcnow()
        for line in [log(now-timedelta(seconds=180)),log(now)+'1',log(now).replace('Some(0)','None')]:
            with self.assertRaises(ValueError):
                c.pending_sample(line,now)

    def test_no_metrics(self):
        def missing(path,**kw):
            if path.startswith(c.METRICS):
                raise PermissionError()
            return api(path,**kw)
        d=c.collect(kafka(),missing)
        self.assertEqual(d['issues'],['resources'])
        self.assertNotIn('cpu_m',d)
        self.assertEqual(d['kafka_lag'],70)

    def test_rollout(self):
        a,b=pod('lograph'),pod('lograph')
        self.assertNotIn('mapper_pod',c.pod_status([a,b]))
        a['metadata']['deletionTimestamp']='2026-12-22'
        self.assertTrue(c.pod_status([a,b])['mapper_ready'])
        self.assertFalse(c.pod_status([])['input_ready'])

    def test_quantity(self):
        for raw in ('1','1000m','1000000u','1000000000n'):
            self.assertEqual(c.quantity(raw),1)
        self.assertEqual(c.quantity('108Mi'),113246208)
        with self.assertRaises(ValueError):
            c.quantity('abc')


class MonitoringTests(unittest.TestCase):
    def save_sample(self, snapshot, cleanup_error=None):
        conn = MagicMock()
        conn.__enter__.return_value = conn
        graph = Mock()
        graph.fetchone.return_value = snapshot
        conn.execute.side_effect = [graph, cleanup_error, Mock(rowcount=1)]
        sample = {"issues": []}
        with patch.object(c.psycopg, "connect", return_value=conn):
            self.assertEqual(c.save(sample), 1)
        queries = [call.args[0] for call in conn.execute.call_args_list]
        self.assertIn("lograph_monitor.graph_snapshot", queries[0])
        self.assertEqual(queries[1], "DELETE FROM lograph_monitor.expired_samples")
        self.assertIn("INSERT INTO lograph_monitor.samples", queries[2])
        return sample

    def test_snapshot_skipped_between_intervals(self):
        self.assertEqual(self.save_sample(None), {"issues": []})

    def test_snapshot_stored_when_due(self):
        sample = self.save_sample((10, 11, 10, 500))
        self.assertEqual(sample, dict(nodes=10, edges=11, risk_states=10,
                                      schema_bytes=500, issues=[]))

    def test_cleanup_failure_keeps_infrastructure_sample(self):
        self.assertEqual(self.save_sample(None, c.psycopg.Error()), {"issues": ["retention"]})

    def test_dashboard_uses_stored_snapshots(self):
        path = Path(__file__).with_name("pipeline-monitoring-v2.1.grafana.json")
        dash = json.loads(path.read_text())
        self.assertEqual(dash["refresh"], "5m")
        self.assertEqual(dash["time"], {"from": "now-12h", "to": "now"})
        panels = {p["id"]: p for p in dash["panels"]}
        for i in [13, 14, 15, 16, 24, 25]:
            query = panels[i]["targets"][0]["rawSql"]
            self.assertIn("lograph_monitor.samples", query)
            self.assertNotIn("lograph_trace", query)
            self.assertIn("nodes IS NOT NULL", query)
            if i < 17:
                self.assertIn("20 minutes", query)


if __name__ == "__main__":
    unittest.main()
