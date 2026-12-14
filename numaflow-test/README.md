# LoGraph on Numaflow

Run three synthetic Filebeat events through Kafka, the LoGraph mapper and PostgreSQL. The runner checks the alert against the original JSON, then forwards Grafana to your computer. It leaves the faculty's Kafka topics, PostgreSQL database and existing pipelines alone.

**Already have Kafka?** Use [existing-topic mode](#existing-topic-mode) for a short sample from `ml-input-logs`. The `up` command below always selects the isolated synthetic test.

## Quick start

[Download the ZIP](https://github.com/MarkoBojkovic/lograph/archive/refs/heads/master.zip), extract it and open a terminal **in the repository root**.

You need Python 3.9+, kubectl, and an existing Numaflow installation with a healthy InterStepBufferService. Check that your current context is the intended test cluster. The defaults are namespace `numaflow-dev` and buffer `default`.

```sh
kubectl config current-context
kubectl -n numaflow-dev get isbsvc
python3 numaflow-test/run.py up
```

When the terminal prints **PASS** and **Forwarding**, open [Grafana on 127.0.0.1:3030](http://127.0.0.1:3030/). Leave the terminal open. The first run can take a few minutes. If running on a remote host, the loopback address belongs to that host. Run the script on the machine with both kubectl access and your browser, or use an SSH tunnel.

**Expected result** — select alert 3 on a clean run. Process 10000 on `demo-web` has a score of **0.967**. The CRON event triggered the evaluation. Two earlier audit records provide context. Expand **Technical details** to inspect the JSON and Filebeat IDs. Five findings refer to three distinct messages.

**Stop** — Ctrl+C closes the local tunnel. Remove the test and its data when finished.

```sh
python3 numaflow-test/run.py down
```

The runner creates resources named `lograph-trace-test` and refuses to overwrite existing ones. Run one test at a time per namespace. Cleanup targets this installation using the ConfigMap UID and Kubernetes owner references. It leaves the namespace and existing buffer intact. Wait for Numaflow's cleanup job to finish before rerunning.

## Existing-topic mode

Use this mode **only with approval to read and temporarily store real logs**. Use a restricted test namespace and a buffer approved for these records. Choose either `live` or `up` per namespace. If the synthetic test is still installed, finish reviewing it and use `down` first.

Check your context and buffer, then run from the extracted repository root.

```sh
kubectl config current-context
kubectl -n numaflow-dev get isbsvc
python3 numaflow-test/run.py live
```

The command uses the bootstrap addresses in the [original manifest](../numaflow-pipeline.yaml) and the existing topic `ml-input-logs`. It creates a new consumer group named `lograph-trace-test-<run UID>` with `auto.offset.reset: latest`. It reads new events after assignment, leaves other groups' offsets alone, disables topic auto-creation and never sends test events to the broker. It requires topic read access and permission to join and commit offsets for the test group. The default listener assumes internal plaintext Kafka, just like the original manifest. Confirm the listener and network policy with the cluster operator. If the broker requires TLS or SASL, configure the appropriate Numaflow source and Secret references before use. The address option alone does not enable authentication.

To override the bootstrap address or shorten the sample, use for example

```sh
python3 numaflow-test/run.py live --brokers kafka.example.org:9092 --target 25 --seconds 60
```

**Keep the runner connected.** It requests pipeline deletion once it observes 100 stored records or after 180 seconds of collection following startup, whichever comes first. These defaults are polling thresholds. Startup, buffering and in-flight processing can result in additional records. This is a client-side stop, with no server-side expiry. If the process is killed, the connection fails or shutdown cannot be confirmed, immediately run `down` with the same context and namespace and verify that `kubectl -n numaflow-dev get pipeline lograph-trace-test` reports no such pipeline.

After the source stops, the terminal shows aggregate counts. The local Grafana login is `admin`. Use the command printed by the runner in a private terminal to retrieve the generated password. Keep that password and the logs private. The first panel shows stored records, parsed messages, parse errors, findings and alerts. Select an available alert ID to inspect the original messages. **Zero alerts can be a valid result.** A sample with no stored or no parsed messages fails the check. Inspect Kafka access, new traffic, mapper health and record identity fields. The counts cover committed records only. Missing IDs or an ID reused with different contents can cause processing errors before a record is committed.

The pipeline discards outgoing messages after processing instead of logging results. The original inputs, findings and alerts stay in temporary PostgreSQL. Protect the namespace, Numaflow buffers, operational logs and pod access accordingly. The login protects Grafana, and kubectl users with pod exec or Secret access may still access the data. Follow the faculty's retention policy. Do not upload real data or secrets to this repository.

**After review**, close the tunnel with Ctrl+C and remove the test data.

```sh
python3 numaflow-test/run.py down
```

This removes the test installation. It does not delete the existing topic, records or Kafka consumer group metadata. Broker group retention and Numaflow buffer cleanup depend on the cluster.

## Common options

| Need | Command from repository root |
| --- | --- |
| Different cluster, namespace or buffer | `python3 numaflow-test/run.py up --context my-cluster -n my-test --isb my-buffer` |
| Automated check without opening a tunnel | `python3 numaflow-test/run.py up --no-forward` |
| Recheck the stored trace | `python3 numaflow-test/run.py check` |
| Reopen Grafana on another local port | `python3 numaflow-test/run.py view --port 3031` |

Use the same context and namespace for `check`, `view` and `down`. The buffer option is needed only for `up`.

## What the synthetic test creates

- A temporary Kafka 3.9.1 broker with one partition, topic `lograph-test-events` and consumer group `lograph-test-reader`. The runner sends [the bundled messages](../demo/events.json) individually and waits for each commit before sending the next.
- A separate [Numaflow pipeline](pipeline.yaml) with three vertices, `in → lograph → out`. Tracing and alert persistence are enabled. The output vertex logs the mapper result.
- A [temporary pod](services.yaml) containing the broker, PostgreSQL 16 and Grafana. The database and broker use emptyDir volumes. Credentials are randomly generated per run in a dedicated Secret. Grafana listens on pod loopback and uses a read-only database account. A NetworkPolicy limits inbound access to the test services on clusters that enforce it. Use synthetic inputs only.
- A ConfigMap containing the Python source from the extracted ZIP, SQL schema, rules and dashboard. The default Python 3.13 mapper installs the pinned direct dependencies from PyPI. No local Docker build, registry upload, Filebeat agent, Logstash configuration or production credentials are required.

Run the Python helper instead of applying the YAML directly. It supplies the ConfigMap, Secret, resource ownership, service selector and test topic. The existing deployment manifest is never applied by the runner.

### Access and dependencies

The namespace needs room for the Numaflow vertices, daemon, jobs, and the test pod. The operator needs permission to inspect the buffer, create and manage the test Pipeline, Pod, Service, NetworkPolicy, ConfigMap and Secret, and use pod exec and port-forward. The cluster must be able to pull the listed images and the mapper must reach PyPI. Use a dedicated test namespace if the shared namespace's policies do not allow these operations.

If the mapper cannot reach PyPI, build the [root Dockerfile](../Dockerfile) on a machine with registry access. Set `IMAGE` to a new tag in a registry your cluster can pull from and build for your node architecture.

```sh
IMAGE=registry.example.org/team/lograph-numaflow:test-1
docker build -t "$IMAGE" .
docker push "$IMAGE"
python3 numaflow-test/run.py up --image "$IMAGE"
```

The prebuilt option uses the source, rules and SQL from that image. Build it from the same checkout. The Kafka, PostgreSQL and Grafana images are still required.

### Troubleshooting

- **AlreadyExists** — use `check` or `view` for an existing test. After a failed installation use `down` to remove its partial resources before retrying.
- **Buffer missing or unhealthy** — inspect `kubectl -n numaflow-dev get isbsvc` and supply the correct `--isb`.
- **Pod or mapper timeout** — inspect the resources below. Check image pulls, namespace quotas, network policies and PyPI connectivity. Replace the namespace if needed.

```sh
kubectl -n numaflow-dev get pipeline lograph-trace-test
kubectl -n numaflow-dev describe pod lograph-trace-test
kubectl -n numaflow-dev logs -l app.kubernetes.io/name=lograph-trace-test-lograph -c udf --tail=50
kubectl -n numaflow-dev logs lograph-trace-test -c kafka --tail=50
```

## What this proves

Tested on a temporary local Kubernetes 1.31.12 cluster with Numaflow 1.7.0 and JetStream. The [SQL check](check.sql) runs with the Grafana reader role. The runner compares the trigger, score, finding count, all three stored originals and their independently computed Filebeat IDs with the fixture. This controlled sequence does not measure sustained throughput or ordering across Kafka partitions.

Existing-topic mode was tested against a separate local broker using synthetic events. The faculty cluster and its access controls need independent verification. Offline regression checks run with `python3 -m unittest discover -s numaflow-test`.

Both tests start at Kafka. For live Filebeat data, confirm the input type, paths, rotation method, fingerprint settings and preservation of `agent.id`, `log.file.fingerprint` and integer `log.offset` through Logstash. LoGraph can also use a stable explicit `source_record_id`. A missing identity causes an error. An identical retry returns the saved response. Reusing an ID with changed content causes a conflict.

Before enabling live tracing, compare events across a normal rotation and a restart, agree access and retention for the stored original messages, and measure throughput. See Elastic's [rotation guidance](https://www.elastic.co/docs/reference/beats/filebeat/file-log-rotation) and [file identity documentation](https://www.elastic.co/docs/reference/beats/filebeat/file-identity).
