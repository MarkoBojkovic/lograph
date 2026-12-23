# LoGraph

One continuous Numaflow pipeline reads the existing Kafka topic `ml-input-logs`, correlates events and saves alerts, evidence and original records in PostgreSQL for Grafana. It creates no Kafka broker, topic, database server or dashboard server.

## Deploy on the faculty server

[Download the ZIP](https://github.com/MarkoBojkovic/lograph/archive/refs/heads/master.zip), extract it and open a terminal in `lograph-master`. Check the cluster context and the settings below before launching.

```bash
kubectl config current-context
./deploy.sh
```

If the ZIP extractor dropped the executable bit, use `bash deploy.sh`. Once the workers are ready you can close the terminal. There is no message limit or automatic shutdown.

| Command | Effect |
| --- | --- |
| `./deploy.sh status` | Show the pipeline phase and pod readiness. |
| `./deploy.sh stop` | Pause consumption and wait for the workers to stop. The Numaflow daemon can remain running. |
| `./deploy.sh start` | Resume the installed pipeline with its existing configuration. |
| `./deploy.sh` | Install or update from this folder and run continuously. Also resumes a paused installation. |

### Check once before launch

The defaults come from the previous deployment manifest and need confirmation on the faculty cluster. To override just the database host, put a single hostname or IPv4 address in the Git-ignored file `.postgres-host` alongside `deploy.sh`. The deploy command reads this file as plain text. Keep any other service settings in [numaflow-pipeline.yaml](numaflow-pipeline.yaml). Keep credentials in Kubernetes Secrets.

- **Cluster.** Bash, kubectl, tar, gzip and sha256sum or shasum. Use the current context, namespace `numaflow-dev` and healthy Numaflow buffer service `default`. Override with `KUBE_CONTEXT`, `NAMESPACE` and `ISB_SERVICE` as needed and keep them set for subsequent commands. Allow getting, creating and patching Pipelines, getting and creating ConfigMaps, and reading and watching the Pipeline, buffer service and pods.
- **Network.** Workers need access to Kafka and PostgreSQL. The cluster must pull `python:3.13-slim` and the mapper init container must download hash-checked wheels from PyPI on each new pod. No local Python installation or Docker build is required.
- **Kafka.** Confirm `sentai-kafka-kafka-bootstrap.strimzi:9092` accepts plaintext connections from this namespace. Allow reads on `ml-input-logs` and offset commits for the dedicated group `lograph-trace-v1`. Configure TLS or SASL in the manifest if required. LoGraph never produces to the topic. With no valid committed offsets it starts at the latest position. Resuming picks up from saved offsets while Kafka retains them and the messages.
- **PostgreSQL.** The default database is `postgres` at `postgres.storage.svc.cluster.local:5432`. The Secret `postgres-secret` in the pipeline namespace must have `POSTGRES_USER` and `POSTGRES_PASSWORD`. Use a dedicated writer that owns the schema `lograph_trace`. Have the DBA create the schema for that user, or allow the writer to create it on first startup.
- **Storage and privacy.** Original records can contain sensitive information. Restrict access to PostgreSQL, Grafana, pods and buffers. Arrange retention and capacity before running continuously. LoGraph has no automatic purge. Stopping preserves the stored data.

The script manages only `lograph-trace` and its versioned code ConfigMaps. Check for any older deployments before starting. They are left untouched.

## Throughput and recovery

The source and mapper each read one message per batch. The single source starts at one read per second and ramps up to two over 60 seconds. Adjust `spec.vertices[name=in].limits.rateLimit` after measuring incoming traffic and sustained mapper throughput. The cap must exceed the average arrival rate to catch up. If the mapper cannot keep up, check Kafka retention before letting a backlog grow. Keep the same topic and consumer group during upgrades.

The Kafka client sends heartbeats every 3 seconds with a 30-second session timeout. A one-hour poll interval allows longer downstream stalls but also delays detection of a stuck consumer. A full buffer can still stop progress. Numaflow 1.7.0 can loop on failed commits after losing group membership. Ask the cluster operator about [the Kafka acknowledgement fix in 1.7.2](https://github.com/numaproj/numaflow/commit/9f875b2bd69af1331c9a1a1d15aea4c242775b2d). Changing this pipeline leaves the cluster version unchanged.

The traced mapper serializes deliveries on one reusable PostgreSQL connection and commits one transaction per event. If the server restarts or the connection drops, the mapper discards the session, waits 5 seconds before the first retry, 10 seconds before the second and 30 seconds before each subsequent retry, and retries the whole transaction until PostgreSQL recovers. Later calls on the same mapper wait during recovery. The same backoff applies at schema initialization. Check for repeated warnings during long outages. Input buffers can still fill.

Every attempt takes the database lock and checks the stable input ID and payload before evaluating the event. If only the commit reply was lost, the saved response is returned. Graph counters, risk states, findings, alerts and delivery totals are committed together. Sequence gaps after rollbacks are expected. Schema, permission and data errors propagate. Untraced processing has no replay protection and uses no transaction retry.

The mapper uses a 5-second connect timeout. For TCP connections it requests keepalives after 30 idle seconds, with a 10-second interval and 3 probes, and a 60-second TCP user timeout where supported. These settings leave query execution time unrestricted. The PostgreSQL application name is `lograph`.

Each attempt reloads the full induced neighborhood and risk states using binary reads. Only identical directional edge weight lookups within one attempt are cached (up to 512 combinations). Risk writes use six arrays per batch of up to 500 nodes. Events never share a batch or cached risk state.

Check both the committed Kafka offsets and new PostgreSQL records. Inspect the source and mapper separately.

```bash
kubectl -n "${NAMESPACE:-numaflow-dev}" logs -l numaflow.numaproj.io/pipeline-name=lograph-trace,numaflow.numaproj.io/vertex-name=in -c numa --since=10m --tail=1000 | grep -Ei 'UnknownMemberId|MAXPOLL|stream is full|commit error' | tail
kubectl -n "${NAMESPACE:-numaflow-dev}" logs -l numaflow.numaproj.io/pipeline-name=lograph-trace,numaflow.numaproj.io/vertex-name=lograph -c udf --since=10m --tail=1000 | grep -E 'stream_timing|postgres_retry|postgres_recovered|postgres_rejection_commit_unknown' | tail
```

The mapper logs one newly committed sample per minute at INFO. Each sample gives milliseconds for acquiring and tracing the input, parsing, graph writes and reads, risk-state reads, detection, risk-state writes and final tracing with commit. The total covers the successful attempt and excludes Kafka queue time and reconnect delays. The timing line contains counts and durations only. Replayed records that return a stored response produce no sample.

## Check the incoming logs

No Filebeat installation or change is required here. Confirm inside the faculty network that a message **as delivered to Kafka** is a JSON object with a supported log format and a stable identity. Check that Filebeat and any intermediate processing preserve the following fields.

- A flat event can use a unique nonempty string `source_record_id` or the combination of `agent.id`, `log.file.fingerprint` and a nonnegative integer `log.offset`.
- An envelope needs `source_record_id` and a JSON object in `payload`. Include `source_type` or `log_type` to identify the parser where needed.

An identical retry uses the saved result. Invalid JSON, missing identity and conflicting reuse of an ID are counted and skipped without storing the rejected payload. If the commit reply for a rejection counter is lost, the mapper logs `postgres_rejection_commit_unknown` and skips repeating the increment. This counter can undercount because rejected inputs lack a reliable delivery ID. Do not publish real log samples or credentials.

## Grafana

1. After startup, run [grafana/grants.sql](grafana/grants.sql) once as the schema owner, replacing `grafana_reader` with the restricted Grafana datasource role.
2. Import [grafana/lograph-stream-alerts.grafana.json](grafana/lograph-stream-alerts.grafana.json) in the existing Grafana and select its PostgreSQL datasource for the same database.
3. Check the activity counters as new events arrive. Look for processed records, parse errors, invalid inputs and ID conflicts. Select an alert ID to inspect its evidence and original messages. **Zero alerts can be normal.** Ready pods alone do not confirm that events are being parsed.

If startup times out, the pipeline may still be active. Run `./deploy.sh status` and use `./deploy.sh stop` to pause it. Check the mapper privately with the commands below.

```bash
kubectl -n "${NAMESPACE:-numaflow-dev}" logs -l app.kubernetes.io/name=lograph-trace-lograph -c prepare-lograph --tail=50
kubectl -n "${NAMESPACE:-numaflow-dev}" logs -l app.kubernetes.io/name=lograph-trace-lograph -c udf --tail=50
```

Watch Kafka consumer lag and PostgreSQL growth. One mapper processes records in serialized transactions. Sustained faculty traffic and ordering across partitions have not been validated.

## Verification and credits

Tested locally with Kubernetes 1.31.12, Numaflow 1.7.0, JetStream and synthetic inputs. Fixtures are confined to automated tests. For development, run `uv run --extra numaflow python -m unittest discover -s tests -v`. PostgreSQL tests require `LOGRAPH_TEST_PGHOST` and standard PostgreSQL connection variables for a disposable database where the test role can create schemas.

The recovery tests terminate a connection owned by the test role in the disposable database and simulate a lost commit reply. For an optional benchmark, set the same test database variables and run `PYTHONHASHSEED=42 uv run --extra numaflow python tests/benchmark_stream.py`. It creates a separate test schema, warms up the traced mapper and reports median milliseconds for 12 and 15,002 updated nodes. Compare revisions on the same host and database with the same fixture.

Original LoGraph detector by Lazar Mančić. Alert tracing, Grafana dashboard and deployment integration by Marko Bojković.
