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

The defaults come from the previous deployment manifest and need confirmation on the faculty cluster. Change service settings in [numaflow-pipeline.yaml](numaflow-pipeline.yaml) if necessary. Keep credentials in Kubernetes Secrets.

- **Cluster.** Bash, kubectl, tar, gzip and sha256sum or shasum. Use the current context, namespace `numaflow-dev` and healthy Numaflow buffer service `default`. Override with `KUBE_CONTEXT`, `NAMESPACE` and `ISB_SERVICE` as needed and keep them set for subsequent commands. Allow getting, creating and patching Pipelines, getting and creating ConfigMaps, and reading and watching the Pipeline, buffer service and pods.
- **Network.** Workers need access to Kafka and PostgreSQL. The cluster must pull `python:3.13-slim` and the mapper init container must download hash-checked wheels from PyPI on each new pod. No local Python installation or Docker build is required.
- **Kafka.** Confirm `sentai-kafka-kafka-bootstrap.strimzi:9092` accepts plaintext connections from this namespace. Allow reads on `ml-input-logs` and offset commits for the dedicated group `lograph-trace-v1`. Configure TLS or SASL in the manifest if required. LoGraph never produces to the topic. With no valid committed offsets it starts at the latest position. Resuming picks up from saved offsets while Kafka retains them and the messages.
- **PostgreSQL.** The default database is `postgres` at `postgres.storage.svc.cluster.local:5432`. The Secret `postgres-secret` in the pipeline namespace must have `POSTGRES_USER` and `POSTGRES_PASSWORD`. Use a dedicated writer that owns the schema `lograph_trace`. Have the DBA create the schema for that user, or allow the writer to create it on first startup.
- **Storage and privacy.** Original records can contain sensitive information. Restrict access to PostgreSQL, Grafana, pods and buffers. Arrange retention and capacity before running continuously. LoGraph has no automatic purge. Stopping preserves the stored data.

The script manages only `lograph-trace` and its versioned code ConfigMaps. Check for any older deployments before starting. They are left untouched.

## Check the incoming logs

No Filebeat installation or change is required here. Confirm inside the faculty network that a message **as delivered to Kafka** is a JSON object with a supported log format and a stable identity. Check that Filebeat and any intermediate processing preserve the following fields.

- A flat event can use a unique nonempty string `source_record_id` or the combination of `agent.id`, `log.file.fingerprint` and a nonnegative integer `log.offset`.
- An envelope needs `source_record_id` and a JSON object in `payload`. Include `source_type` or `log_type` to identify the parser where needed.

An identical retry uses the saved result. Invalid JSON, missing identity and conflicting reuse of an ID are counted and skipped without storing the rejected payload. Database failures propagate for retry. Do not publish real log samples or credentials.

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

Original LoGraph detector by Lazar Mančić. Alert tracing, Grafana dashboard and deployment integration by Marko Bojković.
