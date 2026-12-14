"""Run a LoGraph test on an existing Numaflow installation."""
import argparse
import base64
import hashlib
import io
import json
from pathlib import Path
import secrets
import shlex
import subprocess
import sys
import time
import zipfile

import live

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
NAME = "lograph-trace-test"
TOPIC = "lograph-test-events"
LABEL = "lograph-test-run"
PIPELINE = "pipelines.numaflow.numaproj.io"
ISB = "interstepbufferservices.numaflow.numaproj.io"


def bundle(is_live=False):
    # Ship the source from this checkout without uploading an image or sharing a repository token.
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted((ROOT / "src/lograph").rglob("*.py")):
            archive.write(path, path.relative_to(ROOT / "src").as_posix())
    dashboard = json.loads((ROOT / "demo/dashboards/alerts.json").read_text(encoding="utf-8"))
    dashboard["links"] = []  # The other Compose dashboards use separate example datasets.
    if is_live:
        dashboard = live.dashboard(dashboard)
    files = [
        ROOT / "config/evidence_rules.toml", ROOT / "sql/001_init_graph.sql",
        HERE / "viewer.sql", HERE / "datasource.yaml",
    ]
    data = {path.name: path.read_text(encoding="utf-8") for path in files}
    data["provider.yaml"] = (ROOT / "demo/provisioning/dashboards/demo.yaml").read_text(encoding="utf-8")
    data["alerts.json"] = json.dumps(dashboard)
    return {
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": NAME, "labels": {"app.kubernetes.io/managed-by": NAME,
                                              live.MODE: "live" if is_live else "synthetic"}},
        "binaryData": {"source.zip": base64.b64encode(stream.getvalue()).decode()},
        "data": data,
    }


class TestRun:
    def __init__(self, args):
        self.args = args
        self.cmd = ["kubectl", "--context", args.context, "-n", args.namespace]
        self.uid = None
        self.is_live = args.action == "live"

    def k(self, *args, stdin=None, timeout=90):
        return subprocess.run(
            [*self.cmd, *args], text=True, encoding="utf-8", input=stdin,
            stdout=subprocess.PIPE, check=True, timeout=timeout,
        ).stdout.strip()

    def load(self):
        raw = self.k("get", "configmap", NAME, "--ignore-not-found", "-o", "json")
        if not raw:
            raise SystemExit("No test installation in this context and namespace.")
        meta = json.loads(raw)["metadata"]
        if meta.get("labels", {}).get("app.kubernetes.io/managed-by") != NAME:
            raise SystemExit("Unrelated ConfigMap with the same name. Stopping.")
        self.uid = meta["uid"]
        self.is_live = meta["labels"].get(live.MODE) == "live"

    def child(self, obj):
        meta = obj["metadata"]
        meta.setdefault("labels", {})[LABEL] = self.uid
        meta["ownerReferences"] = [
            {"apiVersion": "v1", "kind": "ConfigMap", "name": NAME, "uid": self.uid}
        ]
        if obj["kind"] == "Service":
            obj["spec"]["selector"][LABEL] = self.uid
        if obj["kind"] == "NetworkPolicy":
            obj["spec"]["podSelector"]["matchLabels"][LABEL] = self.uid
        if obj["kind"] == "Pipeline":
            obj["spec"]["interStepBufferServiceName"] = self.args.isb
            if self.args.image:
                container = obj["spec"]["vertices"][1]["udf"]["container"]
                container["image"] = self.args.image
                for key in ("command", "args", "volumeMounts"):
                    del container[key]
                container["env"] = [v for v in container["env"] if v["name"] not in {
                    "PYTHONPATH", "LOGRAPH_SCHEMA_PATH", "LOGRAPH_EVIDENCE_RULES"}]
                del obj["spec"]["vertices"][1]["volumes"]
        if self.is_live:
            live.configure(obj, self.brokers, self.uid)
        self.k("create", "-f", "-", stdin=json.dumps(obj))

    def manifest(self, filename):
        for doc in (HERE / filename).read_text(encoding="utf-8").split("\n---\n"):
            # Use kubectl's YAML decoder so the operator only needs Python and kubectl.
            raw = self.k("create", "--dry-run=client", "-f", "-", "-o", "json", stdin=doc)
            self.child(json.loads(raw))

    def verify_pod(self):
        run = self.k("get", "pod", NAME, "-o", "jsonpath={.metadata.labels.lograph-test-run}")
        if run != self.uid:
            raise SystemExit("Pod does not belong to this test. Stopping.")

    def sql(self, query):
        return self.k("exec", NAME, "-c", "postgres", "--", "psql", "-XqAt",
                      "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "demo", "-c", query)

    def wait_for(self, query, expected, timeout):
        end = time.monotonic() + timeout
        while True:
            actual = self.sql(query)
            if actual == expected:
                return
            if time.monotonic() >= end:
                raise SystemExit(f"Timed out waiting for {expected!r}, got {actual!r}. See troubleshooting.")
            time.sleep(3)

    def up(self):
        self.k("wait", "--for=condition=ChildrenResourcesHealthy", f"{ISB}/{self.args.isb}", "--timeout=30s")
        if self.is_live:
            if self.args.brokers:
                self.brokers = self.args.brokers.split(",")
            else:
                # Reuse only the bootstrap addresses. Never submit the existing deployment.
                raw = subprocess.check_output([
                    "kubectl", "--context", self.args.context, "create", "--dry-run=client",
                    "-f", str(ROOT / "numaflow-pipeline.yaml"), "-o", "json",
                ], text=True, timeout=60)
                self.brokers = json.loads(raw)["spec"]["vertices"][0]["source"]["kafka"]["brokers"]
        # Create only. Never reuse an old broker, database, or secret.
        self.uid = self.k("create", "-f", "-", "-o", "jsonpath={.metadata.uid}", stdin=json.dumps(bundle(self.is_live)))
        print("Starting temporary PostgreSQL and Grafana..." if self.is_live else
              "Starting disposable Kafka, PostgreSQL and Grafana...", flush=True)
        passwords = {"owner": secrets.token_hex(24), "viewer": secrets.token_hex(24)}
        if self.is_live:
            passwords["grafana"] = secrets.token_hex(24)
        self.child({
            "apiVersion": "v1", "kind": "Secret", "metadata": {"name": NAME},
            "stringData": passwords,
        })
        self.manifest("services.yaml")
        self.k("wait", "--for=condition=Ready", "pod/" + NAME, "--timeout=360s", timeout=380)
        self.verify_pod()
        if self.is_live:
            live.capture(self)
            self.check()
            if not self.args.no_forward:
                self.view()
            return
        self.k("exec", NAME, "-c", "kafka", "--", "/opt/kafka/bin/kafka-topics.sh",
               "--bootstrap-server", "localhost:9092", "--create", "--topic", TOPIC,
               "--partitions", "1", "--replication-factor", "1")
        self.start_mapper()
        records = json.loads((ROOT / "demo/events.json").read_text(encoding="utf-8"))
        for index, record in enumerate(records, 1):
            print(f"Sending event {index} of {len(records)} through Kafka...", flush=True)
            self.k("exec", "-i", NAME, "-c", "kafka", "--", "/opt/kafka/bin/kafka-console-producer.sh",
                   "--bootstrap-server", "localhost:9092", "--topic", TOPIC, "--sync",
                   stdin=json.dumps(record) + "\n")
            # Wait for a committed result before the next input, even with concurrent mappers.
            self.wait_for("SELECT count(*) FROM lograph_stream_records WHERE response IS NOT NULL",
                          str(index), 120)
        self.wait_healthy()
        self.check()

    def start_mapper(self):
        print("Starting Numaflow. Waiting for the mapper to create its schema...", flush=True)
        self.manifest("pipeline.yaml")
        self.wait_for("SELECT to_regclass('public.lograph_alert_log_trace') IS NOT NULL", "t", 360)
        self.sql("GRANT SELECT ON lograph_numaflow_alerts, lograph_alert_log_trace TO demo_reader")

    def wait_healthy(self):
        self.k("wait", "--for=condition=VerticesHealthy", f"{PIPELINE}/{NAME}", "--timeout=90s", timeout=100)

    def check(self):
        self.verify_pod()
        if self.is_live:
            return live.report(self)
        result = json.loads(self.sql((HERE / "check.sql").read_text(encoding="utf-8")))
        records = json.loads((ROOT / "demo/events.json").read_text(encoding="utf-8"))
        expected_ids = []
        for event in records:
            identity = [event["agent"]["id"], event["log"]["file"]["fingerprint"], event["log"]["offset"]]
            digest = hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()
            expected_ids.append("filebeat:" + digest)
        if (result.get("records") != records or result["score"] != 0.967
                or result["findings"] != 5 or result["ids"] != expected_ids
                or result["trigger"] != records[-1] or result["trigger_alerts"] != 3):
            raise SystemExit("Trace did not match the bundled example. Check the mapper and database.")
        print(f"PASS · Alert {result['id']} · Process 10000 · score 0.967 · 5 findings · 3 original logs")
        if self.args.action == "up" and not self.args.no_forward:
            self.view()

    def view(self):
        self.verify_pod()
        if self.is_live:
            print("Grafana login: admin. In a private terminal retrieve the generated password with:")
            print(shlex.join([*self.cmd, "exec", NAME, "-c", "grafana", "--",
                              "printenv", "GF_SECURITY_ADMIN_PASSWORD"]))
        port = self.args.port
        print(f"Once forwarding starts, open http://127.0.0.1:{port}/", flush=True)
        print("Ctrl+C stops forwarding. Use the down command to remove the test.", flush=True)
        try:
            subprocess.run([*self.cmd, "port-forward", "--address=127.0.0.1",
                            "pod/" + NAME, f"{port}:3000"], check=True)
        except KeyboardInterrupt:
            pass

    def stop_pipeline(self):
        self.k("delete", PIPELINE, "-l", f"{LABEL}={self.uid}", "--timeout=120s", timeout=135)
        if self.is_live:
            self.k("wait", "--for=delete", "pod", "-l",
                   f"numaflow.numaproj.io/pipeline-name={NAME},numaflow.numaproj.io/vertex-name in (in,lograph)",
                   "--timeout=120s", timeout=135)

    def down(self):
        self.stop_pipeline()
        self.k("delete", "configmap", NAME, "--cascade=foreground", "--timeout=120s", timeout=135)
        self.k("wait", "--for=delete", "pod", "-l", f"{LABEL}={self.uid}", "--timeout=120s", timeout=135)
        print("Test data removed. Numaflow may still be finishing its cleanup job.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("up", "live", "view", "check", "down"))
    parser.add_argument("--context", help="defaults to the current kubectl context")
    parser.add_argument("--namespace", "-n", default="numaflow-dev")
    parser.add_argument("--isb", default="default", help="existing InterStepBufferService")
    parser.add_argument("--image", help="prebuilt LoGraph image from the root Dockerfile")
    parser.add_argument("--no-forward", action="store_true", help="finish up after checking the trace")
    parser.add_argument("--port", type=int, default=3030, help="local port for Grafana")
    parser.add_argument("--brokers", help="live only: comma-separated Kafka bootstrap addresses")
    parser.add_argument("--target", type=int, default=100, help="live sample row target (default 100)")
    parser.add_argument("--seconds", type=int, default=180, help="live collection window after startup")
    args = parser.parse_args()
    if args.brokers and args.action != "live":
        parser.error("--brokers requires live mode")
    if args.target < 1 or args.seconds < 1:
        parser.error("--target and --seconds must be positive")
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    if not args.context:
        args.context = subprocess.check_output(["kubectl", "config", "current-context"], text=True).strip()
    print(f"Context {args.context} · namespace {args.namespace} · {NAME}", flush=True)
    run = TestRun(args)
    if args.action in ("up", "live"):
        run.up()
    else:
        run.load()
        if args.action == "view":
            run.view()
        elif args.action == "check":
            run.check()
        else:
            run.down()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("Interrupted. Use down to remove any remaining test resources.")
    except (subprocess.SubprocessError, OSError) as error:
        sys.exit(f"{error}\nSee numaflow-test/README.md for diagnostics and cleanup.")
