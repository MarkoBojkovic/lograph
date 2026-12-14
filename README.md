# LoGraph

Trace a security alert back to the original log messages that explain it. LoGraph builds a graph of processes, files and other entities, scores their risk, and shows the results in Grafana.

**[Download the ZIP](https://github.com/MarkoBojkovic/lograph/archive/refs/heads/master.zip)** · [Open the running demo](http://127.0.0.1:3030/)

**Running on Kubernetes?** Follow the [one-command Numaflow test](numaflow-test/README.md). The default uses a temporary broker and synthetic events. An [optional existing-topic mode](numaflow-test/README.md#existing-topic-mode) samples new messages from Kafka with a separate consumer group.

## Run the local Docker demo

1. Start [Docker Desktop](https://www.docker.com/products/docker-desktop/) or Docker Engine with a recent Docker Compose plugin. The first run needs internet access to download images and dependencies.
2. Extract the ZIP. Open a terminal in the extracted folder containing `compose.yaml` and run

   ```sh
   docker compose up --build --wait
   ```

3. Open **[http://127.0.0.1:3030](http://127.0.0.1:3030/)**. Grafana displays alert 3 without a login.

On Windows you can also double-click **Start.bat**. On macOS use **Start.command**. Both start the demo and open your browser. If your system blocks downloaded scripts, use the terminal command above.

To stop the demo, run `docker compose down` in the same folder. Stopping the database clears its in-memory data. Run the startup command again to replay the examples.

## Follow an alert

- **[Alert 3](http://127.0.0.1:3030/d/lograph-stream-alerts/alerts?var-alert=3)** shows process 10000 on `demo-web`. Its risk score is **0.967**. Five findings come from three messages. The CRON message triggered the evaluation. Two earlier audit messages give context. Expand **Technical details** to inspect the original JSON and Filebeat identifiers.
- **[Compare F1, F2 and F3](http://127.0.0.1:3030/d/flow-alert-demo/flow-alert-demo)** to see how time and destination affect correlation. F1 matches three alerts from one log. Select **Process 10000** to return to alert 3. F2 has a different IP and F3 falls outside the five-minute window, so both show **No data**.
- **[Flagged flows](http://127.0.0.1:3030/d/lograph-flows/flagged-flows)** shows a separate generated dataset. Change the blocklist threshold or click an IP alias to see its flows. Under **LoGraph · test IPs**, select **198.51.100.7** to compare F1 with F3.

A score indicates estimated risk. A time and IP match suggests a lead. Neither establishes that an attack succeeded.

## What runs locally

Docker Compose starts PostgreSQL 16, runs the detector on [three synthetic Filebeat events](demo/events.json), and provisions [five Grafana dashboards](demo/dashboards). The replay container exits successfully when it finishes. It processes the commands in the sample messages as text. The demo requires no separate Python installation, Kafka, Kubernetes, VPN or external database.

Grafana listens on the loopback interface. Its anonymous viewer uses a read-only database role. PostgreSQL has no published port. The example credentials are for this disposable local setup only. Keep it local and use synthetic data.

## Troubleshooting

- **Port 3030 is busy** — create a file called `.env` beside `compose.yaml` containing `LOGRAPH_PORT=3031`. Run the startup command and open [port 3031](http://127.0.0.1:3031/). The links above use the default port.
- **Startup failed** — run `docker compose ps -a` and `docker compose logs replay grafana db`. If Docker does not recognize `--wait`, update Docker Compose.
- **Check the dashboards** — with the demo running on its default port and Python 3.11+ installed, run `python3 demo/check.py`. It checks the dashboards and the matching and nonmatching flows through Grafana.

## Project

The [Python detector](src/lograph), [evidence rules](config/evidence_rules.toml) and [PostgreSQL schema](sql/001_init_graph.sql) support the replay. The root Dockerfile and Numaflow manifest are for a separate streaming deployment. The local demo uses [demo/Dockerfile](demo/Dockerfile).

Original LoGraph detector by Lazar Mančić. Alert tracing, Grafana dashboards and local demo by Marko Bojković.
