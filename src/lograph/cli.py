from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from lograph import __version__
from lograph.config import load_config
from lograph.logging import configure_logging
from lograph.pipeline import export_artifacts, result_to_dict, run_local_pipeline
from lograph.runtime import (
    GraphRiskRuntimeProcessor,
    RuntimeProcessorOptions,
    iter_jsonl_runtime_outputs,
    runtime_input_schema,
    runtime_output_schema,
)
from lograph.storage.postgres import PostgresStateRepository, apply_graph_schema, graph_schema_path
from lograph.synthetic import write_synthetic_scenarios


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="lograph", description="Training-free graph-risk log detector")
    parser.add_argument("--config", type=Path, help="Optional TOML configuration file")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command")

    config_parser = subparsers.add_parser("config", help="Print effective runtime configuration")
    config_parser.set_defaults(handler=_handle_config)

    health_parser = subparsers.add_parser("health", help="Validate CLI configuration and runtime defaults")
    health_parser.set_defaults(handler=_handle_health)

    db_parser = subparsers.add_parser("db", help="Database helper commands")
    db_parser.set_defaults(handler=_handle_db_missing)
    db_subparsers = db_parser.add_subparsers(dest="db_command")
    db_schema_parser = db_subparsers.add_parser("schema-path", help="Print graph schema SQL path")
    db_schema_parser.set_defaults(handler=_handle_db_schema_path)
    db_init_parser = db_subparsers.add_parser("init", help="Apply graph schema to PostgreSQL using psql")
    db_init_parser.set_defaults(handler=_handle_db_init)
    db_ping_parser = db_subparsers.add_parser("ping", help="Check PostgreSQL connectivity using psycopg")
    db_ping_parser.set_defaults(handler=_handle_db_ping)
    db_reset_parser = db_subparsers.add_parser("reset-dev", help="Truncate runtime tables")
    db_reset_parser.add_argument("--yes", action="store_true", help="Confirm destructive reset")
    db_reset_parser.set_defaults(handler=_handle_db_reset_dev)

    process_parser = subparsers.add_parser("process", help="Replay grouped local logs through graph-risk detection")
    process_parser.add_argument("input", type=Path, help="Path to grouped log JSON input, e.g. logs.json")
    process_parser.add_argument("--format", choices=("text", "json"), default="text")
    process_parser.add_argument("--export-dir", type=Path, help="Write summary, event, alert, evidence, and risk-state JSON files")
    process_parser.add_argument("--state-backend", choices=("memory", "postgres"), default="memory")
    process_parser.set_defaults(handler=_handle_process)

    synthetic_parser = subparsers.add_parser("synthetic", help="Synthetic scenario helpers")
    synthetic_parser.set_defaults(handler=_handle_synthetic_missing)
    synthetic_subparsers = synthetic_parser.add_subparsers(dest="synthetic_command")
    synthetic_write_parser = synthetic_subparsers.add_parser("write", help="Write deterministic benign/malicious grouped JSON logs")
    synthetic_write_parser.add_argument("--output-dir", type=Path, default=Path("data/synthetic"))
    synthetic_write_parser.add_argument("--format", choices=("text", "json"), default="text")
    synthetic_write_parser.set_defaults(handler=_handle_synthetic_write)

    runtime_parser = subparsers.add_parser("runtime", help="Streaming runtime helpers for future Numaflow deployment")
    runtime_parser.set_defaults(handler=_handle_runtime_missing)
    runtime_subparsers = runtime_parser.add_subparsers(dest="runtime_command")
    runtime_schema_parser = runtime_subparsers.add_parser("schema", help="Print runtime input/output schemas")
    runtime_schema_parser.set_defaults(handler=_handle_runtime_schema)
    runtime_jsonl_parser = runtime_subparsers.add_parser("process-jsonl", help="Process newline-delimited runtime JSON messages")
    runtime_jsonl_parser.add_argument("input", type=Path)
    runtime_jsonl_parser.add_argument("--output", type=Path)
    runtime_jsonl_parser.add_argument("--state-backend", choices=("memory", "postgres"), default="memory")
    runtime_jsonl_parser.set_defaults(handler=_handle_runtime_process_jsonl)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0

    config = load_config(args.config)
    configure_logging(config.log_level)
    return args.handler(args, config)


def _handle_config(_args: argparse.Namespace, config) -> int:
    print(json.dumps(config.to_dict(), indent=2, sort_keys=True))
    return 0


def _handle_health(_args: argparse.Namespace, config) -> int:
    print("ok")
    print(f"database={config.database.host}:{config.database.port}/{config.database.database}")
    print(f"alert_threshold={config.graph_risk.alert_threshold}")
    print(f"propagation_steps={config.graph_risk.propagation_steps}")
    return 0


def _handle_db_schema_path(_args: argparse.Namespace, _config) -> int:
    print(graph_schema_path())
    return 0


def _handle_db_missing(_args: argparse.Namespace, _config) -> int:
    print("missing db command: use schema-path, init, ping, or reset-dev", file=sys.stderr)
    return 2


def _handle_db_init(_args: argparse.Namespace, config) -> int:
    result = apply_graph_schema(config.database)
    if result.stdout:
        print(result.stdout, end="")
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)
    return result.returncode


def _handle_db_ping(_args: argparse.Namespace, config) -> int:
    try:
        ok = PostgresStateRepository(config.database).ping()
    except Exception as exc:
        print(f"postgres ping failed: {exc}", file=sys.stderr)
        return 1
    print("ok" if ok else "failed")
    return 0 if ok else 1


def _handle_db_reset_dev(args: argparse.Namespace, config) -> int:
    if not args.yes:
        print("refusing to reset database state without --yes", file=sys.stderr)
        return 2
    try:
        PostgresStateRepository(config.database).reset_dev()
    except Exception as exc:
        print(f"postgres reset failed: {exc}", file=sys.stderr)
        return 1
    print("reset complete")
    return 0


def _handle_process(args: argparse.Namespace, config) -> int:
    if not args.input.exists():
        print(f"input file does not exist: {args.input}", file=sys.stderr)
        return 2
    try:
        artifacts = run_local_pipeline(args.input, config, state_backend=args.state_backend)
    except Exception as exc:
        print(f"processing failed: {exc}", file=sys.stderr)
        return 1
    if args.export_dir is not None:
        export_artifacts(artifacts, args.export_dir)
    if args.format == "json":
        print(json.dumps(result_to_dict(artifacts.result), indent=2, sort_keys=True))
    else:
        _print_process_result(artifacts.result, args.export_dir)
    return 0


def _handle_synthetic_missing(_args: argparse.Namespace, _config) -> int:
    print("missing synthetic command: use write", file=sys.stderr)
    return 2


def _handle_synthetic_write(args: argparse.Namespace, _config) -> int:
    try:
        summary = write_synthetic_scenarios(args.output_dir)
    except Exception as exc:
        print(f"synthetic generation failed: {exc}", file=sys.stderr)
        return 1
    if args.format == "json":
        print(json.dumps(summary.to_dict(), indent=2, sort_keys=True))
    else:
        print(f"output_dir={summary.output_dir}")
        for filename, counts in summary.files.items():
            print(f"{filename}=" + json.dumps(counts, sort_keys=True))
    return 0


def _handle_runtime_missing(_args: argparse.Namespace, _config) -> int:
    print("missing runtime command: use schema or process-jsonl", file=sys.stderr)
    return 2


def _handle_runtime_schema(_args: argparse.Namespace, _config) -> int:
    print(json.dumps({"input": runtime_input_schema(), "output": runtime_output_schema()}, indent=2, sort_keys=True))
    return 0


def _handle_runtime_process_jsonl(args: argparse.Namespace, config) -> int:
    if not args.input.exists():
        print(f"input file does not exist: {args.input}", file=sys.stderr)
        return 2
    processor = GraphRiskRuntimeProcessor(
        config=config,
        options=RuntimeProcessorOptions(state_backend=args.state_backend),
    )
    try:
        with args.input.open(encoding="utf-8") as stream:
            outputs = [message.to_dict() for message in iter_jsonl_runtime_outputs(stream, processor)]
    except Exception as exc:
        print(f"runtime processing failed: {exc}", file=sys.stderr)
        return 1
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("w", encoding="utf-8") as stream:
            for output in outputs:
                stream.write(json.dumps(output, sort_keys=True) + "\n")
    else:
        for output in outputs:
            print(json.dumps(output, sort_keys=True))
    return 0


def _print_process_result(result, export_dir: Path | None) -> None:
    print(f"input={result.input_path}")
    print(f"state_backend={result.state_backend}")
    print(f"parsed_events={result.parsed_events}")
    print(f"parse_issues={result.parse_issues}")
    print(f"malicious={'yes' if result.malicious else 'no'}")
    print(f"max_risk_score={result.max_risk_score:.6f}")
    print(f"alert_count={result.alert_count}")
    print(f"evidence_count={result.evidence_count}")
    print(f"graph_nodes={result.graph_nodes}")
    print(f"graph_edges={result.graph_edges}")
    print(f"graph_interactions={result.graph_interactions}")
    print("events_by_source=" + json.dumps(result.events_by_source, sort_keys=True))
    print("top_event_types=" + json.dumps(result.top_event_types, sort_keys=True))
    print("graph_node_types=" + json.dumps(result.graph_node_types, sort_keys=True))
    print("graph_edge_sources=" + json.dumps(result.graph_edge_sources, sort_keys=True))
    if export_dir is not None:
        print(f"export_dir={export_dir}")


if __name__ == "__main__":
    raise SystemExit(main())
