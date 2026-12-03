from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

from lograph.config import load_config
from lograph.runtime import GraphRiskRuntimeProcessor, RuntimeProcessorOptions

LOGGER = logging.getLogger(__name__)


def build_processor_from_env() -> GraphRiskRuntimeProcessor:
    config_path = os.environ.get("LOGRAPH_CONFIG")
    state_backend = os.environ.get("LOGRAPH_STATE_BACKEND", "postgres")
    processor = GraphRiskRuntimeProcessor(
        config=load_config(Path(config_path) if config_path else None),
        options=RuntimeProcessorOptions(state_backend=state_backend),
    )
    if _env_enabled("LOGRAPH_INIT_DB") and processor.repository is not None:
        processor.repository.ensure_schema()
        LOGGER.info("ensured PostgreSQL schema for Lograph runtime")
    return processor


def process_value(processor: GraphRiskRuntimeProcessor, value: bytes) -> list[bytes]:
    persist_alerts = _env_enabled("LOGRAPH_PERSIST_ALERTS", default=True)
    outputs = processor.process_json_bytes(value)
    if persist_alerts and processor.repository is not None:
        for output in outputs:
            inserted = processor.repository.persist_numaflow_alerts(output.to_dict())
            if inserted:
                LOGGER.info("persisted %s Lograph alert row(s)", inserted)
    return [message.to_json_bytes() for message in outputs]


def build_mapper_handler(processor: GraphRiskRuntimeProcessor):
    def handler(keys: list[str], datum) -> Any:
        from pynumaflow.mapper import Message, Messages

        outputs = process_value(processor, datum.value)
        messages = Messages()
        for output in outputs:
            messages.append(Message(value=output, keys=keys))
        return messages

    return handler


def main() -> int:
    logging.basicConfig(level=os.environ.get("LOGRAPH_LOG_LEVEL", "INFO").upper())
    try:
        from pynumaflow.mapper import MapServer
    except ImportError as exc:
        raise RuntimeError("Numaflow adapter requires the Numaflow Python SDK; install it in the deployment image") from exc

    processor = build_processor_from_env()
    MapServer(mapper_instance=build_mapper_handler(processor)).start()
    return 0


def adapter_schema() -> dict[str, Any]:
    return {
        "environment": {
            "LOGRAPH_CONFIG": "optional path to TOML config",
            "LOGRAPH_STATE_BACKEND": "memory|postgres; default postgres",
            "LOGRAPH_INIT_DB": "true|false; create required PostgreSQL tables on startup when true",
            "LOGRAPH_PERSIST_ALERTS": "true|false; default true, inserts alerts into lograph_numaflow_alerts",
            "LOGRAPH_SCHEMA_PATH": "optional SQL schema path; image default is /app/sql/001_init_graph.sql",
            "LOGRAPH_ALERT_THRESHOLD": "float in [0,1]; optional graph-risk threshold override",
            "POSTGRES_HOST": "PostgreSQL service DNS name or host",
            "POSTGRES_PORT": "PostgreSQL service port; default 5432",
            "POSTGRES_DB": "PostgreSQL database name",
            "POSTGRES_USER": "PostgreSQL user",
            "POSTGRES_PASSWORD": "PostgreSQL password, normally from a Kubernetes Secret",
        },
        "input_value": "UTF-8 JSON bytes matching lograph.runtime.runtime_input_schema",
        "output_value": "UTF-8 JSON bytes matching lograph.runtime.runtime_output_schema",
    }


def _env_enabled(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


if __name__ == "__main__":
    raise SystemExit(main())
