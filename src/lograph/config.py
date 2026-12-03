from __future__ import annotations

import os
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping


@dataclass(slots=True)
class DatabaseConfig:
    host: str = "localhost"
    port: int = 5432
    database: str = "lograph_dev"
    user: str = "lograph"
    password: str = ""

    @property
    def dsn(self) -> str:
        auth = self.user
        if self.password:
            auth = f"{self.user}:{self.password}"
        return f"postgresql://{auth}@{self.host}:{self.port}/{self.database}"


@dataclass(slots=True)
class GraphRiskConfig:
    decay: float = 0.92
    evidence_weight: float = 1.0
    propagation_weight: float = 0.22
    stage_transition_weight: float = 0.35
    propagation_steps: int = 2
    alert_threshold: float = 0.72
    min_reported_risk: float = 0.15
    min_observed_stages: int = 2
    max_explanation_depth: int = 6


@dataclass(slots=True)
class RuntimeConfig:
    log_level: str = "INFO"
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    graph_risk: GraphRiskConfig = field(default_factory=GraphRiskConfig)
    evidence_rules_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_config(path: Path | None = None, env: Mapping[str, str] | None = None) -> RuntimeConfig:
    env = env or os.environ
    raw: dict[str, Any] = {}
    if path is not None:
        with path.open("rb") as config_file:
            raw = tomllib.load(config_file)

    config = RuntimeConfig()
    _apply_mapping(config, raw)
    _apply_env(config, env)
    _validate(config)
    return config


def _apply_mapping(config: RuntimeConfig, raw: Mapping[str, Any]) -> None:
    runtime = raw.get("runtime", {})
    database = raw.get("database", {})
    graph_risk = raw.get("graph_risk", {})
    evidence = raw.get("evidence", {})

    if "log_level" in runtime:
        config.log_level = str(runtime["log_level"]).upper()

    for key in ("host", "database", "user", "password"):
        if key in database:
            setattr(config.database, key, str(database[key]))
    if "port" in database:
        config.database.port = int(database["port"])

    float_risk_fields = (
        "decay",
        "evidence_weight",
        "propagation_weight",
        "stage_transition_weight",
        "alert_threshold",
        "min_reported_risk",
    )
    int_risk_fields = ("propagation_steps", "min_observed_stages", "max_explanation_depth")
    for key in float_risk_fields:
        if key in graph_risk:
            setattr(config.graph_risk, key, float(graph_risk[key]))
    for key in int_risk_fields:
        if key in graph_risk:
            setattr(config.graph_risk, key, int(graph_risk[key]))
    if "rules_path" in evidence:
        config.evidence_rules_path = str(evidence["rules_path"])


def _apply_env(config: RuntimeConfig, env: Mapping[str, str]) -> None:
    if env.get("LOGRAPH_LOG_LEVEL"):
        config.log_level = env["LOGRAPH_LOG_LEVEL"].upper()

    env_map = {
        "POSTGRES_HOST": ("database", "host", str),
        "POSTGRES_PORT": ("database", "port", int),
        "POSTGRES_DB": ("database", "database", str),
        "POSTGRES_USER": ("database", "user", str),
        "POSTGRES_PASSWORD": ("database", "password", str),
        "LOGRAPH_RISK_DECAY": ("graph_risk", "decay", float),
        "LOGRAPH_EVIDENCE_WEIGHT": ("graph_risk", "evidence_weight", float),
        "LOGRAPH_PROPAGATION_WEIGHT": ("graph_risk", "propagation_weight", float),
        "LOGRAPH_STAGE_TRANSITION_WEIGHT": ("graph_risk", "stage_transition_weight", float),
        "LOGRAPH_PROPAGATION_STEPS": ("graph_risk", "propagation_steps", int),
        "LOGRAPH_ALERT_THRESHOLD": ("graph_risk", "alert_threshold", float),
        "LOGRAPH_MIN_REPORTED_RISK": ("graph_risk", "min_reported_risk", float),
        "LOGRAPH_MIN_OBSERVED_STAGES": ("graph_risk", "min_observed_stages", int),
        "LOGRAPH_MAX_EXPLANATION_DEPTH": ("graph_risk", "max_explanation_depth", int),
    }
    for env_name, (section, field_name, converter) in env_map.items():
        if env_name in env and env[env_name] != "":
            section_obj = getattr(config, section)
            setattr(section_obj, field_name, converter(env[env_name]))
    if env.get("LOGRAPH_EVIDENCE_RULES"):
        config.evidence_rules_path = env["LOGRAPH_EVIDENCE_RULES"]


def _validate(config: RuntimeConfig) -> None:
    if not 0 < config.database.port <= 65535:
        raise ValueError("database port must be in the range 1..65535")
    if not 0 <= config.graph_risk.decay <= 1:
        raise ValueError("graph_risk.decay must be in the range [0, 1]")
    if config.graph_risk.propagation_steps < 0:
        raise ValueError("graph_risk.propagation_steps must be non-negative")
    if config.graph_risk.max_explanation_depth < 1:
        raise ValueError("graph_risk.max_explanation_depth must be positive")
    if config.graph_risk.min_observed_stages < 1:
        raise ValueError("graph_risk.min_observed_stages must be positive")
    for field_name in ("evidence_weight", "propagation_weight", "stage_transition_weight", "alert_threshold", "min_reported_risk"):
        value = getattr(config.graph_risk, field_name)
        if not 0 <= value <= 1:
            raise ValueError(f"graph_risk.{field_name} must be in the range [0, 1]")
