from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Any


class AptStage(StrEnum):
    RECONNAISSANCE = "reconnaissance"
    INITIAL_ACCESS = "initial_access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    CREDENTIAL_OR_PRIVILEGE_ACCESS = "credential_or_privilege_access"
    COMMAND_AND_CONTROL = "command_and_control"
    EXFILTRATION = "exfiltration"


@dataclass(frozen=True, slots=True)
class EvidenceFinding:
    node_id: str
    node_type: str
    stage: AptStage
    score: float
    reason: str
    event_type: str
    source_type: str

    source_record_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["stage"] = self.stage.value
        if not self.source_record_ids:
            del data["source_record_ids"]
        return data
