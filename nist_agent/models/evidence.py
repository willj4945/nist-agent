"""
Normalized evidence schema.

All connectors (Security Hub, Inspector, GuardDuty, etc.) translate their
native findings into EvidenceRecord objects. The assessment engine and OSCAL
output layer operate exclusively on this schema, not on raw AWS structures.
"""

from __future__ import annotations

import uuid
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class EvidenceStatus(str, Enum):
    PASSED = "PASSED"
    FAILED = "FAILED"
    WARNING = "WARNING"
    NOT_AVAILABLE = "NOT_AVAILABLE"

    @classmethod
    def from_security_hub(cls, value: str) -> EvidenceStatus:
        try:
            return cls(value)
        except ValueError:
            return cls.NOT_AVAILABLE


class EvidenceSeverity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"

    @classmethod
    def from_string(cls, value: str) -> EvidenceSeverity:
        try:
            return cls(value.upper())
        except ValueError:
            return cls.INFORMATIONAL


class EvidenceRecord(BaseModel):
    """A single normalized finding from any connector source."""

    evidence_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source: str
    source_finding_id: str
    control_ids: list[str]
    title: str
    description: str
    status: EvidenceStatus
    severity: EvidenceSeverity
    resource_arns: list[str]
    region: str
    account_id: str
    timestamp: str
    raw: dict[str, Any]

    model_config = {"use_enum_values": True}
