"""
Normalized evidence schema.

Evidence comes in two shapes, both destined for a different half of the
OSCAL output:

- EvidenceRecord: pass/fail findings from scanners (Security Hub, Inspector,
  GuardDuty, Prowler, ...). Feeds testing statements / Assessment Results.
- ImplementationEvidence: descriptive evidence (config, code, IaC snippets)
  showing how a control is implemented. Feeds implementation statements /
  the System Security Plan (see models/ssp.py).

All connectors translate their native output into one of these two record
types. The assessment engine and OSCAL output layer operate exclusively on
this schema, not on raw source-specific structures.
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


class EvidenceBase(BaseModel):
    """Fields shared by every evidence shape, regardless of source or kind."""

    evidence_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source: str
    control_ids: list[str]
    timestamp: str
    raw: dict[str, Any]

    model_config = {"use_enum_values": True}


class EvidenceRecord(EvidenceBase):
    """A single normalized finding from a scanner-style connector source."""

    source_finding_id: str
    title: str
    description: str
    status: EvidenceStatus
    severity: EvidenceSeverity
    resource_arns: list[str]
    region: str
    account_id: str


class ImplementationEvidence(EvidenceBase):
    """
    Descriptive evidence showing how a control is implemented — a config
    value, an IaC snippet, an IAM policy — rather than a pass/fail result.
    """

    component: str
    narrative: str
    location: str
    content: str | None = None


Evidence = EvidenceRecord | ImplementationEvidence
