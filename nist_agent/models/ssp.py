"""
Minimal internal System Security Plan model.

This is not a full OSCAL SSP — compliance-trestle already owns that schema.
It's the agent's working representation of implementation statements as
they're built up from ImplementationEvidence, before being mapped onto
trestle's SSP objects for final OSCAL output.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel


class ImplementationStatus(str, Enum):
    IMPLEMENTED = "IMPLEMENTED"
    PARTIALLY_IMPLEMENTED = "PARTIALLY_IMPLEMENTED"
    PLANNED = "PLANNED"
    ALTERNATIVE = "ALTERNATIVE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class ControlImplementation(BaseModel):
    """The implementation statement for a single 800-53 control."""

    control_id: str
    status: ImplementationStatus
    narrative: str
    evidence_ids: list[str]

    model_config = {"use_enum_values": True}


class SystemSecurityPlan(BaseModel):
    """The set of control implementation statements for one system."""

    system_id: str
    system_name: str
    description: str
    control_implementations: list[ControlImplementation]
