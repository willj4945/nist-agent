"""Tests for the internal SSP model."""

from __future__ import annotations

from nist_agent.models.ssp import (
    ControlImplementation,
    ImplementationStatus,
    SystemSecurityPlan,
)


def test_control_implementation_holds_narrative_and_evidence_links():
    impl = ControlImplementation(
        control_id="SC-13",
        status=ImplementationStatus.IMPLEMENTED,
        narrative="Data at rest is encrypted via a customer-managed KMS key.",
        evidence_ids=["ev-1", "ev-2"],
    )
    assert impl.status == ImplementationStatus.IMPLEMENTED.value
    assert impl.evidence_ids == ["ev-1", "ev-2"]


def test_ssp_aggregates_multiple_control_implementations():
    ssp = SystemSecurityPlan(
        system_id="sys-001",
        system_name="Example System",
        description="A test system.",
        control_implementations=[
            ControlImplementation(
                control_id="SC-13",
                status=ImplementationStatus.IMPLEMENTED,
                narrative="...",
                evidence_ids=["ev-1"],
            ),
            ControlImplementation(
                control_id="AC-2",
                status=ImplementationStatus.PARTIALLY_IMPLEMENTED,
                narrative="...",
                evidence_ids=[],
            ),
        ],
    )
    assert len(ssp.control_implementations) == 2
    assert {c.control_id for c in ssp.control_implementations} == {"SC-13", "AC-2"}
