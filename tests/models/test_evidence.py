"""Tests for the evidence schema: shared base, finding shape, implementation shape."""

from __future__ import annotations

from nist_agent.models.evidence import (
    EvidenceBase,
    EvidenceRecord,
    EvidenceSeverity,
    EvidenceStatus,
    ImplementationEvidence,
)


def _finding_kwargs(**overrides):
    kwargs = dict(
        source="aws.securityhub",
        source_finding_id="finding-1",
        control_ids=["SI-2"],
        title="EC2 instances should use IMDSv2",
        description="Checks whether IMDSv2 is enabled.",
        status=EvidenceStatus.FAILED,
        severity=EvidenceSeverity.HIGH,
        resource_arns=["arn:aws:ec2:...:instance/i-1"],
        region="us-east-1",
        account_id="123456789012",
        timestamp="2026-06-29T12:00:00.000Z",
        raw={},
    )
    kwargs.update(overrides)
    return kwargs


def _implementation_kwargs(**overrides):
    kwargs = dict(
        source="local.repo",
        control_ids=["SC-13"],
        timestamp="2026-06-29T12:00:00.000Z",
        raw={},
        component="KMS encryption module",
        narrative="Data at rest is encrypted via a customer-managed KMS key.",
        location="infra/kms.tf",
        content='resource "aws_kms_key" "main" { ... }',
    )
    kwargs.update(overrides)
    return kwargs


class TestEvidenceRecord:
    def test_is_instance_of_evidence_base(self):
        record = EvidenceRecord(**_finding_kwargs())
        assert isinstance(record, EvidenceBase)

    def test_evidence_id_defaults_to_unique_uuid(self):
        a = EvidenceRecord(**_finding_kwargs())
        b = EvidenceRecord(**_finding_kwargs())
        assert a.evidence_id != b.evidence_id

    def test_retains_finding_specific_fields(self):
        record = EvidenceRecord(**_finding_kwargs())
        assert record.status == EvidenceStatus.FAILED.value
        assert record.severity == EvidenceSeverity.HIGH.value
        assert record.source_finding_id == "finding-1"


class TestImplementationEvidence:
    def test_is_instance_of_evidence_base(self):
        record = ImplementationEvidence(**_implementation_kwargs())
        assert isinstance(record, EvidenceBase)

    def test_has_no_status_or_severity_fields(self):
        record = ImplementationEvidence(**_implementation_kwargs())
        assert not hasattr(record, "status")
        assert not hasattr(record, "severity")

    def test_content_is_optional(self):
        kwargs = _implementation_kwargs()
        del kwargs["content"]
        record = ImplementationEvidence(**kwargs)
        assert record.content is None

    def test_evidence_id_defaults_to_unique_uuid(self):
        a = ImplementationEvidence(**_implementation_kwargs())
        b = ImplementationEvidence(**_implementation_kwargs())
        assert a.evidence_id != b.evidence_id
