"""
Tests for the Security Hub connector.

All tests mock the boto3 client — no AWS account or credentials required.
Fixtures use realistic ASFF (Amazon Security Finding Format) structure
to catch normalization edge cases.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from nist_agent.connectors.base import EvidenceConnector
from nist_agent.connectors.security_hub import SecurityHubConnector
from nist_agent.models.evidence import EvidenceRecord, EvidenceSeverity, EvidenceStatus

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

FINDING_SI2 = {
    "SchemaVersion": "2018-10-08",
    "Id": "arn:aws:securityhub:us-east-1:123456789012:subscription/nist-800-53/v/5.0.0/SI.2/finding/abc123",
    "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/securityhub",
    "GeneratorId": "aws-foundational-security-best-practices/v/1.0.0/EC2.8",
    "AwsAccountId": "123456789012",
    "UpdatedAt": "2026-06-29T12:00:00.000Z",
    "Severity": {"Label": "HIGH"},
    "Title": "EC2 instances should use IMDSv2",
    "Description": "This control checks whether IMDSv2 is enabled on EC2 instances.",
    "Compliance": {
        "Status": "FAILED",
        "RelatedRequirements": [
            "NIST.800-53.r5 SI-2",
            "NIST.800-53.r5 SI-2(2)",
            "NIST.800-53.r5 CM-6",
        ],
        "AssociatedStandards": [
            {"StandardsId": "standards/nist-800-53/v/5.0.0"}
        ],
    },
    "Resources": [
        {"Type": "AwsEc2Instance", "Id": "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc123def456"},
        {"Type": "AwsEc2Instance", "Id": "arn:aws:ec2:us-east-1:123456789012:instance/i-0def456abc789"},
    ],
    "Region": "us-east-1",
    "WorkflowState": "NEW",
    "Workflow": {"Status": "NEW"},
    "RecordState": "ACTIVE",
}

FINDING_AC2 = {
    "SchemaVersion": "2018-10-08",
    "Id": "arn:aws:securityhub:us-east-1:123456789012:subscription/nist-800-53/v/5.0.0/AC.2/finding/def456",
    "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/securityhub",
    "GeneratorId": "aws-foundational-security-best-practices/v/1.0.0/IAM.1",
    "AwsAccountId": "123456789012",
    "UpdatedAt": "2026-06-29T11:30:00.000Z",
    "Severity": {"Label": "CRITICAL"},
    "Title": "IAM root user access key should not exist",
    "Description": "This control checks whether the root user access key is available.",
    "Compliance": {
        "Status": "PASSED",
        "RelatedRequirements": [
            "NIST.800-53.r5 AC-2",
            "NIST.800-53.r5 AC-3",
        ],
        "AssociatedStandards": [
            {"StandardsId": "standards/nist-800-53/v/5.0.0"}
        ],
    },
    "Resources": [
        {"Type": "AwsAccount", "Id": "arn:aws:iam::123456789012:root"}
    ],
    "Region": "us-east-1",
    "WorkflowState": "RESOLVED",
    "Workflow": {"Status": "RESOLVED"},
    "RecordState": "ACTIVE",
}

FINDING_NO_NIST = {
    "SchemaVersion": "2018-10-08",
    "Id": "arn:aws:securityhub:us-east-1:123456789012:finding/other123",
    "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/guardduty",
    "GeneratorId": "arn:aws:guardduty:us-east-1:123456789012:detector/abc",
    "AwsAccountId": "123456789012",
    "UpdatedAt": "2026-06-29T10:00:00.000Z",
    "Severity": {"Label": "MEDIUM"},
    "Title": "Recon:EC2/PortProbeUnprotectedPort",
    "Description": "A port on EC2 instance is being probed.",
    "Compliance": {
        "Status": "FAILED",
        "RelatedRequirements": [],  # No NIST requirements
    },
    "Resources": [
        {"Type": "AwsEc2Instance", "Id": "arn:aws:ec2:us-east-1:123456789012:instance/i-0xyz"}
    ],
    "Region": "us-east-1",
    "Workflow": {"Status": "NEW"},
    "RecordState": "ACTIVE",
}

FINDING_UNKNOWN_SEVERITY = {
    **FINDING_SI2,
    "Id": "arn:aws:securityhub:us-east-1:123456789012:finding/unknown-sev",
    "Severity": {},  # Missing Label
}

FINDING_UNKNOWN_STATUS = {
    **FINDING_SI2,
    "Id": "arn:aws:securityhub:us-east-1:123456789012:finding/unknown-status",
    "Compliance": {
        **FINDING_SI2["Compliance"],
        "Status": "SOME_FUTURE_VALUE",  # Unknown status string
    },
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_connector(pages: list[list[dict]]) -> SecurityHubConnector:
    """
    Build a SecurityHubConnector whose paginator returns the given pages of findings.
    """
    mock_client = MagicMock()
    mock_paginator = MagicMock()
    mock_client.get_paginator.return_value = mock_paginator
    mock_paginator.paginate.return_value = [
        {"Findings": page} for page in pages
    ]

    with patch("nist_agent.connectors.security_hub.boto3.Session") as mock_session_cls:
        mock_session = MagicMock()
        mock_session_cls.return_value = mock_session
        mock_session.client.return_value = mock_client
        connector = SecurityHubConnector(region="us-east-1")

    connector._client = mock_client
    return connector


# ---------------------------------------------------------------------------
# Normalization tests
# ---------------------------------------------------------------------------

class TestNormalization:
    def test_failed_finding_normalizes_correctly(self):
        connector = _make_connector([[FINDING_SI2]])
        records = list(connector.get_nist_findings())

        assert len(records) == 1
        r = records[0]
        assert isinstance(r, EvidenceRecord)
        assert r.source == "aws.securityhub"
        assert r.source_finding_id == FINDING_SI2["Id"]
        assert r.status == EvidenceStatus.FAILED
        assert r.severity == EvidenceSeverity.HIGH
        assert r.account_id == "123456789012"
        assert r.region == "us-east-1"
        assert r.timestamp == "2026-06-29T12:00:00.000Z"
        assert r.title == "EC2 instances should use IMDSv2"
        assert len(r.resource_arns) == 2

    def test_passed_finding_normalizes_correctly(self):
        connector = _make_connector([[FINDING_AC2]])
        records = list(connector.get_nist_findings())

        assert len(records) == 1
        assert records[0].status == EvidenceStatus.PASSED
        assert records[0].severity == EvidenceSeverity.CRITICAL

    def test_evidence_id_is_unique_per_record(self):
        connector = _make_connector([[FINDING_SI2, FINDING_AC2]])
        records = list(connector.get_nist_findings())
        ids = [r.evidence_id for r in records]
        assert len(ids) == len(set(ids))

    def test_raw_finding_preserved(self):
        connector = _make_connector([[FINDING_SI2]])
        record = list(connector.get_nist_findings())[0]
        assert record.raw == FINDING_SI2

    def test_unknown_severity_defaults_to_informational(self):
        connector = _make_connector([[FINDING_UNKNOWN_SEVERITY]])
        record = list(connector.get_nist_findings())[0]
        assert record.severity == EvidenceSeverity.INFORMATIONAL

    def test_unknown_status_defaults_to_not_available(self):
        connector = _make_connector([[FINDING_UNKNOWN_STATUS]])
        record = list(connector.get_nist_findings())[0]
        assert record.status == EvidenceStatus.NOT_AVAILABLE


# ---------------------------------------------------------------------------
# Control ID extraction tests
# ---------------------------------------------------------------------------

class TestControlIdExtraction:
    def test_extracts_multiple_control_ids(self):
        connector = _make_connector([[FINDING_SI2]])
        record = list(connector.get_nist_findings())[0]
        assert set(record.control_ids) == {"SI-2", "SI-2(2)", "CM-6"}

    def test_extracts_control_ids_from_ac2_finding(self):
        connector = _make_connector([[FINDING_AC2]])
        record = list(connector.get_nist_findings())[0]
        assert set(record.control_ids) == {"AC-2", "AC-3"}

    def test_finding_without_nist_requirements_is_excluded(self):
        connector = _make_connector([[FINDING_NO_NIST]])
        records = list(connector.get_nist_findings())
        assert records == []


# ---------------------------------------------------------------------------
# Filtering tests
# ---------------------------------------------------------------------------

class TestFiltering:
    def test_control_id_filter_returns_matching_records(self):
        connector = _make_connector([[FINDING_SI2, FINDING_AC2]])
        records = list(connector.get_nist_findings(control_ids=["SI-2"]))
        assert len(records) == 1
        assert "SI-2" in records[0].control_ids

    def test_control_id_filter_excludes_non_matching_records(self):
        connector = _make_connector([[FINDING_SI2, FINDING_AC2]])
        records = list(connector.get_nist_findings(control_ids=["AU-2"]))
        assert records == []

    def test_no_control_id_filter_returns_all_nist_records(self):
        connector = _make_connector([[FINDING_SI2, FINDING_AC2]])
        records = list(connector.get_nist_findings())
        assert len(records) == 2

    def test_severity_filter_is_passed_server_side(self):
        connector = _make_connector([[FINDING_SI2]])
        _ = list(connector.get_nist_findings(severities=["CRITICAL", "HIGH"]))
        filters_used = connector._client.get_paginator.return_value.paginate.call_args[1]["Filters"]
        assert "SeverityLabel" in filters_used
        assert {"Value": "HIGH", "Comparison": "EQUALS"} in filters_used["SeverityLabel"]

    def test_no_severity_filter_omits_severity_from_server_filter(self):
        connector = _make_connector([[FINDING_SI2]])
        _ = list(connector.get_nist_findings())
        filters_used = connector._client.get_paginator.return_value.paginate.call_args[1]["Filters"]
        assert "SeverityLabel" not in filters_used


# ---------------------------------------------------------------------------
# Filter construction tests
# ---------------------------------------------------------------------------

class TestFilterConstruction:
    def _get_filters(self, connector: SecurityHubConnector, severities=None):
        list(connector.get_nist_findings(severities=severities))  # must consume generator to trigger execution
        return connector._client.get_paginator.return_value.paginate.call_args[1]["Filters"]

    def test_always_filters_to_active_records(self):
        connector = _make_connector([[]])
        filters = self._get_filters(connector)
        assert {"Value": "ACTIVE", "Comparison": "EQUALS"} in filters["RecordState"]

    def test_always_excludes_suppressed_findings(self):
        connector = _make_connector([[]])
        filters = self._get_filters(connector)
        assert {"Value": "SUPPRESSED", "Comparison": "NOT_EQUALS"} in filters["WorkflowStatus"]

    def test_always_filters_to_nist_standard(self):
        connector = _make_connector([[]])
        filters = self._get_filters(connector)
        assert {"Value": "nist-800-53", "Comparison": "CONTAINS"} in filters["ComplianceAssociatedStandardsId"]


# ---------------------------------------------------------------------------
# EvidenceConnector conformance
# ---------------------------------------------------------------------------

class TestEvidenceConnectorConformance:
    def test_satisfies_evidence_connector_protocol(self):
        connector = _make_connector([[]])
        assert isinstance(connector, EvidenceConnector)

    def test_get_evidence_matches_get_nist_findings(self):
        connector = _make_connector([[FINDING_SI2, FINDING_AC2]])
        via_get_evidence = list(connector.get_evidence(control_ids=["SI-2"]))

        connector2 = _make_connector([[FINDING_SI2, FINDING_AC2]])
        via_get_nist_findings = list(connector2.get_nist_findings(control_ids=["SI-2"]))

        assert len(via_get_evidence) == 1
        assert [r.source_finding_id for r in via_get_evidence] == [
            r.source_finding_id for r in via_get_nist_findings
        ]


# ---------------------------------------------------------------------------
# Pagination test
# ---------------------------------------------------------------------------

class TestPagination:
    def test_yields_findings_across_multiple_pages(self):
        connector = _make_connector([[FINDING_SI2], [FINDING_AC2]])
        records = list(connector.get_nist_findings())
        assert len(records) == 2
        sources = {r.source_finding_id for r in records}
        assert FINDING_SI2["Id"] in sources
        assert FINDING_AC2["Id"] in sources
