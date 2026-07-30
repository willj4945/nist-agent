"""
AWS Security Hub connector.

Retrieves NIST SP 800-53 Rev 5 findings and normalizes them into EvidenceRecord
objects. Uses the NIST 800-53 Rev 5 standard that must be enabled in Security Hub
before this connector will return results.

Security Hub maps its native checks to 800-53 controls via
Compliance.RelatedRequirements. This connector surfaces those mappings and
adds optional client-side filtering by control ID so the assessment engine
can request evidence for a specific control family.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator

import boto3
from botocore.config import Config

from nist_agent.models.evidence import EvidenceRecord, EvidenceSeverity, EvidenceStatus

logger = logging.getLogger(__name__)

_NIST_PREFIX = "NIST.800-53.r5"
_NIST_STANDARD_SUBSTR = "nist-800-53"

_RETRY_CONFIG = Config(retries={"max_attempts": 5, "mode": "adaptive"})


class SecurityHubConnector:
    """
    Pull NIST 800-53 Rev 5 findings from AWS Security Hub.

    Authentication uses the standard boto3 credential chain unless
    profile_name or role_arn are provided. For local dev, set AWS_PROFILE
    in .env. For ECS/Lambda, attach an IAM role — no credentials needed.

    Required IAM permissions (read-only):
        securityhub:GetFindings
    """

    def __init__(
        self,
        region: str,
        profile_name: str | None = None,
        role_arn: str | None = None,
    ) -> None:
        session = boto3.Session(profile_name=profile_name, region_name=region)
        if role_arn:
            session = self._assume_role(session, role_arn, region)
        self._client = session.client("securityhub", config=_RETRY_CONFIG)
        self._region = region

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get_nist_findings(
        self,
        control_ids: list[str] | None = None,
        severities: list[str] | None = None,
    ) -> Iterator[EvidenceRecord]:
        """
        Yield normalized EvidenceRecord objects for all active, non-suppressed
        NIST 800-53 Rev 5 findings.

        Args:
            control_ids: Optional list of control IDs to filter on (e.g. ["SI-2", "AC-2"]).
                         Filtering is done client-side after retrieval — Security Hub
                         does not support filtering by RelatedRequirements text.
            severities:  Optional list of severity labels to filter server-side.
                         Values: CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL.
        """
        filters = self._build_filters(severities)
        paginator = self._client.get_paginator("get_findings")

        for page in paginator.paginate(Filters=filters):
            for finding in page["Findings"]:
                record = self._normalize(finding)
                if record.control_ids and (
                    control_ids is None
                    or any(c in record.control_ids for c in control_ids)
                ):
                    yield record

    def get_evidence(self, control_ids: list[str] | None = None) -> Iterator[EvidenceRecord]:
        """
        EvidenceConnector-conforming entry point. Thin wrapper over
        get_nist_findings() for callers (e.g. the assessment engine) that
        want a source-agnostic interface and don't need severity filtering.
        """
        yield from self.get_nist_findings(control_ids=control_ids)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _assume_role(
        session: boto3.Session, role_arn: str, region: str
    ) -> boto3.Session:
        sts = session.client("sts")
        creds = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="nist-agent-assessment",
        )["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=region,
        )

    def _build_filters(self, severities: list[str] | None) -> dict:
        filters: dict = {
            "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
            "WorkflowStatus": [{"Value": "SUPPRESSED", "Comparison": "NOT_EQUALS"}],
            "ComplianceAssociatedStandardsId": [
                {"Value": _NIST_STANDARD_SUBSTR, "Comparison": "CONTAINS"}
            ],
        }
        if severities:
            filters["SeverityLabel"] = [
                {"Value": s, "Comparison": "EQUALS"} for s in severities
            ]
        return filters

    def _extract_control_ids(self, finding: dict) -> list[str]:
        """
        Parse NIST control IDs from Compliance.RelatedRequirements.
        Security Hub encodes these as 'NIST.800-53.r5 SI-2', etc.
        """
        requirements = finding.get("Compliance", {}).get("RelatedRequirements", [])
        ids = []
        for req in requirements:
            if req.startswith(_NIST_PREFIX):
                control_id = req.removeprefix(_NIST_PREFIX).strip()
                if control_id:
                    ids.append(control_id)
        return ids

    def _normalize(self, finding: dict) -> EvidenceRecord:
        raw_status = finding.get("Compliance", {}).get("Status", "NOT_AVAILABLE")
        raw_severity = finding.get("Severity", {}).get("Label", "INFORMATIONAL")

        return EvidenceRecord(
            source="aws.securityhub",
            source_finding_id=finding["Id"],
            control_ids=self._extract_control_ids(finding),
            title=finding.get("Title", ""),
            description=finding.get("Description", ""),
            status=EvidenceStatus.from_security_hub(raw_status),
            severity=EvidenceSeverity.from_string(raw_severity),
            resource_arns=[r.get("Id", "") for r in finding.get("Resources", [])],
            region=finding.get("Region", self._region),
            account_id=finding.get("AwsAccountId", ""),
            timestamp=finding.get("UpdatedAt", ""),
            raw=finding,
        )
