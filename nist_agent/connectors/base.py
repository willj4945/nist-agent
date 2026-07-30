"""
Common connector interface.

Any evidence source — finding-style (Security Hub, Inspector, Prowler) or
implementation-style (a local file/repo loader, later) — satisfies this
Protocol so the assessment engine can pull evidence generically without
knowing which kind of source it's talking to.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Protocol, runtime_checkable

from nist_agent.models.evidence import Evidence


@runtime_checkable
class EvidenceConnector(Protocol):
    def get_evidence(self, control_ids: list[str] | None = None) -> Iterator[Evidence]:
        """Yield normalized evidence records, optionally filtered by control ID."""
        ...
