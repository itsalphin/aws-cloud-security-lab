"""Data model shared by checks, reports and scoring."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class Severity(enum.StrEnum):
    """Four-level rubric based on exploitability and blast radius.

    critical - anyone on the internet / any AWS account can reach data or assume access.
    high     - direct path to credentials, admin rights or exposed admin/database ports.
    medium   - missing defence-in-depth or detection control that raises impact.
    low      - hygiene; matters at scale or during incident response.
    """

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def weight(self) -> int:
        """Weight used by the posture score."""
        return _WEIGHT[self]

    @property
    def order(self) -> int:
        return _ORDER[self]

    @property
    def sarif_level(self) -> str:
        return (
            "error"
            if self in (Severity.CRITICAL, Severity.HIGH)
            else ("warning" if self is Severity.MEDIUM else "note")
        )

    @property
    def security_severity(self) -> str:
        """GitHub code scanning maps this numeric string to critical/high/medium/low."""
        return _SECURITY_SEVERITY[self]


_WEIGHT = {Severity.CRITICAL: 10, Severity.HIGH: 5, Severity.MEDIUM: 3, Severity.LOW: 1}
_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
}


class Status(enum.StrEnum):
    PASS = "PASS"  # noqa: S105 - a status, not a password
    FAIL = "FAIL"
    ERROR = "ERROR"  # the check could not decide (AccessDenied, API error, not implemented)


GLOBAL_REGION = "global"


@dataclass(frozen=True, slots=True)
class Finding:
    """One evaluated resource. PASS findings are kept: the posture score needs them."""

    check_id: str
    status: Status
    resource_type: str
    resource_id: str
    region: str
    message: str
    resource_arn: str | None = None
    resource_name: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def display_name(self) -> str:
        return self.resource_name or self.resource_id

    @property
    def key(self) -> str:
        """Stable identity used for triage files and de-duplication."""
        return f"{self.check_id}|{self.resource_type}|{self.region}|{self.resource_id}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "status": self.status.value,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "resource_name": self.resource_name,
            "resource_arn": self.resource_arn,
            "region": self.region,
            "message": self.message,
            "details": self.details,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        return cls(
            check_id=data["check_id"],
            status=Status(data["status"]),
            resource_type=data["resource_type"],
            resource_id=data["resource_id"],
            region=data["region"],
            message=data.get("message", ""),
            resource_arn=data.get("resource_arn"),
            resource_name=data.get("resource_name"),
            details=dict(data.get("details") or {}),
        )
