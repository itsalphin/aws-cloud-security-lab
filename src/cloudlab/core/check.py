"""The plugin contract: one Check subclass per file in ``cloudlab/checks``.

A check declares metadata as class attributes and implements:
  detect(ctx)                 -> findings (PASS and FAIL, one per evaluated resource)
  explain(finding)            -> human-readable "what, why it matters, how to fix"
  remediate(ctx, finding, ..) -> FixResult (defaults to "manual" guidance)

``load_checks`` discovers modules with pkgutil and enforces the rules:
exactly one Check per module, and the check id equals the module name.
"""

from __future__ import annotations

import abc
import importlib
import pkgutil
import textwrap
from collections.abc import Iterable
from typing import Any, ClassVar

from botocore.exceptions import ClientError

from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity, Status
from cloudlab.fixes import FixResult

CIS_VERSION = "CIS AWS Foundations Benchmark v3.0.0"


class Check(abc.ABC):
    id: ClassVar[str]
    title: ClassVar[str]
    service: ClassVar[str]
    resource_type: ClassVar[str]
    severity: ClassVar[Severity]
    cis: ClassVar[tuple[str, ...]] = ()  # control IDs in CIS_VERSION
    references: ClassVar[tuple[str, ...]] = ()  # other frameworks, e.g. "AWS FSBP S3.8"
    rationale: ClassVar[str]  # why it matters - the attack it enables
    recommendation: ClassVar[str]  # how to fix it by hand
    auto_remediation: ClassVar[bool] = False

    # ---------------------------------------------------------------- contract
    @abc.abstractmethod
    def detect(self, ctx: ScanContext) -> Iterable[Finding]:
        """Yield one finding per evaluated resource."""

    def explain(self, finding: Finding) -> str:
        lines = [
            f"[{self.severity.value.upper()}] {self.title}  ({self.id})",
            f"Resource : {finding.resource_type} {finding.display_name}  [{finding.region}]",
            f"Result   : {finding.status.value} - {finding.message}",
        ]
        if finding.status is Status.FAIL:
            lines += ["", "Why it matters:", _wrap(self.rationale)]
            lines += ["", "How to fix:", _wrap(self.recommendation)]
            if self.auto_remediation:
                lines.append(_wrap("Automatic fix available: cloudlab-scan remediate --check " + self.id))
        cis = ", ".join(self.cis) if self.cis else "not covered by CIS (custom check)"
        lines += ["", f"{CIS_VERSION}: {cis}"]
        if self.references:
            lines.append("Also maps to: " + ", ".join(self.references))
        return "\n".join(lines)

    def remediate(self, ctx: ScanContext, finding: Finding, *, dry_run: bool = True) -> FixResult:
        return FixResult(
            changed=False,
            action="manual",
            resource=finding.resource_id,
            detail=f"No automatic fix for {self.id}. {self.recommendation}",
            dry_run=dry_run,
        )

    # ---------------------------------------------------------------- builders
    def _finding(
        self,
        status: Status,
        resource_id: str,
        message: str,
        *,
        region: str,
        arn: str | None = None,
        name: str | None = None,
        resource_type: str | None = None,
        **details: Any,
    ) -> Finding:
        return Finding(
            check_id=self.id,
            status=status,
            resource_type=resource_type or self.resource_type,
            resource_id=resource_id,
            region=region,
            message=message,
            resource_arn=arn,
            resource_name=name,
            details=details,
        )

    def passed(self, resource_id: str, message: str, **kw: Any) -> Finding:
        return self._finding(Status.PASS, resource_id, message, **kw)

    def failed(self, resource_id: str, message: str, **kw: Any) -> Finding:
        return self._finding(Status.FAIL, resource_id, message, **kw)

    def errored(self, resource_id: str, exc: BaseException, **kw: Any) -> Finding:
        code = exc.response.get("Error", {}).get("Code") if isinstance(exc, ClientError) else None
        message = f"Could not evaluate: {code or type(exc).__name__}: {exc}"
        return self._finding(Status.ERROR, resource_id, message, **kw)

    # ---------------------------------------------------------------- metadata
    @classmethod
    def metadata(cls) -> dict[str, Any]:
        return {
            "id": cls.id,
            "title": cls.title,
            "service": cls.service,
            "resource_type": cls.resource_type,
            "severity": cls.severity.value,
            "cis": list(cls.cis),
            "cis_version": CIS_VERSION,
            "references": list(cls.references),
            "rationale": cls.rationale,
            "recommendation": cls.recommendation,
            "auto_remediation": cls.auto_remediation,
        }


def _wrap(text: str) -> str:
    return textwrap.fill(" ".join(text.split()), width=92, initial_indent="  ", subsequent_indent="  ")


def load_checks(package: str = "cloudlab.checks") -> list[Check]:
    pkg = importlib.import_module(package)
    checks: list[Check] = []
    for info in pkgutil.iter_modules(pkg.__path__):
        if info.name.startswith("_"):
            continue
        module = importlib.import_module(f"{package}.{info.name}")
        classes = [
            obj
            for obj in vars(module).values()
            if isinstance(obj, type)
            and issubclass(obj, Check)
            and obj is not Check
            and obj.__module__ == module.__name__
        ]
        if len(classes) != 1:
            raise RuntimeError(f"{module.__name__} must define exactly one Check, found {len(classes)}")
        cls = classes[0]
        if cls.id != info.name:
            raise RuntimeError(f"check id {cls.id!r} must equal its module name {info.name!r}")
        checks.append(cls())
    return sorted(checks, key=lambda c: (c.service, c.id))
