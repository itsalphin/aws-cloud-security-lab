"""Plugin contract and scan runner."""

from __future__ import annotations

import re
import sys
import types

import pytest

from cloudlab.core.check import Check, load_checks
from cloudlab.core.models import Finding, Severity, Status
from cloudlab.scanner import run_check, run_scan


def test_registry_loads_every_check_once(checks):
    ids = list(checks)
    assert len(ids) == len(set(ids)) >= 30


def test_every_check_has_complete_metadata(checks):
    for check in checks.values():
        assert check.title and check.rationale and check.recommendation, check.id
        assert isinstance(check.severity, Severity)
        assert check.resource_type.startswith("AWS::"), check.id
        for control in check.cis:
            assert re.fullmatch(r"\d+(\.\d+)+", control), (check.id, control)


def test_auto_remediable_checks_override_remediate(checks):
    for check in checks.values():
        if check.auto_remediation:
            assert type(check).remediate is not Check.remediate, check.id


def test_loader_enforces_one_check_per_module(monkeypatch):
    pkg = types.ModuleType("fakechecks")
    pkg.__path__ = []  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "fakechecks", pkg)
    monkeypatch.setattr("pkgutil.iter_modules", lambda path: [types.SimpleNamespace(name="two")])
    module = types.ModuleType("fakechecks.two")

    class A(Check):
        id = "two"
        title = service = resource_type = rationale = recommendation = "x"
        severity = Severity.LOW

        def detect(self, ctx):
            return []

    class B(A):
        pass

    A.__module__ = B.__module__ = "fakechecks.two"
    module.A, module.B = A, B
    monkeypatch.setitem(sys.modules, "fakechecks.two", module)
    with pytest.raises(RuntimeError, match="exactly one Check"):
        load_checks("fakechecks")


class Boom(Check):
    id = "boom"
    title = service = rationale = recommendation = "x"
    resource_type = "AWS::::Account"
    severity = Severity.HIGH

    def detect(self, ctx):
        raise RuntimeError("kaboom")


def test_a_crashing_check_becomes_error_not_pass(ctx):
    run = run_check(ctx, Boom())
    assert run.status == "ERROR"
    assert run.findings[0].status is Status.ERROR
    assert "kaboom" in run.findings[0].message


def test_full_scan_of_empty_account_never_crashes(ctx, checks):
    result = run_scan(ctx, checks.values())
    assert result.account_id == "123456789012"
    assert len(result.runs) == len(checks)
    statuses = {run.check.id: run.status for run in result.runs}
    assert set(statuses.values()) <= {"PASS", "FAIL", "ERROR", "N/A"}
    unexpected = {k: v for k, v in statuses.items() if v == "ERROR" and k != "ebs_snapshot_public"}
    assert not unexpected, unexpected


def test_count_accepts_status_enum_and_string(ctx):
    run = run_check(ctx, Boom())
    assert run.count(Status.ERROR) == run.count("ERROR") == 1


def test_finding_round_trip():
    f = Finding("c", Status.FAIL, "AWS::S3::Bucket", "b", "us-east-1", "m", "arn:aws:s3:::b", "b", {"k": [1]})
    assert Finding.from_dict(f.to_dict()) == f
    assert f.key == "c|AWS::S3::Bucket|us-east-1|b"
