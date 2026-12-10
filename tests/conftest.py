"""Shared fixtures. Every test runs against moto: CI never needs AWS credentials.

The autouse fixture below replaces any real credentials with obviously fake ones, so a
test can never reach a real account even if moto is accidentally not active.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3
import pytest
from moto import mock_aws

from cloudlab.core.check import Check, load_checks
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding

REGION = "us-east-1"
ACCOUNT = "123456789012"  # moto's default account id
FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _fake_aws_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    monkeypatch.setenv("AWS_REGION", REGION)
    monkeypatch.setenv("AWS_CONFIG_FILE", "/dev/null")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")


@pytest.fixture
def aws() -> Iterator[None]:
    with mock_aws():
        yield


@pytest.fixture
def aws_iam(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """moto with AWS-managed policies (AdministratorAccess, ...) loaded. Slower, so opt-in."""
    monkeypatch.setenv("MOTO_IAM_LOAD_MANAGED_POLICIES", "true")
    with mock_aws():
        yield


@pytest.fixture
def ctx(aws: None) -> ScanContext:
    return ScanContext(boto3.Session(region_name=REGION), [REGION])


@pytest.fixture(scope="session")
def checks() -> dict[str, Check]:
    return {c.id: c for c in load_checks()}


def run(checks: dict[str, Check], check_id: str, ctx: ScanContext) -> list[Finding]:
    return list(checks[check_id].detect(ctx))


def by_name(findings: list[Finding]) -> dict[str, Finding]:
    return {f.display_name: f for f in findings}


def client(service: str) -> Any:
    return boto3.client(service, region_name=REGION)


def event(name: str, **overrides: Any) -> dict[str, Any]:
    """Load a sample EventBridge event and override fields inside ``detail``."""
    data = json.loads((FIXTURES / "events" / f"{name}.json").read_text())
    for key, value in overrides.items():
        target = data["detail"]
        *path, last = key.split("__")
        for part in path:
            target = target[part]
        target[last] = value
    return data


def fixed_clock(*times: datetime):
    """A clock that returns the given times in order, then keeps returning the last one."""
    queue = list(times) or [datetime(2026, 12, 10, 10, 0, 30, tzinfo=UTC)]

    def clock() -> datetime:
        return queue.pop(0) if len(queue) > 1 else queue[0]

    return clock
