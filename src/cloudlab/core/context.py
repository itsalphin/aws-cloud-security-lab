"""Scan context: one boto3 session, cached clients, a per-scan memo cache."""

from __future__ import annotations

from collections.abc import Callable, Hashable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, TypeVar

import boto3
from botocore.config import Config

T = TypeVar("T")

BOTO_CONFIG = Config(
    retries={"mode": "standard", "max_attempts": 8},
    user_agent_extra="cloudlab-scanner/0.1",
)


@dataclass(frozen=True)
class ScanConfig:
    """Tunable thresholds. Defaults follow CIS AWS Foundations Benchmark v3.0.0."""

    stale_credential_days: int = 45  # CIS 1.12
    min_password_length: int = 14  # CIS 1.8
    password_reuse_prevention: int = 24  # CIS 1.9
    admin_ports: tuple[int, ...] = (22, 3389)  # CIS 5.2 / 5.3
    database_ports: tuple[int, ...] = (1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017)
    max_objects_per_bucket: int = 1000  # cap for the public-object-ACL check


class ScanContext:
    """Everything a check needs: clients, identity, regions, config, and a memo cache.

    The memo cache means ten S3 checks cost one GetBucketPolicy per bucket, not ten.
    """

    def __init__(
        self,
        session: boto3.session.Session,
        regions: Sequence[str],
        config: ScanConfig | None = None,
        now: datetime | None = None,
    ) -> None:
        if not regions:
            raise ValueError("at least one region is required")
        self.session = session
        self.regions = list(dict.fromkeys(regions))
        self.config = config or ScanConfig()
        self.now = now or datetime.now(UTC)
        self._clients: dict[tuple[str, str], Any] = {}
        self._memo: dict[Hashable, Any] = {}
        self._identity: dict[str, Any] | None = None

    # -- identity -------------------------------------------------------------
    @property
    def identity(self) -> dict[str, Any]:
        if self._identity is None:
            self._identity = self.client("sts").get_caller_identity()
        return self._identity

    @property
    def account_id(self) -> str:
        return str(self.identity["Account"])

    @property
    def partition(self) -> str:
        return str(self.identity["Arn"]).split(":")[1]

    @property
    def home_region(self) -> str:
        """Region used for global services (IAM, S3 control plane, STS)."""
        return self.regions[0]

    # -- clients & cache --------------------------------------------------------
    def client(self, service: str, region: str | None = None) -> Any:
        key = (service, region or self.home_region)
        if key not in self._clients:
            self._clients[key] = self.session.client(service, region_name=key[1], config=BOTO_CONFIG)
        return self._clients[key]

    def memo(self, key: Hashable, factory: Callable[[], T]) -> T:
        if key not in self._memo:
            self._memo[key] = factory()
        return self._memo[key]  # type: ignore[no-any-return]

    def paginate(self, client: Any, operation: str, result_key: str, **kwargs: Any) -> list[Any]:
        items: list[Any] = []
        for page in client.get_paginator(operation).paginate(**kwargs):
            items.extend(page.get(result_key, []))
        return items

    def arn(self, service: str, resource: str, region: str = "", account: str | None = None) -> str:
        acct = self.account_id if account is None else account
        return f"arn:{self.partition}:{service}:{region}:{acct}:{resource}"
