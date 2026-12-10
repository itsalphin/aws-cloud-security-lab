"""Runtime settings, read from environment variables set by Terraform.

Safe defaults: anything other than CLOUDLAB_MODE=enforce means dry-run.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    dry_run: bool = True
    required_tag_key: str = "lab"
    required_tag_value: str = "true"
    exception_until_tag: str = "cloudlab:exception-until"
    exception_reason_tag: str = "cloudlab:exception-reason"
    max_exception_days: int = 30
    allowed_public_ports: tuple[int, ...] = (80, 443)
    alert_topic_arn: str | None = None
    self_role_name: str | None = None

    @property
    def mode(self) -> str:
        return "dry-run" if self.dry_run else "enforce"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        env = os.environ if env is None else env
        key, _, value = env.get("CLOUDLAB_REQUIRED_TAG", "lab=true").partition("=")
        if not key or not value:
            raise ValueError("CLOUDLAB_REQUIRED_TAG must look like key=value")
        ports = env.get("CLOUDLAB_ALLOWED_PUBLIC_PORTS", "80,443")
        max_days = int(env.get("CLOUDLAB_MAX_EXCEPTION_DAYS", "30"))
        if not 0 <= max_days <= 365:
            raise ValueError("CLOUDLAB_MAX_EXCEPTION_DAYS must be between 0 and 365")
        return cls(
            dry_run=env.get("CLOUDLAB_MODE", "dry-run").strip().lower() != "enforce",
            required_tag_key=key.strip(),
            required_tag_value=value.strip(),
            exception_until_tag=env.get("CLOUDLAB_EXCEPTION_TAG", cls.exception_until_tag),
            exception_reason_tag=env.get("CLOUDLAB_EXCEPTION_REASON_TAG", cls.exception_reason_tag),
            max_exception_days=max_days,
            allowed_public_ports=tuple(int(p) for p in ports.split(",") if p.strip()),
            alert_topic_arn=env.get("CLOUDLAB_ALERT_TOPIC_ARN") or None,
            self_role_name=env.get("CLOUDLAB_SELF_ROLE_NAME") or None,
        )
