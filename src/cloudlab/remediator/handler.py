"""Lambda entry point: ``cloudlab.remediator.handler.lambda_handler``.

Never raises for an expected problem (out of scope, AccessDenied, a fix that is not
implemented yet): those become audit records and, where useful, an email. It raises
only on a broken configuration or a bug, so Lambda's async retries and the
dead-letter topic catch it.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from cloudlab.fixes import FixResult
from cloudlab.fixes import ec2 as ec2_fixes
from cloudlab.fixes import iam as iam_fixes
from cloudlab.fixes import s3 as s3_fixes
from cloudlab.remediator import alerts, audit, policy, routes, tags
from cloudlab.remediator.settings import Settings

ClientFactory = Callable[[str, str], Any]
Clock = Callable[[], datetime]


# Each fix is looked up at call time (not bound at import) so the exercise function
# you write in cloudlab/fixes/ec2.py is the one that runs.
def _s3_remove_public_policy(client: Any, rid: str, *, dry_run: bool) -> FixResult:
    return s3_fixes.remove_public_policy_statements(client, rid, dry_run=dry_run)


def _s3_enable_pab(client: Any, rid: str, *, dry_run: bool) -> FixResult:
    return s3_fixes.enable_bucket_public_access_block(client, rid, dry_run=dry_run)


def _ec2_revoke_world_ingress(
    client: Any, rid: str, *, dry_run: bool, allowed_public_ports: tuple[int, ...]
) -> FixResult:
    return ec2_fixes.revoke_world_ingress(
        client, rid, allowed_public_ports=allowed_public_ports, dry_run=dry_run
    )


def _ec2_require_imdsv2(client: Any, rid: str, *, dry_run: bool) -> FixResult:
    return ec2_fixes.require_imdsv2(client, rid, dry_run=dry_run)


def _iam_deactivate_key(client: Any, rid: str, *, dry_run: bool, key_id: str) -> FixResult:
    return iam_fixes.deactivate_access_key(client, rid, key_id, dry_run=dry_run)


def _iam_detach_admin(client: Any, rid: str, *, dry_run: bool, only_arns: list[str]) -> FixResult:
    return iam_fixes.detach_admin_user_policies(client, rid, only_arns=only_arns, dry_run=dry_run)


def _iam_delete_admin_inline(client: Any, rid: str, *, dry_run: bool, only_names: list[str]) -> FixResult:
    return iam_fixes.delete_admin_inline_user_policies(client, rid, only_names=only_names, dry_run=dry_run)


FIXES: dict[str, tuple[str, Callable[..., FixResult]]] = {
    "s3_remove_public_policy": ("s3", _s3_remove_public_policy),
    "s3_enable_pab": ("s3", _s3_enable_pab),
    "ec2_revoke_world_ingress": ("ec2", _ec2_revoke_world_ingress),
    "ec2_require_imdsv2": ("ec2", _ec2_require_imdsv2),
    "iam_deactivate_key": ("iam", _iam_deactivate_key),
    "iam_detach_admin": ("iam", _iam_detach_admin),
    "iam_delete_admin_inline": ("iam", _iam_delete_admin_inline),
}

_CLIENTS: dict[tuple[str, str], Any] = {}


def default_client_factory(service: str, region: str) -> Any:
    """Cached boto3 clients, reused across warm invocations."""
    import boto3
    from botocore.config import Config

    key = (service, region)
    if key not in _CLIENTS:
        _CLIENTS[key] = boto3.client(
            service,
            region_name=region,
            config=Config(
                retries={"mode": "standard", "max_attempts": 5}, user_agent_extra="cloudlab-remediator"
            ),
        )
    return _CLIENTS[key]


def outcome_for(result: FixResult, dry_run: bool) -> str:
    if not result.changed:
        return "no-op"
    return "would-remediate" if dry_run else "remediated"


def _utcnow() -> datetime:
    return datetime.now(UTC)


def handle_action(
    action: routes.Action,
    detail: dict[str, Any],
    settings: Settings,
    factory: ClientFactory,
    clock: Clock,
    received: datetime,
    request_id: str | None,
) -> dict[str, Any]:
    common: dict[str, Any] = {
        "detail": detail,
        "mode": settings.mode,
        "received_at": received,
        "request_id": request_id,
        "route": action.route,
        "resource_id": action.resource_id,
        "region": action.region,
    }
    service = tags.SERVICE_FOR_KIND[action.tag_kind]
    tag_error = ""
    try:
        resource_tags: dict[str, str] | None = tags.fetch(
            action.tag_kind, factory(service, action.region), action.resource_id
        )
    except Exception as exc:  # AccessDenied, deleted resource, throttling...
        resource_tags, tag_error = None, f"{type(exc).__name__}: {exc}"

    decision = policy.evaluate(resource_tags, settings, received)
    if resource_tags is None:
        return audit.build(
            outcome="scope-unverified",
            reason=f"{decision.reason} ({tag_error})",
            finished_at=clock(),
            **common,
        )
    if not decision.act:
        return audit.build(
            outcome="skipped",
            reason=decision.reason,
            exception_until=decision.exception_until,
            finished_at=clock(),
            **common,
        )

    fix_service, fix = FIXES[action.fix]
    try:
        result = fix(
            factory(fix_service, action.region), action.resource_id, dry_run=settings.dry_run, **action.params
        )
    except NotImplementedError as exc:
        return audit.build(
            outcome="not-implemented",
            reason=str(exc),
            invalid_exception=decision.invalid_exception,
            finished_at=clock(),
            **common,
        )
    except Exception as exc:
        return audit.build(
            outcome="failed",
            reason=f"{type(exc).__name__}: {exc}",
            invalid_exception=decision.invalid_exception,
            finished_at=clock(),
            **common,
        )
    outcome = outcome_for(result, settings.dry_run)
    return audit.build(
        outcome=outcome,
        reason=decision.reason,
        fix=result.to_dict(),
        invalid_exception=decision.invalid_exception,
        finished_at=clock(),
        **common,
    )


def lambda_handler(
    event: dict[str, Any],
    context: Any = None,
    *,
    client_factory: ClientFactory | None = None,
    settings: Settings | None = None,
    clock: Clock | None = None,
) -> dict[str, Any]:
    settings = settings or Settings.from_env()
    clock = clock or _utcnow
    factory = client_factory or default_client_factory
    received = clock()
    detail = event.get("detail") or {}
    request_id = getattr(context, "aws_request_id", None)

    routing = routes.route(detail, settings)
    if not routing.actions:
        record = audit.build(
            detail=detail,
            outcome="skipped",
            reason=routing.skip_reason or "no action",
            mode=settings.mode,
            received_at=received,
            finished_at=clock(),
            request_id=request_id,
        )
        audit.emit(record)
        return {"records": [record]}

    records = []
    for action in routing.actions:
        record = handle_action(action, detail, settings, factory, clock, received, request_id)
        audit.emit(record)
        if record["outcome"] in audit.ALERT_OUTCOMES or record.get("invalid_exception"):
            topic = settings.alert_topic_arn
            try:
                region = topic.split(":")[3] if topic else action.region
                record["alerted"] = alerts.notify(factory("sns", region), topic, record)
            except Exception as exc:  # an email problem must not hide the fix
                record["alerted"] = False
                audit.emit({"record_type": audit.RECORD_TYPE, "outcome": "alert-failed", "reason": str(exc)})
        records.append(record)
    return {"records": records}
