"""Lambda, CloudTrail and Config checks on moto."""

from __future__ import annotations

import io
import json
import zipfile

import pytest

from cloudlab.checks.lambda_env_secrets import classify
from cloudlab.core.models import Status
from tests.conftest import by_name, client, run

TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", "def handler(event, context):\n    return 'ok'\n")
    return buf.getvalue()


def function(name: str, admin: bool = False, env: dict | None = None) -> None:
    iam = client("iam")
    role = iam.create_role(RoleName=f"{name}-role", AssumeRolePolicyDocument=TRUST)["Role"]["Arn"]
    action = "*" if admin else "logs:PutLogEvents"
    iam.put_role_policy(
        RoleName=f"{name}-role",
        PolicyName="p",
        PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}]}
        ),
    )
    kwargs = {"Environment": {"Variables": env}} if env else {}
    client("lambda").create_function(
        FunctionName=name,
        Runtime="python3.12",
        Role=role,
        Handler="index.handler",
        Code={"ZipFile": _zip()},
        **kwargs,
    )


def test_lambda_admin_role(ctx, checks):
    function("cloudlab-legacy-fn", admin=True)
    function("cloudlab-remediator")
    found = by_name(run(checks, "lambda_admin_role", ctx))
    assert found["cloudlab-legacy-fn"].status is Status.FAIL
    assert found["cloudlab-remediator"].status is Status.PASS


def test_lambda_env_secrets_reports_names_never_values(ctx, checks):
    function("cloudlab-legacy-fn", env={"DB_PASSWORD": "cloudlab-dummy-not-a-real-password", "STAGE": "lab"})
    function(
        "cloudlab-remediator",
        env={
            "CLOUDLAB_MODE": "enforce",
            "CLOUDLAB_ALERT_TOPIC_ARN": "arn:aws:sns:us-east-1:123456789012:cloudlab-remediation-alerts",
        },
    )
    found = by_name(run(checks, "lambda_env_secrets", ctx))
    bad = found["cloudlab-legacy-fn"]
    assert bad.status is Status.FAIL
    assert list(bad.details["variables"]) == ["DB_PASSWORD"]
    assert "cloudlab-dummy" not in json.dumps(bad.to_dict())  # the value never reaches reports
    assert found["cloudlab-remediator"].status is Status.PASS  # an ARN is not a secret


@pytest.mark.parametrize(
    ("name", "value", "secret"),
    [
        ("DB_PASSWORD", "hunter2hunter2", True),
        ("API_KEY", "abcd1234abcd1234", True),
        ("AWS_KEY_ID", "AKIAIOSFODNN7EXAMPLE", True),
        ("DATABASE_URL", "postgres://app:s3cretpass@db.internal:5432/app", True),
        ("DB_PASSWORD_ARN", "arn:aws:secretsmanager:us-east-1:123456789012:secret:db-AbCdEf", False),
        ("DB_PASSWORD_PARAM", "{{resolve:ssm:/cloudlab/db}}", False),
        ("TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:cloudlab-remediation-alerts", False),
        ("KEY_ROTATION_ENABLED", "true", False),
        ("SECRET_TTL", "300", False),
        ("STAGE", "production", False),
        ("HOMEPAGE", "https://example.com/" + "a1B2c3D4e5F6g7H8i9J0" * 2, False),
    ],
)
def test_secret_classifier(name, value, secret):
    assert (classify(name, value) is not None) is secret


# ----------------------------------------------------------------------- CloudTrail
def trail(name: str, multi_region: bool = True, validation: bool = True, logging: bool = True) -> str:
    s3 = client("s3")
    s3.create_bucket(Bucket=f"{name}-logs")
    ct = client("cloudtrail")
    arn = ct.create_trail(
        Name=name,
        S3BucketName=f"{name}-logs",
        IsMultiRegionTrail=multi_region,
        EnableLogFileValidation=validation,
    )["TrailARN"]
    if logging:
        ct.start_logging(Name=name)
    return arn


def test_no_trail_fails_multiregion(ctx, checks):
    assert run(checks, "cloudtrail_multiregion", ctx)[0].status is Status.FAIL


def test_single_region_trail_fails_multi_region_passes(ctx, checks):
    trail("cloudlab-single", multi_region=False)
    assert run(checks, "cloudtrail_multiregion", ctx)[0].status is Status.FAIL
    trail("cloudlab-org", multi_region=True)
    ctx._memo.clear()
    assert run(checks, "cloudtrail_multiregion", ctx)[0].status is Status.PASS


def test_stopped_trail_does_not_count(ctx, checks):
    trail("cloudlab-stopped", logging=False)
    assert run(checks, "cloudtrail_multiregion", ctx)[0].status is Status.FAIL


def test_log_validation_and_fix(ctx, checks):
    arn = trail("cloudlab-trail", validation=False)
    [finding] = run(checks, "cloudtrail_log_validation", ctx)
    assert (finding.resource_id, finding.status) == (arn, Status.FAIL)
    assert checks["cloudtrail_log_validation"].remediate(ctx, finding, dry_run=False).changed
    assert client("cloudtrail").get_trail(Name=arn)["Trail"]["LogFileValidationEnabled"] is True


def test_trail_without_kms_fails(ctx, checks):
    trail("cloudlab-trail")
    assert run(checks, "cloudtrail_kms_encryption", ctx)[0].status is Status.FAIL


def test_trail_bucket_access_logging(ctx, checks):
    trail("cloudlab-trail")
    [finding] = run(checks, "cloudtrail_bucket_access_logging", ctx)
    assert (finding.display_name, finding.status) == ("cloudlab-trail-logs", Status.FAIL)


# --------------------------------------------------------------------------- Config
def test_config_recorder(ctx, checks):
    assert run(checks, "config_recorder_enabled", ctx)[0].status is Status.FAIL
    cfg = client("config")
    client("s3").create_bucket(Bucket="cloudlab-config")
    cfg.put_configuration_recorder(
        ConfigurationRecorder={
            "name": "default",
            "roleARN": "arn:aws:iam::123456789012:role/config",
            "recordingGroup": {"allSupported": True, "includeGlobalResourceTypes": True},
        }
    )
    cfg.put_delivery_channel(DeliveryChannel={"name": "default", "s3BucketName": "cloudlab-config"})
    cfg.start_configuration_recorder(ConfigurationRecorderName="default")
    assert run(checks, "config_recorder_enabled", ctx)[0].status is Status.PASS
