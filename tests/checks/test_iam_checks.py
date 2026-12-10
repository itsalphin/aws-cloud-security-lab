"""IAM checks on moto."""

from __future__ import annotations

import json
from datetime import timedelta

import boto3
import pytest

from cloudlab.core.context import ScanContext
from cloudlab.core.models import Status
from tests.conftest import ACCOUNT, REGION, by_name, client, run

ADMIN_DOC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def user(name: str, password: bool = False) -> None:
    iam = client("iam")
    iam.create_user(UserName=name, Path="/cloudlab/")
    if password:
        iam.create_login_profile(UserName=name, Password="Dummy-Not-Used-1!")  # moto only


def doc(*statements: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def test_console_user_without_mfa(ctx, checks):
    user("cloudlab-console", password=True)
    user("cloudlab-mfa", password=True)
    user("cloudlab-api-only")
    iam = client("iam")
    serial = iam.create_virtual_mfa_device(VirtualMFADeviceName="cloudlab-mfa")["VirtualMFADevice"][
        "SerialNumber"
    ]
    iam.enable_mfa_device(
        UserName="cloudlab-mfa",
        SerialNumber=serial,
        AuthenticationCode1="123456",
        AuthenticationCode2="654321",
    )
    found = by_name(run(checks, "iam_console_user_mfa", ctx))
    assert found["cloudlab-console"].status is Status.FAIL
    assert found["cloudlab-mfa"].status is Status.PASS
    assert "cloudlab-api-only" not in found  # no console password: CIS 1.10 does not apply


def test_unused_credentials(aws, checks):
    user("cloudlab-console", password=True)
    iam = client("iam")
    iam.create_access_key(UserName="cloudlab-console")  # created with a password, never used: CIS 1.11
    user("cloudlab-fresh-key")
    iam.create_access_key(UserName="cloudlab-fresh-key")
    session = boto3.Session(region_name=REGION)
    today = ScanContext(session, [REGION])
    found = by_name(run(checks, "iam_unused_credentials", today))
    assert found["cloudlab-console"].status is Status.FAIL
    assert "CIS 1.11" in found["cloudlab-console"].message
    assert found["cloudlab-fresh-key"].status is Status.PASS  # new and unused is fine... for now
    later = ScanContext(session, [REGION], now=today.now + timedelta(days=60))
    assert by_name(run(checks, "iam_unused_credentials", later))["cloudlab-fresh-key"].status is Status.FAIL


def test_direct_policies(ctx, checks):
    iam = client("iam")
    user("cloudlab-direct")
    iam.put_user_policy(
        UserName="cloudlab-direct",
        PolicyName="p",
        PolicyDocument=doc({"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}),
    )
    user("cloudlab-grouped")
    iam.create_group(GroupName="cloudlab-readers")
    iam.add_user_to_group(GroupName="cloudlab-readers", UserName="cloudlab-grouped")
    found = by_name(run(checks, "iam_user_direct_policies", ctx))
    assert found["cloudlab-direct"].status is Status.FAIL
    assert found["cloudlab-grouped"].status is Status.PASS


def test_full_admin_customer_policy_attached_to_empty_group(ctx, checks):
    iam = client("iam")
    admin = iam.create_policy(PolicyName="cloudlab-full-admin", PolicyDocument=json.dumps(ADMIN_DOC))[
        "Policy"
    ]["Arn"]
    ok = iam.create_policy(
        PolicyName="cloudlab-scoped",
        PolicyDocument=doc({"Effect": "Allow", "Action": "s3:Get*", "Resource": "*"}),
    )["Policy"]["Arn"]
    iam.create_group(GroupName="cloudlab-legacy-admins")
    iam.attach_group_policy(GroupName="cloudlab-legacy-admins", PolicyArn=admin)
    iam.attach_group_policy(GroupName="cloudlab-legacy-admins", PolicyArn=ok)
    found = by_name(run(checks, "iam_full_admin_policy", ctx))
    assert found["cloudlab-full-admin"].status is Status.FAIL
    assert found["cloudlab-full-admin"].details["attached_to"] == ["group:cloudlab-legacy-admins"]
    assert found["cloudlab-scoped"].status is Status.PASS


def test_inline_admin_and_fix(ctx, checks):
    iam = client("iam")
    user("cloudlab-inline-admin")
    iam.put_user_policy(
        UserName="cloudlab-inline-admin", PolicyName="god-mode", PolicyDocument=json.dumps(ADMIN_DOC)
    )
    found = by_name(run(checks, "iam_inline_admin_policy", ctx))
    assert found["cloudlab-inline-admin"].status is Status.FAIL
    fix = checks["iam_inline_admin_policy"].remediate(ctx, found["cloudlab-inline-admin"], dry_run=False)
    assert fix.changed
    assert iam.list_user_policies(UserName="cloudlab-inline-admin")["PolicyNames"] == []


@pytest.mark.parametrize(
    ("principal", "condition", "status"),
    [
        ({"AWS": "*"}, None, Status.FAIL),
        ("*", None, Status.FAIL),
        ({"AWS": "*"}, {"StringEquals": {"aws:PrincipalOrgID": "o-example1234"}}, Status.PASS),
        ({"AWS": "*"}, {"StringNotEquals": {"aws:PrincipalAccount": ACCOUNT}}, Status.FAIL),
        ({"AWS": f"arn:aws:iam::{ACCOUNT}:root"}, None, Status.PASS),
        ({"Service": "ec2.amazonaws.com"}, None, Status.PASS),
    ],
)
def test_role_trust_wildcard(ctx, checks, principal, condition, status):
    statement = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    if condition:
        statement["Condition"] = condition
    client("iam").create_role(RoleName="cloudlab-trust", AssumeRolePolicyDocument=doc(statement))
    assert by_name(run(checks, "iam_role_trust_wildcard", ctx))["cloudlab-trust"].status is status


def _privesc_setup(passrole_condition: dict | None = None, admin_role_trusts_lambda: bool = True) -> None:
    iam = client("iam")
    trust = (
        LAMBDA_TRUST
        if admin_role_trusts_lambda
        else json.loads(
            doc(
                {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}
            )
        )
    )
    role = iam.create_role(RoleName="cloudlab-lambda-admin", AssumeRolePolicyDocument=json.dumps(trust))[
        "Role"
    ]
    iam.put_role_policy(
        RoleName="cloudlab-lambda-admin", PolicyName="admin", PolicyDocument=json.dumps(ADMIN_DOC)
    )
    passrole = {"Effect": "Allow", "Action": "iam:PassRole", "Resource": role["Arn"]}
    if passrole_condition:
        passrole["Condition"] = passrole_condition
    user("cloudlab-dev")
    iam.put_user_policy(
        UserName="cloudlab-dev",
        PolicyName="dev",
        PolicyDocument=doc(
            {
                "Effect": "Allow",
                "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"],
                "Resource": "*",
            },
            passrole,
        ),
    )


def test_privesc_passrole_to_lambda(ctx, checks):
    _privesc_setup()
    finding = by_name(run(checks, "iam_privesc_passrole_lambda", ctx))["cloudlab-dev"]
    assert finding.status is Status.FAIL
    assert finding.details["passable_privileged_roles"] == ["cloudlab-lambda-admin"]
    assert finding.details["invoke_vectors"]


def test_privesc_blocked_by_passed_to_service_condition(ctx, checks):
    _privesc_setup({"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}})
    assert by_name(run(checks, "iam_privesc_passrole_lambda", ctx))["cloudlab-dev"].status is Status.PASS


def test_privesc_needs_a_role_lambda_can_assume(ctx, checks):
    _privesc_setup(admin_role_trusts_lambda=False)
    assert by_name(run(checks, "iam_privesc_passrole_lambda", ctx))["cloudlab-dev"].status is Status.PASS


def test_root_checks_use_account_summary(ctx, checks):
    # moto's account summary reports no root MFA and no root keys.
    assert run(checks, "iam_root_mfa", ctx)[0].status is Status.FAIL
    assert run(checks, "iam_root_access_keys", ctx)[0].status is Status.PASS


@pytest.mark.parametrize(
    ("policy", "status"),
    [
        (None, Status.FAIL),
        ({"MinimumPasswordLength": 8}, Status.FAIL),
        ({"MinimumPasswordLength": 14, "PasswordReusePrevention": 5}, Status.FAIL),
        ({"MinimumPasswordLength": 14, "PasswordReusePrevention": 24}, Status.PASS),
    ],
)
def test_password_policy(ctx, checks, policy, status):
    if policy:
        client("iam").update_account_password_policy(**policy)
    assert run(checks, "iam_password_policy", ctx)[0].status is status
