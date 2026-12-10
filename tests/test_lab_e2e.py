"""End to end, offline: plant the lab in moto, scan it, score it against ground-truth.yaml.

build_lab() mirrors terraform/vulnerable + scripts/plant.py with boto3 calls (same
names, tags and settings). It is a second description of the lab, so it can drift from
the Terraform; its job is to prove that ground-truth.yaml, the checks and the resource
names line up, and that the scanner finds every planted issue it is responsible for.
The real proof is `make scan score` against the deployed lab.

Known moto differences, asserted explicitly below:
  * moto's root user has no MFA, so NEG-03 (root MFA) fails here but not in a
    correctly set-up account.
"""

from __future__ import annotations

import json
from pathlib import Path

import boto3
import pytest

from cloudlab.core.context import ScanContext
from cloudlab.groundtruth import scoring
from cloudlab.scanner import run_scan
from tests.conftest import ACCOUNT, REGION, client

ROOT = Path(__file__).parents[1]
LAB = {"Key": "lab", "Value": "true"}


def _tags(name: str | None = None, *extra: dict) -> list[dict]:
    tags = [LAB, *extra]
    return [*tags, {"Key": "Name", "Value": name}] if name else tags


def _doc(*statements: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


ADMIN = {"Effect": "Allow", "Action": "*", "Resource": "*"}


def deny_http(bucket: str) -> dict:
    return {
        "Sid": "DenyInsecureTransport",
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }


def build_lab() -> dict[str, str]:
    s3, ec2, iam = client("s3"), client("ec2"), client("iam")
    acct = ACCOUNT

    # account.tf
    client("s3control").put_public_access_block(
        AccountId=acct,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        },
    )
    iam.update_account_password_policy(MinimumPasswordLength=8, AllowUsersToChangePassword=True)
    ec2.disable_ebs_encryption_by_default()

    # storage.tf
    def bucket(name: str, *, block: bool, ownership: str) -> None:
        s3.create_bucket(Bucket=name)
        s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [LAB]})
        s3.put_public_access_block(
            Bucket=name,
            PublicAccessBlockConfiguration=dict.fromkeys(
                ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), block
            ),
        )
        s3.put_bucket_ownership_controls(
            Bucket=name, OwnershipControls={"Rules": [{"ObjectOwnership": ownership}]}
        )

    public, acl = f"cloudlab-public-{acct}", f"cloudlab-acl-{acct}"
    trail_bucket, demo = f"cloudlab-cloudtrail-{acct}", f"cloudlab-demo-{acct}"
    bucket(public, block=False, ownership="BucketOwnerEnforced")
    s3.put_bucket_policy(
        Bucket=public,
        Policy=_doc(
            {
                "Sid": "PlantedPublicRead",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{public}/*",
            }
        ),
    )
    s3.put_object(Bucket=public, Key="readme.txt", Body=b"dummy")

    bucket(acl, block=False, ownership="ObjectWriter")
    s3.put_object(Bucket=acl, Key="shared/report.txt", Body=b"dummy", ACL="public-read")

    bucket(trail_bucket, block=True, ownership="BucketOwnerEnforced")
    s3.put_bucket_versioning(Bucket=trail_bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_policy(
        Bucket=trail_bucket,
        Policy=_doc(
            {
                "Sid": "CloudTrailAclCheck",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:aws:s3:::{trail_bucket}",
            },
            {
                "Sid": "CloudTrailWrite",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{trail_bucket}/AWSLogs/{acct}/*",
            },
            deny_http(trail_bucket),
        ),
    )

    bucket(demo, block=True, ownership="BucketOwnerEnforced")
    s3.put_bucket_versioning(Bucket=demo, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_policy(
        Bucket=demo,
        Policy=_doc(
            deny_http(demo),
            {
                "Sid": "ReadOnlyThroughLabEndpoint",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{demo}/*",
                "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-00000000000000000"}},
            },
        ),
    )

    # network.tf
    vpc = ec2.create_vpc(
        CidrBlock="10.42.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": _tags("cloudlab-vpc")}]
    )["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.42.1.0/24", AvailabilityZone="us-east-1a")["Subnet"]
    default_sg = ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}, {"Name": "group-name", "Values": ["default"]}]
    )["SecurityGroups"][0]
    if default_sg.get("IpPermissions"):
        ec2.revoke_security_group_ingress(
            GroupId=default_sg["GroupId"], IpPermissions=default_sg["IpPermissions"]
        )
    if default_sg.get("IpPermissionsEgress"):
        ec2.revoke_security_group_egress(
            GroupId=default_sg["GroupId"], IpPermissions=default_sg["IpPermissionsEgress"]
        )

    def sg(name: str, *rules: tuple[int, str]) -> str:
        gid = ec2.create_security_group(
            GroupName=name,
            Description=name,
            VpcId=vpc,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": _tags()}],
        )["GroupId"]
        for port, cidr in rules:
            ec2.authorize_security_group_ingress(
                GroupId=gid,
                IpPermissions=[
                    {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": cidr}]}
                ],
            )
        return gid

    open_admin = sg("cloudlab-open-admin", (22, "0.0.0.0/0"), (3389, "0.0.0.0/0"))
    sg("cloudlab-open-db", (3306, "0.0.0.0/0"))
    sg("cloudlab-private-app", (443, "10.42.0.0/16"))
    demo_sg = sg("cloudlab-demo-sg")

    # compute.tf
    image = ec2.describe_images()["Images"][0]["ImageId"]

    def instance(name: str, sg_id: str, tokens: str, encrypted: bool) -> str:
        iid = ec2.run_instances(
            ImageId=image,
            MinCount=1,
            MaxCount=1,
            InstanceType="t4g.micro",
            SubnetId=subnet["SubnetId"],
            SecurityGroupIds=[sg_id],
            MetadataOptions={"HttpTokens": tokens, "HttpEndpoint": "enabled"},
            BlockDeviceMappings=[
                {"DeviceName": "/dev/xvda", "Ebs": {"VolumeSize": 8, "Encrypted": encrypted}}
            ],
            TagSpecifications=[
                {"ResourceType": "instance", "Tags": _tags(name)},
                {"ResourceType": "volume", "Tags": _tags(f"{name}-root")},
            ],
        )["Instances"][0]["InstanceId"]
        ec2.stop_instances(InstanceIds=[iid])
        return iid

    instance("cloudlab-legacy-app", open_admin, "optional", encrypted=False)
    demo_instance = instance("cloudlab-demo-instance", demo_sg, "required", encrypted=True)
    vol = ec2.create_volume(
        AvailabilityZone="us-east-1a",
        Size=1,
        Encrypted=False,
        TagSpecifications=[{"ResourceType": "volume", "Tags": _tags("cloudlab-snapshot-source")}],
    )["VolumeId"]
    snap = ec2.create_snapshot(
        VolumeId=vol,
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": _tags("cloudlab-public-snapshot")}],
    )["SnapshotId"]
    ec2.modify_snapshot_attribute(  # plant.py
        SnapshotId=snap, Attribute="createVolumePermission", OperationType="add", GroupNames=["all"]
    )

    # iam.tf (+ plant.py's login profile)
    def user(name: str) -> None:
        iam.create_user(UserName=name, Tags=[LAB])

    user("cloudlab-console-user")
    iam.create_login_profile(
        UserName="cloudlab-console-user", Password="Throwaway-Only-In-Moto-1!", PasswordResetRequired=True
    )
    user("cloudlab-ci-deployer")
    deployer = iam.create_policy(
        PolicyName="cloudlab-ci-deployer",
        PolicyDocument=_doc(
            {
                "Effect": "Allow",
                "Action": [
                    "lambda:CreateFunction",
                    "lambda:UpdateFunctionCode",
                    "lambda:InvokeFunction",
                    "lambda:GetFunction",
                ],
                "Resource": f"arn:aws:lambda:{REGION}:{acct}:function:*",
            },
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": f"arn:aws:iam::{acct}:role/cloudlab-*"},
        ),
    )["Policy"]["Arn"]
    iam.attach_user_policy(UserName="cloudlab-ci-deployer", PolicyArn=deployer)
    user("cloudlab-legacy-admin")
    iam.put_user_policy(
        UserName="cloudlab-legacy-admin", PolicyName="legacy-full-access", PolicyDocument=_doc(ADMIN)
    )
    full_admin = iam.create_policy(PolicyName="cloudlab-full-admin", PolicyDocument=_doc(ADMIN))["Policy"][
        "Arn"
    ]
    iam.create_group(GroupName="cloudlab-legacy-admins")
    iam.attach_group_policy(GroupName="cloudlab-legacy-admins", PolicyArn=full_admin)
    iam.create_role(
        RoleName="cloudlab-partner-access",
        AssumeRolePolicyDocument=_doc(
            {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}
        ),
        Tags=[LAB],
    )
    iam.put_role_policy(
        RoleName="cloudlab-partner-access",
        PolicyName="deny-everything",
        PolicyDocument=_doc({"Effect": "Deny", "Action": "*", "Resource": "*"}),
    )
    ops = iam.create_policy(
        PolicyName="cloudlab-ops",
        PolicyDocument=_doc(
            {
                "Effect": "Allow",
                "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"],
                "Resource": f"arn:aws:lambda:{REGION}:{acct}:function:*",
            },
            {
                "Effect": "Allow",
                "Action": "iam:PassRole",
                "Resource": f"arn:aws:iam::{acct}:role/cloudlab-*",
                "Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}},
            },
        ),
    )["Policy"]["Arn"]
    iam.create_group(GroupName="cloudlab-ops")
    iam.attach_group_policy(GroupName="cloudlab-ops", PolicyArn=ops)
    iam.create_user(UserName="cloudlab-ops-user", Tags=[LAB])
    iam.add_user_to_group(GroupName="cloudlab-ops", UserName="cloudlab-ops-user")
    iam.create_user(UserName="cloudlab-demo-user", Tags=[LAB])

    # lambda.tf
    lambda_trust = _doc(
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    )
    admin_role = iam.create_role(RoleName="cloudlab-lambda-admin", AssumeRolePolicyDocument=lambda_trust)
    iam.attach_role_policy(
        RoleName="cloudlab-lambda-admin", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess"
    )
    lam = client("lambda")
    lam.create_function(
        FunctionName="cloudlab-legacy-fn",
        Runtime="python3.13",
        Role=admin_role["Role"]["Arn"],
        Handler="app.handler",
        Code={"ZipFile": b"PK\x05\x06" + b"\x00" * 18},
        Environment={"Variables": {"APP_ENV": "lab", "DB_PASSWORD": "planted-dummy-value-not-real"}},
    )

    # remediation + bootstrap stacks (negative controls NEG-09 / NEG-10)
    rem = iam.create_role(RoleName="cloudlab-remediator", AssumeRolePolicyDocument=lambda_trust)
    iam.put_role_policy(
        RoleName="cloudlab-remediator",
        PolicyName="fix-lab-resources",
        PolicyDocument=_doc(
            {
                "Effect": "Allow",
                "Action": ["s3:PutBucketPolicy", "s3:DeleteBucketPolicy"],
                "Resource": "arn:aws:s3:::cloudlab-*",
            }
        ),
    )
    topic = client("sns").create_topic(Name="cloudlab-remediation-alerts")["TopicArn"]
    lam.create_function(
        FunctionName="cloudlab-remediator",
        Runtime="python3.13",
        Role=rem["Role"]["Arn"],
        Handler="cloudlab.remediator.handler.lambda_handler",
        Code={"ZipFile": b"PK\x05\x06" + b"\x00" * 18},
        Environment={
            "Variables": {
                "CLOUDLAB_MODE": "dry-run",
                "CLOUDLAB_ALERT_TOPIC_ARN": topic,
                "CLOUDLAB_SELF_ROLE_NAME": "cloudlab-remediator",
            }
        },
    )
    account_trust = _doc(
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{acct}:root"},
            "Action": "sts:AssumeRole",
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        }
    )
    iam.create_role(RoleName="cloudlab-scanner", AssumeRolePolicyDocument=account_trust)
    iam.attach_role_policy(RoleName="cloudlab-scanner", PolicyArn="arn:aws:iam::aws:policy/SecurityAudit")
    iam.create_role(RoleName="cloudlab-remediation", AssumeRolePolicyDocument=account_trust)

    # logging.tf
    ct = client("cloudtrail")
    ct.create_trail(
        Name="cloudlab-trail",
        S3BucketName=trail_bucket,
        IsMultiRegionTrail=False,
        IncludeGlobalServiceEvents=True,
        EnableLogFileValidation=False,
    )
    ct.start_logging(Name="cloudlab-trail")
    return {"snapshot": snap, "demo_instance": demo_instance}


@pytest.fixture(scope="module")
def lab_scan():
    from moto import mock_aws

    with mock_aws():
        import os

        os.environ["MOTO_IAM_LOAD_MANAGED_POLICIES"] = "true"
        try:
            build_lab()
            from cloudlab.core.check import load_checks

            checks = load_checks()
            result = run_scan(ScanContext(boto3.Session(region_name=REGION), [REGION]), checks)
        finally:
            os.environ.pop("MOTO_IAM_LOAD_MANAGED_POLICIES", None)
    truth = scoring.GroundTruth.load(ROOT / "ground-truth.yaml")
    triage = scoring.load_triage(ROOT / "benchmarks" / "triage.yaml")
    return result, scoring.score(result.findings, truth, ACCOUNT, triage)


def test_every_planted_issue_is_detected_except_unimplemented_exercises(lab_scan):
    result, report = lab_scan
    exercise_errors = {r.check.id for r in result.runs if r.status == "ERROR"}
    missed = {r.issue.id: r.not_evaluated for r in report.issues if not r.detected}
    expected_missed = {"GT-11"} if "ebs_snapshot_public" in exercise_errors else set()
    assert set(missed) == expected_missed, missed
    assert exercise_errors <= {"ebs_snapshot_public"}, exercise_errors


def test_negative_controls_pass_apart_from_moto_root(lab_scan):
    _, report = lab_scan
    fps = sorted((neg.id, f.check_id) for neg, f in report.negative_false_positives)
    assert fps == [("NEG-03", "iam_root_mfa")], fps


def test_no_unlabeled_failures(lab_scan):
    _, report = lab_scan
    assert [(f.check_id, f.resource_name or f.resource_id) for f in report.unlabeled] == []


def test_markdown_report_renders(lab_scan):
    _, report = lab_scan
    text = scoring.to_markdown(report)
    assert "GT-01" in text
    assert "GT-25" in text
