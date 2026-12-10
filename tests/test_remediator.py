"""Remediation Lambda: routing, scope/exception policy, and end-to-end runs on moto."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import boto3
import pytest

from cloudlab.remediator import alerts, audit, policy, routes
from cloudlab.remediator.handler import lambda_handler
from cloudlab.remediator.settings import Settings
from tests.conftest import ACCOUNT, FIXTURES, REGION, client, event, fixed_clock

NOW = datetime(2026, 12, 10, 10, 0, 30, tzinfo=UTC)
ENFORCE = Settings(dry_run=False, self_role_name="cloudlab-remediator")
DRY = Settings(dry_run=True, self_role_name="cloudlab-remediator")
PATTERN = Path(__file__).parents[1] / "terraform" / "remediation" / "event-pattern.json"
BUCKET = f"cloudlab-demo-{ACCOUNT}"
LAB = [{"Key": "lab", "Value": "true"}]


def factory(service: str, region: str):
    return boto3.client(service, region_name=region)


def invoke(evt, settings=ENFORCE):
    return lambda_handler(evt, None, client_factory=factory, settings=settings, clock=fixed_clock(NOW))[
        "records"
    ]


# ---------------------------------------------------------------- settings / policy
def test_settings_default_to_dry_run():
    assert Settings.from_env({}).dry_run is True
    assert Settings.from_env({"CLOUDLAB_MODE": "ENFORCE"}).dry_run is False
    assert Settings.from_env({"CLOUDLAB_MODE": "enforce-please"}).dry_run is True


def test_settings_parse_ports_and_tag():
    s = Settings.from_env({"CLOUDLAB_ALLOWED_PUBLIC_PORTS": "443", "CLOUDLAB_REQUIRED_TAG": "env=lab"})
    assert s.allowed_public_ports == (443,)
    assert (s.required_tag_key, s.required_tag_value) == ("env", "lab")
    with pytest.raises(ValueError, match="key=value"):
        Settings.from_env({"CLOUDLAB_REQUIRED_TAG": "lab"})


def _tags(**extra: str) -> dict[str, str]:
    return {"lab": "true", **extra}


EXC = "cloudlab:exception-until"
WHY = "cloudlab:exception-reason"


@pytest.mark.parametrize(
    ("tags", "act", "needle"),
    [
        (None, False, "unverified"),
        ({}, False, "out of scope"),
        ({"lab": "TRUE"}, False, "out of scope"),
        (_tags(), True, "no exception"),
        (_tags(**{EXC: "2026-12-12", WHY: "planted for scanner ground truth"}), False, "exception active"),
        (_tags(**{EXC: "2026-12-12T18:00:00Z", WHY: "demo"}), False, "exception active"),
        (_tags(**{EXC: "2026-12-01", WHY: "old"}), True, "expired"),
        (_tags(**{EXC: "2027-06-01", WHY: "too long"}), True, "maximum"),
        (_tags(**{EXC: "next tuesday", WHY: "x"}), True, "malformed"),
        (_tags(**{EXC: "2026-12-12T18:00:00", WHY: "x"}), True, "timezone"),
        (_tags(**{EXC: "2026-12-12"}), True, "no cloudlab:exception-reason"),
        (_tags(**{EXC: "2026-12-12", WHY: "   "}), True, "no cloudlab:exception-reason"),
    ],
)
def test_policy_scope_and_exceptions(tags, act, needle):
    decision = policy.evaluate(tags, ENFORCE, NOW)
    assert decision.act is act
    assert needle in decision.reason
    if act and EXC in (tags or {}):
        assert decision.invalid_exception  # fail closed, and say why


def test_date_exception_lasts_until_end_of_day():
    assert policy.parse_until("2026-12-10") > NOW
    assert policy.parse_until("2026-12-10").hour == 23


# ------------------------------------------------------------------------- routing
def route(name: str, settings: Settings = ENFORCE, **overrides) -> routes.Routing:
    return routes.route(event(name, **overrides)["detail"], settings)


@pytest.mark.parametrize(
    ("name", "route_name", "fix"),
    [
        ("put_bucket_policy", "s3-public-policy", "s3_remove_public_policy"),
        ("delete_public_access_block", "s3-public-access-block", "s3_enable_pab"),
        ("put_public_access_block_off", "s3-public-access-block", "s3_enable_pab"),
        ("authorize_sg_world", "ec2-world-ingress", "ec2_revoke_world_ingress"),
        ("create_access_key", "iam-new-access-key", "iam_deactivate_key"),
        ("attach_user_policy_admin", "iam-admin-attach", "iam_detach_admin"),
        ("put_user_policy_admin", "iam-admin-inline", "iam_delete_admin_inline"),
        ("modify_imds_optional", "ec2-imdsv1", "ec2_require_imdsv2"),
    ],
)
def test_every_brief_event_has_a_route(name, route_name, fix):
    routing = route(name)
    assert routing.skip_reason is None
    [action] = routing.actions
    assert (action.route, action.fix) == (route_name, fix)


@pytest.mark.parametrize(
    ("name", "needle"),
    [
        ("authorize_sg_private", "not open to 0.0.0.0/0"),
        ("modify_imds_required", "stricter"),
        ("put_bucket_policy_failed", "API call failed"),
        ("put_bucket_policy_by_remediator", "remediator itself"),
        ("run_instances", "no route"),
    ],
)
def test_events_that_must_not_trigger_a_fix(name, needle):
    routing = route(name)
    assert routing.actions == []
    assert needle in (routing.skip_reason or "")


def test_ipv6_world_rule_is_world_open():
    req = {"groupId": "sg-1", "ipPermissions": {"items": [{"ipv6Ranges": {"items": [{"cidrIpv6": "::/0"}]}}]}}
    assert routes.world_open(req)


def test_imds_route_accepts_flat_request_shape():
    routing = route(
        "modify_imds_optional", requestParameters={"instanceId": "i-0abc", "httpTokens": "optional"}
    )
    assert routing.actions[0].resource_id == "i-0abc"


def test_account_level_public_access_block_is_out_of_scope():
    # CloudTrail records the account-level setting as PutAccountPublicAccessBlock. The rule
    # does not match it (pattern-cases.json), and the router has no route for it either.
    routing = route("put_account_public_access_block")
    assert routing.actions == []
    assert "no route" in (routing.skip_reason or "")


def test_bucket_public_access_block_event_without_a_bucket_is_skipped():
    routing = route("delete_public_access_block", requestParameters={"publicAccessBlock": ""})
    assert routing.actions == []
    assert "without a bucket name" in (routing.skip_reason or "")


def test_every_event_name_in_the_rule_has_a_route():
    """A name changed in event-pattern.json but not in routes.py fails here.

    It cannot catch a name that is wrong in both places: the first real run found that the
    rule and the router both used DeletePublicAccessBlock, which CloudTrail does not record
    for that call. Only a live run catches that (`make attack`).
    """
    detail = json.loads(PATTERN.read_text())["detail"]
    for name in detail["eventName"]:
        reasons = [
            routes.route({"eventSource": source, "eventName": name}, ENFORCE).skip_reason or ""
            for source in detail["eventSource"]
        ]
        assert any("no route" not in reason for reason in reasons), name


def test_create_access_key_for_self_uses_caller_name():
    routing = route("create_access_key", requestParameters={})
    assert routing.actions[0].resource_id == "lab-admin"


def test_self_loop_guard_needs_the_role_name():
    assert route("put_bucket_policy_by_remediator", Settings(self_role_name=None)).actions


# --------------------------------------------------------------- the rule pattern
PATTERN_CASES = {
    k: v
    for k, v in json.loads((FIXTURES / "events" / "pattern-cases.json").read_text()).items()
    if not k.startswith("_")
}


@pytest.mark.parametrize(("name", "matches"), sorted(PATTERN_CASES.items()))
def test_event_pattern_on_moto(name, matches):
    """Checks the same JSON file Terraform deploys, using moto's pattern matcher.

    moto 5.2's TestEventPattern API is a stub that returns nothing, so this uses its
    internal matcher (the one moto uses to route put_events). Because that is still an
    emulation, scripts/test_event_patterns.py replays these events against the real
    TestEventPattern API once you have an account.
    """
    from moto.events.models import EventPattern

    assert EventPattern.load(PATTERN.read_text()).matches_event(event(name)) is matches


# ---------------------------------------------------------- end to end on moto: S3
PUBLIC_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "Tls",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:*",
            "Resource": "*",
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        },
        {
            "Sid": "AttackerPublicRead",
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{BUCKET}/*",
        },
    ],
}


@pytest.fixture
def demo_bucket(aws):
    s3 = client("s3")
    s3.create_bucket(Bucket=BUCKET)
    s3.put_bucket_tagging(Bucket=BUCKET, Tagging={"TagSet": LAB})
    s3.put_bucket_policy(Bucket=BUCKET, Policy=json.dumps(PUBLIC_POLICY))
    return s3


def test_public_bucket_policy_is_reverted_surgically(demo_bucket):
    [record] = invoke(event("put_bucket_policy"))
    assert record["outcome"] == "remediated"
    left = json.loads(demo_bucket.get_bucket_policy(Bucket=BUCKET)["Policy"])["Statement"]
    assert [s["Sid"] for s in left] == ["Tls"]  # the safe statement survives
    assert record["fix"]["extra"]["removed_statements"][0]["Sid"] == "AttackerPublicRead"
    assert record["ttr_seconds"] == 30.0
    # Idempotent: the same event again changes nothing.
    assert invoke(event("put_bucket_policy"))[0]["outcome"] == "no-op"


def test_dry_run_changes_nothing(demo_bucket):
    [record] = invoke(event("put_bucket_policy"), settings=DRY)
    assert record["outcome"] == "would-remediate"
    assert record["mode"] == "dry-run"
    assert len(json.loads(demo_bucket.get_bucket_policy(Bucket=BUCKET)["Policy"])["Statement"]) == 2


def test_untagged_bucket_is_never_touched(demo_bucket):
    demo_bucket.delete_bucket_tagging(Bucket=BUCKET)
    [record] = invoke(event("put_bucket_policy"))
    assert record["outcome"] == "skipped"
    assert "out of scope" in record["reason"]
    assert len(json.loads(demo_bucket.get_bucket_policy(Bucket=BUCKET)["Policy"])["Statement"]) == 2


def test_valid_exception_is_honoured(demo_bucket):
    tags = [*LAB, {"Key": EXC, "Value": "2026-12-11"}, {"Key": WHY, "Value": "planted"}]
    demo_bucket.put_bucket_tagging(Bucket=BUCKET, Tagging={"TagSet": tags})
    [record] = invoke(event("put_bucket_policy"))
    assert record["outcome"] == "skipped"
    assert record["exception_until"].startswith("2026-12-11")


def test_expired_exception_fails_closed(demo_bucket):
    tags = [*LAB, {"Key": EXC, "Value": "2026-12-01"}, {"Key": WHY, "Value": "old"}]
    demo_bucket.put_bucket_tagging(Bucket=BUCKET, Tagging={"TagSet": tags})
    [record] = invoke(event("put_bucket_policy"))
    assert record["outcome"] == "remediated"
    assert "expired" in record["invalid_exception"]


def test_deleted_public_access_block_is_restored(demo_bucket):
    [record] = invoke(event("delete_public_access_block"))
    assert record["outcome"] == "remediated"
    cfg = demo_bucket.get_public_access_block(Bucket=BUCKET)["PublicAccessBlockConfiguration"]
    assert all(cfg.values())


def test_missing_bucket_means_scope_unverified(aws):
    [record] = invoke(event("put_bucket_policy"))
    assert record["outcome"] == "scope-unverified"


# --------------------------------------------------------- end to end on moto: EC2
def test_world_open_ssh_is_revoked_but_https_stays(aws):
    ec2 = client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.42.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="cloudlab-demo-sg", Description="demo", VpcId=vpc)["GroupId"]
    ec2.create_tags(Resources=[sg], Tags=LAB)
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "IpRanges": [{"CidrIp": "10.42.0.0/16"}]},
        ],
    )
    [record] = invoke(event("authorize_sg_world", requestParameters__groupId=sg))
    assert record["outcome"] == "remediated"
    perms = ec2.describe_security_groups(GroupIds=[sg])["SecurityGroups"][0]["IpPermissions"]
    assert sorted(p["FromPort"] for p in perms) == [443, 5432]


def test_imds_route_reports_the_exercise_until_it_is_written(aws):
    ec2 = client("ec2")
    image = ec2.describe_images()["Images"][0]["ImageId"]
    iid = ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1, InstanceType="t3.micro")["Instances"][0][
        "InstanceId"
    ]
    ec2.create_tags(Resources=[iid], Tags=LAB)
    evt = event("modify_imds_optional")
    evt["detail"]["requestParameters"]["ModifyInstanceMetadataOptionsRequest"]["InstanceId"] = iid
    [record] = invoke(evt)
    assert record["outcome"] in {"not-implemented", "remediated", "no-op"}


# --------------------------------------------------------- end to end on moto: IAM
@pytest.fixture
def demo_user(aws_iam):
    iam = client("iam")
    iam.create_user(Path="/cloudlab/", UserName="cloudlab-demo-user", Tags=LAB)
    return iam


def test_new_access_key_is_deactivated_not_deleted(demo_user):
    key = demo_user.create_access_key(UserName="cloudlab-demo-user")["AccessKey"]["AccessKeyId"]
    [record] = invoke(event("create_access_key", responseElements={"accessKey": {"accessKeyId": key}}))
    assert record["outcome"] == "remediated"
    [meta] = demo_user.list_access_keys(UserName="cloudlab-demo-user")["AccessKeyMetadata"]
    assert meta["Status"] == "Inactive"


def test_admin_attachment_is_detached_other_policies_stay(demo_user):
    demo_user.attach_user_policy(
        UserName="cloudlab-demo-user", PolicyArn="arn:aws:iam::aws:policy/ReadOnlyAccess"
    )
    demo_user.attach_user_policy(
        UserName="cloudlab-demo-user", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess"
    )
    [record] = invoke(event("attach_user_policy_admin"))
    assert record["outcome"] == "remediated"
    left = demo_user.list_attached_user_policies(UserName="cloudlab-demo-user")["AttachedPolicies"]
    assert [p["PolicyName"] for p in left] == ["ReadOnlyAccess"]


def test_non_admin_attachment_is_a_no_op(demo_user):
    demo_user.attach_user_policy(
        UserName="cloudlab-demo-user", PolicyArn="arn:aws:iam::aws:policy/ReadOnlyAccess"
    )
    evt = event(
        "attach_user_policy_admin",
        requestParameters={
            "userName": "cloudlab-demo-user",
            "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
        },
    )
    assert invoke(evt)[0]["outcome"] == "no-op"


def test_inline_admin_policy_is_deleted(demo_user):
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    demo_user.put_user_policy(
        UserName="cloudlab-demo-user", PolicyName="break-glass", PolicyDocument=json.dumps(doc)
    )
    [record] = invoke(event("put_user_policy_admin"))
    assert record["outcome"] == "remediated"
    assert demo_user.list_user_policies(UserName="cloudlab-demo-user")["PolicyNames"] == []
    assert record["fix"]["extra"]["deleted"]["break-glass"] == doc  # kept for restore


# ------------------------------------------------------------------ alerts & audit
def test_alert_is_sent_for_remediations_only(demo_bucket):
    sns = client("sns")
    topic = sns.create_topic(Name="cloudlab-alerts")["TopicArn"]
    settings = Settings(dry_run=False, alert_topic_arn=topic)
    [record] = invoke(event("put_bucket_policy"), settings=settings)
    assert record["alerted"] is True
    [record] = invoke(event("put_bucket_policy"), settings=settings)  # now a no-op
    assert "alerted" not in record


def test_alert_subject_is_sns_safe():
    record = audit.build(
        detail=event("put_bucket_policy")["detail"],
        outcome="remediated",
        reason="in scope",
        mode="enforce",
        received_at=NOW,
        finished_at=NOW + timedelta(seconds=2),
        route="s3-public-policy",
        resource_id="x" * 200 + "é\n",
    )
    subject = alerts.subject(record)
    assert len(subject) <= 100
    assert subject.isascii()
    assert "\n" not in subject
    assert "Full audit record" in alerts.body(record)


def test_audit_records_are_json_lines(capsys, demo_bucket):
    invoke(event("put_bucket_policy"))
    line = capsys.readouterr().out.strip().splitlines()[-1]
    record = json.loads(line)
    assert record["record_type"] == audit.RECORD_TYPE
    assert record["event"]["actor"].endswith(":user/lab-admin")
    assert record["delivery_seconds"] == 30.0


def test_unrouted_event_is_logged_as_skipped(capsys, aws):
    [record] = invoke(event("run_instances"))
    assert record["outcome"] == "skipped"
    assert json.loads(capsys.readouterr().out)["outcome"] == "skipped"


def test_region_and_settings_defaults():
    assert REGION == "us-east-1"
    assert Settings().mode == "dry-run"
